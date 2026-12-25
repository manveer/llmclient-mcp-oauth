"""Focused token-verifier checks using only ephemeral test credentials.

The JWT decoder and SDK scope middleware are real. Only trusted JWKS lookup is
replaced with a fresh, in-memory RSA public key; no issuer or network is needed.
"""

from __future__ import annotations

import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp.server.auth.middleware.bearer_auth import (
    AuthenticatedUser,
    RequireAuthMiddleware,
)
from starlette.authentication import AuthCredentials

from server import ISSUER, REQUIRED_SCOPE, RESOURCE, KeycloakTokenVerifier


class TokenVerifierTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Test-only fixture: never written to disk or sent to a service.
        cls.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        cls.public_key = cls.private_key.public_key()

    def setUp(self) -> None:
        self.verifier = KeycloakTokenVerifier()
        self.key_lookup = patch.object(
            self.verifier.jwks,
            "get_signing_key_from_jwt",
            return_value=SimpleNamespace(key=self.public_key),
        )
        self.key_lookup.start()
        self.addCleanup(self.key_lookup.stop)
        self.claims = {
            "iss": ISSUER,
            "aud": RESOURCE,
            "exp": int(time.time()) + 300,
            "sub": "synthetic-user",
            "azp": "https://client.example.test/oauth/client.json",
            "scope": "mcp:read profile",
        }

    def token(self, **changes: object) -> str:
        return jwt.encode(
            {**self.claims, **changes},
            self.private_key,
            algorithm="RS256",
        )

    async def test_valid_token_preserves_validated_identity_and_resource(self) -> None:
        access = await self.verifier.verify_token(self.token())
        self.assertIsNotNone(access)
        assert access is not None
        self.assertEqual(access.client_id, self.claims["azp"])
        self.assertEqual(access.subject, "synthetic-user")
        self.assertEqual(access.resource, RESOURCE)
        self.assertEqual(access.scopes, ["mcp:read", "profile"])
        self.assertEqual(access.expires_at, self.claims["exp"])
        self.assertEqual(access.claims, {"iss": ISSUER})

    async def test_wrong_issuer_is_rejected(self) -> None:
        self.assertIsNone(
            await self.verifier.verify_token(
                self.token(iss="https://other-issuer.example.test")
            )
        )

    async def test_wrong_audience_is_rejected(self) -> None:
        self.assertIsNone(
            await self.verifier.verify_token(
                self.token(aud="https://other-resource.example.test/mcp")
            )
        )

    async def test_expired_token_is_rejected(self) -> None:
        self.assertIsNone(
            await self.verifier.verify_token(self.token(exp=int(time.time()) - 60))
        )

    async def test_missing_subject_is_rejected(self) -> None:
        claims = dict(self.claims)
        del claims["sub"]
        token = jwt.encode(claims, self.private_key, algorithm="RS256")
        self.assertIsNone(await self.verifier.verify_token(token))

    async def test_malformed_token_is_rejected(self) -> None:
        self.assertIsNone(await self.verifier.verify_token("not.a.jwt"))

    async def test_missing_required_scope_is_preserved_for_sdk_403(self) -> None:
        access = await self.verifier.verify_token(self.token(scope="profile"))
        self.assertIsNotNone(access)
        assert access is not None
        self.assertEqual(access.scopes, ["profile"])
        self.assertEqual(access.resource, RESOURCE)

        reached_handler = False

        async def handler(scope, receive, send) -> None:
            nonlocal reached_handler
            reached_handler = True

        middleware = RequireAuthMiddleware(
            handler,
            required_scopes=[REQUIRED_SCOPE],
        )
        scope = {
            "type": "http",
            "headers": [],
            "user": AuthenticatedUser(access),
            "auth": AuthCredentials(access.scopes),
        }
        messages = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        await middleware(scope, receive, send)
        self.assertFalse(reached_handler)
        self.assertEqual(messages[0]["status"], 403)
        headers = dict(messages[0]["headers"])
        self.assertIn(b'insufficient_scope', headers[b"www-authenticate"])
        error = json.loads(messages[1]["body"])
        self.assertEqual(error["error"], "insufficient_scope")


if __name__ == "__main__":
    unittest.main()
