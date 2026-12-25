"""Loopback-only MCP resource server for the llmclient OAuth/CIMD demo.

Run: .venv/bin/python server.py
The separate Keycloak authorization server owns login, consent and token issuance.
Plain HTTP is confined to this local test; deployed endpoints require HTTPS.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import anyio
import jwt
from jwt import PyJWKClient
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from starlette.types import ASGIApp, Message, Receive, Scope, Send

ISSUER = "http://127.0.0.1:8088/realms/mcp-demo"
RESOURCE = "http://127.0.0.1:8001/mcp"
JWKS_URL = f"{ISSUER}/protocol/openid-connect/certs"
REQUIRED_SCOPE = "mcp:read"


class KeycloakTokenVerifier:
    """Verify tokens using one configured issuer and its trusted JWKS URL."""

    def __init__(self) -> None:
        self.jwks = PyJWKClient(JWKS_URL, timeout=5, lifespan=300)

    async def verify_token(self, token: str) -> AccessToken | None:
        # PyJWKClient performs blocking HTTP; keep it off the ASGI event loop.
        return await anyio.to_thread.run_sync(self._verify, token)

    def _verify(self, token: str) -> AccessToken | None:
        try:
            if len(token) > 32768:
                return None
            # The key source is configured here, never taken from token jku/x5u.
            signing_key = self.jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=ISSUER,
                audience=RESOURCE,
                options={
                    "require": ["iss", "aud", "exp", "sub"],
                    "verify_signature": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "verify_exp": True,
                },
            )
            client_id = claims.get("azp") or claims.get("client_id")
            scopes = claims.get("scope", "")
            if not isinstance(client_id, str) or not client_id:
                return None
            if not isinstance(scopes, str):
                return None
            # Set resource only AFTER cryptographic and claim validation above.
            # Missing mcp:read reaches the SDK scope check, which returns 403.
            return AccessToken(
                token=token,
                client_id=client_id,
                scopes=scopes.split(),
                expires_at=int(claims["exp"]),
                resource=RESOURCE,
                subject=claims["sub"],
                claims={"iss": claims["iss"]},
            )
        except (jwt.PyJWTError, ValueError, TypeError):
            # Never log token contents or detailed validation exceptions.
            return None


mcp = MCPServer(
    "llmclient-oauth-demo",
    version="1.0.0",
    token_verifier=KeycloakTokenVerifier(),
    auth=AuthSettings(
        issuer_url=ISSUER,
        resource_server_url=RESOURCE,
        scopes_supported=[REQUIRED_SCOPE],
        required_scopes=[REQUIRED_SCOPE],
        validate_token_resource=True,
    ),
)


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def get_note() -> dict[str, str]:
    """Read one synthetic note; no external service or private data is accessed."""
    return {
        "title": "Quarterly planning",
        "body": "The synthetic planning review is scheduled for Friday.",
    }


class SafeEvidence:
    """Record response status and allowlisted request facts, never payloads/secrets."""

    def __init__(self, application: ASGIApp) -> None:
        self.application = application
        self.output = Path(__file__).parent / "evidence" / "server.jsonl"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        known_methods = {b"server/discover", b"tools/list", b"tools/call"}
        rpc_method = headers.get(b"mcp-method", b"")
        path = scope.get("path", "")
        known_paths = {
            "/mcp",
            "/.well-known/oauth-protected-resource/mcp",
            "/.well-known/oauth-protected-resource",
        }
        record = {
            "at": datetime.now(timezone.utc).isoformat(),
            "http_method": scope.get("method"),
            "path": path if path in known_paths else "[other]",
            "mcp_method": rpc_method.decode("ascii") if rpc_method in known_methods else None,
            "bearer_present": headers.get(b"authorization", b"").lower().startswith(b"bearer "),
            "status": 500,
        }

        async def capture(message: Message) -> None:
            if message["type"] == "http.response.start":
                record["status"] = message["status"]
            await send(message)

        try:
            await self.application(scope, receive, capture)
        finally:
            # No query, cookie, body, authorization header or token claims saved.
            self.output.parent.mkdir(parents=True, exist_ok=True)
            with self.output.open("a", encoding="utf-8") as evidence:
                evidence.write(json.dumps(record, separators=(",", ":")) + "\n")


app = SafeEvidence(
    mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        host="127.0.0.1",
    )
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001, access_log=False)
