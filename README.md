# MCP OAuth with Client ID Metadata Documents

A reproducible local authorization flow for the llmclient.dev guide. A Python MCP resource server validates Keycloak access tokens; an official SDK client uses a public HTTPS Client ID Metadata Document (CIMD), Authorization Code + S256 PKCE and browser consent.

Tested with Python 3.11.3, `mcp==2.4.0`, `PyJWT==2.15.1`, `uvicorn==0.58.0` and Keycloak `26.8.4`. CIMD and resource indicators are experimental Keycloak features in that pinned release. Dependencies are pinned in `requirements.lock`.

## Run locally

Requires Python 3.11+, Docker Compose and a browser. Ports 8001, 8088 and 8766 must be free. All HTTP listeners bind to loopback.

```sh
git clone https://github.com/manveer/llmclient-mcp-oauth.git
cd llmclient-mcp-oauth
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.lock
docker compose -p llmclient-mcp-oauth up -d
docker compose -p llmclient-mcp-oauth logs -f keycloak
```

Wait for Keycloak to report `Listening on: http://0.0.0.0:8080`, then Ctrl-C the log viewer (the container keeps running).

In one terminal with the virtual environment active:

```sh
python server.py
```

In another:

```sh
. .venv/bin/activate
python client.py
```

The SDK opens a browser. Sign in to the **local fixture realm only** with username `reader` and password `demo-reader-only`, review the read permission, then approve. Keycloak can reuse that consent on subsequent logins. The client prints the synthetic note, registration kind `metadata_document`, issuer, audience resource and granted `mcp:read` scope. A normal session-bound refresh token is issued; the demo does not request `offline_access`.

The client also records direct HTTP probes: no token -> 401; malformed token -> 401; valid token -> 200. It refreshes once, confirms a new refresh token, then checks that the consumed token is rejected with `invalid_grant`. The isolated realm enables refresh-token revocation with zero reuse. Sanitized results go to `evidence/`. Access tokens, refresh tokens, authorization codes, state, PKCE verifiers and browser credentials are not saved. Tokens remain in the client process's memory.

## Automated local check

For an isolated browser using Playwright's Chromium:

```sh
python -m playwright install chromium
python client.py --automated-browser
python -m unittest -v test_verifier
```

Alternatively set `BROWSER_EXECUTABLE` to an installed Chrome executable. The captured run used macOS Chrome in headless mode. The helper only accepts a loopback starting URL and fills the synthetic local account; never point it at another realm or user account.

The seven verifier tests use an ephemeral in-memory RSA fixture and real PyJWT verification, with only the JWKS lookup replaced. They cover valid claims, wrong issuer, wrong audience, expiration, absent subject, malformed tokens and the SDK's insufficient-scope response. These are local validation tests, not tests of hosted clients or production deployment.

## Three metadata documents

1. MCP protected resource: `http://127.0.0.1:8001/.well-known/oauth-protected-resource/mcp`.
2. Authorization server: `http://127.0.0.1:8088/.well-known/oauth-authorization-server/realms/mcp-demo`.
3. Client: `https://raw.githubusercontent.com/manveer/llmclient-mcp-oauth/main/client-metadata.json`.

The third URL is the client ID. It is stable, but its contents can change when `main` changes; pinning source code does not freeze this live document. `evidence/client-metadata-snapshot.json` and `client-metadata-fetch.json` preserve a matching public copy and SHA-256 from a separate hosting check. Review metadata changes and operate caching/revalidation deliberately. Keycloak fetches it when the client first authorizes. There is no RFC 7591 registration POST in the captured OAuth flow, even though Keycloak advertises a DCR endpoint.

`client.py` uses `ServerSettings(scopes=["mcp:read"])` to request only the demo permission. Without this override the pinned SDK adds advertised `offline_access`; because the document assigns only `mcp:read`, Keycloak rejects that request with `invalid_scope`. `realm.json` restores the standard `basic` subject mapper that a minimal explicit scope import otherwise omits.

The SDK's redirect template contains `{issuer_hash}`. In CIMD mode it resolves to `cimd`, producing the exact registered callback `http://127.0.0.1:8766/cimd/callback`. The authorization server advertises and returns the response `iss` parameter, which the client validates before exchanging the code.

## Development boundaries

Keycloak runs in development mode with a public synthetic admin fixture (`admin` / `demo-only-admin-password`). The container has no persistent volume; recreating it resets this test realm. This configuration is only for loopback testing. Production authorization servers and MCP endpoints require HTTPS, managed credentials, appropriate storage and operational configuration.

The CIMD policy permits `raw.githubusercontent.com`, a shared hosting domain. That rule also admits other GitHub users' documents; it does **not** prove a client is trusted llmclient software. A production admission policy needs exact reviewed client IDs or trusted publishers, separate consent and bounded outbound document fetching. The public document identifies client metadata, not the native process running it.

The server uses a fixed trusted issuer/JWKS endpoint and checks signature, `iss`, `aud`, `exp` and `sub`. The SDK enforces `mcp:read`. No incoming token is forwarded to another service. This demo accesses only a synthetic note and no upstream API.

## Evidence and cleanup

`evidence/result.json`, `http-checks.json`, `oauth.jsonl`, `browser.json` and `server.jsonl` capture the successful flow and selected checks. `refresh-rotation.json` records issuance of a replacement refresh token and rejection of the consumed token. `verifier-tests.txt` records the local test results. The OAuth metadata payload is public; token-bearing fields are redacted. The initial scope and missing-subject failures are summarized in `evidence/setup-errors.json`.

Stop the Python server with Ctrl-C and stop the disposable realm:

```sh
docker compose -p llmclient-mcp-oauth down
```
