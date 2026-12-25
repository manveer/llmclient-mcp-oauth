"""Native public client: CIMD plus the official SDK's browser OAuth flow."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

import anyio
import httpx2
from mcp import Client
from mcp.client.oauth import BrowserAuth, ServerSettings

from capture import record, request_hook, response_hook

RESOURCE = "http://127.0.0.1:8001/mcp"
CLIENT_ID = "https://raw.githubusercontent.com/manveer/llmclient-mcp-oauth/main/client-metadata.json"


def oauth_http():
    return httpx2.AsyncClient(event_hooks={"request": [request_hook], "response": [response_hook]}, timeout=30)


async def main(automated=False):
    browser = None
    async def open_test_browser(url):
        nonlocal browser
        log = Path("evidence/browser.log").open("w")
        browser = subprocess.Popen([sys.executable, "browser_check.py", url], stdout=log, stderr=log)

    auth = BrowserAuth(
        "LLMClient MCP OAuth Demo",
        client_metadata_url=os.environ.get("CLIENT_METADATA_URL", CLIENT_ID),
        server_settings={RESOURCE: ServerSettings(scopes=["mcp:read"])},
        redirect_uri="http://127.0.0.1:8766/{issuer_hash}/callback",
        http_client_factory=oauth_http,
        open_url=open_test_browser if automated else None,
    )
    async with Client(RESOURCE, auth=auth, mode="2026-07-28") as client:
        result = await client.call_tool("get_note", {})
        protocol = client.protocol_version
    tokens = await auth.for_server(RESOURCE).get_tokens()
    assert tokens is not None
    # Repeat the same known-tool request directly to preserve its sanitized wire form.
    request_body = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "get_note", "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    }
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28",
               "Mcp-Method": "tools/call", "Mcp-Name": "get_note"}
    checks = []
    async with oauth_http() as http:
        for case, bearer, expected in [("no_token", None, 401), ("malformed_token", "not-a-token", 401),
                                        ("authorized", tokens.access_token, 200)]:
            response = await http.post(RESOURCE, json=request_body, headers=headers | ({"Authorization": "Bearer " + bearer} if bearer else {}))
            checks.append({"case": case, "status": response.status_code, "www_authenticate": response.headers.get("www-authenticate"), "body": response.json()})
            assert response.status_code == expected, checks[-1]
    Path("evidence/http-checks.json").write_text(json.dumps(checks, indent=2)+"\n")
    refreshed = await auth.for_server(RESOURCE).refresh()
    assert refreshed.refresh_token and refreshed.refresh_token != tokens.refresh_token
    async with oauth_http() as http:
        reused = await http.post(tokens.authorization_server.token_endpoint, data={
            "grant_type": "refresh_token", "refresh_token": tokens.refresh_token,
            "client_id": tokens.client.client_id, "resource": RESOURCE,
        })
        assert reused.status_code == 400 and reused.json().get("error") == "invalid_grant"
    rotation = {"new_refresh_token_issued": True, "consumed_refresh_token_status": reused.status_code,
                "consumed_refresh_token_error": reused.json()}
    Path("evidence/refresh-rotation.json").write_text(json.dumps(rotation, indent=2)+"\n")
    summary = {
        "protocol": protocol, "result": result.structured_content,
        "registration_kind": tokens.client.kind if tokens.client else None,
        "client_id": tokens.client.client_id if tokens.client else None,
        "issuer": tokens.authorization_server.issuer,
        "resource": tokens.resource, "scopes": list(tokens.scopes),
        "refresh_token_issued": tokens.refresh_token is not None,
    }
    Path("evidence/result.json").write_text(json.dumps(summary, indent=2)+"\n")
    # Credentials stay in memory; public evidence contains only non-secret facts.
    record("authorized_result", **summary)
    print(json.dumps(summary, indent=2))
    if browser:
        await anyio.to_thread.run_sync(browser.wait)
        if browser.returncode:
            raise RuntimeError("Synthetic browser check failed; inspect evidence/browser.log")


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--automated-browser", action="store_true", help="Use only against the local fixture realm")
    args=parser.parse_args()
    anyio.run(main,args.automated_browser)
