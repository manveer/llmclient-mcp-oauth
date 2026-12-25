"""Sanitized HTTP evidence for this synthetic local demonstration."""
import json
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SENSITIVE = {"access_token", "refresh_token", "id_token", "code", "state", "code_verifier", "client_secret", "session_state", "password", "session_code", "auth_session_id", "execution", "tab_id", "client_data"}
PATH = Path("evidence/oauth.jsonl")


def safe_url(value):
    parts = urlsplit(str(value))
    return urlunsplit(parts._replace(query=urlencode([(k, "[redacted]" if k in SENSITIVE else v) for k, v in parse_qsl(parts.query)])))


def clean(value):
    if isinstance(value, dict):
        return {k: "[redacted]" if k in SENSITIVE else clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def record(kind, **data):
    PATH.parent.mkdir(exist_ok=True)
    with PATH.open("a") as handle:
        handle.write(json.dumps({"kind": kind, **data}) + "\n")


async def request_hook(request):
    body = None
    if request.content:
        raw = request.content.decode()
        try:
            body = clean(json.loads(raw))
        except ValueError:
            body = clean(dict(parse_qsl(raw)))
    record("oauth_request", method=request.method, url=safe_url(request.url), body=body,
           headers={k:v for k,v in request.headers.items() if k in {"content-type","accept","mcp-protocol-version","mcp-method","mcp-name"}},
           bearer_present=request.headers.get("authorization", "").startswith("Bearer "))


async def response_hook(response):
    await response.aread()
    try:
        body = clean(response.json())
    except ValueError:
        body = None
    headers = {k: safe_url(v) if k == "location" else v for k, v in response.headers.items() if k in {"content-type", "www-authenticate", "location", "cache-control"}}
    record("oauth_response", url=safe_url(response.url), status=response.status_code, headers=headers, body=body)
