"""Automate only the isolated Keycloak demo user; never a third-party account."""
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
from capture import safe_url

start=sys.argv[1]
assert urlsplit(start).hostname in {"127.0.0.1","localhost"}
events=[]
with sync_playwright() as pw:
    executable=os.environ.get("BROWSER_EXECUTABLE")
    options={"headless":True}
    if executable:
        options["executable_path"]=executable
    browser=pw.chromium.launch(**options)
    page=browser.new_page()
    def capture_request(req):
        if req.is_navigation_request():
            events.append({"kind":"browser_request","method":req.method,"url":safe_url(req.url)})
            Path("evidence/browser.json").write_text(json.dumps(events,indent=2)+"\n")
    def capture_response(response):
        if response.request.is_navigation_request():
            events.append({"kind":"browser_response","status":response.status,"url":safe_url(response.url),"location":safe_url(response.headers.get("location",""))})
            Path("evidence/browser.json").write_text(json.dumps(events,indent=2)+"\n")
    page.on("request",capture_request)
    page.on("response",capture_response)
    try:
        page.goto(start,wait_until="domcontentloaded")
        page.locator('input[name="username"]').fill("reader")
        page.locator('input[name="password"]').fill("demo-reader-only")
        page.locator('#kc-login').click()
        page.wait_for_load_state("domcontentloaded")
        consent=page.locator('input[name="accept"],button[name="accept"]')
        consent_shown=consent.count()>0
        if consent_shown:
            consent.first.click()
        page.wait_for_url("http://127.0.0.1:8766/cimd/callback?*",timeout=30000)
        outcome={"login":True,"consent_shown":consent_shown,"callback":safe_url(page.url)}
        print(json.dumps(outcome))
        Path("evidence/browser-result.json").write_text(json.dumps(outcome,indent=2)+"\n")
    except Exception:
        # Page text is from this synthetic fixture only; omit hidden inputs/headers.
        Path("evidence/browser-error.txt").write_text(page.locator("body").inner_text())
        raise
    finally:
        Path("evidence/browser.json").write_text(json.dumps(events,indent=2)+"\n")
        browser.close()
