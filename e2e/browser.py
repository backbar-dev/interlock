"""Sign in to the end-to-end stack's staff app in real browsers.

scripts/e2e.sh runs this with E2E_BROWSER=1, after its main pass, which gives
the app's role to example.org. It mistypes the emailed code once and signs
in, which must end at the page asked for.

Needs: pip install playwright && playwright install
"""

import os
import re
import shlex
import subprocess
import time

from playwright.sync_api import sync_playwright

from tunnel import proxy

COMPOSE = shlex.split(os.environ["E2E_COMPOSE"])
AUTH, APP = "https://auth.e2e.test", "https://app.e2e.test"


def codes(address):
    logs = subprocess.run(COMPOSE + ["logs", "--no-log-prefix", "auth"], check=True, capture_output=True, text=True).stdout
    return re.findall(r'"to":"%s","subject":"(\d{8}) ' % re.escape(address), logs)


def signed_in(page, address):
    page.wait_for_url(APP + "/**")
    text = page.inner_text("body")
    assert "Remote-Email: " + address in text, (page.url, text[:600])


def sign_in(browser, name, address):
    page = browser.new_context(ignore_https_errors=True).new_page()
    page.goto(APP + "/rota")
    page.fill("input[name=email]", address)
    page.keyboard.press("Enter")
    page.wait_for_selector("input[name=code]")
    for _ in range(50):
        sent = codes(address)
        if sent:
            break
        time.sleep(0.2)
    wrong = "0" * 8 if sent[-1] != "0" * 8 else "1" * 8
    for code in (wrong, sent[-1]):
        page.fill("input[name=code]", code)
        if page.url.startswith(AUTH):
            page.keyboard.press("Enter")
        if code == wrong:
            page.wait_for_selector("text=Incorrect code")
    signed_in(page, address)
    print(name, "passed")


with sync_playwright() as p:
    through = proxy(int(os.environ["E2E_PORT"]), "e2e.test")
    for name in os.environ.get("E2E_BROWSERS", "chromium firefox webkit").split():
        b = getattr(p, name).launch(proxy=through)
        sign_in(b, "%s %s" % (name, b.version), name + "@example.org")
        b.close()
