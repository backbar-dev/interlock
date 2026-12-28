"""Visit the demonstration in real browsers, through the stack's Caddy.

scripts/e2e-demo.sh runs this with E2E_BROWSER=1, after demo_test.go. It
opens the club app in Chromium, Firefox and WebKit, presses the switch there
and back, sends a form after the session has gone, resets the gateway during
the visit and with eight tabs open, lets another site try to switch and to sign out, signs out, and
opens the app with cookies blocked.

Needs: pip install playwright && playwright install
"""

import json
import os
import re
import select
import shlex
import socket
import subprocess
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright

PORT = int(os.environ["E2E_PORT"])
COMPOSE = shlex.split(os.environ["E2E_COMPOSE"])
AUTH, CLUB, EVIL = "https://auth.demo.test", "https://club.demo.test", "https://evil.example"
MEMBER, ADMIN = "member@example.com", "admin@example.com"


def tunnel(client):
    """Send a browser's CONNECT for any host to the stack's Caddy."""
    with client, socket.create_connection(("127.0.0.1", PORT)) as caddy:
        ask = b""
        while b"\r\n\r\n" not in ask:
            more = client.recv(4096)
            if not more:
                return
            ask += more
        if not re.match(rb"CONNECT (auth|club)\.demo\.test:443 ", ask):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        ends = {client: caddy, caddy: client}
        while True:
            for end in select.select(list(ends), [], [])[0]:
                data = end.recv(65536)
                if not data:
                    return
                ends[end].sendall(data)


def proxy():
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        while True:
            client, _ = listener.accept()
            threading.Thread(target=lambda: quietly(tunnel, client), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return {"server": "http://127.0.0.1:%d" % listener.getsockname()[1]}


def quietly(f, *args):
    try:
        f(*args)
    except OSError:
        pass


def reached(page, path, address):
    """The visit ended at the club app, which echoes what it was told."""
    page.wait_for_url(CLUB + path)
    text = page.inner_text("body")
    assert "Remote-Email: " + address in text, (page.url, text[:600])


def press(page, href):
    """Put a link in the page, as an app's header has, and press it."""
    page.evaluate("h => { const a = document.createElement('a'); a.href = h; a.id = 'press'; a.textContent = 'press'; document.body.prepend(a) }", href)
    page.click("#press")


def send(page, action, values=None):
    """Send a form from the page, as a page's own button does."""
    page.evaluate(
        """([action, values]) => { const f = document.createElement('form'); f.method = 'post'; f.action = action;
        for (const [k, v] of Object.entries(values)) { const i = document.createElement('input'); i.name = k; i.value = v; f.append(i) }
        const b = document.createElement('button'); b.id = 'send'; b.textContent = 'send'; f.append(b); document.body.prepend(f) }""",
        [action, values or {}],
    )
    page.click("#send")


def reset():
    """The twelve-hourly reset: the gateway starts again with no data."""
    project = COMPOSE[COMPOSE.index("-p") + 1]
    subprocess.run(COMPOSE + ["rm", "-sf", "auth"], check=True, capture_output=True)
    subprocess.run(["docker", "volume", "rm", project + "_auth_data"], check=True, capture_output=True)
    subprocess.run(COMPOSE + ["up", "-d", "--no-build", "--wait", "auth"], check=True, capture_output=True)


def visit(browser, name):
    ctx = browser.new_context(ignore_https_errors=True)
    ctx.route(EVIL + "/**", lambda r: r.fulfill(content_type="text/html", body="<h1>another site</h1>"))
    ctx.set_default_timeout(120_000)
    page = ctx.new_page()
    shown = []
    page.on("response", lambda r: shown.append((r.status, r.url)) if r.request.is_navigation_request() else None)

    page.goto(CLUB + "/list?page=2")
    reached(page, "/list?page=2", MEMBER)
    print(name, "first visit:", *("  %d %s" % (s, u.split("?")[0]) for s, u in shown), sep="\n")
    assert [s for s, _ in shown if s >= 400 or s == 200] == [200], shown

    switch = AUTH + "/demo/switch?rd=" + CLUB + "/list&as="
    press(page, switch + "admin")
    reached(page, "/list", ADMIN)
    press(page, switch + "member")
    reached(page, "/list", MEMBER)

    # Another site: the link shows a page and changes nothing, and neither a
    # script's navigation, an image, a frame nor a form does more.
    page.goto(EVIL + "/")
    press(page, switch + "admin")
    page.wait_for_url(AUTH + "/demo/switch**")
    assert page.inner_text("h1") == "Switch to the administrator account", page.inner_text("body")
    page.goto(EVIL + "/")
    page.evaluate("u => { location.href = u }", switch + "admin")
    page.wait_for_url(AUTH + "/demo/switch**")
    for action in (AUTH + "/demo/switch", AUTH + "/_backbar/sign-out", CLUB + "/_backbar/sign-out"):
        page.goto(EVIL + "/")
        send(page, action, {"as": "admin"})
        page.wait_for_url(action)
    page.goto(EVIL + "/")
    page.evaluate("u => { for (const t of ['img', 'iframe']) { const e = document.createElement(t); e.src = u; document.body.append(e) } }", switch + "admin")
    page.wait_for_timeout(500)
    page.goto(CLUB + "/list")
    reached(page, "/list", MEMBER)

    # The page's own button does switch.
    page.goto(EVIL + "/")
    press(page, switch + "admin")
    page.click("button")
    reached(page, "/list", ADMIN)

    # The session goes while a form is being filled in.
    page.goto(CLUB + "/new?kind=a")
    ctx.clear_cookies()
    send(page, CLUB + "/save", {"a": "b"})
    reached(page, "/new?kind=a", MEMBER)

    # The reset during a visit. A visitor who came in during the ten seconds
    # before it would be shown the page with "Try again" instead.
    page.wait_for_timeout(10_000)
    reset()
    page.goto(CLUB + "/after")
    reached(page, "/after", MEMBER)

    # Eight tabs of the app opened again at once after another reset.
    page.wait_for_timeout(10_000)
    tabs = [ctx.new_page() for _ in range(8)]
    for i, tab in enumerate(tabs):
        tab.goto(CLUB + "/before/%d" % i)
    reset()
    for i, tab in enumerate(tabs):
        tab.evaluate("u => { setTimeout(() => { location.href = u }, 300) }", CLUB + "/tab/%d" % i)
    for i, tab in enumerate(tabs):
        reached(tab, "/tab/%d" % i, MEMBER)
        tab.close()
    print(name, "eight tabs arrived")

    # Signing out stays signed out until the button is pressed.
    page.goto(AUTH + "/account/session")
    page.click("button")
    page.wait_for_url(AUTH + "/demo/signed-out**")
    assert page.inner_text("h1") == "You are signed out"
    page.wait_for_timeout(500)
    assert not [c for c in ctx.cookies() if "session" in c["name"] and c["domain"] == "auth.demo.test"], ctx.cookies()
    page.click("a.btn")
    page.wait_for_url(AUTH + "/welcome")
    page.goto(CLUB + "/list")
    send(page, CLUB + "/_backbar/sign-out")
    page.wait_for_url(CLUB + "/_backbar/sign-out")
    assert page.inner_text("h1") == "You are signed out", page.inner_text("body")
    page.click("a")
    page.wait_for_url(AUTH + "/welcome")
    ctx.close()
    print(name, "passed")


def without_cookies(chromium, through):
    """Chromium's own setting "Block all cookies"."""
    with tempfile.TemporaryDirectory() as profile:
        os.mkdir(profile + "/Default")
        with open(profile + "/Default/Preferences", "w") as f:
            json.dump({"profile": {"default_content_setting_values": {"cookies": 2}}}, f)
        ctx = chromium.launch_persistent_context(profile, proxy=through, ignore_https_errors=True, channel="chromium")
        told(ctx.new_page())
        ctx.close()


def told(page):
    started = time.time()
    answer = page.goto(CLUB + "/list")
    assert answer.status == 403 and page.inner_text("h1") == "The demonstration needs cookies", page.inner_text("body")
    print("cookies blocked: told so in %.1f s" % (time.time() - started))


with sync_playwright() as p:
    through = proxy()
    without_cookies(p.chromium, through)
    for name in os.environ.get("E2E_BROWSERS", "chromium firefox webkit").split():
        b = getattr(p, name).launch(proxy=through)
        visit(b, "%s %s" % (name, b.version))
        b.close()
