#!/usr/bin/env python3
"""Starts an earlier release on data that a later one wrote, and then the
later one again.

    scripts/data-rollback.py EARLIER_TREE [LATER_TREE]

Each argument is a source tree with a Dockerfile, and LATER_TREE is this one
when it is left out. The images' run.backbar.data labels are printed first.
Equal labels say that a server may make this return by itself, so with equal
labels any failure here is a fault in deploy/data.json (cmd/dataformat). With
different labels the run only shows what would happen.

It needs Docker. It listens on 127.0.0.1:18471 (DATA_ROLLBACK_PORT), and
removes the containers, volumes and images that it made."""

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PORT = os.environ.get("DATA_ROLLBACK_PORT", "18471")
BASE = f"http://127.0.0.1:{PORT}"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = "data-rollback-" + secrets.token_hex(3)
ADMIN, ANA, BO = "admin@example.test", "ana@example.org", "bo@example.org"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PAGES = ["", "people", "apps", "invitations", "groups", "access", "audit", "break", "sessions"]


def docker(*args, check=True):
    p = subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if check and p.returncode:
        raise SystemExit(f"docker {args[0]} failed:\n{p.stdout[-3000:]}")
    return p


def step(ok, what):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        raise SystemExit(1)


class Gateway:
    """One image, run on the volumes both releases share."""

    def __init__(self, name, tree, env, files):
        self.name, self.image = name, f"{RUN}:{name}"
        self.box = f"{RUN}-{name}"
        docker("build", "-q", "-t", self.image, tree)
        self.label = docker("inspect", "-f", '{{index .Config.Labels "run.backbar.data"}}', self.image).stdout.strip()
        self.options = ["-v", f"{RUN}-data:/data", "-v", f"{RUN}-guard:/guard", "-v", f"{files}:/files:ro"]
        for k, v in env.items():
            self.options += ["-e", f"{k}={v}"]

    def command(self, *args):
        return docker("run", "--rm", *self.options, "-e", "SEED_ALLOW=lab", self.image, *args, check=False)

    def start(self):
        docker("run", "-d", "--name", self.box, "-p", f"127.0.0.1:{PORT}:8080", *self.options, self.image)
        for _ in range(60):
            try:
                if urllib.request.urlopen(BASE + "/healthz", timeout=2).status == 200:
                    return step(True, f"{self.name} starts and answers /healthz")
            except OSError:
                time.sleep(0.5)
        print(self.logs()[-3000:])
        step(False, f"{self.name} starts and answers /healthz")

    def logs(self):
        return docker("logs", self.box, check=False).stdout

    def stop(self):
        docker("stop", self.box)
        bad = [l for l in self.logs().splitlines() if '"level":"ERROR"' in l]
        docker("rm", self.box)
        step(not bad, f"{self.name} logged no error" + "".join("\n      " + l for l in bad))


class Browser:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def open(self, path, form=None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        try:
            r = self.opener.open(urllib.request.Request(BASE + path, data, {"Origin": BASE} if data else {}), timeout=20)
        except urllib.error.HTTPError as e:
            r = e
        return r.status, urllib.parse.urlparse(r.url).path, r.read().decode()

    def post(self, page, path, form):
        """Posts form to path with the token of the form on page."""
        token = re.search(r'name="csrf" value="([^"]+)"', self.open(page)[2])
        return self.open(path, {**form, "csrf": token.group(1) if token else ""})

    def sign_in(self, gateway, address):
        self.open("/login")
        self.open("/request", {"email": address})
        codes = []
        for _ in range(20):
            for line in gateway.logs().splitlines():
                if "[email:log]" in line and address in line:
                    codes += re.findall(r"\b\d{6}\b", json.loads(line)["text"])
            if codes:
                break
            time.sleep(0.5)
        step(bool(codes), f"{gateway.name} sends {address} a code")
        self.open("/verify-code", {"code": codes[-1]})
        if address == ADMIN:
            self.post("/totp", "/totp", {"code": totp()})
        return self

    def signed_in(self):
        return self.open("/sessions")[1] == "/sessions"


last_step = 0


def totp():
    """The next code: a gateway accepts each 30-second step once."""
    global last_step
    while int(time.time()) // 30 <= last_step:
        time.sleep(1)
    last_step = int(time.time()) // 30
    d = hmac.new(base64.b32decode(SECRET), struct.pack(">Q", last_step), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def use(g, admin, people):
    """What any release must do with data that another has written."""
    step(admin.signed_in(), f"{g.name} keeps the administrator's session")
    for p in people:
        step(p.signed_in(), f"{g.name} keeps a person's session")
    for page in PAGES:
        status, path, body = admin.open("/admin/" + page)
        step(status == 200 and path == "/admin/" + page, f"{g.name} shows /admin/{page}")
        if page == "audit":
            step("suspended" in body.lower(), f"{g.name} shows the suspension in the audit")
    status, _, body = admin.open("/admin/groups/ward")
    step(status == 200 and ANA in body and BO not in body, f"{g.name} shows the list without the removed member")
    fresh = Browser().sign_in(g, ANA)
    step(fresh.signed_in(), f"{g.name} signs a person in")
    step(Browser().sign_in(g, ADMIN).open("/admin/")[1] == "/admin/", f"{g.name} signs the administrator in with the stored authenticator")
    return fresh


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    trees = [os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]) if len(sys.argv) == 3 else ROOT]
    with tempfile.TemporaryDirectory(dir=os.path.expanduser("~") if sys.platform == "darwin" else None) as files:
        os.chmod(files, 0o755)
        with open(files + "/roles.tsv", "w") as f:
            f.write("rota\tuser\tUser\trota.{$DOMAIN}\nrota\tadmin\tAdministrator\trota.{$DOMAIN}\n")
        with open(files + "/seed.json", "w") as f:
            json.dump({"domain_groups": [{"name": "clinic", "label": "Clinic", "domains": ["example.org"]}],
                       "lists": [{"name": "ward", "label": "Ward", "members": [ANA, BO]}],
                       "grants": [{"app": "rota", "role": "user", "kind": "domain", "ref": "clinic"},
                                  {"app": "rota", "role": "admin", "kind": "person", "ref": ANA, "until": "2099-01-01"}],
                       "admin_totp": [{"email": ADMIN, "secret": SECRET}]}, f)
        env = {"DOMAIN": "example.test", "AUTH_PUBLIC_URL": BASE, "ADMIN_EMAILS": ADMIN, "TOTP_ENABLED": "true",
               "SESSION_SECRET": secrets.token_hex(32), "DATA_ENCRYPTION_KEY": secrets.token_hex(32),
               "EMAIL_BACKEND": "log", "COOKIE_INSECURE": "true", "APP_ROLES_FILE": "/files/roles.tsv",
               "RESTORE_GUARD_DIR": "/guard"}
        try:
            earlier, later = Gateway("earlier", trees[0], env, files), Gateway("later", trees[1], env, files)
            print(f"earlier {earlier.label or 'no label'}\nlater   {later.label or 'no label'}\n"
                  + ("equal: a server may return by itself" if earlier.label and earlier.label == later.label else "not equal: a person decides"))

            seeded = later.command("-seed", "/files/seed.json")
            step(seeded.returncode == 0, "later seeds an empty database " + (seeded.stdout[-1500:] if seeded.returncode else ""))
            later.start()
            admin, ana = Browser().sign_in(later, ADMIN), Browser().sign_in(later, ANA)
            admin.post("/admin/groups/ward", "/admin/groups/ward/members/delete", {"email": BO})
            admin.post("/admin/people?email=cy%40example.org", "/admin/people/suspend", {"email": "cy@example.org"})
            people = [ana, use(later, admin, [ana])]
            later.stop()

            for g in (earlier, later):
                held = g.command("-check-revocations")
                step(held.returncode == 0, f"{g.name} finds that the recorded removals hold: {held.stdout.strip().splitlines()[-1] if held.stdout.strip() else ""}")
                g.start()
                people.append(use(g, admin, people))
                g.stop()
        finally:
            for name in ("earlier", "later"):
                docker("rm", "-f", f"{RUN}-{name}", check=False)
                docker("rmi", f"{RUN}:{name}", check=False)
            docker("volume", "rm", f"{RUN}-data", f"{RUN}-guard", check=False)
    print("passed")


if __name__ == "__main__":
    main()
