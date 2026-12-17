"""`freehand web --hosted`: the browser interface as a public web service that one AT Protocol account signs in to.

Local `freehand web` answers whoever holds the address it prints, on 127.0.0.1 only. Hosted behind an HTTPS proxy
(Render, for example) it listens on every interface, so the address cannot be the secret. Instead the person signs in
with their Atmosphere account (atproto.py) and only the configured account gets in. The sign-in is a signed,
HttpOnly cookie, which stands in for the token and the tickets; the server's other checks (Host, Origin, JSON bodies
for changes) still apply.

Configured from the environment:
- FREEHAND_ATPROTO_ACCOUNT: the one account allowed in, a handle (alice.bsky.social) or its DID (did:plc:...).
- FREEHAND_PUBLIC_URL: the https address people open. Unset, Render's RENDER_EXTERNAL_URL is used, and elsewhere
  http://127.0.0.1:<port>, to try the sign-in on this machine.
- FREEHAND_SESSION_SECRET: signs the sign-in cookie (32 or more characters). Unset, a sign-in lasts until a restart.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import json
import os
import secrets
import sys
import time
import urllib.parse
from typing import Any

from freehand import atproto, session

SESSION_S = 7 * 86400
FORM_MAX = 4096
SECRET_MIN = 32
SIGNED_OUT = {"error": "Your sign-in has ended. Reload the page to sign in again; what you typed is kept.",
              "code": "signed_out"}
SETTINGS_BUTTON = b'<button id="settings" class="quiet" type="button"><span>Settings</span></button>'
SIGN_OUT = (b'<form id="sign-out" method="post" action="/logout">'
            b'<button class="quiet" type="submit" title="Sign out of this Freehand">Sign out</button></form>')


class ConfigError(Exception):
    """What is missing or wrong in the hosted configuration, said so it can be fixed."""


def send(handler: Any, status: int, body: bytes, content_type: str, headers: list[tuple[str, str]] = ()) -> None:
    """A reply of the gate's own: unlike Handler.reply it can set two cookies at once."""
    handler.send_response(status)
    for name, value in [("Content-Type", content_type), ("Content-Length", str(len(body))),
                        ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                        ("Referrer-Policy", "no-referrer"), *headers]:
        handler.send_header(name, value)
    if handler.close_connection:
        handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(body)


def cookies(headers: Any) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in headers.get_all("Cookie") or []:
        for part in line.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name not in found:
                found[name] = value
    return found


class Gate:
    """The sign-in in front of one server: its pages and routes, and whether a request carries a good sign-in."""

    def __init__(self, account: str, public_url: str = "", secret: str = "") -> None:
        try:
            self.account = atproto.normalize(account)
        except atproto.LoginError as exc:
            raise ConfigError(f"FREEHAND_ATPROTO_ACCOUNT: {exc}") from None
        self.public_url = public_url.strip().rstrip("/")
        if self.public_url:
            parts = urllib.parse.urlsplit(self.public_url)
            loopback = parts.scheme == "http" and parts.hostname == "127.0.0.1" and parts.port
            if not (parts.scheme == "https" and parts.hostname or loopback) or parts.path or parts.query:
                raise ConfigError("FREEHAND_PUBLIC_URL must be the site's https address with no path, such as "
                                  "https://freehand.onrender.com (or http://127.0.0.1:<port> on this machine).")
        if secret and len(secret) < SECRET_MIN:
            raise ConfigError(f"FREEHAND_SESSION_SECRET must be at least {SECRET_MIN} characters.")
        self.secret = secret.encode() or secrets.token_bytes(32)
        self.lasting = bool(secret)
        self.client: atproto.Client | None = None

    @classmethod
    def from_env(cls, environ: Any = None) -> "Gate":
        environ = os.environ if environ is None else environ
        account = environ.get("FREEHAND_ATPROTO_ACCOUNT", "")
        if not account.strip():
            raise ConfigError("Set FREEHAND_ATPROTO_ACCOUNT to the handle or DID of the one account that may sign in.")
        public = environ.get("FREEHAND_PUBLIC_URL") or environ.get("RENDER_EXTERNAL_URL") or ""
        # The model's commands inherit this process's environment; with the secret they could mint a sign-in.
        secret = environ.pop("FREEHAND_SESSION_SECRET", "")
        return cls(account, public, secret)

    @property
    def bind_host(self) -> str:
        return "0.0.0.0" if self.public_url.startswith("https://") else "127.0.0.1"

    def listening(self, port: int) -> None:
        """Settle the address once the server has its port."""
        if not self.public_url:
            self.public_url = f"http://127.0.0.1:{port}"
        parts = urllib.parse.urlsplit(self.public_url)
        self.host, self.origin = parts.netloc, f"{parts.scheme}://{parts.netloc}"
        secure = parts.scheme == "https"
        # __Host- keeps the cookie to this exact host, over https, for the whole site
        self.cookie = "__Host-freehand" if secure else "freehand"
        self.login_cookie = "__Host-freehand-login" if secure else "freehand-login"
        self.flags = "; Path=/; HttpOnly; SameSite=Lax" + ("; Secure" if secure else "")
        self.client = atproto.Client(self.public_url)

    # ---- the sign-in cookie ----------------------------------------------------------------------------------- #
    def _mac(self, payload: bytes) -> str:
        return atproto.b64(hmac.new(self.secret, b"freehand-sign-in\0" + payload, hashlib.sha256).digest())

    def issue(self, did: str, now: float | None = None) -> str:
        payload = json.dumps({"sub": did, "acct": self.account, "exp": int((now or time.time()) + SESSION_S)},
                             separators=(",", ":")).encode()
        return f"{atproto.b64(payload)}.{self._mac(payload)}"

    def signed_in(self, headers: Any) -> str | None:
        """The DID a request is signed in as, or None. A cookie made for another configured account is not good."""
        body, _, mac = cookies(headers).get(self.cookie, "").partition(".")
        try:
            payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
        except (ValueError, binascii.Error):
            return None
        if not mac or not hmac.compare_digest(mac, self._mac(payload)):
            return None
        data = json.loads(payload)
        if data.get("acct") != self.account or not isinstance(data.get("exp"), int) or data["exp"] < time.time():
            return None
        return str(data.get("sub") or "") or None

    # ---- routes ------------------------------------------------------------------------------------------------ #
    def get(self, handler: Any, path: str, query: dict[str, str]) -> bool:
        """Answer a GET that is the gate's to answer; False leaves it to the server."""
        if path == "/healthz":                            # the host's health check, whatever name it asks with
            send(handler, 200, b"ok\n", "text/plain; charset=utf-8")
        elif handler.headers.get("Host", "") != self.host:
            return False                                  # the server refuses a foreign Host
        elif path == "/login":
            if self.signed_in(handler.headers):
                send(handler, 303, b"", "text/plain", [("Location", "/")])
            else:
                self.page(handler, 200)
        elif path == "/oauth/client-metadata.json":
            assert self.client is not None
            send(handler, 200, json.dumps(self.client.metadata()).encode(), "application/json",
                 [("Access-Control-Allow-Origin", "*")])
        elif path == "/oauth/callback":
            self.callback(handler, query)
        elif self.signed_in(handler.headers):
            return False
        elif path.startswith("/api/"):
            send(handler, 401, json.dumps(SIGNED_OUT).encode(), "application/json; charset=utf-8")
        elif path == "/":
            send(handler, 303, b"", "text/plain", [("Location", "/login")])
        else:
            return False                                  # the page's own files: public code, nothing of yours
        return True

    def post(self, handler: Any, path: str) -> bool:
        if handler.headers.get("Host", "") != self.host:
            return False
        if path in ("/oauth/login", "/logout"):
            if not self.from_here(handler.headers):     # a form posted from another site
                handler.close_connection = True
                send(handler, 403, b"This form did not come from this server's page.\n", "text/plain; charset=utf-8")
            elif path == "/logout":
                send(handler, 303, b"", "text/plain", [
                    ("Location", "/login"), ("Set-Cookie", f"{self.cookie}={self.flags}; Max-Age=0"),
                    ("Clear-Site-Data", '"cookies"')])
            else:
                self.start(handler)
            return True
        if not self.signed_in(handler.headers):
            handler.close_connection = True               # the body is not read
            send(handler, 401, json.dumps(SIGNED_OUT).encode(), "application/json; charset=utf-8")
            return True
        return False

    def from_here(self, headers: Any) -> bool:
        """Whether a form was posted from this site's own pages. Both pages send Referrer-Policy: no-referrer, under
        which a browser posts a form with Origin "null"; its Sec-Fetch-Site, which no page can set, still says."""
        origin = headers.get("Origin")
        return origin == self.origin or (origin in (None, "null") and headers.get("Sec-Fetch-Site") == "same-origin")

    def start(self, handler: Any) -> None:
        """The login form: check the account typed is the allowed one, then send the browser to its server."""
        try:
            length = int(handler.headers.get("Content-Length") or "0")
        except ValueError:
            length = -1
        if not 0 <= length <= FORM_MAX:
            handler.close_connection = True
            send(handler, 413, b"The form is too large.\n", "text/plain; charset=utf-8")
            return
        form = urllib.parse.parse_qs(handler.rfile.read(length).decode("utf-8", "replace"))
        typed = (form.get("handle") or [""])[0][:300]
        assert self.client is not None
        try:
            who = atproto.normalize(typed)
            self.client.throttle()
        except atproto.LoginError as exc:
            self.page(handler, 400, str(exc), typed)
            return
        try:
            # Only the configured account is ever resolved: a typed name never makes this server fetch from it.
            account = atproto.resolve(self.account)
        except atproto.LoginError as exc:             # said in the log only: the page would name the owner
            self.log(f"{self.account} could not be looked up: {exc}")
            self.page(handler, 503, "The sign-in cannot start right now. Try again in a moment.", typed)
            return
        if who not in (self.account, account.did, account.handle):
            self.log(f"sign-in refused for {who}")
            self.page(handler, 403, "That account cannot sign in to this Freehand.", typed)
            return
        try:
            address, state = self.client.begin(account)
        except atproto.LoginError as exc:
            self.log(f"sign-in refused by the account's server: {exc}")
            self.page(handler, 502, str(exc), typed)
            return
        send(handler, 303, b"", "text/plain", [
            ("Location", address),
            ("Set-Cookie", f"{self.login_cookie}={state}{self.flags}; Max-Age={int(atproto.PENDING_TTL_S)}")])

    def callback(self, handler: Any, query: dict[str, str]) -> None:
        assert self.client is not None
        state = str(query.get("state") or "")
        started_here = cookies(handler.headers).get(self.login_cookie, "")
        try:
            if not state or not hmac.compare_digest(state.encode(), started_here.encode()):
                raise atproto.LoginError("This sign-in was started in another browser, or has expired. Start again.")
            did = self.client.finish(query)
        except atproto.LoginError as exc:
            self.log(f"sign-in refused: {exc}")
            self.page(handler, 403, str(exc))
            return
        self.log(f"signed in: {did}")
        send(handler, 303, b"", "text/plain", [
            ("Location", "/"), ("Set-Cookie", f"{self.cookie}={self.issue(did)}{self.flags}; Max-Age={SESSION_S}"),
            ("Set-Cookie", f"{self.login_cookie}={self.flags}; Max-Age=0")])

    # ---- pages ------------------------------------------------------------------------------------------------- #
    def index(self, page: bytes) -> bytes:
        """The application page as this server serves it: marked hosted for auth.js, with a way to sign out."""
        if SETTINGS_BUTTON not in page:
            raise RuntimeError("index.html no longer has the Settings button the sign-out form goes beside.")
        page = page.replace(b'<html lang="en"', b'<html lang="en" data-hosted=""', 1)
        return page.replace(SETTINGS_BUTTON, SETTINGS_BUTTON + SIGN_OUT, 1)

    def page(self, handler: Any, status: int, message: str = "", typed: str = "") -> None:
        try:
            theme = session.load_settings().get("web_theme") or "dark"
        except Exception:  # noqa: BLE001 - the sign-in must open even with a broken config
            theme = "dark"
        notice = f'<p class="error" role="alert">{html.escape(message)}</p>' if message else ""
        body = LOGIN_PAGE.replace("{theme}", f' data-theme="{theme}"' if theme in ("light", "dark") else "")
        body = body.replace("{notice}", notice).replace("{typed}", html.escape(typed, quote=True))
        send(handler, status, body.encode(), "text/html; charset=utf-8", [(
            "Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
            # the form's answer is a redirect to the account's own server, wherever that is
            "form-action 'self' https:; base-uri 'none'; frame-ancestors 'none'")])

    @staticmethod
    def log(line: str) -> None:
        print(f"freehand web: {line}", file=sys.stderr, flush=True)


LOGIN_PAGE = """<!doctype html>
<html lang="en"{theme}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>Sign in · Freehand</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
:root { --bg: #0f0f11; --raised: #18181c; --ink: #ededef; --muted: #9b9ba4; --hair: #27272d; --red: #f87171;
        --button: #ededef; --on-button: #0f0f11; color-scheme: dark; }
:root[data-theme="light"] { --bg: #ffffff; --raised: #ffffff; --ink: #18181b; --muted: #71717a; --hair: #e4e4e7;
        --red: #dc2626; --button: #18181b; --on-button: #ffffff; color-scheme: light; }
@media (prefers-color-scheme: light) {
  :root:not([data-theme]) { --bg: #ffffff; --raised: #ffffff; --ink: #18181b; --muted: #71717a; --hair: #e4e4e7;
        --red: #dc2626; --button: #18181b; --on-button: #ffffff; color-scheme: light; }
}
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body { display: grid; place-items: center; padding: max(24px, env(safe-area-inset-top)) 20px
       max(24px, env(safe-area-inset-bottom)); background: var(--bg); color: var(--ink);
       font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", "Inter", "Helvetica Neue", sans-serif;
       -webkit-font-smoothing: antialiased; }
main { width: min(380px, 100%); }
.logo { display: block; width: 168px; height: auto; margin: 0 0 32px; }
.on-light { display: none; }
:root[data-theme="light"] .on-light { display: block; } :root[data-theme="light"] .on-dark { display: none; }
@media (prefers-color-scheme: light) {
  :root:not([data-theme]) .on-light { display: block; } :root:not([data-theme]) .on-dark { display: none; }
}
h1 { margin: 0 0 6px; font-size: 22px; font-weight: 600; letter-spacing: -.01em; }
p { margin: 0 0 20px; color: var(--muted); }
label { display: block; margin: 0 0 6px; font-size: 13px; font-weight: 500; }
/* 16px: iOS zooms into a smaller field when it takes focus */
input { display: block; width: 100%; height: 46px; margin: 0 0 12px; padding: 0 14px; border: 1px solid var(--hair);
        border-radius: 10px; background: var(--raised); color: var(--ink); font: inherit; font-size: 16px; }
input:focus { outline: none; border-color: var(--muted); }
button { width: 100%; height: 46px; border: 0; border-radius: 10px; background: var(--button); color: var(--on-button);
         font: inherit; font-weight: 600; cursor: pointer; }
button:focus-visible { outline: 2px solid var(--muted); outline-offset: 2px; }
.error { padding: 10px 12px; border: 1px solid var(--red); border-radius: 10px; color: var(--red); }
.note { margin: 16px 0 0; font-size: 13px; }
</style>
</head>
<body>
<main>
  <img class="logo on-dark" src="/logo-on-dark.svg" alt="Freehand">
  <img class="logo on-light" src="/logo-on-light.svg" alt="Freehand">
  <h1>Sign in</h1>
  <p>With your Atmosphere account: the AT Protocol account you use for Bluesky and other apps.</p>
  {notice}
  <form method="post" action="/oauth/login">
    <label for="handle">Handle</label>
    <input id="handle" name="handle" value="{typed}" placeholder="you.bsky.social" required autofocus
           autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" inputmode="url">
    <button type="submit">Continue</button>
  </form>
  <p class="note">You confirm on your account's own sign-in page. Freehand asks only who you are.</p>
</main>
</body>
</html>
"""
