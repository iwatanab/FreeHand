"""`freehand web --hosted`: the AT Protocol sign-in in front of a public server, against fake Atmosphere services.

Nothing here reaches the network: atproto.transport is replaced by FakeAtmosphere, whose authorization server checks
what a real one does (DPoP signatures and nonces, PKCE, the key a code was issued to) before it answers.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import threading
import time
import urllib.parse

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: E402

import test_web_e2e as e2e  # noqa: E402
from repl_driver import wait_until  # noqa: E402
from freehand import atproto, cli, hosted, server, session  # noqa: E402

chrome_page = e2e.chrome_page

ALICE, BOB = "did:plc:" + "a" * 24, "did:plc:" + "b" * 24
PUBLIC = "https://freehand.test"
SECRET = "s" * 40


def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_dpop(proof, method, url):
    """The proof's claims and its key's thumbprint, once its ES256 signature checks out against its own key."""
    head, body, signature = proof.split(".")
    header, claims = json.loads(b64d(head)), json.loads(b64d(body))
    assert header["typ"] == "dpop+jwt" and header["alg"] == "ES256" and set(header["jwk"]) == {"kty", "crv", "x", "y"}
    jwk = header["jwk"]
    key = ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"),
                                        ec.SECP256R1()).public_key()
    raw = b64d(signature)
    assert len(raw) == 64
    key.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))          # raises InvalidSignature
    assert claims["htm"] == method and claims["htu"] == url and claims["jti"] and abs(claims["iat"] - time.time()) < 60
    thumbprint = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True)
    return claims, hashlib.sha256(thumbprint.encode()).hexdigest()


class FakeAtmosphere:
    """Handles, the PLC directory, one PDS and its authorization server, answering atproto.transport."""

    def __init__(self):
        self.handles = {"alice.test": ALICE, "bob.test": BOB}
        self.nonce = "nonce-1"
        self.pushed, self.codes, self.revoked, self.requests = {}, {}, [], []
        self.sub = None                                  # a token for someone other than who signed in

    def __call__(self, method, url, headers, body):
        self.requests.append((method, url))
        parts = urllib.parse.urlsplit(url)
        assert parts.scheme == "https", url
        if parts.path == "/.well-known/atproto-did":
            did = self.handles.get(parts.hostname)
            return (200, {}, did.encode()) if did else (404, {}, b"")
        if parts.hostname == "plc.directory":
            did = parts.path[1:]
            handle = next((h for h, d in self.handles.items() if d == did), None)
            if not handle:
                return 404, {}, b"{}"
            return self.json(200, {"id": did, "alsoKnownAs": [f"at://{handle}"], "service": [
                {"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.test"}]})
        if url == "https://pds.test/.well-known/oauth-protected-resource":
            return self.json(200, {"resource": "https://pds.test", "authorization_servers": ["https://auth.test"]})
        if url == "https://auth.test/.well-known/oauth-authorization-server":
            return self.json(200, {
                "issuer": "https://auth.test", "authorization_endpoint": "https://auth.test/oauth/authorize",
                "token_endpoint": "https://auth.test/oauth/token",
                "revocation_endpoint": "https://auth.test/oauth/revoke",
                "pushed_authorization_request_endpoint": "https://auth.test/oauth/par",
                "require_pushed_authorization_requests": True, "dpop_signing_alg_values_supported": ["ES256"],
                "scopes_supported": ["atproto", "transition:generic"], "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True})
        if method == "POST" and parts.hostname == "auth.test":
            assert headers["Content-Type"] == "application/x-www-form-urlencoded"
            claims, key = verify_dpop(headers["DPoP"], "POST", url)
            if claims.get("nonce") != self.nonce:
                return self.json(400, {"error": "use_dpop_nonce"}, {"dpop-nonce": self.nonce})
            form = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
            return getattr(self, parts.path.rsplit("/", 1)[1])(form, key)
        return 404, {}, b"not found"

    @staticmethod
    def json(status, data, headers=None):
        return status, {"content-type": "application/json", **(headers or {})}, json.dumps(data).encode()

    def par(self, form, key):
        request_uri = f"urn:ietf:params:oauth:request_uri:req-{len(self.pushed)}"
        self.pushed[request_uri] = {**form, "key": key}
        return self.json(201, {"request_uri": request_uri, "expires_in": 60}, {"dpop-nonce": self.nonce})

    def authorize(self, address, did=None):
        """The account's own sign-in page, consented to: the query the browser brings back to the callback."""
        parts = urllib.parse.urlsplit(address)
        assert f"{parts.scheme}://{parts.netloc}{parts.path}" == "https://auth.test/oauth/authorize"
        query = dict(urllib.parse.parse_qsl(parts.query))
        pushed = self.pushed[query["request_uri"]]
        assert pushed["client_id"] == query["client_id"]
        code = f"code-{len(self.codes)}"
        self.codes[code] = {**pushed, "did": did or self.handles[pushed["login_hint"]]}
        return {"code": code, "state": pushed["state"], "iss": "https://auth.test"}

    def token(self, form, key):
        grant = self.codes.pop(form.get("code"), None)
        if not grant or grant["key"] != key or form["redirect_uri"] != grant["redirect_uri"] \
                or form["client_id"] != grant["client_id"] or form["grant_type"] != "authorization_code":
            return self.json(400, {"error": "invalid_grant"})
        challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
        if challenge.decode() != grant["code_challenge"]:
            return self.json(400, {"error": "invalid_grant", "error_description": "PKCE"})
        return self.json(200, {"access_token": "at-1", "refresh_token": "rt-1", "token_type": "DPoP",
                               "scope": "atproto", "expires_in": 3600, "sub": self.sub or grant["did"]})

    def revoke(self, form, key):
        self.revoked.append(form["token"])
        return 200, {}, b""


class Visitor:
    """A browser, as far as the server can tell: it keeps cookies and does not follow redirects."""

    def __init__(self, port, host="freehand.test"):
        self.port, self.host, self.jar = port, host, {}

    def go(self, method, path, body=None, headers=None, origin=PUBLIC, host=None):
        send = {"Host": host or self.host, **({"Origin": origin} if origin and method == "POST" else {})}
        if self.jar:
            send["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        if isinstance(body, dict):
            body, send["Content-Type"] = json.dumps(body).encode(), "application/json"
        elif isinstance(body, str):
            body, send["Content-Type"] = body.encode(), "application/x-www-form-urlencoded"
        send.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            conn.request(method, path, body, send)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        for line in resp.headers.get_all("Set-Cookie") or []:
            name, _, rest = line.partition("=")
            value, *flags = [p.strip() for p in rest.split(";")]
            if "Max-Age=0" in flags:
                self.jar.pop(name, None)
            else:
                self.jar[name] = value
        return resp.status, resp.headers, data

    def sign_in(self, atmosphere, typed="alice.test"):
        status, headers, _ = self.go("POST", "/oauth/login", "handle=" + urllib.parse.quote(typed))
        assert status == 303, status
        return self.go("GET", "/oauth/callback?" + urllib.parse.urlencode(atmosphere.authorize(headers["Location"])))


@pytest.fixture()
def atmosphere(monkeypatch):
    fake = FakeAtmosphere()
    monkeypatch.setattr(atproto, "transport", fake)
    return fake


@pytest.fixture()
def site(tmp_path, monkeypatch, atmosphere):
    """A hosted server for alice.test at https://freehand.test, reached as its proxy would reach it."""
    monkeypatch.setattr(hosted.Gate, "bind_host", property(lambda self: "127.0.0.1"))
    gate = hosted.Gate("alice.test", PUBLIC, SECRET)
    httpd, hub = server.make_server(tmp_path, 0, hosted=gate)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield Visitor(httpd.server_address[1]), gate, hub
    httpd.shutdown()
    httpd.server_close()


def test_only_the_configured_account_signs_in_and_its_cookie_is_what_opens_the_api(site, atmosphere):
    visitor, gate, hub = site
    status, headers, page = visitor.go("POST", "/oauth/login", "handle=%40Alice.test")
    assert status == 303
    address = headers["Location"]
    pushed = atmosphere.pushed[dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))["request_uri"]]
    assert pushed["client_id"] == f"{PUBLIC}/oauth/client-metadata.json"
    assert pushed["redirect_uri"] == f"{PUBLIC}/oauth/callback"
    assert (pushed["scope"], pushed["login_hint"], pushed["code_challenge_method"]) == ("atproto", "alice.test", "S256")
    assert ("POST", "https://auth.test/oauth/par") in atmosphere.requests          # first refused for want of a nonce
    assert "__Host-freehand-login" in visitor.jar
    login_cookie = headers["Set-Cookie"]
    assert "HttpOnly" in login_cookie and "Secure" in login_cookie and "SameSite=Lax" in login_cookie

    status, headers, _ = visitor.go("GET", "/oauth/callback?" + urllib.parse.urlencode(atmosphere.authorize(address)))
    assert (status, headers["Location"]) == (303, "/")
    assert "__Host-freehand" in visitor.jar and "__Host-freehand-login" not in visitor.jar
    assert gate.signed_in(Cookies(visitor.jar)) == ALICE
    deadline = time.time() + 5
    while sorted(atmosphere.revoked) != ["at-1", "rt-1"] and time.time() < deadline:
        time.sleep(0.02)
    assert sorted(atmosphere.revoked) == ["at-1", "rt-1"]       # only the identity was wanted

    assert visitor.go("GET", "/api/settings")[0] == 200
    assert visitor.go("POST", "/api/settings", {"key": "web_theme", "value": "light"})[0] == 200
    assert session.load_settings()["web_theme"] == "light"
    # nothing outside the cookie stands in for it: neither the server's token nor a stranger's request
    stranger = Visitor(visitor.port)
    status, _, body = stranger.go("GET", "/api/settings", headers={"Authorization": f"Bearer {hub.token}"})
    assert (status, json.loads(body)["code"]) == (401, "signed_out")
    status, _, _ = visitor.go("POST", "/api/settings", {"key": "web_theme", "value": "dark"},
                              origin="https://evil.test")
    assert status == 403 and session.load_settings()["web_theme"] == "light"


class Cookies:
    """Request headers holding only the cookies of a jar."""

    def __init__(self, jar):
        self.jar = jar

    def get_all(self, name):
        return ["; ".join(f"{k}={v}" for k, v in self.jar.items())] if name == "Cookie" else []


def test_before_a_sign_in_only_the_sign_in_and_the_health_check_answer(site):
    visitor, gate, _ = site
    assert visitor.go("GET", "/healthz", host="10.0.0.7:10000")[0] == 200     # the host's check, by any name
    status, headers, _ = visitor.go("GET", "/")
    assert (status, headers["Location"]) == (303, "/login")
    for method, path, body in (("GET", "/api/state", None), ("GET", "/api/sessions/x/events", None),
                               ("POST", "/api/sessions", {})):
        status, _, data = visitor.go(method, path, body)
        assert (status, json.loads(data)["code"]) == (401, "signed_out"), path
    status, headers, page = visitor.go("GET", "/login")
    assert status == 200 and b'action="/oauth/login"' in page and b'name="handle"' in page
    assert "form-action 'self' https:" in headers["Content-Security-Policy"]
    assert b"alice" not in page                                      # the page does not say whose Freehand it is
    meta = json.loads(visitor.go("GET", "/oauth/client-metadata.json")[2])
    assert meta["client_id"] == f"{PUBLIC}/oauth/client-metadata.json"
    assert meta["redirect_uris"] == [f"{PUBLIC}/oauth/callback"] and meta["dpop_bound_access_tokens"] is True
    assert (meta["scope"], meta["token_endpoint_auth_method"], meta["application_type"]) == ("atproto", "none", "web")
    assert visitor.go("GET", "/login", host="evil.test")[0] == 403
    assert visitor.go("GET", "/", host="evil.test")[0] == 403
    assert visitor.go("POST", "/oauth/login", "handle=alice.test", origin="https://evil.test")[0] == 403
    # a browser posting a no-referrer page's form sends Origin "null"; where it came from is in Sec-Fetch-Site
    for site_said, status in (("same-origin", 303), ("cross-site", 403), (None, 403)):
        fetch = {"Sec-Fetch-Site": site_said} if site_said else {}
        answer = visitor.go("POST", "/oauth/login", "handle=alice.test", origin="null", headers=fetch)
        assert answer[0] == status, site_said


def test_another_account_is_refused_without_asking_anyone_about_it(site, atmosphere):
    visitor, _, _ = site
    status, _, page = visitor.go("POST", "/oauth/login", "handle=bob.test")
    assert status == 403 and b"cannot sign in to this Freehand" in page and b'value="bob.test"' in page
    assert not any("bob.test" in url or BOB in url for _, url in atmosphere.requests)
    assert not any(url.endswith("/oauth/par") for _, url in atmosphere.requests)
    status, _, page = visitor.go("POST", "/oauth/login", "handle=" + urllib.parse.quote("<b>x"))
    assert status == 400 and b"<b>" not in page
    atmosphere.handles.pop("alice.test")                            # the owner's account cannot be looked up
    status, _, page = visitor.go("POST", "/oauth/login", "handle=bob.test")
    assert status == 503 and b"cannot start right now" in page and b"alice" not in page


def test_a_token_for_someone_else_a_mixed_up_answer_or_a_replay_signs_no_one_in(site, atmosphere):
    visitor, _, _ = site
    atmosphere.sub = BOB
    status, _, page = visitor.sign_in(atmosphere)
    assert status == 403 and b"different account" in page and "__Host-freehand" not in visitor.jar
    atmosphere.sub = None

    status, headers, _ = visitor.go("POST", "/oauth/login", "handle=alice.test")
    answer = atmosphere.authorize(headers["Location"])
    mixed_up = urllib.parse.urlencode({**answer, "iss": "https://x.test"})
    status, _, page = visitor.go("GET", "/oauth/callback?" + mixed_up)
    assert status == 403 and b"other than the account" in page
    status, _, page = visitor.go("GET", "/oauth/callback?" + urllib.parse.urlencode(answer))
    assert status == 403 and b"already used" in page                # one state, one try

    status, headers, _ = visitor.go("POST", "/oauth/login", "handle=alice.test")
    answer = atmosphere.authorize(headers["Location"])
    other = Visitor(visitor.port)                                   # the answer, brought back by another browser
    status, _, page = other.go("GET", "/oauth/callback?" + urllib.parse.urlencode(answer))
    assert status == 403 and b"another browser" in page and "__Host-freehand" not in other.jar

    status, headers, _ = visitor.go("POST", "/oauth/login", "handle=alice.test")
    state = atmosphere.authorize(headers["Location"])["state"]
    status, _, page = visitor.go("GET", "/oauth/callback?" + urllib.parse.urlencode(
        {"error": "access_denied", "error_description": "Declined", "state": state, "iss": "https://auth.test"}))
    assert status == 403 and b"Declined" in page and "__Host-freehand" not in visitor.jar


def test_a_forged_expired_or_old_configuration_cookie_is_refused_and_sign_out_ends_it(site, atmosphere):
    visitor, gate, _ = site
    assert visitor.sign_in(atmosphere)[0] == 303
    good = visitor.jar["__Host-freehand"]
    assert visitor.go("GET", "/api/settings")[0] == 200
    payload, _, mac = good.partition(".")
    forged = atproto.b64(json.dumps({"sub": BOB, "acct": "alice.test", "exp": int(time.time()) + 999}).encode())
    expired = gate.issue(ALICE, now=time.time() - hosted.SESSION_S - 1)
    elsewhere = hosted.Gate("bob.test", PUBLIC, SECRET)
    for cookie in (f"{forged}.{mac}", expired, elsewhere.issue(ALICE), payload, "junk", f"{payload}.{mac}x"):
        visitor.jar["__Host-freehand"] = cookie
        assert visitor.go("GET", "/api/settings")[0] == 401, cookie
    visitor.jar["__Host-freehand"] = good
    status, headers, _ = visitor.go("POST", "/logout", "")
    assert (status, headers["Location"], headers["Clear-Site-Data"]) == (303, "/login", '"cookies"')
    assert "__Host-freehand" not in visitor.jar
    assert visitor.go("GET", "/")[0] == 303


def test_the_page_is_marked_hosted_with_a_sign_out_and_html_shows_as_source(site, atmosphere, tmp_path):
    visitor, _, hub = site
    visitor.sign_in(atmosphere)
    status, _, page = visitor.go("GET", "/")
    assert status == 200 and b'data-hosted=""' in page
    assert b'<form id="sign-out" method="post" action="/logout">' in page
    assert visitor.go("GET", "/login")[0] == 303                    # already signed in
    session.set_trust(tmp_path, True)
    status, _, data = visitor.go("POST", "/api/sessions", {"cwd": str(tmp_path)})
    assert status == 200
    sid = json.loads(data)["id"]
    (tmp_path / "page.html").write_text("<h1>hi</h1>")
    status, _, data = visitor.go("GET", f"/api/sessions/{sid}/file-preview?path=" + urllib.parse.quote(
        str(tmp_path / "page.html")))
    info = json.loads(data)
    assert status == 200 and info["kind"] == "text" and "preview_url" not in info and "<h1>hi</h1>" in info["text"]
    assert hub.html_previews.httpd is None                          # no loopback document server was started


def test_configuration_comes_from_the_environment_and_the_secret_leaves_it():
    env = {"FREEHAND_ATPROTO_ACCOUNT": "@Marnalun.bsky.social", "RENDER_EXTERNAL_URL": "https://fh.onrender.com",
           "FREEHAND_SESSION_SECRET": SECRET}
    gate = hosted.Gate.from_env(env)
    assert (gate.account, gate.public_url, gate.bind_host, gate.lasting) == (
        "marnalun.bsky.social", "https://fh.onrender.com", "0.0.0.0", True)
    assert "FREEHAND_SESSION_SECRET" not in env                     # not passed on to the model's commands
    gate = hosted.Gate.from_env({**env, "FREEHAND_PUBLIC_URL": "https://freehand.example.org/"})
    assert gate.public_url == "https://freehand.example.org"
    for bad in ({}, {"FREEHAND_ATPROTO_ACCOUNT": "not a handle"},
                {**env, "FREEHAND_PUBLIC_URL": "http://freehand.example.org"},
                {**env, "FREEHAND_PUBLIC_URL": "https://freehand.example.org/app"},
                {**env, "FREEHAND_PUBLIC_URL": "http://localhost:8080"},
                {**env, "FREEHAND_SESSION_SECRET": "short"}):
        with pytest.raises(hosted.ConfigError):
            hosted.Gate.from_env(dict(bad))
    gate = hosted.Gate.from_env({"FREEHAND_ATPROTO_ACCOUNT": ALICE})
    assert (gate.account, gate.lasting, gate.bind_host) == (ALICE, False, "127.0.0.1")
    gate.listening(8123)                                            # on this machine: the protocol's loopback client
    assert gate.public_url == "http://127.0.0.1:8123" and gate.cookie == "freehand"
    assert gate.client.redirect_uri == "http://127.0.0.1:8123/oauth/callback"
    assert gate.client.client_id == ("http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%3A8123%2Foauth%2Fcallback"
                                     "&scope=atproto")


def test_a_did_configured_account_signs_in_by_its_handle_and_starts_are_limited(site, atmosphere, monkeypatch):
    visitor, gate, _ = site
    gate.account = ALICE
    assert visitor.sign_in(atmosphere, "alice.test")[0] == 303
    monkeypatch.setattr(atproto, "STARTS_PER_MINUTE", len(gate.client.starts))
    status, _, page = visitor.go("POST", "/oauth/login", "handle=alice.test")
    assert status == 400 and b"Too many sign-ins" in page


def test_cli_hosted_needs_its_account(monkeypatch, capsys):
    monkeypatch.delenv("FREEHAND_ATPROTO_ACCOUNT", raising=False)
    assert cli.main(["web", "--hosted"]) == 1
    assert "FREEHAND_ATPROTO_ACCOUNT" in capsys.readouterr().err


def test_a_lapsed_sign_in_says_so_in_the_page(tmp_path, monkeypatch, atmosphere, chrome_page):
    gate = hosted.Gate("alice.test", "", SECRET)                    # http://127.0.0.1:<port>, as a browser can reach
    httpd, _ = server.make_server(tmp_path, 0, hosted=gate)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        chrome_page.call("Network.enable")
        chrome_page.call("Network.setCookie", {"name": gate.cookie, "value": gate.issue(ALICE),
                                               "url": gate.public_url, "httpOnly": True})
        chrome_page.navigate(gate.public_url + "/")
        chrome_page.wait_for("Boolean(view.overview && view.overview.version)")
        assert chrome_page.eval("document.documentElement.hasAttribute('data-hosted')")
        assert chrome_page.eval("Boolean(window.freehandSavedState)")   # fetched with the cookie, not a token
        assert chrome_page.eval("document.querySelector('#sign-out button').checkVisibility()")
        chrome_page.call("Network.clearBrowserCookies")
        message = chrome_page.eval("api('/api/settings').then(() => '', (e) => e.message)")
        assert message == hosted.SIGNED_OUT["error"]

        # the forms themselves, as the browser posts them from pages that send no referrer
        chrome_page.call("Network.setCookie", {"name": gate.cookie, "value": gate.issue(ALICE),
                                               "url": gate.public_url, "httpOnly": True})
        chrome_page.navigate(gate.public_url + "/")
        chrome_page.wait_for("Boolean(view.overview && view.overview.version)")
        chrome_page.eval("document.querySelector('#sign-out button').click()")
        chrome_page.wait_for("location.pathname === '/login' && Boolean(document.getElementById('handle'))")
        assert not chrome_page.call("Network.getCookies", {"urls": [gate.public_url]})["cookies"]
        chrome_page.eval("document.getElementById('handle').value = 'alice.test'; document.forms[0].submit()")
        # accepted, and pushed to the account's server (whose page this browser cannot reach)
        wait_until(lambda: atmosphere.pushed, what="the sign-in pushed to the authorization server")
    finally:
        httpd.shutdown()
        httpd.server_close()
