"""Sign in with an AT Protocol account (Bluesky and the rest of the Atmosphere), for `freehand web --hosted`.

Only the account's identity is wanted: the request asks for the `atproto` scope alone, the account that signs in must
be the configured one, and no token is kept. It is AT Protocol OAuth as a public web client
(https://atproto.com/specs/oauth): the handle resolves to a DID, the DID document names the account's PDS, the PDS
names its authorization server, and the request goes there with PAR, PKCE and DPoP.

DPoP proofs are ES256, which the standard library cannot sign: this module needs `cryptography` (the `hosted` extra),
imported only when a sign-in starts.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass
from typing import Any

from freehand import __version__

SCOPE = "atproto"
TIMEOUT_S = 10.0
BODY_MAX = 1_000_000
PENDING_TTL_S = 600.0          # from the redirect to the authorization page until the account comes back
PENDING_MAX = 16
STARTS_PER_MINUTE = 10         # each start costs several requests to other services: not something to amplify
PLC_DIRECTORY = "https://plc.directory"
HANDLE = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?")
DID = re.compile(r"did:(plc:[a-z2-7]{24}|web:[a-z0-9.-]+)")


class LoginError(Exception):
    """Why a sign-in did not happen, in words for the person signing in."""


def transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS exchange: status, headers (lower-case names) and body. Tests replace this; nothing else talks out."""
    request = urllib.request.Request(url, data=body, method=method,
                                     headers={"User-Agent": f"freehand/{__version__}", **headers})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read(BODY_MAX)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(BODY_MAX)
    except (OSError, ValueError) as exc:
        raise LoginError(f"{urllib.parse.urlsplit(url).hostname} could not be reached ({exc}).") from exc


def https(url: Any, what: str) -> str:
    parts = urllib.parse.urlsplit(str(url or ""))
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment:
        raise LoginError(f"The {what} is not an https address.")
    return str(url)


def get_json(url: str, what: str) -> dict[str, Any]:
    status, _, body = transport("GET", https(url, what), {"Accept": "application/json"}, None)
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if status != 200 or not isinstance(data, dict):
        raise LoginError(f"The {what} could not be read (HTTP {status}).")
    return data


def normalize(account: str) -> str:
    """A handle as typed ("@Alice.bsky.social") or a DID, in the form compared and resolved."""
    value = str(account or "").strip()
    if value.startswith("did:"):
        if not DID.fullmatch(value):
            raise LoginError("That is not a DID this server can resolve (did:plc or did:web).")
        return value
    value = value.lstrip("@").lower()
    if not HANDLE.fullmatch(value):
        raise LoginError("That is not a handle: it looks like name.bsky.social or a domain of your own.")
    return value


def resolve_handle(handle: str) -> str:
    """A handle's DID through its HTTPS well-known address. (The DNS TXT method needs a resolver the standard library
    lacks; an account using only that can be configured by its DID.)"""
    status, _, body = transport("GET", f"https://{handle}/.well-known/atproto-did", {"Accept": "text/plain"}, None)
    did = body.decode("utf-8", "replace").strip() if status == 200 else ""
    if not DID.fullmatch(did):
        raise LoginError(f"@{handle} could not be resolved to an account.")
    return did


def did_document(did: str) -> dict[str, Any]:
    if did.startswith("did:plc:"):
        doc = get_json(f"{PLC_DIRECTORY}/{did}", "account's DID document")
    else:
        doc = get_json(f"https://{did[len('did:web:'):]}/.well-known/did.json", "account's DID document")
    if doc.get("id") != did:
        raise LoginError("The account's DID document is for another account.")
    return doc


def handles(doc: dict[str, Any]) -> list[str]:
    return [str(aka)[5:].lower() for aka in doc.get("alsoKnownAs") or [] if str(aka).startswith("at://")]


def pds(doc: dict[str, Any]) -> str:
    for service in doc.get("service") or []:
        if (isinstance(service, dict) and str(service.get("id") or "").endswith("#atproto_pds")
                and service.get("type") == "AtprotoPersonalDataServer"):
            return https(service.get("serviceEndpoint"), "account's PDS").rstrip("/")
    raise LoginError("The account's DID document names no PDS.")


@dataclass(frozen=True)
class Account:
    did: str
    handle: str
    pds: str


def resolve(account: str) -> Account:
    """The account a handle or DID names. A handle counts only if the DID document claims it back."""
    account = normalize(account)
    did = account if account.startswith("did:") else resolve_handle(account)
    doc = did_document(did)
    known = handles(doc)
    if not account.startswith("did:") and account not in known:
        raise LoginError(f"@{account} and its account do not name each other.")
    return Account(did, account if not account.startswith("did:") else (known[0] if known else did), pds(doc))


def authorization_server(pds_url: str) -> dict[str, Any]:
    resource = get_json(f"{pds_url}/.well-known/oauth-protected-resource", "PDS's OAuth description")
    servers = resource.get("authorization_servers") or []
    issuer = https(servers[0] if servers else "", "authorization server").rstrip("/")
    meta = get_json(f"{issuer}/.well-known/oauth-authorization-server", "authorization server's description")
    if meta.get("issuer") != issuer:
        raise LoginError("The authorization server describes another server.")
    for name in ("authorization_endpoint", "token_endpoint", "pushed_authorization_request_endpoint"):
        https(meta.get(name), f"authorization server's {name.replace('_', ' ')}")
    if "ES256" not in (meta.get("dpop_signing_alg_values_supported") or ["ES256"]):
        raise LoginError("The authorization server does not take ES256 DPoP proofs.")
    return meta


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class DPoPKey:
    """A key of one sign-in's own (RFC 9449): it signs that sign-in's requests and is dropped with it."""

    def __init__(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            raise LoginError("This server cannot sign in: install Freehand with the `hosted` extra "
                             "(it adds the cryptography package).") from None
        self._key = ec.generate_private_key(ec.SECP256R1())
        point = self._key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": b64(point.x.to_bytes(32, "big")),
                    "y": b64(point.y.to_bytes(32, "big"))}

    def proof(self, method: str, url: str, nonce: str = "") -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        claims = {"jti": secrets.token_urlsafe(16), "htm": method, "htu": url, "iat": int(time.time())}
        if nonce:
            claims["nonce"] = nonce
        signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
        r, s = decode_dss_signature(self._key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        return f"{signing_input}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def post_form(url: str, form: dict[str, str], key: DPoPKey, nonce: str, what: str) -> tuple[dict[str, Any], str]:
    """POST a form with a DPoP proof; the server may first ask for a nonce of its own (use_dpop_nonce)."""
    for attempt in range(2):
        status, headers, body = transport("POST", url, {
            "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json",
            "DPoP": key.proof("POST", url, nonce)}, urllib.parse.urlencode(form).encode())
        nonce = headers.get("dpop-nonce") or nonce
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        data = data if isinstance(data, dict) else {}
        if status in (400, 401) and data.get("error") == "use_dpop_nonce" and attempt == 0:
            continue
        if status not in (200, 201):
            said = str(data.get("error_description") or data.get("error") or f"HTTP {status}")[:300]
            raise LoginError(f"The authorization server refused the {what}: {said}")
        return data, nonce
    raise LoginError(f"The authorization server refused the {what}.")


@dataclass
class Pending:
    """A sign-in between the redirect to the authorization server and its return."""
    did: str
    issuer: str
    token_endpoint: str
    revocation_endpoint: str
    verifier: str
    key: DPoPKey
    nonce: str
    started: float


class Client:
    """The OAuth client for one public address. A loopback address (http://127.0.0.1:port) uses the protocol's
    development client, which needs no published metadata, so the sign-in can be tried before deploying."""

    def __init__(self, public_url: str) -> None:
        self.base = public_url.rstrip("/")
        parts = urllib.parse.urlsplit(self.base)
        self.loopback = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost")
        if self.loopback:
            self.redirect_uri = f"http://127.0.0.1:{parts.port or 80}/oauth/callback"
            self.client_id = "http://localhost?" + urllib.parse.urlencode({"redirect_uri": self.redirect_uri,
                                                                           "scope": SCOPE})
        else:
            self.redirect_uri = f"{https(self.base, 'public address')}/oauth/callback"
            self.client_id = f"{self.base}/oauth/client-metadata.json"
        self.pending: dict[str, Pending] = {}
        self.starts: deque[float] = deque()
        self.lock = threading.Lock()

    def metadata(self) -> dict[str, Any]:
        """The client metadata document, published at client_id."""
        return {"client_id": self.client_id, "client_name": "Freehand", "client_uri": self.base,
                "application_type": "web", "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"], "redirect_uris": [self.redirect_uri], "scope": SCOPE,
                "token_endpoint_auth_method": "none", "dpop_bound_access_tokens": True}

    def throttle(self) -> None:
        """Count a sign-in about to start, refusing past STARTS_PER_MINUTE: anyone can press the button."""
        now = time.time()
        with self.lock:
            while self.starts and self.starts[0] < now - 60:
                self.starts.popleft()
            if len(self.starts) >= STARTS_PER_MINUTE:
                raise LoginError("Too many sign-ins were started in the last minute. Wait a minute and try again.")
            self.starts.append(now)

    def begin(self, account: Account) -> tuple[str, str]:
        """Push the authorization request for *account*: the address to send the browser to, and the state that
        must come back with it."""
        now = time.time()
        meta = authorization_server(account.pds)
        key, verifier, state = DPoPKey(), secrets.token_urlsafe(48), secrets.token_urlsafe(24)
        challenge = b64(hashlib.sha256(verifier.encode()).digest())
        pushed, nonce = post_form(meta["pushed_authorization_request_endpoint"], {
            "client_id": self.client_id, "response_type": "code", "redirect_uri": self.redirect_uri,
            "scope": SCOPE, "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
            "login_hint": account.handle,
        }, key, "", "sign-in request")
        request_uri = str(pushed.get("request_uri") or "")
        if not request_uri:
            raise LoginError("The authorization server did not accept the sign-in request.")
        with self.lock:
            self.pending = {k: p for k, p in self.pending.items() if p.started > now - PENDING_TTL_S}
            while len(self.pending) >= PENDING_MAX:
                self.pending.pop(next(iter(self.pending)))
            self.pending[state] = Pending(account.did, meta["issuer"], meta["token_endpoint"],
                                          str(meta.get("revocation_endpoint") or ""), verifier, key, nonce, now)
        address = meta["authorization_endpoint"] + "?" + urllib.parse.urlencode(
            {"client_id": self.client_id, "request_uri": request_uri})
        return address, state

    def finish(self, query: dict[str, str]) -> str:
        """The DID that signed in, from the authorization server's return to the callback; LoginError otherwise.
        A state is good once."""
        with self.lock:
            pending = self.pending.pop(str(query.get("state") or ""), None)
        if pending is None or pending.started < time.time() - PENDING_TTL_S:
            raise LoginError("This sign-in has expired or was already used. Start again.")
        if query.get("error"):
            said = str(query.get("error_description") or query["error"])[:300]
            raise LoginError(f"The sign-in was not completed: {said}")
        if query.get("iss") != pending.issuer:            # RFC 9207: a mix-up with another server's answer
            raise LoginError("The sign-in came back from a server other than the account's.")
        if not query.get("code"):
            raise LoginError("The sign-in came back without an authorization code.")
        tokens, nonce = post_form(pending.token_endpoint, {
            "grant_type": "authorization_code", "code": str(query["code"]), "redirect_uri": self.redirect_uri,
            "client_id": self.client_id, "code_verifier": pending.verifier,
        }, pending.key, pending.nonce, "sign-in")
        if str(tokens.get("token_type") or "").lower() != "dpop" or SCOPE not in str(tokens.get("scope") or "").split():
            raise LoginError("The authorization server answered with a token this server does not accept.")
        if tokens.get("sub") != pending.did:
            raise LoginError("A different account signed in.")
        self._revoke(pending, tokens, nonce)
        return pending.did

    def _revoke(self, pending: Pending, tokens: dict[str, Any], nonce: str) -> None:
        """Only the identity was wanted: hand the tokens back rather than leave a session open on the account."""
        if not pending.revocation_endpoint.startswith("https://"):
            return

        def run() -> None:
            for name in ("refresh_token", "access_token"):
                if tokens.get(name):
                    try:
                        post_form(pending.revocation_endpoint, {"token": str(tokens[name]),
                                                                "client_id": self.client_id},
                                  pending.key, nonce, "revocation")
                    except LoginError:
                        pass
        threading.Thread(target=run, name="freehand-atproto-revoke", daemon=True).start()
