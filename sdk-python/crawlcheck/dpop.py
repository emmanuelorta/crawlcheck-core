"""DPoP (RFC 9449) for CrawlCheck OAuth tokens, with no dependencies (1.17.0).

A DPoP key's public half is bound to an access token at the code exchange. The token then works only with a fresh proof
signed by this key on every call, so a copied token is useless without the private key. EdDSA (Ed25519) only here.
"""
import base64
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from . import _ed25519


def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _htu(url):
    u = urllib.parse.urlsplit(url)
    return u.scheme + "://" + u.netloc + (u.path or "/")


class DpopKey:
    """An Ed25519 DPoP key. The private seed stays in this object; pass seed= only to restore a key you kept."""
    alg = "EdDSA"

    def __init__(self, seed=None):
        self._seed = seed if seed is not None else secrets.token_bytes(32)
        if len(self._seed) != 32:
            raise ValueError("seed must be 32 bytes")
        x = _b64u(_ed25519.public_key(self._seed))
        self.public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": x}
        # RFC 7638 thumbprint: required members in lexical order, no spaces. What the server records as cnf.jkt.
        self.jkt = _b64u(hashlib.sha256(json.dumps({"crv": "Ed25519", "kty": "OKP", "x": x}, separators=(",", ":")).encode()).digest())

    def proof(self, method, url, access_token=None):
        """A DPoP proof JWT for one request: method, URL (query and fragment dropped) and, on API calls, the token (ath)."""
        claims = {"jti": secrets.token_urlsafe(16), "htm": method.upper(), "htu": _htu(url), "iat": int(time.time())}
        if access_token:
            claims["ath"] = _b64u(hashlib.sha256(access_token.encode()).digest())
        enc = lambda o: _b64u(json.dumps(o, separators=(",", ":")).encode())
        si = enc({"typ": "dpop+jwt", "alg": "EdDSA", "jwk": self.public_jwk}) + "." + enc(claims)
        return si + "." + _b64u(_ed25519.sign(self._seed, si.encode()))


def exchange_code(code, code_verifier, client_id, redirect_uri, dpop=None, base="https://crawlcheck.io", timeout=30, idempotency_key=None):
    """Step 3 of the OAuth flow (https://crawlcheck.io/docs/api#oauth). With dpop=, the token comes back bound to that key
    (token_type "DPoP"); pass the same key to CrawlCheck(access_token=..., dpop=...)."""
    from .client import CrawlCheckError, VERSION
    url = base.rstrip("/") + "/oauth/token"
    h = {"content-type": "application/x-www-form-urlencoded", "accept": "application/json", "user-agent": "crawlcheck-python/" + VERSION}
    if dpop is not None:
        h["dpop"] = dpop.proof("POST", url)
    if idempotency_key:
        h["idempotency-key"] = idempotency_key
    data = urllib.parse.urlencode({"grant_type": "authorization_code", "client_id": client_id, "code": code, "redirect_uri": redirect_uri, "code_verifier": code_verifier}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method="POST"), timeout=timeout) as r:
            j = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            b = json.loads(raw)
        except ValueError:
            b = {"error": raw[:300]}
        raise CrawlCheckError(e.code, b) from None
    if dpop is not None and j.get("token_type") != "DPoP":
        raise ValueError("CrawlCheck returned a %s token although a DPoP proof was sent" % j.get("token_type"))
    return j
