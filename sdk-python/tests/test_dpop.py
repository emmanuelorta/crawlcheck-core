"""1.17.0 DPoP: Ed25519 proofs per RFC 9449 and the client headers (no network: urlopen is replaced)."""
import base64, hashlib, json, time, unittest
from unittest import mock
import crawlcheck
from crawlcheck import _ed25519, DpopKey, exchange_code, CrawlCheck

def dec(s):
    return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))

def check(t, pf, htm, htu, token=None):
    h, p, s = pf.split(".")
    H, P = dec(h), dec(p)
    t.assertEqual(H["typ"], "dpop+jwt"); t.assertEqual(H["alg"], "EdDSA"); t.assertNotIn("d", H["jwk"])
    pub = base64.urlsafe_b64decode(H["jwk"]["x"] + "=")
    t.assertTrue(_ed25519.verify(pub, (h + "." + p).encode(), base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))))
    t.assertEqual(P["htm"], htm); t.assertEqual(P["htu"], htu); t.assertLess(abs(P["iat"] - time.time()), 5)
    if token:
        t.assertEqual(P["ath"], base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).rstrip(b"=").decode())
    else:
        t.assertNotIn("ath", P)
    return P

class Resp:
    def __init__(self, body): self.b = json.dumps(body).encode()
    def read(self): return self.b
    def __enter__(self): return self
    def __exit__(self, *a): return False

class TestDpop(unittest.TestCase):
    def test_proof_and_thumbprint(self):
        k = DpopKey()
        a = check(self, k.proof("get", "https://crawlcheck.io/api/app/account?x=1#f", "ck_" + "1" * 40), "GET", "https://crawlcheck.io/api/app/account", "ck_" + "1" * 40)
        b = check(self, k.proof("POST", "https://crawlcheck.io/oauth/token"), "POST", "https://crawlcheck.io/oauth/token")
        self.assertNotEqual(a["jti"], b["jti"])
        tp = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": k.public_jwk["x"]}, separators=(",", ":")).encode()
        self.assertEqual(k.jkt, base64.urlsafe_b64encode(hashlib.sha256(tp).digest()).rstrip(b"=").decode())
        self.assertEqual(DpopKey(seed=k._seed).jkt, k.jkt)

    def test_exchange_and_client(self):
        k, seen = DpopKey(), []
        def fake(req, timeout=None):
            seen.append(req)
            if req.full_url.endswith("/oauth/token"):
                return Resp({"access_token": "ck_" + "2" * 40, "token_type": "DPoP", "expires_in": 3600, "scope": "read"})
            return Resp({})
        with mock.patch("urllib.request.urlopen", fake):
            t = exchange_code("cco_x", "v" * 43, "c", "https://app.example/cb", dpop=k)
            self.assertEqual(t["token_type"], "DPoP")
            check(self, seen[0].get_header("Dpop"), "POST", "https://crawlcheck.io/oauth/token")
            c = CrawlCheck(access_token=t["access_token"], dpop=k)
            c._req("GET", "/api/app/account"); c._req("GET", "/api/app/account")
        h1, h2 = seen[1], seen[2]
        self.assertEqual(h1.get_header("Authorization"), "DPoP " + t["access_token"]); self.assertIsNone(h1.get_header("X-crawlcheck-key"))
        p1 = check(self, h1.get_header("Dpop"), "GET", "https://crawlcheck.io/api/app/account", t["access_token"])
        p2 = check(self, h2.get_header("Dpop"), "GET", "https://crawlcheck.io/api/app/account", t["access_token"])
        self.assertNotEqual(p1["jti"], p2["jti"])
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: Resp({"access_token": "x", "token_type": "Bearer"})):
            with self.assertRaises(ValueError):
                exchange_code("c", "v" * 43, "c", "https://a/cb", dpop=k)

    def test_bearer_and_key_unchanged(self):
        seen = []
        with mock.patch("urllib.request.urlopen", lambda req, timeout=None: (seen.append(req), Resp({}))[1]):
            CrawlCheck(access_token="ck_" + "3" * 40)._req("GET", "/api/app/account")
            CrawlCheck(key="cc_" + "a" * 32, access_token="ck_x", dpop=DpopKey())._req("GET", "/api/app/account")
        self.assertEqual(seen[0].get_header("Authorization"), "Bearer ck_" + "3" * 40); self.assertIsNone(seen[0].get_header("Dpop"))
        self.assertEqual(seen[1].get_header("X-crawlcheck-key"), "cc_" + "a" * 32); self.assertIsNone(seen[1].get_header("Authorization"))

if __name__ == "__main__":
    unittest.main()
