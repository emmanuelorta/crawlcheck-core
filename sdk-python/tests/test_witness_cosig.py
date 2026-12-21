"""1.19.0: the witness job's own-key co-signature. Offline: a test key stands in for the pinned one (witness_key=)."""
import base64
import hashlib
import os
import unittest

from crawlcheck import new_log_store, verify_witness_cosig, witness_message, WITNESS_KEY
from crawlcheck.log import log_check
from crawlcheck import _ed25519 as E


def b64u(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def keypair():
    seed = os.urandom(32)
    return seed, E.public_key(seed)


S1, P1 = keypair()
S2, P2 = keypair()
KEY = {"key_id": hashlib.sha256(P1).hexdigest()[:16], "public_key": b64u(P1)}
SHA, BATCH = "b" * 64, 7


def cosig(seed, pub, batch=BATCH, sha=SHA, time=1765900000):
    return {"v": 1, "alg": "Ed25519", "key_id": hashlib.sha256(pub).hexdigest()[:16], "time": time, "sig": b64u(E.sign(seed, witness_message(batch, sha, time).encode()))}


STH = {"kind": "crawlcheck-log-sth", "batch": BATCH, "sha256": SHA, "tree_size": 1, "first_index": 0, "batch_size": 1, "prev_sth_sha256": None}
BASE = {"batch": BATCH, "sth_sha256": SHA, "at": "2026-12-16T22:00:00Z", "witness": "scheduled-witness-job", "run": {"run_id": "1"}}


def fake_get(rec, pub=None):
    def get(p):
        if p == "/api/v1/log":
            return {"head": None}
        if p == "/api/v1/log/witness/latest":
            return rec
        if p == "/api/v1/log/sth/%d" % BATCH:
            return {"sth": STH, "witnesses": [rec]}
        if p == "/api/v1/log/witness/key":
            return pub or KEY
        if p.startswith("/api/v1/log/sths"):
            return {"sths": []}
        return None
    return get


class WitnessCosig(unittest.TestCase):
    def test_message(self):
        self.assertEqual(witness_message(7, SHA, 1), "crawlcheck-log-witness/v1\nbatch 7\nsth " + SHA + "\ntime 1\n")

    def test_valid_and_tampered(self):
        self.assertIs(verify_witness_cosig(cosig(S1, P1), BATCH, SHA, key=KEY)["ok"], True)
        self.assertIs(verify_witness_cosig(cosig(S1, P1), BATCH, "c" * 64, key=KEY)["ok"], False)
        self.assertIs(verify_witness_cosig(cosig(S1, P1), BATCH + 1, SHA, key=KEY)["ok"], False)
        self.assertIs(verify_witness_cosig(cosig(S2, P2), BATCH, SHA, key=KEY)["ok"], False)
        c = cosig(S1, P1)
        c["sig"] = cosig(S2, P2)["sig"]
        self.assertIs(verify_witness_cosig(c, BATCH, SHA, key=KEY)["ok"], False)

    def test_published_key_mismatch(self):
        self.assertIs(verify_witness_cosig(cosig(S1, P1), BATCH, SHA, key=KEY, published={"key_id": KEY["key_id"], "public_key": b64u(P2)})["ok"], False)

    def test_absent_or_unpinned_is_none(self):
        self.assertIsNone(verify_witness_cosig(None, BATCH, SHA, key=KEY)["ok"])
        if str(WITNESS_KEY["public_key"]).startswith("__"):
            self.assertIsNone(verify_witness_cosig(cosig(S1, P1), BATCH, SHA)["ok"])

    def test_token_absent_passes_on_cosig(self):
        r = log_check(new_log_store(), fake_get(dict(BASE, cosig=cosig(S1, P1))), witness_key=KEY)
        self.assertIs(r["witnessed"]["cosig"], True)
        self.assertIsNone(r["witnessed"]["token"])
        self.assertIs(r["witnessed"]["ok"], True)
        self.assertNotIn("warning", r["witnessed"])

    def test_cosig_absent_token_decides(self):
        r = log_check(new_log_store(), fake_get(dict(BASE, token="a.b.c")), witness_key=KEY)
        self.assertIsNone(r["witnessed"]["cosig"])
        self.assertIsNone(r["witnessed"]["ok"])

    def test_both_present_bad_token_fails(self):
        r = log_check(new_log_store(), fake_get(dict(BASE, token="not-a-jwt", cosig=cosig(S1, P1))), jwks={"keys": []}, witness_key=KEY)
        self.assertIs(r["witnessed"]["cosig"], True)
        self.assertIs(r["witnessed"]["token"], False)
        self.assertIs(r["witnessed"]["ok"], False)
        self.assertIn("warning", r["witnessed"])

    def test_both_present_tampered_cosig_fails(self):
        c = cosig(S1, P1)
        c["sig"] = cosig(S2, P2)["sig"]
        r = log_check(new_log_store(), fake_get(dict(BASE, token="x.y.z", cosig=c)), witness_key=KEY)
        self.assertIs(r["witnessed"]["cosig"], False)
        self.assertIs(r["witnessed"]["ok"], False)

    def test_published_key_mismatch_in_log_check(self):
        r = log_check(new_log_store(), fake_get(dict(BASE, cosig=cosig(S1, P1)), pub={"key_id": KEY["key_id"], "public_key": b64u(P2)}), witness_key=KEY)
        self.assertIs(r["witnessed"]["cosig"], False)

    def test_live_pinned_key_and_latest_cosig(self):
        import json, urllib.request
        h = {"user-agent": "crawlcheck-selftest sdk-python-tests"}
        try:
            w = json.loads(urllib.request.urlopen(urllib.request.Request("https://crawlcheck.io/api/v1/log/witness/latest", headers=h), timeout=20).read())
            k = json.loads(urllib.request.urlopen(urllib.request.Request("https://crawlcheck.io/api/v1/log/witness/key", headers=h), timeout=20).read())
        except Exception:
            self.skipTest("offline")
        self.assertEqual(k["public_key"], WITNESS_KEY["public_key"])
        self.assertEqual(k["key_id"], WITNESS_KEY["key_id"])
        if not w.get("cosig"):
            self.skipTest("latest record predates the co-signature")
        self.assertIs(verify_witness_cosig(w["cosig"], w["batch"], w["sth_sha256"], published=k)["ok"], True)


if __name__ == "__main__":
    unittest.main()
