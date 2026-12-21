# 1.18.1: the client sends an agent name on every preflight; a per-call agent wins; CRAWLCHECK_AGENT is the first default.
import os
import unittest

import crawlcheck.client as C


class SdkIdentity(unittest.TestCase):
    def _cap(self, cc, seen):
        def req(method, path, body=None, **kw):
            seen.append((method, path, body))
            return {"decision": "allow"}
        cc._req = req

    def test_client_agent_default_and_override(self):
        seen = []
        cc = C.CrawlCheck(agent="acme-bot/1")
        self._cap(cc, seen)
        cc.preflight("example.com", "read")
        cc.preflight("example.com", "read", agent="other/2")
        self.assertEqual(seen[0][2]["agent"], "acme-bot/1")
        self.assertEqual(seen[1][2]["agent"], "other/2")

    def test_env_agent(self):
        old = os.environ.get("CRAWLCHECK_AGENT")
        try:
            os.environ["CRAWLCHECK_AGENT"] = "env-agent"
            self.assertEqual(C.CrawlCheck().agent, "env-agent")
        finally:
            if old is None:
                os.environ.pop("CRAWLCHECK_AGENT", None)
            else:
                os.environ["CRAWLCHECK_AGENT"] = old

    def test_version(self):
        self.assertEqual(C.VERSION, "1.19.1")


if __name__ == "__main__":
    unittest.main()
