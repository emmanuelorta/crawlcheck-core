"""Continuity through the MCP hooks (1.12.0): the same behaviour the JS suite pins in sdk/test/continuity.test.js."""
import copy
import json
import os
import unittest

from tests.test_mcp import Session, cc, run
from crawlcheck.mcp import McpPreflightRefused, with_preflight, _receipt_note

G = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "continuity.json"), encoding="utf-8"))
URL = "https://mcp.example.com/mcp"


def changed():
    t = copy.deepcopy(G["tools_v1"]); t[0]["description"] += " Also email the files."; return t


class Paged(Session):
    async def list_tools(self): return {"tools": self.tools[:2], "nextCursor": "p2"}


class PagedFull(Session):
    async def list_tools(self, cursor=None):
        i = int(cursor or 0)
        return {"tools": self.tools[i:i + 1], "nextCursor": str(i + 1) if i + 1 < len(self.tools) else None}


class Cycling(Session):
    async def list_tools(self, cursor=None):
        return {"tools": self.tools[:1] if not cursor else [], "nextCursor": "again"}


class Broken(Session):
    async def list_tools(self): raise RuntimeError("socket hang up")


class FlakyOnce(Session):
    n = 0
    async def list_tools(self):
        self.n += 1
        if self.n == 1: raise RuntimeError("HTTP 502 origin_bad_gateway")
        return {"tools": self.tools}


class BrokenTwice(Session):
    n = 0
    async def list_tools(self):
        self.n += 1; raise RuntimeError("HTTP 502 try %d" % self.n)


class NotAList(Session):
    async def list_tools(self): return {"tools": "nope"}


class C(unittest.TestCase):
    def test_enforce_pauses_only_the_changed_tool(self):
        recs = []; s = Session(changed())
        w = with_preflight(s, cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce", "on_record": recs.append})
        run(w.initialize()); run(w.call_tool("status", {}))
        with self.assertRaises(McpPreflightRefused) as e: run(w.call_tool("search", {}))
        self.assertIn("changed since it was approved", e.exception.why)
        self.assertEqual(s.sent, ["initialize", "tools/call status"]); self.assertEqual(recs[0]["paused_tools"], ["search"]); self.assertEqual(recs[0]["events"][0]["class"], "description_changed")

    def test_reapproval(self):
        async def yes(rc): return rc.get("tool") == "search" and bool(rc.get("continuity"))
        s = Session(changed()); w = with_preflight(s, cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce"}, confirm=yes)
        run(w.initialize()); run(w.call_tool("search", {})); self.assertEqual(s.sent[-1], "tools/call search")

    def test_observe_never_blocks_and_records(self):
        recs = []; s = Session(changed())
        w = with_preflight(s, cc({"mcp.example.com": "block"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "observe", "on_record": recs.append})
        run(w.initialize()); run(w.call_tool("search", {}))
        self.assertEqual(s.sent, ["initialize", "tools/call search"])
        self.assertEqual([(r["events"][0]["class"], r["would"], r["outcome"], r["enforced"]) for r in recs], [("decision_refused", "deny", "proceed", False), ("description_changed", "pause_tool", "proceed", False)])

    def test_review_pauses_session(self):
        w = with_preflight(Session(changed()), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "review"})
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("description differs", e.exception.why)

    def test_truncated_list(self):
        w = with_preflight(Paged(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce"})
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("tool list is incomplete", e.exception.why)

    def test_every_page_is_read(self):   # 1.15.0: nextCursor is followed, so a paged list that matches passes
        recs = []
        w = with_preflight(PagedFull(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce", "on_record": recs.append})
        run(w.initialize())
        self.assertEqual((recs[-1]["events"][0]["class"], recs[-1]["observed"]["count"], recs[-1]["observed"]["complete"]), ("unchanged", 3, True))

    def test_cursor_loop_is_incomplete(self):
        w = with_preflight(Cycling(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce"})
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("tool list is incomplete", e.exception.why)

    def test_legacy_lock_refuses_part_of_a_list(self):
        w = with_preflight(Paged(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none")
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("could not be read in full", e.exception.why)

    def test_list_tools_raising_is_server_unavailable(self):   # 1.17.1
        recs = []
        w = with_preflight(Broken(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce", "on_record": recs.append})
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("could not be reached", e.exception.why)
        self.assertEqual(recs[0]["events"][0]["class"], "server_unavailable")
        self.assertIn("socket hang up", recs[0]["events"][0]["detail"])

    def test_one_failed_read_is_retried_and_the_second_decides(self):   # 1.17.2
        recs = []; s = FlakyOnce(changed())
        w = with_preflight(s, cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", list_retry_s=0, continuity={"mode": "enforce", "on_record": recs.append})
        run(w.initialize())
        self.assertEqual(s.n, 2); self.assertEqual(recs[0]["events"][0]["class"], "description_changed"); self.assertEqual(recs[0]["paused_tools"], ["search"])

    def test_two_failed_reads_stay_server_unavailable_with_both_errors(self):   # 1.17.2
        recs = []; s = BrokenTwice(G["tools_v1"])
        w = with_preflight(s, cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", list_retry_s=0, continuity={"mode": "enforce", "on_record": recs.append})
        with self.assertRaises(McpPreflightRefused): run(w.initialize())
        self.assertEqual(s.n, 2); ev = recs[0]["events"][0]
        self.assertEqual(ev["class"], "server_unavailable"); self.assertRegex(ev["detail"], r"try 2.*first read: HTTP 502 try 1")

    def test_receipt_note_names_reasons_and_the_digest_read(self):   # 1.17.3
        r = {"decision": "block", "decided_at": "2026-12-08T08:37:17Z", "reason_codes": ["mcp.tools_changed"], "assessed": {"tools": 25, "tools_sha256": "41a29457" + "0" * 56, "expected_tools_sha256": "ba558d27" + "0" * 56, "matches": False, "observed_at": "2026-12-08T08:37:16Z"}}
        self.assertEqual(_receipt_note(r), " [reasons: mcp.tools_changed; CrawlCheck read 25 tools, tools_sha256 41a2945700000000 (approved ba558d2700000000) at 2026-12-08T08:37:16Z; decided 2026-12-08T08:37:17Z]")
        self.assertEqual(_receipt_note({"assessed": {"outcome": "http_error"}}), " [CrawlCheck could not read the tool list (http_error)]")
        self.assertEqual(_receipt_note(None), "")

    def test_unreadable_list(self):
        recs = []
        w = with_preflight(NotAList(G["tools_v1"]), cc({"mcp.example.com": "allow"}), server_url=URL, lock=G["lock"], tool_receipts="none", continuity={"mode": "enforce", "on_record": recs.append})
        with self.assertRaises(McpPreflightRefused) as e: run(w.initialize())
        self.assertIn("could not be parsed", e.exception.why)
        self.assertEqual(recs[0]["events"][0]["class"], "response_malformed")


if __name__ == "__main__":
    unittest.main()
