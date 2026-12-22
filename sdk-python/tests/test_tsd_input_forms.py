"""mcp-tool-set-digest/1 section 3 (1.19.2): the three input forms, and the wrappers that have no digest."""
import json
import unittest

from crawlcheck import tool_set_digest

TOOLS = '[{"name":"b","inputSchema":{"maximum":1E2}},{"name":"a","description":"x","title":"A","annotations":{"readOnlyHint":true}}]'


def read(text, **kw):
    return tool_set_digest(json.loads(text), **kw)


class TestInputForms(unittest.TestCase):
    def refused(self, text, code):
        r = read(text)
        self.assertEqual([r["contract"], r["extras"]], [{"error": code}, {"error": code}], text)

    def test_bare_array(self):
        r = read(TOOLS)
        self.assertEqual(r["contract"]["digest"], "sha256-O9giGPAiI6NZN2/IYyfnd/mkbuVHYefe0PCfmDnZqmQ=")
        self.assertEqual(r["extras"]["digest"], "sha256-NvbKgUuaEI09qfLgqcSMXECEgRggIOAKARAdTUArlgc=")

    def test_result_object(self):
        self.assertEqual(read('{"tools":%s}' % TOOLS, per_tool=True), read(TOOLS, per_tool=True))

    def test_json_rpc_response(self):
        self.assertEqual(read('{"jsonrpc":"2.0","id":1,"result":{"tools":%s}}' % TOOLS), read(TOOLS))

    def test_next_cursor_is_tsd_page(self):
        for c in ('"page2"', '""', "null"):
            self.refused('{"tools":[],"nextCursor":%s}' % c, "TSD-PAGE")
            self.refused('{"jsonrpc":"2.0","id":1,"result":{"tools":%s,"nextCursor":%s}}' % (TOOLS, c), "TSD-PAGE")

    def test_tools_next_to_result_is_tsd_tool(self):
        self.refused('{"tools":%s,"result":{"tools":%s}}' % (TOOLS, TOOLS), "TSD-TOOL")
        self.refused('{"tools":[],"result":null}', "TSD-TOOL")
        self.refused('{"tools":[],"result":{},"nextCursor":"x"}', "TSD-TOOL")
        self.refused('{"jsonrpc":"2.0","id":1,"result":{"tools":%s,"result":{}}}' % TOOLS, "TSD-TOOL")

    def test_last_tools_member_counts(self):
        self.assertEqual(read('{"tools":[{"name":"x"}],"tools":%s}' % TOOLS), read(TOOLS))
        self.assertEqual(read('{"jsonrpc":"2.0","id":1,"result":{"tools":[],"tools":%s}}' % TOOLS), read(TOOLS))

    def test_no_tools_array_is_tsd_tool(self):
        for t in ("{}", "null", '"x"', '{"tools":{}}', '{"result":[]}', '{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m"}}'):
            self.refused(t, "TSD-TOOL")


if __name__ == "__main__":
    unittest.main()
