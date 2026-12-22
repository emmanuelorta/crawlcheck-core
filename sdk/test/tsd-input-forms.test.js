// mcp-tool-set-digest/1 section 3 (1.19.2): the three input forms, and the wrappers that have no digest.
import test from "node:test";
import assert from "node:assert/strict";
import { toolSetDigest } from "../dist/index.js";
const TOOLS = '[{"name":"b","inputSchema":{"maximum":1E2}},{"name":"a","description":"x","title":"A","annotations":{"readOnlyHint":true}}]';
const read = (text, opts) => toolSetDigest(JSON.parse(text), opts);
const refused = async (text, code) => { const r = await read(text); assert.deepEqual([r.contract, r.extras], [{ error: code }, { error: code }], text); };

test("the bare array", async () => {
  const r = await read(TOOLS);
  assert.equal(r.contract.digest, "sha256-O9giGPAiI6NZN2/IYyfnd/mkbuVHYefe0PCfmDnZqmQ="); assert.equal(r.extras.digest, "sha256-NvbKgUuaEI09qfLgqcSMXECEgRggIOAKARAdTUArlgc=");
});
test("a tools/list result object", async () => {
  assert.deepEqual(await read(`{"tools":${TOOLS}}`, { perTool: true }), await read(TOOLS, { perTool: true }));
  assert.deepEqual(await toolSetDigest({ tools: JSON.parse(TOOLS), nextCursor: undefined }), await read(TOOLS));   // undefined is an absent member
});
test("a JSON-RPC response", async () => assert.deepEqual(await read(`{"jsonrpc":"2.0","id":1,"result":{"tools":${TOOLS}}}`), await read(TOOLS)));
test("nextCursor in either wrapper gives TSD-PAGE", async () => {
  for (const c of ['"page2"', '""', "null"]) { await refused(`{"tools":[],"nextCursor":${c}}`, "TSD-PAGE"); await refused(`{"jsonrpc":"2.0","id":1,"result":{"tools":${TOOLS},"nextCursor":${c}}}`, "TSD-PAGE"); }
});
test("tools next to result gives TSD-TOOL, whatever else the object holds", async () => {
  await refused(`{"tools":${TOOLS},"result":{"tools":${TOOLS}}}`, "TSD-TOOL");
  await refused('{"tools":[],"result":null}', "TSD-TOOL");
  await refused('{"tools":[],"result":{},"nextCursor":"x"}', "TSD-TOOL");
  await refused(`{"jsonrpc":"2.0","id":1,"result":{"tools":${TOOLS},"result":{}}}`, "TSD-TOOL");
});
test("the last of two tools members counts", async () => {
  assert.deepEqual(await read(`{"tools":[{"name":"x"}],"tools":${TOOLS}}`), await read(TOOLS));
  assert.deepEqual(await read(`{"jsonrpc":"2.0","id":1,"result":{"tools":[],"tools":${TOOLS}}}`), await read(TOOLS));
});
test("no tools array gives TSD-TOOL", async () => {
  for (const t of ["{}", "null", '"x"', '{"tools":{}}', '{"result":[]}', '{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m"}}']) await refused(t, "TSD-TOOL");
});
