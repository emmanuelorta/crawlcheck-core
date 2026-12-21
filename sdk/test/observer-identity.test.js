import { test } from "node:test";
import assert from "node:assert/strict";
import { observerIdentity, WITNESS_TOKEN_ISSUER } from "../dist/index.js";
test("observerIdentity reads the new name, then the deprecated one", () => {
  assert.equal(observerIdentity({ signature: true, github_identity: true }), true);            // a stored (old) reading
  assert.equal(observerIdentity({ github_identity: true, observer_identity: true }), true);    // a new reading carries both
  assert.equal(observerIdentity({ observer_identity: false, directory_key: true }), false);
  assert.equal(observerIdentity({ github_identity: false, observer_identity: true }), true);   // the new name wins
  assert.equal(observerIdentity({}), null); assert.equal(observerIdentity(null), null);
  assert.equal(WITNESS_TOKEN_ISSUER, "https://token.actions.githubusercontent.com");
});
