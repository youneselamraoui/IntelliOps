import assert from "node:assert/strict";
import test from "node:test";
import { buildAuditChain, fnv1a32, verifyAuditChain } from "../../../src/features/audit/audit.js";

test("computes FNV-1a hashes from UTF-8 bytes", () => {
  assert.equal(fnv1a32(""), "811c9dc5");
  assert.equal(fnv1a32("hello"), "4f9f2cab");
  assert.equal(fnv1a32("é"), "1e9de8c1");
});

test("builds and verifies a linked audit chain", () => {
  const chain = buildAuditChain(["created", "approved"]);

  assert.equal(chain[0].previous, "00000000");
  assert.equal(chain[1].previous, chain[0].hash);
  assert.equal(verifyAuditChain(chain), true);
});

test("rejects changed audit content and broken links", () => {
  const chain = buildAuditChain(["created", "approved"]);
  const changedContent = [chain[0], { ...chain[1], text: "tampered" }];
  const brokenLink = [chain[0], { ...chain[1], previous: "00000000" }];

  assert.equal(verifyAuditChain(changedContent), false);
  assert.equal(verifyAuditChain(brokenLink), false);
});

test("accepts an empty audit chain", () => {
  assert.equal(verifyAuditChain([]), true);
});
