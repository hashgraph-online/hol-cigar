import assert from "node:assert/strict";
import test from "node:test";
import {resourceSample} from "./node_resources.mjs";

test("resource diagnostics expose bounded numeric measurements without content", () => {
  const sample = resourceSample({tickets:2,contexts:1,rendered_bytes:123,secret:"must not appear"});
  assert.equal(sample.schema,"cigar.node-resources.v1");
  assert.equal(sample.harness.tickets,2);
  assert.equal(sample.harness.rendered_bytes,123);
  assert.equal(sample.array_buffers_included_in_external,true);
  for (const value of Object.values(sample.memory_bytes)) assert.ok(Number.isFinite(value) && value>=0);
  assert.ok(sample.memory_bytes.external>=sample.memory_bytes.arrayBuffers);
  assert.ok(!JSON.stringify(sample).includes("must not appear"));
  assert.ok(!Object.hasOwn(sample,"handles"));
});
