import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as sdk from "@hol-org/cigar";
import { LOCAL_CONTEXT_CORE_VERSION, LocalContextClient, LocalContextGraph, LocalContextError } from "@hol-org/cigar/context";

const cases = JSON.parse(readFileSync(process.argv[2], "utf8"));
const results = [];
for (const item of cases) {
  try {
    await using graph = await LocalContextGraph.create(item.domain, process.argv[3] ? {workerPath: process.argv[3]} : {});
    for (const document of item.documents) await graph.upsert(document);
    for (const [from, to, kind] of item.edges) await graph.link(from, to, kind);
    const result = await graph.compile(item.request);
    assert.deepEqual(await graph.verify(result.snapshot), result);
    results.push(result);
  } catch (error) {
    if (!(error instanceof LocalContextError)) throw error;
    results.push({error: error.code});
  }
}
console.log(JSON.stringify({
  exports: Object.keys(sdk),
  context: {
    module: fileURLToPath(import.meta.resolve("@hol-org/cigar/context")),
    core_version: LOCAL_CONTEXT_CORE_VERSION,
    consume_ticket: typeof LocalContextClient.prototype.consumeTicket === "function",
  },
  results,
}));
