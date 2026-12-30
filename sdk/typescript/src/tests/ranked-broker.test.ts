import assert from "node:assert/strict";
import test from "node:test";
import {LocalBrokerError,LocalContextBroker,LocalContextClient} from "../context-api.js";

test("ranked broker negotiates without changing default selection or authority",async()=>{
  await using broker=await LocalContextBroker.create("ranked-sdk",process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{});
  await broker.replaceSource("docs",await broker.sourceRevision("docs"),
    [{id:"first",source:"docs",text:"Original ordered evidence with higher cost."},{id:"second",source:"docs",text:"query"}],
    {authority:"fixture",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host",derived_from:[]});
  const client=new LocalContextClient(await broker.grant({id:"ranked-agent",allowed_sources:["docs"],policy_revision:"one"}));
  const request={query:"query",semantic_candidates:["first","second"],max_blocks:1,selection_policy:"ranked" as const};
  if(!broker.capabilities().capabilities.includes("selection_policy.ranked.v1")) {
    await assert.rejects(client.compile(request),error=>error instanceof LocalBrokerError && error.code==="IncompatibleWorker");return;
  }
  const legacy=await client.compile({query:"query",max_blocks:1});
  const explicitLegacy=await client.compile({query:"query",max_blocks:1,selection_policy:"legacy"});
  assert.deepEqual(explicitLegacy.context.snapshot,legacy.context.snapshot);
  const ranked=await client.compile(request);
  assert.equal(legacy.context.snapshot.blocks[0]?.citations[0]?.node_id,"second");
  assert.equal(ranked.context.snapshot.blocks[0]?.citations[0]?.node_id,"first");
  assert.equal((await client.explain(ranked.ticket)).steps[0]?.root_id,"first");
  const report=await client.explainRanked(ranked.ticket);
  assert.equal(report.schema,"cigar.ranked-explanation.v1");
  assert.equal(report.selection.snapshot_id,ranked.context.snapshot.id);
  assert.deepEqual(report.candidates,[{root_id:"first",disposition:"selected"},{root_id:"second",disposition:"budget"}]);
  assert.ok((await client.capabilities()).includes("selection_policy.ranked.v1"));
  const expected={docs:await client.sourceRevision("docs")};
  const checked=await client.compileRankedChecked(request,expected);
  assert.deepEqual(checked.context.snapshot,ranked.context.snapshot);
  await assert.rejects(client.compileRankedChecked(request,{}),error=>error instanceof LocalBrokerError && error.code==="AccessDenied");
  const mismatched={docs:{...expected.docs,version:String(BigInt(expected.docs.version)+1n)}};
  await assert.rejects(client.compileRankedChecked(request,mismatched),error=>error instanceof LocalBrokerError && error.code==="Conflict");
  await broker.revoke("ranked-agent");
  await assert.rejects(client.explainRanked(ranked.ticket),error=>error instanceof LocalBrokerError && error.code==="Transport" && error.dispatched===false);
  await assert.rejects(client.compile(request));
});
