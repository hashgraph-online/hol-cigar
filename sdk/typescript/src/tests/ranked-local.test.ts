import assert from "node:assert/strict";
import test from "node:test";
import {LocalContextError,LocalContextGraph} from "../context-api.js";

test("local graph and scoped views negotiate ranked policy",async()=>{
  await using graph=await LocalContextGraph.create("ranked-local",process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{});
  const request={query:"query",semantic_candidates:["first","second"],selection_policy:"ranked" as const,max_blocks:1};
  if(!graph.capabilities().features.includes("selection_policy.ranked.v1")) {
    await assert.rejects(graph.compile(request),error=>error instanceof LocalContextError && error.code==="IncompatibleWorker");return;
  }
  await graph.upsert({id:"first",source:"docs",text:"Ordered unmatched evidence."});
  await graph.upsert({id:"second",source:"docs",text:"query"});
  assert.equal((await graph.compile(request)).snapshot.blocks[0]?.citations[0]?.node_id,"first");
  const view=await graph.createView({id:"agent",allowed_sources:["docs"],policy_revision:"one"});
  const {context}=await view.compile(request);
  assert.equal((await view.explain(context)).steps[0]?.root_id,"first");
});
