import assert from "node:assert/strict";
import test from "node:test";
import {LocalContextError,LocalContextGraph} from "../context-api.js";

test("local graph and scoped views negotiate ranked policy",async()=>{
  await using graph=await LocalContextGraph.create("ranked-local",process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{});
  const request={query:"query",semantic_candidates:["first","second"],selection_policy:"ranked" as const,max_blocks:1};
  if(!graph.capabilities().features.includes("selection_policy.ranked.v1")) {
    await assert.rejects(graph.compile(request),error=>error instanceof LocalContextError && error.code==="IncompatibleWorker");
    await assert.rejects(graph.preflightBudget(request,{model_allowance:4096}),error=>error instanceof LocalContextError && error.code==="IncompatibleWorker");
    const {snapshot}=await graph.compile({query:"query"});
    await assert.rejects(graph.explainRanked(request,snapshot),error=>error instanceof LocalContextError && error.code==="IncompatibleWorker");return;
  }
  await graph.upsert({id:"first",source:"docs",text:"Ordered unmatched evidence."});
  await graph.upsert({id:"second",source:"docs",text:"query"});
  const {snapshot}=await graph.compile(request);
  assert.equal(snapshot.blocks[0]?.citations[0]?.node_id,"first");
  const decisions=[{root_id:"first",disposition:"selected"},{root_id:"second",disposition:"budget"}];
  assert.deepEqual((await graph.explainRanked(request,snapshot)).candidates,decisions);
  const required={...request,required:["first"]};
  const report=await graph.preflightBudget(required,{model_allowance:4096,answer_reserve:100});
  assert.equal(report.required_fits,true);assert.equal(report.minimum_model_allowance,report.required_closure_tokens+100);
  const view=await graph.createView({id:"agent",allowed_sources:["docs"],policy_revision:"one"});
  const {context}=await view.compile(request);
  assert.equal((await view.explain(context)).steps[0]?.root_id,"first");
  assert.deepEqual((await view.explainRanked(context)).candidates,decisions);
  assert.equal((await view.preflightBudget(required,{model_allowance:4096})).required_closure_tokens,report.required_closure_tokens);
  await graph.upsert({id:"PRIVATE_ID",source:"private",text:"SECRET hidden evidence"});
  assert.equal((await view.explainRanked(context)).candidates[0]?.root_id,"first");
  for (const unavailable of ["PRIVATE_ID","unknown"]) await assert.rejects(view.preflightBudget({...request,required:[unavailable]},{model_allowance:4096}),
    error=>error instanceof LocalContextError && error.code==="RequiredUnavailable");
  await graph.upsert({id:"second",source:"docs",text:"changed readable but unselected source"});
  await assert.rejects(view.explainRanked(context),error=>error instanceof LocalContextError && error.code==="BaseMismatch");
});
