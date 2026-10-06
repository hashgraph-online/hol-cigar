import assert from "node:assert/strict";
import test from "node:test";
import { LocalBrokerError, LocalContextBroker, LocalContextClient } from "../context-api.js";
import type { LocalContextRequest } from "../context-types.js";
const options = ()=>process.env.CIGAR_TEST_WORKER ? {workerPath:process.env.CIGAR_TEST_WORKER} : {};
test("exact scoped preflight observes mandatory closure without a ticket/admission promise",async()=>{
  await using broker = await LocalContextBroker.create("budget-sdk",options());
  const provenance = {authority:"fixture",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host" as const,derived_from:[]};
  await broker.replaceSource("docs",await broker.sourceRevision("docs"),[
    {id:"root",source:"docs",text:"Mandatory root original evidence"},
    {id:"dependency",source:"docs",text:"Full dependency evidence"}],provenance);
  await broker.setEdge("root","dependency","requires",true,{docs:await broker.sourceRevision("docs")});
  await broker.replaceSource("private",await broker.sourceRevision("private"),[{id:"PRIVATE_ID",source:"private",text:"SECRET evidence"}],provenance);
  const client = new LocalContextClient(await broker.grant({id:"reader",allowed_sources:["docs"],policy_revision:"one"},{limits:{max_tickets:1}}));
  const request:LocalContextRequest = {required:["root"],reserve_tokens:20,max_tokens:4096,selection_policy:"ranked"};
  const budget = {model_allowance:4096,answer_reserve:100,tool_reserve:50};
  if (!broker.capabilities().capabilities.includes("budget_preflight.v1")) {
    // Direct host-issued grants retain known absence; imported v1 remains unknown.
    await assert.rejects(client.preflightBudget(request,budget),(error:unknown)=>error instanceof LocalBrokerError && error.code === "IncompatibleWorker" && error.dispatched === false);
    await assert.rejects(client.compileRankedChecked(request,{docs:await broker.sourceRevision("docs")}),
      (error:unknown)=>error instanceof LocalBrokerError && error.code === "IncompatibleWorker" && error.dispatched === false);
    return;
  }
  const revision = await broker.sourceRevision("docs"); const before = (await broker.pressureDiagnostics()).retained;
  const report = await client.preflightBudget(request,budget);
  assert.equal(report.schema,"cigar.budget-preflight.v1"); assert.equal(report.required_fits,true);
  assert.equal(report.required_closure_blocks,2); assert.equal(report.admission_checked,false);
  assert.equal(report.minimum_model_allowance,report.required_closure_tokens+170);
  assert.deepEqual((await broker.pressureDiagnostics()).retained,before);
  assert.deepEqual(await broker.sourceRevision("docs"),revision);
  assert.equal((await client.preflightBudget(request,{...budget,model_allowance:report.minimum_model_allowance-1})).required_fits,false);
  assert.equal((await client.preflightBudget({...request,max_blocks:1},budget)).block_limit_satisfied,false);
  const exact = {...request,max_tokens:report.minimum_context_allowance};
  const compiled = await client.compile(exact);
  assert.equal(compiled.context.snapshot.stats.rendered_tokens,report.required_closure_tokens);
  assert.equal((await client.preflightBudget(exact,budget)).required_fits,true);
  await assert.rejects(client.compile(exact),(error:unknown)=>error instanceof LocalBrokerError && error.code === "Quota");
  await client.forgetTicket(compiled.ticket);
  await assert.rejects(client.compile({...exact,max_tokens:exact.max_tokens-1}),(error:unknown)=>error instanceof LocalBrokerError && error.code === "BudgetUnsatisfiable");
  for (const required of [["PRIVATE_ID"],["UNKNOWN_ID"]])
    await assert.rejects(client.preflightBudget({...request,required},budget),(error:unknown)=>error instanceof LocalBrokerError && error.code === "RequiredUnavailable");
  const abort = new AbortController(); abort.abort();
  await assert.rejects(client.preflightBudget(request,budget,{signal:abort.signal}),
    (error:unknown)=>error instanceof LocalBrokerError && error.code === "Cancelled" && error.dispatched === false);
});
