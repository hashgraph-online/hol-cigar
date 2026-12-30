import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import test from "node:test";
import {runReferenceApp,type ReferenceFixtures} from "../examples/reference-apps.js";

const fixture=JSON.parse(await readFile(new URL("../../../fixtures/reference-apps-v1.json",import.meta.url),"utf8")) as ReferenceFixtures;
function selected(value:unknown):Set<string> {
  const evidence=value as {blocks:{citations:{node_id:string}[]}[]};
  return new Set(evidence.blocks.flatMap(block=>block.citations.map(citation=>citation.node_id)));
}
for(const application of ["department","engineering","launch"] as const) test(`reference ${application}`,async()=>{
  const value=await runReferenceApp(application,fixture,process.env.CIGAR_TEST_WORKER);
  const again=await runReferenceApp(application,fixture,process.env.CIGAR_TEST_WORKER);
  const stable=(result:unknown)=>Object.fromEntries(Object.entries(result as Record<string,unknown>).filter(([key])=>!key.startsWith("prov_")));
  assert.deepEqual(stable(value.result),stable(again.result));
  const result=value.result as Record<string,unknown>;
  if(application==="department") {
    assert.deepEqual(selected(result.evidence),new Set(["leave","exception"]));
    assert.deepEqual(selected(result.hr_evidence),new Set(["payroll"]));
    assert.equal(result.reviewed,"release");assert.equal(result.unreviewed,"abstain");assert.equal(result.unsupported,"abstain");
    assert.equal(result.private_denial,"RequiredUnavailable");assert.equal(result.revoked_denial,"Transport");
    assert.equal(result.revoke_applied,true);assert.equal(result.revoked_dispatched,false);
    assert.equal(result.stale_denial,"Stale");assert.equal(result.expired_denial,"Stale");
    assert.ok(!JSON.stringify(result.evidence).includes("SYNTHETIC_PRIVATE"));
  } else if(application==="engineering") {
    assert.deepEqual(selected(result.evidence),new Set(fixture.engineering.documents.map(doc=>doc.id)));
    assert.equal(result.reviewed,"release");assert.equal(result.unsupported,"abstain");
    assert.equal(result.stale_denial,"Stale");assert.equal(result.cas_denial,"Conflict");
    assert.equal(result.budget_denial,"BudgetUnsatisfiable");
    assert.deepEqual(result.delta,{inserted:0,replaced:1,removed:0,unchanged:0});
  } else {
    assert.equal(result.workers,3);assert.equal(result.agents,6);assert.equal(result.external_effects,0);
    assert.equal(result.initial_state,"ready");assert.equal(result.after_origin_change,"blocked");
    assert.deepEqual(selected(result.assembled),new Set(["marketing-ready","review-policy","received-engineering","received-product"]));
    for(const packet of result.packets as Record<string,unknown>[]) {
      assert.equal(packet.review,"release");assert.equal(packet.unreviewed,"abstain");assert.equal(packet.foreign_ticket_denial,"AccessDenied");
    }
  }
});
