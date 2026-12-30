import assert from "node:assert/strict";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {LocalBrokerError,LocalContextBroker,LocalContextClient} from "../context-api.js";

for(const durable of [false,true]) test(`negotiated storage diagnostics are content-free (${durable})`,async()=>{
  const directory=await mkdtemp(join(tmpdir(),"cigar-diagnostics-"));
  try {
    await using broker=await LocalContextBroker.create("diagnostic-domain",{
      ...(process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{}),
      ...(durable?{storage:{directory:join(directory,"store"),create_directory:true}}:{})});
    if(!broker.capabilities().capabilities.includes("storage_diagnostics.v1")) {
      await assert.rejects(broker.storageDiagnostics(),error=>error instanceof LocalBrokerError && error.code==="IncompatibleWorker");return;
    }
    const client=new LocalContextClient(await broker.grant({id:"diag",allowed_sources:["private-source"],policy_revision:"one"}));
    assert.equal("storageDiagnostics" in client,false);
    await broker.replaceSource("private-source",await broker.sourceRevision("private-source"),
      [{id:"private-node",source:"private-source",text:"PRIVATE_CONTENT_CANARY"}],
      {authority:"private-authority",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host",derived_from:[]});
    const report=await broker.storageDiagnostics();
    assert.equal(report.schema,"cigar.storage-diagnostics.v1");
    assert.equal(report.mode,durable?"sqlite-checkpoint.v1":"memory");
    if(durable) {
      assert.ok(report.last_commit);
      assert.equal(Object.keys(report.last_commit).length,9);
      for(const value of Object.values(report.last_commit)) assert.ok(Number.isSafeInteger(value) && value>=0);
      assert.ok("checkpoint_bytes" in report.last_commit);
      assert.ok(report.last_commit.checkpoint_bytes>0 && report.last_commit.receipt_bytes>0);
    } else assert.equal(report.last_commit,null);
    assert.ok(!JSON.stringify(report).toLowerCase().includes("private"));
  } finally {await rm(directory,{recursive:true});}
});
