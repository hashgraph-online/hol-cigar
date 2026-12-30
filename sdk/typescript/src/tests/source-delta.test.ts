import assert from "node:assert/strict";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {LocalContextBroker, LocalBrokerError} from "../context-api.js";

test("negotiated source delta preserves untouched evidence and atomic CAS", async()=>{
  const options=process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{};
  const provenance={authority:"host",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host" as const,derived_from:[]};
  const probe=await LocalContextBroker.create("delta",options);
  try {
    if(!probe.capabilities().capabilities.includes("source_delta.v1")) {
      const expected=await probe.sourceRevision("docs");
      assert.throws(()=>probe.patchSource("docs",expected,[],[],provenance),error=>error instanceof LocalBrokerError&&error.code==="IncompatibleWorker"&&error.dispatched===false);
      assert.deepEqual(await probe.sourceRevision("docs"),expected);return;
    }
  } finally {await probe.close();}
  const root=await mkdtemp(join(tmpdir(),"cigar-delta-sdk-"));
  const storage={directory:join(root,"store"),create_directory:true};
  try {
    const broker=await LocalContextBroker.create("delta",{...options,storage,storageMode:"sqlite-rows.v1"});
    let receipt;
    try {
      await broker.replaceSource("docs",await broker.sourceRevision("docs"),[{id:"a",source:"docs",text:"one"},{id:"b",source:"docs",text:"two"}],provenance);
      const expected=await broker.sourceRevision("docs");
      receipt=await broker.patchSource("docs",expected,[{id:"c",source:"docs",text:"three"}],["a"],provenance);
      assert.equal(receipt.inserted,1);assert.equal(receipt.removed,1);
      const commit=(await broker.storageDiagnostics()).last_commit;assert.ok(commit&&"document_rows_updated" in commit);assert.equal(commit.document_rows_updated,2);
      await assert.rejects(broker.patchSource("docs",expected,[],["b"],provenance),error=>error instanceof LocalBrokerError&&error.code==="Conflict");
      await assert.rejects(broker.patchSource("docs",receipt.revision,[],["missing"],provenance),error=>error instanceof LocalBrokerError&&error.code==="InvalidInput");
      assert.deepEqual(await broker.sourceRevision("docs"),receipt.revision);
    } finally {await broker.close();}
    await using restored=await LocalContextBroker.create("delta",{...options,storage,storageMode:"sqlite-rows.v1"});
    const fresh=await restored.sourceRevision("docs");assert.equal(fresh.version,receipt.revision.version);assert.notEqual(fresh.epoch,receipt.revision.epoch);
  } finally {await rm(root,{recursive:true,force:true});}
});
