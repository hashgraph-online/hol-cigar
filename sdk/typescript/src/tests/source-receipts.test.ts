import assert from "node:assert/strict";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {setTimeout as pause} from "node:timers/promises";
import {LocalContextBroker,LocalBrokerError} from "../context-api.js";

const provenance={authority:"host",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host" as const,derived_from:[]};
const options=process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{};
test("malformed proof is transport unknown without content echo",async()=>{
  const identity={request_key:"01".repeat(32),nonce:"02".repeat(32),payload_sha256:"03".repeat(32)};
  for(const value of [{schema:"cigar.source-delta-receipt.v1",status:"unknown",receipt:"private"},{schema:"cigar.source-delta-receipt.v1",status:"admitted",receipt:{}},{schema:"wrong",status:"unknown"}]) {
    const fake={requireDeltaReceipts(){},call:async()=>value} as unknown as LocalContextBroker;
    await assert.rejects(LocalContextBroker.prototype.sourceDeltaReceipt.call(fake,identity),error=>error instanceof LocalBrokerError&&error.code==="Transport"&&error.dispatched===null&&!String(error).includes("private"));
  }
});
for(const mode of ["sqlite-checkpoint.v1","sqlite-rows.v1","memory"] as const) {
  test(`explicit ${mode} receipt reconciles discarded ACK without retry or authority revival`,async()=>{
    const probe=await LocalContextBroker.create("receipts",options);
    try {
      if(!probe.capabilities().capabilities.includes("source_delta_receipts.v1")) {
        await assert.rejects(probe.prepareSourceDelta("docs",await probe.sourceRevision("docs"),[],[],provenance),error=>error instanceof LocalBrokerError&&error.code==="IncompatibleWorker"&&error.dispatched===false);return;
      }
    } finally {await probe.close();}
    const root=await mkdtemp(join(tmpdir(),"cigar-receipt-sdk-"));
    const storage=mode==="memory"?undefined:{directory:join(root,"store"),create_directory:true};
    const settings={...options,...(storage?{storage}:{}),storageMode:mode==="memory"?"sqlite-checkpoint.v1" as const:mode};
    try {
      const broker=await LocalContextBroker.create("receipts",settings);
      let identity;let proof;let expected;
      const documents=[{id:"a",source:"docs",text:"two"}];
      try {
        await broker.replaceSource("docs",await broker.sourceRevision("docs"),[{id:"a",source:"docs",text:"one"}],provenance);
        expected=await broker.sourceRevision("docs");
        identity=await broker.prepareSourceDelta("docs",expected,documents,[],provenance);
        assert.equal((await broker.sourceDeltaReceipt(identity)).status,"unknown");
        await assert.rejects(broker.patchSourceChecked(identity,"docs",expected,[{id:"a",source:"docs",text:"substitution"}],[],provenance),error=>error instanceof LocalBrokerError&&error.code==="Conflict");
        assert.deepEqual(await broker.sourceRevision("docs"),expected);
        const channel=broker as unknown as {call:(command:Record<string,unknown>)=>Promise<unknown>};
        const original=channel.call.bind(broker);
        channel.call=async command=>{const value=await original(command);if(command.op==="patch_source_checked")throw new LocalBrokerError("Transport",null);return value;};
        await assert.rejects(broker.patchSourceChecked(identity,"docs",expected,documents,[],provenance),error=>error instanceof LocalBrokerError&&error.code==="Transport"&&error.dispatched===null);
        proof=await broker.sourceDeltaReceipt(identity);assert.equal(proof.status,"admitted");
        assert.ok(proof.status==="admitted");assert.equal(BigInt(proof.receipt.admitted_revision.version),BigInt(expected.version)+1n);assert.deepEqual(proof.receipt.identity,identity);
      } finally {await broker.close();}
      await using restored=await LocalContextBroker.create("receipts",settings);
      const recovered=await restored.sourceDeltaReceipt(identity);
      assert.equal(recovered.status,mode==="memory"?"unknown":"admitted");
      if(mode!=="memory") {
        assert.deepEqual(recovered,proof);assert.ok(proof.status==="admitted");
        assert.notEqual((await restored.sourceRevision("docs")).epoch,proof.receipt.admitted_revision.epoch);
        await assert.rejects(restored.patchSourceChecked(identity,"docs",expected,documents,[],provenance),error=>error instanceof LocalBrokerError&&error.code==="Conflict");
      }
    } finally {await rm(root,{recursive:true,force:true});}
  });
}

test("receipt expiry and journal pressure return unknown, never revision inference",async()=>{
  const probe=await LocalContextBroker.create("receipts",options);
  const supported=probe.capabilities().capabilities.includes("source_delta_receipts.v1");await probe.close();if(!supported)return;
  const root=await mkdtemp(join(tmpdir(),"cigar-receipt-pressure-"));
  try {
    await using broker=await LocalContextBroker.create("receipts",{...options,storage:{directory:join(root,"store"),create_directory:true,max_journal_records:2},storageMode:"sqlite-rows.v1"});
    let expected=await broker.sourceRevision("docs");let documents=[{id:"a",source:"docs",text:"one"}];
    let identity=await broker.prepareSourceDelta("docs",expected,documents,[],provenance);
    await broker.patchSourceChecked(identity,"docs",expected,documents,[],provenance,{receiptLifetimeMs:50});
    const deadline=performance.now()+1000;
    while((await broker.sourceDeltaReceipt(identity)).status!=="unknown") {assert.ok(performance.now()<deadline);await pause(10);}
    expected=await broker.sourceRevision("docs");documents=[{id:"a",source:"docs",text:"two"}];
    identity=await broker.prepareSourceDelta("docs",expected,documents,[],provenance);
    await broker.patchSourceChecked(identity,"docs",expected,documents,[],provenance);
    assert.equal((await broker.sourceDeltaReceipt(identity)).status,"admitted");
    for(const text of ["three","four"]) await broker.replaceSource("docs",await broker.sourceRevision("docs"),[{id:"a",source:"docs",text}],provenance);
    assert.equal((await broker.sourceDeltaReceipt(identity)).status,"unknown");
  } finally {await rm(root,{recursive:true,force:true});}
});
