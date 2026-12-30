import assert from "node:assert/strict";
import {mkdtemp,rm,stat} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import test from "node:test";
import {LocalContextBroker,LocalContextClient,LocalBrokerError} from "../context-api.js";

test("row storage restores evidence with fresh authority and never opens as legacy",async()=>{
  const root=await mkdtemp(join(tmpdir(),"cigar-row-sdk-"));
  const options=process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{};
  const storage={directory:join(root,"store"),create_directory:true};
  const provenance={authority:"host",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,origin:"host" as const,derived_from:[]};
  try {
    const probe=await LocalContextBroker.create("row-sdk",options);
    const supported=probe.capabilities().capabilities.includes("storage.sqlite-rows.v1");await probe.close();
    if(!supported){await assert.rejects(LocalContextBroker.create("row-sdk",{...options,storage,storageMode:"sqlite-rows.v1"}),LocalBrokerError);await assert.rejects(stat(storage.directory));return;}
    const broker=await LocalContextBroker.create("row-sdk",{...options,storage,storageMode:"sqlite-rows.v1"});
    let revision;let ticket;
    try {
      assert.equal(broker.capabilities().storage?.mode,"sqlite-rows.v1");
      await broker.replaceSource("docs",await broker.sourceRevision("docs"),[{id:"a",source:"docs",text:"Private row evidence."}],provenance);
      revision=await broker.sourceRevision("docs");
      const client=new LocalContextClient(await broker.grant({id:"agent",allowed_sources:["docs"],policy_revision:"one"}));
      ticket=(await client.compile({query:"evidence"})).ticket;
      const commit=(await broker.storageDiagnostics()).last_commit;assert.ok(commit&&"source_rows_updated" in commit);assert.equal(commit.source_rows_updated,1);
    } finally {await broker.close();}
    await using restored=await LocalContextBroker.create("row-sdk",{...options,storage,storageMode:"sqlite-rows.v1"});
    const fresh=await restored.sourceRevision("docs");assert.equal(fresh.version,revision?.version);assert.notEqual(fresh.epoch,revision?.epoch);
    const client=new LocalContextClient(await restored.grant({id:"agent",allowed_sources:["docs"],policy_revision:"one"}));
    assert.ok((await client.compile({query:"evidence"})).rendered.includes("Private row evidence."));
    await assert.rejects(client.revalidate(ticket!),LocalBrokerError);
    await restored.close();
    await assert.rejects(LocalContextBroker.create("row-sdk",{...options,storage}),LocalBrokerError);
  } finally {await rm(root,{recursive:true,force:true});}
});

test("row mode requires explicit persistent directory",async()=>{
  await assert.rejects(LocalContextBroker.create("rows",{storageMode:"sqlite-rows.v1"}),error=>error instanceof LocalBrokerError&&error.code==="InvalidInput");
});
