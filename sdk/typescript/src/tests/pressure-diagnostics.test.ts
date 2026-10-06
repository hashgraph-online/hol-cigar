import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { LocalBrokerError, LocalContextBroker, LocalContextClient } from "../context-api.js";
const options = ()=>process.env.CIGAR_TEST_WORKER ? {workerPath:process.env.CIGAR_TEST_WORKER} : {};

test("host pressure is content-free, read-only and reflects ticket release",async()=>{
  await using broker = await LocalContextBroker.create("private-domain",options());
  if (!broker.capabilities().capabilities.includes("pressure_diagnostics.v1")) {
    await assert.rejects(broker.pressureDiagnostics(),(error:unknown)=>error instanceof LocalBrokerError && error.code === "IncompatibleWorker" && error.dispatched === false);
    return;
  }
  await broker.replaceSource("private-source",await broker.sourceRevision("private-source"),
    [{id:"PRIVATE_ID",source:"private-source",text:"SECRET evidence"}],
    {authority:"private-authority",upstream_revision:"private-upstream",observed_at_ms:1,valid_until_ms:null,origin:"host",derived_from:[]});
  const revision = await broker.sourceRevision("private-source");
  const client = new LocalContextClient(await broker.grant({id:"private-agent",allowed_sources:["private-source"],policy_revision:"one"}));
  assert.equal("pressureDiagnostics" in client,false);
  assert.equal((await broker.pressureDiagnostics()).retained.tickets,0);
  const compiled = await client.compile({required:["PRIVATE_ID"],max_tokens:1024});
  const report = await broker.pressureDiagnostics();
  assert.equal(report.schema,"cigar.pressure-diagnostics.v1");
  assert.deepEqual(Object.keys(report).sort(),["queue","retained","schema","transport"]);
  assert.deepEqual(Object.keys(report.transport).sort(),["connections","inbound_bytes","outbound_bytes"]);
  assert.equal(report.retained.tickets,1); assert.ok(report.retained.ticket_bytes! > 0);
  assert.equal(Object.keys(report.retained).length,12); assert.equal(Object.keys(report.queue).length,9);
  const encoded = JSON.stringify(report);
  for (const value of ["private-source","private-agent","PRIVATE_ID","SECRET","private-authority",compiled.ticket]) assert.ok(!encoded.includes(value));
  assert.deepEqual(await broker.sourceRevision("private-source"),revision);
  await client.revalidate(compiled.ticket); await client.forgetTicket(compiled.ticket);
  const after = await broker.pressureDiagnostics();
  assert.equal(after.retained.tickets,0); assert.equal(after.retained.ticket_bytes,0);
  assert.equal(after.retained.source_bytes,report.retained.source_bytes);
  const internal = client as unknown as {call(command:unknown):Promise<unknown>};
  await assert.rejects(internal.call({op:"pressure_diagnostics"}),
    (error:unknown)=>error instanceof LocalBrokerError && error.code === "Transport" && error.dispatched === null);
  assert.deepEqual(await broker.sourceRevision("private-source"),revision);
});
test("read-only doctor reports file inspection separately from execution",async()=>{
  const directory = await mkdtemp(join(tmpdir(),"cigar-doctor-readonly-"));
  try {
    const worker = join(directory,"trusted-file"); const contents = "not executable; availability is not a handshake";
    await writeFile(worker,contents);
    const result = spawnSync(process.execPath,[fileURLToPath(new URL("../local-cli.js",import.meta.url)),"doctor","--read-only","--json","--worker",worker],{encoding:"utf8"});
    assert.equal(result.status,0,result.stderr);
    const report = JSON.parse(result.stdout) as Record<string,unknown>;
    assert.equal(report.schema,"cigar.local-diagnostics.v2"); assert.equal(report.status,"inspected");
    assert.equal(report.mode,"read-only"); assert.equal(report.worker_handshake_verified,false);
    assert.equal(report.compile_verified,false); assert.equal(report.storage_opened,false);
    assert.equal(await readFile(worker,"utf8"),contents);
  } finally { await rm(directory,{recursive:true,force:true}); }
});
test("read-only doctor reports missing file and rejects demo combination",()=>{
  const cli = fileURLToPath(new URL("../local-cli.js",import.meta.url));
  const missing = spawnSync(process.execPath,[cli,"doctor","--read-only","--json","--worker","/cigar-fixture-absent/worker"],{encoding:"utf8"});
  assert.equal(missing.status,1); assert.equal((JSON.parse(missing.stdout) as {status:string}).status,"unavailable");
  assert.equal(spawnSync(process.execPath,[cli,"demo","--read-only"],{encoding:"utf8"}).status,2);
});
