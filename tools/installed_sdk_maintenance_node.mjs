/** Bundled-worker maintenance probe in a fresh npm consumer, using public exports. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {existsSync,readFileSync,realpathSync} from "node:fs";
import {dirname,isAbsolute,join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {LocalContextBroker,LocalContextClient,LocalBrokerError,getLocalContextCapabilities} from "@hol-org/cigar/context";

const flags=new Map();
for(let i=2;i<process.argv.length;i+=2) {
  assert.ok(process.argv[i]?.startsWith("--") && process.argv[i+1] && !flags.has(process.argv[i]));
  flags.set(process.argv[i],process.argv[i+1]);
}
assert.ok([...flags.keys()].every(key=>["--phase","--mode","--directory","--fixture","--seed","--receipts"].includes(key)));
const phase=flags.get("--phase"),mode=flags.get("--mode"),directory=flags.get("--directory");
assert.ok(["prepare","activate"].includes(phase) && ["sqlite-checkpoint.v1","sqlite-rows.v1"].includes(mode));
assert.ok(directory && isAbsolute(directory) && realpathSync(dirname(directory))===dirname(directory));
function load(path) {const bytes=readFileSync(path);assert.ok(bytes.length<=65536);return JSON.parse(bytes.toString("utf8"));}
const fixture=load(flags.get("--fixture"));assert.equal(fixture.schema,"cigar.installed-maintenance-fixture.v1");
const packageRoot=resolve(dirname(fileURLToPath(import.meta.resolve("@hol-org/cigar"))),"..");
const platform=getLocalContextCapabilities().platform;
const worker=join(packageRoot,"native",platform,platform.startsWith("win32")?"cigar-context-worker.exe":"cigar-context-worker");
assert.equal(realpathSync(worker),worker);
const result={schema:"cigar.installed-maintenance-probe.v1",runtime:"node",phase,mode,directory,
  package_root:packageRoot,worker_path:worker,worker_sha256:createHash("sha256").update(readFileSync(worker)).digest("hex")};
const storage={directory};
if(phase==="prepare") {assert.equal(existsSync(directory),false);Object.assign(storage,{create_directory:true,max_journal_records:3});}
else assert.ok(existsSync(directory) && flags.get("--seed"));
const broker=await LocalContextBroker.create(fixture.domain,{storageMode:mode,storage});
try {
  assert.ok(broker.capabilities().capabilities.includes("source_delta_receipts.v1"));
  if(phase==="prepare") {
    await broker.replaceSource("docs",await broker.sourceRevision("docs"),[fixture.initial],fixture.provenance);
    const old=await broker.sourceRevision("docs");
    const identity=await broker.prepareSourceDelta("docs",old,[fixture.updated],[],fixture.provenance);
    await broker.patchSourceChecked(identity,"docs",old,[fixture.updated],[],fixture.provenance);
    const proof=await broker.sourceDeltaReceipt(identity);assert.equal(proof.status,"admitted");
    await broker.replaceSource("docs",await broker.sourceRevision("docs"),[fixture.updated],fixture.provenance);
    assert.deepEqual(await broker.sourceDeltaReceipt(identity),proof);
    Object.assign(result,{identity,old_revision:old,proof});
  } else {
    const seed=load(flags.get("--seed"));const actual=await broker.sourceDeltaReceipt(seed.identity);
    if(flags.get("--receipts")==="discarded") assert.equal(actual.status,"unknown");
    else assert.deepEqual(actual,seed.proof);
    result.receipt_status=actual.status;
    assert.notEqual((await broker.sourceRevision("docs")).epoch,seed.old_revision.epoch);
    await assert.rejects(broker.patchSourceChecked(seed.identity,"docs",seed.old_revision,[fixture.updated],[],fixture.provenance),
      error=>error instanceof LocalBrokerError && error.code==="Conflict");
    result.stale_cas_refusal="Conflict";
  }
  const revision=await broker.sourceRevision("docs");assert.equal(revision.version,"2");
  assert.deepEqual(await broker.provenance("docs"),fixture.provenance);
  const client=new LocalContextClient(await broker.grant({id:"installed-agent",allowed_sources:["docs"],
    policy_revision:"synthetic-installed-policy"}),{maxPending:1});
  const context=await client.compile({query:"updated",required:[fixture.updated.id]});
  assert.equal(context.context.snapshot.stats.documents,1);
  assert.ok(context.rendered.includes("Updated installed control.") && context.rendered.includes("Café evidence."));
  await assert.rejects(client.revalidate("x".repeat(3*1024*1024)),error=>error instanceof LocalBrokerError &&
    error.code==="LimitExceeded" && error.dispatched===false);
  assert.equal(client.diagnostics().pending,0);
  await client.revalidate(context.ticket);await client.forgetTicket(context.ticket);
  Object.assign(result,{revision,provenance:await broker.provenance("docs"),encoder_refusal:"LimitExceeded",
    pending:client.diagnostics().pending,following_call_completed:true});
} finally {await broker.close();}
result.cleanup_complete=true;
result.database_sha256=createHash("sha256").update(readFileSync(join(directory,"broker.sqlite3"))).digest("hex");
console.log(JSON.stringify(result));
