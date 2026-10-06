// Private installed-SDK payload trace. No mutation retry or provider calls.
import {openSync, closeSync, readSync, readFileSync, writeFileSync, realpathSync, statSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";

async function traceGrant(owner) {
  return await owner.grant({id:"trace-reader",allowed_sources:["docs","notes"],policy_revision:"trace-v1"},{limits:{max_proposal_documents:8}});
}
if (process.argv[2] === "--grant-wiring-test") {
  const calls=[];
  const returned=await traceGrant({async grant(view,options){
    calls.push({view,options});
    if(Object.keys(options).join()!=="limits" || options.limits.max_proposal_documents!==8)throw Error("StrictGrantOptionsRequired");
    return "synthetic-connection";
  }});
  process.stdout.write(JSON.stringify({calls,returned})+"\n");
  process.exit(0);
}

const input = Buffer.alloc(512 * 1024 + 1);
let length = 0;
while (length < input.length) {
  const count = readSync(0, input, length, input.length - length, null);
  if (!count) break;
  length += count;
}
if (length > 512 * 1024 || input[length - 1] !== 10) throw Error("TraceConfigurationBound");
const config = JSON.parse(input.subarray(0, length).toString("utf8"));
const entry = realpathSync(join(config.sdk, "context-api.js"));
const {LocalContextBroker, LocalContextClient, LocalBrokerConnection, LocalBrokerError} = await import(pathToFileURL(entry).href);
const raw = {status:"error", sdk_loaded_from:entry, setup:[], updates:[], snapshots:[], restore:null, owner_closed:false, error_class:null, primary_mutation_retry:false};
const fixture = config.fixture;
const options = {workerPath:config.worker, timeoutMs:30000, graph:{max_documents:8}, storage:{directory:config.directory,create_directory:true,max_journal_records:3}, ...(config.variant === "candidate" ? {storageMode:"sqlite-rows.v1"} : {})};
let broker = null, stage = "initialize";
const provenance = upstream => ({authority:fixture.domain,upstream_revision:upstream,observed_at_ms:1,valid_until_ms:null,origin:"host",derived_from:[]});

function capture(label) {
  const request = {database:join(config.directory,"broker.sqlite3"),output:join(config.output,"snapshot-"+label),label,expected:config.expectations[label],quiescence:{primary_status:"ok",reads_drained:true,proofs_drained:true,next_mutation_blocked:true}};
  const prefix = join(config.output,"snapshot-helper-"+label);
  writeFileSync(prefix+".config.json",JSON.stringify(request)+"\n",{flag:"wx"});
  const stdout = openSync(prefix+".stdout","wx"), stderr = openSync(prefix+".stderr","wx");
  const started = process.hrtime.bigint();
  let result;
  try {result=spawnSync(config.snapshot_python,["-I","-B",config.snapshot_helper],{input:JSON.stringify(request),stdio:["pipe",stdout,stderr],timeout:120000});}
  finally {closeSync(stdout);closeSync(stderr);}
  raw.observer_elapsed_ns = String(BigInt(raw.observer_elapsed_ns ?? "0") + process.hrtime.bigint()-started);
  if(statSync(prefix+".stdout").size > 128*1024 || statSync(prefix+".stderr").size > 128*1024)throw Error("SnapshotOutputBound");
  const record=JSON.parse(readFileSync(prefix+".stdout","utf8"));raw.snapshots.push(record);
  if(result.error||result.status!==0||record.status!=="verified-development-evidence")throw Error("SnapshotRefused");
}
async function counter(){
  if(config.variant!=="candidate")return null;
  const value=(await broker.storageDiagnostics()).last_commit.application_bytes;
  if(!Number.isSafeInteger(value)||value<0)throw Error("NativeCounterType");return value;
}
async function refuse(code,action,dispatched=true){
  try{await action();}catch(error){
    if(!(error instanceof LocalBrokerError))throw error;
    if(error.code!==code||error.dispatched!==dispatched)throw Error("UnexpectedRefusalDisposition");
    return {code:error.code,dispatched:error.dispatched};
  }throw Error("ExpectedRefusalMissing");
}
async function grant(){return await traceGrant(broker);}
try{
  broker=await LocalContextBroker.create(fixture.domain,options);capture("initialized");
  for(const [source,docs,upstream] of [["docs",fixture.docs,"docs-seed"],["notes",[fixture.counter],"notes-seed"]]){
    const revision=await broker.sourceRevision(source);if(revision.version!=="0")throw Error("SetupPrecondition");
    await broker.replaceSource(source,revision,docs,provenance(upstream));raw.setup.push({source,revision:await broker.sourceRevision(source)});
  }
  for(const edge of fixture.edges){
    const expected=Object.fromEntries(await Promise.all(Object.keys(edge.expected).map(async source=>[source,await broker.sourceRevision(source)])));
    if(Object.keys(expected).some(source=>expected[source].version!==edge.expected[source]))throw Error("SetupEdgePrecondition");
    const resulting=await broker.setEdge(edge.from,edge.to,edge.kind,true,expected);
    if(Object.keys(edge.resulting).some(source=>resulting[source].version!==edge.resulting[source]))throw Error("SetupEdgeResult");
    raw.setup.push({edge,revisions:resulting});
  }
  capture("seeded");let docs=new Map(fixture.docs.map(item=>[item.id,item]));
  for(const update of fixture.updates){
    stage=update.label;const revision=await broker.sourceRevision("docs");if(revision.version!==update.before)throw Error("RegisteredPreconditionMismatch");
    const intended=new Map([...docs].filter(([node])=>!update.removed.includes(node)));for(const item of update.upserts)intended.set(item.id,item);
    const started=process.hrtime.bigint();
    if(config.variant==="candidate")await broker.patchSource("docs",revision,update.upserts,update.removed,provenance(update.upstream));
    else await broker.replaceSource("docs",revision,[...intended.values()],provenance(update.upstream));
    const finished=process.hrtime.bigint(),current=await broker.sourceRevision("docs");
    if(current.version!==update[config.variant+"_after"])throw Error("RegisteredResultMismatch");
    raw.updates.push({label:stage,status:"ok",before:revision,after:current,started_ns:String(started),finished_ns:String(finished),native_application_bytes:await counter()});
    docs=intended;capture(stage);
  }
  stage="grant";const connection=await grant(),client=new LocalContextClient(connection,{timeoutMs:30000});
  stage="compile";
  const oldContext=await client.compile({query:"",required:["d"],max_tokens:1024});
  const unavailable=await refuse("RequiredUnavailable",()=>client.compile({query:"",required:["a"],max_tokens:1024}));
  const oldRevision=await broker.sourceRevision("docs"),oldConfig=connection.export();
  await broker.close();broker=null;stage="resume";
  broker=await LocalContextBroker.create(fixture.domain,options);
  stage="restore-grant";const current=await broker.sourceRevision("docs"),fresh=new LocalContextClient(await grant(),{timeoutMs:30000});
  stage="restore-compile";
  const freshContext=await fresh.compile({query:"",required:["d"],max_tokens:1024});let witness;
  try{const blocks=freshContext.context.snapshot.blocks;if(blocks.length!==1||blocks[0].text!==fixture.inserted.text)throw Error("RecoveredContextMismatch");witness={text:blocks[0].text,citations:blocks[0].citations};}
  finally{await fresh.forgetTicket(freshContext.ticket);}
  const stale=new LocalContextClient(LocalBrokerConnection.fromConfig({...oldConfig,port:(await broker.capabilities()).port}),{timeoutMs:5000});
  raw.restore={old_revision:oldRevision,current_revision:current,native_application_bytes:await counter(),healthy_context:witness,withdrawn_dependency:unavailable,old_cas:await refuse("Conflict",()=>broker.replaceSource("docs",oldRevision,[...docs.values()],provenance("docs-delete"))),old_grant:await refuse("Transport",()=>stale.compile({query:"",max_tokens:1024}),false),old_ticket:await refuse("AccessDenied",()=>fresh.explain(oldContext.ticket))};
  if(current.version!==oldRevision.version||current.epoch===oldRevision.epoch)throw Error("FreshEqualVersionAuthorityRequired");
  await broker.close();broker=null;raw.owner_closed=true;capture("restored-closed");raw.status="ok";
}catch(error){raw.error_class=error.constructor.name;raw.error_code=error instanceof LocalBrokerError?error.code:null;raw.failed_stage=stage;}
finally{
  if(broker)try{await broker.close();}catch(error){raw.cleanup_error_class=error.constructor.name;}
  process.stdout.write(JSON.stringify(raw)+"\n");
}
process.exitCode=raw.status==="ok"?0:1;
