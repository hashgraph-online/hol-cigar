/** Actual installed public SDK actor. No automatic mutation retry. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {chmodSync,copyFileSync,existsSync,lstatSync,mkdirSync,readFileSync,realpathSync,writeFileSync} from "node:fs";
import {dirname,join,resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {LocalBrokerConnection,LocalBrokerError,LocalContextBroker,LocalContextClient,getLocalContextCapabilities} from "@hol-org/cigar/context";

assert.equal(process.argv.length,4);assert.equal(process.argv[2],"--config");
const config=JSON.parse(readFileSync(process.argv[3],"utf8"));assert.equal(config.schema,"cigar.protocol-fault-actor.v1");
const packageRoot=resolve(dirname(fileURLToPath(import.meta.resolve("@hol-org/cigar"))),"..");
assert.equal(packageRoot,config.package_root);
const platform=getLocalContextCapabilities().platform;
const recoveryWorker=join(packageRoot,"native",platform,"cigar-context-worker");
assert.equal(realpathSync(recoveryWorker),recoveryWorker);
assert.equal(createHash("sha256").update(readFileSync(recoveryWorker)).digest("hex"),config.recovery_worker_sha256);
const directory=join(config.output,"store"),initial=config.initial,updated=config.updated,provenance=config.provenance;
const request={query:"evidence",required:[initial.id]};
function birth(pid) {const value=spawnSync("/bin/ps",["-p",String(pid),"-o","lstart="],{encoding:"utf8"});
  assert.ok([0,1].includes(value.status)&&!value.stderr);return value.status===0?createHash("sha256").update(value.stdout.trim()).digest("hex"):null;}
function recoveredFamily() {const value=spawnSync("/usr/bin/pgrep",["-P",String(process.pid)],{encoding:"utf8"});
  assert.ok([0,1].includes(value.status)&&!value.stderr);const found=[];
  for(const raw of value.stdout.trim().split(/\s+/).filter(Boolean)) {const pid=Number(raw),command=spawnSync("/bin/ps",["-p",String(pid),"-o","command="],{encoding:"utf8"});
    assert.equal(command.status,0);if(command.stdout.trim()===recoveryWorker+" --broker") found.push({pid,birth:birth(pid),parent:process.pid,command:command.stdout.trim()});}
  assert.equal(found.length,1);assert.notEqual(found[0].birth,null);return found;}
async function awaitGone(family) {const deadline=performance.now()+5000;
  while(family.some(value=>birth(value.pid)===value.birth)) {assert.ok(performance.now()<deadline,"owned worker family still live; snapshot refused");await new Promise(resolve=>setTimeout(resolve,20));}}
function seal(name) {const destination=join(config.output,name);mkdirSync(destination,{mode:0o700});
  for(const name of ["broker.sqlite3","broker.sqlite3-journal"]) {const source=join(directory,name);
    if(existsSync(source)) {assert.ok(lstatSync(source).isFile()&&!lstatSync(source).isSymbolicLink());copyFileSync(source,join(destination,name));chmodSync(join(destination,name),0o600);}}}
function blocks(context,document) {const blocks=context.context.snapshot.blocks;assert.equal(blocks.length,1);
  assert.equal(blocks[0].text,document.text);assert.equal(blocks[0].citations.length,1);const citation=blocks[0].citations[0];
  assert.equal(citation.node_id,document.id);assert.equal(citation.source,"docs");assert.equal(citation.start_line,27);assert.equal(citation.end_line,28);return blocks;}
const result={schema:"cigar.protocol-fault-actor-result.v1",runtime:"node",profile:config.profile,mode:config.mode,
  package_root:packageRoot,actor_pid:process.pid,initial_mutation_attempts:0,stale_negative_attempts:0,automatic_mutation_retries:0,
  release_qualified:false,physical_power_loss:false};
let old,connection,before,oldBlocks,identity;
const broker=await LocalContextBroker.create(config.domain,{workerPath:config.observed_helper,timeoutMs:5000,
  storageMode:config.mode,storage:{directory,create_directory:true,max_journal_records:3}});
try {
  await broker.replaceSource("docs",await broker.sourceRevision("docs"),[initial],provenance);
  old=await broker.sourceRevision("docs");assert.equal(old.version,"1");
  connection=await broker.grant({id:"old-agent",allowed_sources:["docs"],policy_revision:"fixture"});
  const client=new LocalContextClient(connection,{timeoutMs:5000});before=await client.compile(request);oldBlocks=blocks(before,initial);
  identity=await broker.prepareSourceDelta("docs",old,[updated],[],provenance,{nonce:config.nonce});assert.equal(identity.nonce,config.nonce);
  result.initial_mutation_attempts++;
  try {const ack=await broker.patchSourceChecked(identity,"docs",old,[updated],[],provenance);
    result.initial_outcome={status:"ack",receipt:ack};assert.equal(config.profile,"control");assert.equal(ack.revision.version,"2");
  } catch(error) {assert.ok(error instanceof LocalBrokerError);result.initial_outcome={status:"error",code:error.code,dispatched:error.dispatched};
    assert.notEqual(config.profile,"control");assert.equal(error.dispatched,null);}
  result.identity = identity;
  result.old_revision = old;
} finally {await broker.close();const witness=JSON.parse(readFileSync(join(config.output,"observer/family-start.json"),"utf8"));
  const family=["proxy","child"].map(prefix=>({pid:witness[prefix+"_pid"],birth:witness[prefix+"_birth"][1]}));await awaitGone(family);
  writeFileSync(join(config.output,"initial-family-terminal.json"),JSON.stringify({family,gone:true,before_snapshot_monotonic_ns:String(process.hrtime.bigint())}),{mode:0o600,flag:"wx"});seal("before-recovery");}
const recovered=await LocalContextBroker.create(config.domain,{timeoutMs:5000,storageMode:config.mode,storage:{directory,max_journal_records:3}});
const recoveryFamily=recoveredFamily();result.recovery_family=recoveryFamily;
try {
  const revision=await recovered.sourceRevision("docs");assert.notEqual(revision.epoch,old.epoch);
  const committed=["control","post-commit-pre-emit-drop"].includes(config.profile);assert.equal(revision.version,committed?"2":"1");
  const proof=await recovered.sourceDeltaReceipt(identity);
  if(committed) {assert.equal(proof.status,"admitted");assert.deepEqual(proof.receipt.identity,identity);
    assert.deepEqual(proof.receipt.admitted_revision,{...old,version:"2"});} else assert.equal(proof.status,"unknown");
  result.stale_negative_attempts++;
  try {await recovered.patchSourceChecked(identity,"docs",old,[updated],[],provenance);assert.fail("old epoch checked intent accepted");}
  catch(error) {assert.ok(error instanceof LocalBrokerError);assert.equal(error.code,"Conflict");
    result.old_cas_refusal={code:error.code,dispatched:error.dispatched,equal_version:old.version===revision.version};}
  assert.deepEqual(await recovered.sourceRevision("docs"),revision);assert.deepEqual(await recovered.provenance("docs"),provenance);
  const fresh=new LocalContextClient(await recovered.grant({id:"new-agent",allowed_sources:["docs"],policy_revision:"fixture"}),{timeoutMs:5000});
  try {await fresh.revalidate(before.ticket);assert.fail("old ticket accepted");}
  catch(error) {assert.ok(error instanceof LocalBrokerError);assert.equal(error.code,"AccessDenied");result.old_ticket_refusal={code:error.code,dispatched:error.dispatched};}
  const retired=new LocalContextClient(LocalBrokerConnection.fromConfig({...connection.export(),port:recovered.capabilities().port,epoch:revision.epoch}),{timeoutMs:5000});
  try {await retired.compile(request);assert.fail("old grant accepted");}
  catch(error) {assert.ok(error instanceof LocalBrokerError);result.old_grant_refusal={code:error.code,dispatched:error.dispatched};}
  const context=await fresh.compile(request),actualBlocks=blocks(context,committed?updated:initial);
  if(!committed) assert.deepEqual(actualBlocks,oldBlocks);
  await fresh.revalidate(context.ticket);await fresh.forgetTicket(context.ticket);
  result.revision = revision;
  result.proof = proof;
  result.blocks = actualBlocks;
  result.provenance = provenance;
  result.recovery_worker = recoveryWorker;
  result.following_authorized_call = true;
} finally {await recovered.close();await awaitGone(recoveryFamily);
  writeFileSync(join(config.output,"recovery-family-terminal.json"),JSON.stringify({family:recoveryFamily,gone:true,before_snapshot_monotonic_ns:String(process.hrtime.bigint())}),{mode:0o600,flag:"wx"});seal("after-recovery");}
result.cleanup_complete=true;console.log(JSON.stringify(result));
