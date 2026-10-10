/** Synthetic credentials, tickets, submissions and staging remain in memory. */
import {readFileSync, realpathSync, mkdirSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
import {isDeepStrictEqual} from "node:util";

const body = readFileSync(0);
if (body.length > 1048576 || body.at(-1) !== 10) throw Error("BoundedConfigurationRequired");
const config = JSON.parse(body.toString("utf8"));
const handoff = config.signed_copy_handoff === undefined ? null : await import('./store_restore_authority_handoff.mjs');
if (handoff !== null) handoff.configuration(config.signed_copy_handoff, config.directory);
const upgrade=config.upgrade_profile===undefined?null:await import('./store_restore_authority_upgrade.mjs');
if(upgrade!==null&&handoff!==null)throw Error('AuthorityUpgradeModeConflict');
const sourceSdk=upgrade===null?null:upgrade.configuration(config.upgrade_profile,config.sdk);
const observer=handoff??(upgrade===null?null:await import('./store_restore_authority_handoff.mjs'));
const workers = observer === null ? null : await observer.observeWorkers([config.source_worker,config.worker]);
let api;
try{api=upgrade===null?await import(pathToFileURL(realpathSync(join(config.sdk, "context-api.js"))).href):await upgrade.loadSdk(sourceSdk.root,sourceSdk.version);}
catch(error){if(workers!==null)workers.restore();throw error;}
let {LocalContextBroker, LocalContextClient, LocalBrokerConnection}=api;
let activeOwnerVersion=sourceSdk?.version??'0.15.0';
const result = {status:"error", error_code:null, operations:[], sources:{}, owner_closed:false};
const codeFor = error => typeof error.code === "string" ? error.code : error.constructor.name;
let broker;
const closedOwners=new WeakMap();
async function closeOwner(owner,version=activeOwnerVersion){
 const previous=closedOwners.get(owner);if(previous!==undefined){if(previous.primary!==null)throw previous.primary;return previous.record;}
 const start=process.hrtime.bigint(),end=start+5000000000n;let primary=null;
 try{if(version==='0.14.0')await owner.close();else await owner.closeGracefully({timeoutMs:Math.max(0.001,Number(end-process.hrtime.bigint())/1e6)});
  if(upgrade!==null)await workers.waitClosed(end);
 }catch(error){primary=error;}
 const record={started_ns:String(start),original_end_ns:String(end),finished_ns:String(process.hrtime.bigint()),complete:primary===null,error_class:primary===null?null:primary.constructor.name};
 (result.owner_closures??=[]).push(record);
 if(upgrade!==null){record.core_version=version;record.close_kind=version==='0.14.0'?'legacy-forced':'graceful';
  const terminal=workers.snapshot().at(-1)?.terminal;
  if(primary===null&&(terminal===null||terminal===undefined|| (version==='0.14.0'?terminal.code!==null||terminal.signal!=='SIGKILL':terminal.code!==0||terminal.signal!==null)))primary=Error('AuthorityUpgradeWorkerTerminal');}
 if(primary===null&&BigInt(record.finished_ns)>end)primary=Error('AuthorityOriginalOwnerCleanup');
 if(upgrade!==null&&primary!==null){record.complete=false;record.error_class=primary.constructor.name;}
 closedOwners.set(owner,{record,primary});if(primary!==null)throw primary;return record;
}
async function refused(stage, action) {
  let code = null, errorClass = null, dispatched = null;
  try { await action(); }
  catch (error) { code = codeFor(error); errorClass = error.constructor.name;
    if (stage === "old-grant") dispatched = error.dispatched === undefined ? "missing" : error.dispatched; }
  result.operations.push({stage, code, error_class:errorClass, dispatched});
}
function maintenance(directory, request) {
  mkdirSync(directory, {mode:0o700});
  const input = JSON.stringify(request);
  if (Buffer.byteLength(input) > 65536) throw Error("MaintenanceInputBound");
  writeFileSync(join(directory, "request.json"), input, {flag:"wx", mode:0o600});
  // Inherit this actor's owned group; the outer watchdog closes descendants too.
  const child = spawnSync(config.worker, ["--broker-maintenance"], {input, timeout:10000, maxBuffer:65536, detached:false});
  writeFileSync(join(directory, "stdout.json"), child.stdout ?? Buffer.alloc(0), {flag:"wx", mode:0o600});
  writeFileSync(join(directory, "stderr.log"), child.stderr ?? Buffer.alloc(0), {flag:"wx", mode:0o600});
  if (child.error || child.status !== 0 || child.signal !== null) throw Error("MaintenanceProcessFailure");
  const reply = JSON.parse(child.stdout.toString("utf8"));
  if (reply.ok !== true || reply.result?.verified !== true || reply.result?.source_modified !== false) throw Error("MaintenanceRejected");
}
const grant = () => broker.grant({id:"synthetic-pilot-agent", allowed_sources:["facts", "notes"], writable_sources:["notes"], policy_revision:"synthetic"}, {limits:{max_proposal_documents:4}});
const compileRequest = () => ({query:"", required:["fact"], allowed:["fact"], max_tokens:1024, max_blocks:1});
async function reviews(client, context) {
  const draft = {snapshot_id:context.context.snapshot.id, claims:[{text:"Retry at most three times.", citations:["fact"], confidence_bps:9900}]};
  const submission = await client.submitAnswer(context.ticket, draft);
  const review = {authority_revision:"synthetic-review-only", reviews:(await broker.submission(context.ticket)).review_keys.map(key=>({claim_key:key, verdict:"supported"})), policy:{}};
  if ((await broker.checkAnswer(context.ticket, submission, review.reviews)).assessment.decision !== "release") throw Error("SyntheticReviewRejected");
  return {submission, review};
}
try {
  const source = join(config.directory,"source"), backup = join(config.directory,"backup"), target = join(config.directory,"target");
  const options = {workerPath:config.source_worker, timeoutMs:15000, graph:{max_documents:4}, storage:{directory:source, create_directory:true},
    ...(config.storage_mode === "sqlite-rows.v1" ? {storageMode:config.storage_mode} : {})};
  broker = await LocalContextBroker.create(config.domain, options);
  await broker.replaceSource("facts", await broker.sourceRevision("facts"), [config.document], config.provenance);
  const oldRevision = await broker.sourceRevision("facts"), connection = await grant(), oldConfig = connection.export();
  const client = new LocalContextClient(connection, {timeoutMs:15000}), context = await client.compile(compileRequest());
  const {submission, review} = await reviews(client, context);
  const binding = await broker.bindExecution(context.ticket, submission, "synthetic-effect", "1220"+"a".repeat(64), review);
  const proposal = await client.proposeSource("pending-proposal", "notes", await client.sourceRevision("notes"), [{id:"pending-note", source:"notes", text:"UNADMITTED_SYNTHETIC_INPUT", start_line:1}]);
  if (proposal.outcome.status !== "pending" || (await broker.proposal(proposal.proposal_id)).documents.length !== 1) throw Error("ProposalNotPrepared");
  const transaction = await broker.beginSourceReplace("facts", oldRevision, config.provenance);
  if (await broker.appendSourceDocuments(transaction, [{...config.document, text:"UNCOMMITTED_SYNTHETIC_INPUT"}]) !== 1) throw Error("StagingNotPrepared");
  const oldEpoch = broker.capabilities().epoch;
  if(handoff!==null||upgrade!==null)result.public_epochs={actor_pid:process.pid,old:oldEpoch,new:null,old_source_revision:oldRevision};
  if (binding.epoch !== oldEpoch) throw Error("BindingNotPrepared");
  result.operations.push({stage:"authority-prepared", proposal_pending:true, staging_documents:1, review_released:true, binding_current_epoch:true});
  const sourceOwner=broker;
  const closed=observer===null?null:await closeOwner(broker);
  if(observer===null)await broker.close(); broker = undefined;
  if(handoff!==null)result.signed_copy_checkpoint=await handoff.closedCheckpoint(config.signed_copy_handoff,config.directory,oldEpoch,{...closed,workers:workers.snapshot()});
  else for (const [operation, input, output] of [["backup",source,backup],[config.operation,backup,target]]) maintenance(join(config.directory, operation+"-maintenance"),
    {operation, domain:config.domain, mode:config.storage_mode, source:{directory:input, create_directory:false}, destination:{directory:output, create_directory:true}, graph:{max_documents:4}});
  options.storage = {directory:target, create_directory:false};
  options.workerPath = config.worker;
  if (config.target_mode === "sqlite-rows.v1") options.storageMode = config.target_mode;
  else delete options.storageMode;
  if(upgrade!==null){
   if(!(sourceOwner instanceof LocalContextBroker)||closed.complete!==true)throw Error('AuthorityUpgradePriorOwner');
   const oldApi=api;api=await upgrade.loadSdk(config.sdk,'0.15.0');
   ({LocalContextBroker,LocalContextClient,LocalBrokerConnection}=api);activeOwnerVersion='0.15.0';
   result.upgrade={schema:upgrade.SCHEMA,actor_pid:process.pid,source_core_version:sourceSdk.version,activation_core_version:'0.15.0',source_sdk:sourceSdk.root,activation_sdk:config.sdk,old_modules_retained:oldApi!==null,wire_guard_changed:false};
  }
  broker = await LocalContextBroker.create(config.domain, options);
  const newEpoch = broker.capabilities().epoch;
  if(observer!==null)result.public_epochs.new=newEpoch;
  if (newEpoch === oldEpoch) throw Error("AuthorityEpochReused");
  const stale = new LocalContextClient(LocalBrokerConnection.fromConfig({...oldConfig, port:broker.capabilities().port}), {timeoutMs:5000});
  const fresh = new LocalContextClient(await grant(), {timeoutMs:15000});
  await refused("old-grant", ()=>stale.compile(compileRequest()));
  await refused("old-ticket", ()=>fresh.revalidate(context.ticket));
  await refused("old-submission", ()=>broker.submission(context.ticket));
  await refused("old-review-ticket", ()=>broker.checkAnswer(context.ticket, submission, review.reviews));
  await refused("old-effect-binding", ()=>broker.takeExecutionHandoff(binding, review));
  await refused("old-agent-proposal", ()=>fresh.proposalStatus("pending-proposal"));
  await refused("old-host-proposal", ()=>broker.proposal(proposal.proposal_id));
  await refused("old-staging", ()=>broker.commitSourceReplace(transaction));
  await refused("old-source-revision", ()=>broker.replaceSource("facts", oldRevision, [], config.provenance));
  if (await broker.abortSourceReplace(transaction) !== false) throw Error("OldStagingRevived");
  const current = await fresh.compile(compileRequest()), prepared = await reviews(fresh, current);
  await refused("old-review-keys", ()=>broker.checkAnswer(current.ticket, prepared.submission, review.reviews));
  const newBinding = await broker.bindExecution(current.ticket, prepared.submission, "new-synthetic-effect", "1220"+"b".repeat(64), prepared.review);
  const freshHandoff = await broker.takeExecutionHandoff(newBinding, prepared.review);
  if (!isDeepStrictEqual(freshHandoff.binding, newBinding) || freshHandoff.checked.assessment.decision !== "release") throw Error("NewSyntheticHandoffRejected");
  await refused("second-new-handoff", ()=>broker.takeExecutionHandoff(newBinding, prepared.review));
  const documents = current.context.snapshot.blocks.flatMap(block=>block.citations.map(citation=>({text:block.text, citation})));
  result.operations.push({stage:"fresh-context", fresh_epoch:true, old_staging_abort:false, new_review_release:true, new_handoff_consumed_once:true, documents});
  result.sources.facts = {revision:await broker.sourceRevision("facts"), provenance:await broker.provenance("facts")};
  if(observer!==null)result.public_epochs.new_source_revision=result.sources.facts.revision;
  await fresh.forgetTicket(current.ticket);
  result.status = "ok";
} catch (error) { result.error_code = codeFor(error); }
finally {
  if (broker) { try { if(observer===null)await broker.close();else await closeOwner(broker); result.owner_closed = true; } catch(error) { result.status="error"; if(upgrade!==null&&result.error_code!==null)(result.secondary_error_classes??=[]).push(codeFor(error));else result.error_code=codeFor(error); } }
  else result.owner_closed = true;
  if(workers!==null){try{result.worker_observations=workers.snapshot();}finally{workers.restore();}}
}
process.stdout.write(JSON.stringify(result)+"\n");
process.exitCode = result.status === "ok" ? 0 : 1;
