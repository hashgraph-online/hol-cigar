import {holdFirstInit,joinStudyFirstInit} from './provider_node_first_init.mjs';
export {joinStudyFirstInit} from './provider_node_first_init.mjs';
import {checkpointExecutionSchema, combinedExecutionSchema, storageOptions, storageContract} from "./durable_acceptance_checkpoint_contract.mjs";
import {runOrdinaryProtocol} from './provider_study_protocol_client.mjs';
import {studyBootstrapValidationEnd,resolveStudyActorAdmission,validateStudyBootstrap,openStudyWindow,admitStudyMonitor,releaseStudyMonitor,admitOwnedCompactor,compactorCleanupRemaining} from './provider_study_resource_client.mjs';
// Private acceptance actor primitives. No default collectors or execution admission.
import {createHash} from "node:crypto";
import {readFileSync,readSync,writeFileSync,openSync,closeSync,statSync,fsyncSync,linkSync,unlinkSync,mkdirSync,existsSync,realpathSync,lstatSync} from "node:fs";
import {spawnSync} from "node:child_process";
import childProcess from "node:child_process";
import {syncBuiltinESMExports} from "node:module";
import {join,dirname,isAbsolute} from "node:path";
import {pathToFileURL,fileURLToPath} from "node:url";

const fail = code => {throw new Error(code);};
const canonical=value=>{
  if(value===null||typeof value==="string"||typeof value==="boolean")return JSON.stringify(value);
  if(typeof value==="number"&&Number.isFinite(value))return JSON.stringify(value);
  if(Array.isArray(value))return "["+value.map(canonical).join(",")+"]";
  if(value&&typeof value==="object"&&Object.getPrototypeOf(value)===Object.prototype)return "{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+canonical(value[key])).join(",")+"}";
  fail("CanonicalPlainJsonRequired");
};
const registeredRulesSha256="af8a3d700fab11f77ec278ba2b4308c8c181763639a785c6b101ab75514c376b";
const stamp = () => process.hrtime.bigint().toString();
const peerDirectory=dirname(fileURLToPath(import.meta.url));
const settle=(promise,milliseconds)=>{let timer;return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("OwnedTerminalDeadline")),milliseconds)})]).finally(()=>clearTimeout(timer));};
export async function invokeNativeCompactor(worker,flag,frame,directory,resources,originalSpawn,timeoutMs,deadlineNs=null){
  if(!["--broker-compact-capabilities-stdio-v2","--broker-compact-copy-stdio-v2"].includes(flag)||!Buffer.isBuffer(frame)||frame.length>65537||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)fail("ClosedNativeCompactorInvocationRequired");
  frame=frame.length===0?Buffer.from("\n"):frame;
  if(frame.at(-1)!==10||frame.indexOf(10)!==frame.length-1)fail("SingleNativeCompactorRequestRequired");
  const localUntil=process.hrtime.bigint()+BigInt(timeoutMs)*1000000n;
  if(deadlineNs!==null&&typeof deadlineNs!=="bigint")fail("PlainAbsoluteCompactorDeadlineRequired");
  const until=deadlineNs===null?localUntil:(deadlineNs<localUntil?deadlineNs:localUntil),remainingMs=()=>{const left=Number((until-process.hrtime.bigint())/1000000n);if(left<=0)fail("NativeCompactorDeadline");return left;};
  remainingMs();verifyFile(worker,512*1024*1024);remainingMs();
  mkdirSync(directory,{mode:0o700});
  const role=flag==="--broker-compact-capabilities-stdio-v2"?"compactor-preflight":"compactor-copy",argv=[flag,"owned-stdio-release-byte.v2"];
  writeFileSync(join(directory,"command.json"),canonical({argv:[worker.path,...argv],worker,stdin_sha256:createHash("sha256").update(frame).digest("hex"),completion_protocol:"owned-stdio-release-byte.v2"})+"\n",{flag:"wx",mode:0o600});
  writeFileSync(join(directory,"stdin.json"),frame,{flag:"wx",mode:0o600});
  remainingMs();
  const receipt={role,argv:[worker.path,...argv],started_ns:stamp(),status:"pending",cleanup_complete:false},descriptors=[];
  let child=null,terminal=null,closed=null,primary=null,timer,output=[],outputBytes=0,errorBytes=0,frameReady=false,terminalRequested=false;
  try{
    const stdout=openSync(join(directory,"stdout"),"wx",0o600);descriptors.push(stdout);
    const stderr=openSync(join(directory,"stderr"),"wx",0o600);descriptors.push(stderr);
    child=originalSpawn(worker.path,argv,{stdio:["pipe","pipe","pipe"]});
    receipt.pid=child.pid;
    closed=new Promise(resolve=>{child.once("close",(code,signal)=>{terminal={code,signal};resolve(terminal);});});
    let rejectFrame,resolveFrame;
    const available=new Promise((resolve,reject)=>{resolveFrame=resolve;rejectFrame=reject;});
    child.on("error",error=>{receipt.spawn_error_class=error.constructor.name;rejectFrame(new Error("NativeCompactorSpawnFailure"));});
    for(const endpoint of [child.stdin])endpoint.on("error",error=>{receipt.input_error_class=error.constructor.name;rejectFrame(new Error("NativeCompactorControlFailure"));});
    child.stdout.on("data",chunk=>{
      try{
        const retained=chunk.subarray(0,Math.max(0,1024*1024-outputBytes));outputBytes+=chunk.length;
        writeFileSync(stdout,retained);output.push(retained);receipt.stdout_observed_bytes=outputBytes;receipt.stdout_retained_bytes=Math.min(outputBytes,1024*1024);
        if(outputBytes>1024*1024)fail("NativeCompactorOutputBound");
        const body=Buffer.concat(output),newline=body.indexOf(10);
        if(newline>=0){if(newline!==body.length-1||body.lastIndexOf(10)!==newline)fail("SingleNativeResultFrameRequired");if(!frameReady){frameReady=true;resolveFrame();}}
      }catch(error){receipt.output_error_class=error.constructor.name;rejectFrame(error);}
    });
    child.stderr.on("data",chunk=>{try{const retained=chunk.subarray(0,Math.max(0,1024*1024-errorBytes));errorBytes+=chunk.length;writeFileSync(stderr,retained);receipt.stderr_observed_bytes=errorBytes;receipt.stderr_retained_bytes=Math.min(errorBytes,1024*1024);if(errorBytes>1024*1024)fail("NativeCompactorDiagnosticBound");}catch(error){receipt.output_error_class=error.constructor.name;rejectFrame(error);}});
    receipt.identity=resources.register(role,child,worker);receipt.observed_ns=stamp();
    await admitOwnedCompactor(role,child,worker,directory,until,resources,receipt);
    receipt.request_input_attempted_ns=stamp();
    await settle(new Promise((resolve,reject)=>child.stdin.write(frame,error=>error?reject(error):resolve())),remainingMs());
    await Promise.race([available,closed.then(()=>fail("NativeCompactorExitedBeforeCompletionGate")),new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("NativeCompactorDeadline")),remainingMs());})]);
    if(terminal!==null||receipt.input_error_class||receipt.output_error_class)fail("NativeCompactorGateNotAlive");
    receipt.completion_sample=resources.request({operation:"sample",role,pid:child.pid});
    remainingMs();
    resources.beginTerminal(role,child);receipt.closing_started_ns=stamp();
    await settle(new Promise((resolve,reject)=>child.stdin.end(Buffer.from([1]),error=>error?reject(error):resolve())),remainingMs());receipt.release_ns=stamp();
    terminal=await settle(closed,remainingMs());
    terminalRequested=true;resources.terminal(role,child,terminal);receipt.terminal=terminal;receipt.terminal_ns=stamp();receipt.cleanup_complete=true;
    const body=Buffer.concat(output);if(body.length===0||body.indexOf(10)!==body.length-1||body.lastIndexOf(10)!==body.length-1||receipt.output_error_class||receipt.input_error_class)fail("SingleNativeResultFrameRequired");
    JSON.parse(body.toString("utf8"));if(terminal.code!==0||terminal.signal!==null)fail("NativeCompactorTerminalFailure");
    receipt.status="ok";return receipt;
  }catch(error){primary=error;receipt.primary_error_class=error.constructor.name;receipt.status="error";error.compactor_witness=receipt;throw error;}
  finally{
    clearTimeout(timer);
    if(child){try{if(terminal===null){child.kill("SIGKILL");terminal=await settle(closed,compactorCleanupRemaining(primary));}receipt.terminal=terminal;if(resources.identities.has(role)){if(terminalRequested)fail("CompactorResourceTerminalUnverified");terminalRequested=true;resources.terminal(role,child,terminal);}receipt.cleanup_complete=true;}catch(error){receipt.cleanup_error_class=error.constructor.name;receipt.guardian_cleanup_pending=true;receipt.cleanup_complete=false;}}
    for(const descriptor of descriptors)try{fsyncSync(descriptor);closeSync(descriptor);}catch(error){receipt.stream_cleanup_error_class=error.constructor.name;receipt.cleanup_complete=false;}
    if(!primary&&!receipt.cleanup_complete){receipt.status="error";receipt.primary_error_class="NativeCompactorCleanupFailure";}
    receipt.finished_ns=stamp();try{writeFileSync(join(directory,"terminal.json"),canonical(receipt)+"\n",{flag:"wx",mode:0o600});}catch(error){if(!primary){error.compactor_witness=receipt;throw error;}receipt.receipt_error_class=error.constructor.name;}
    if(!primary&&!receipt.cleanup_complete){const error=new Error("NativeCompactorCleanupFailure");error.compactor_witness=receipt;throw error;}
  }
}
function canonicalFile(path){if(typeof path!=="string"||!isAbsolute(path)||realpathSync(path)!==path)fail("CanonicalBootstrapFileRequired");for(let parent=path;;parent=dirname(parent)){if(lstatSync(parent).isSymbolicLink())fail("BootstrapSymlinkRefused");if(dirname(parent)===parent)break;}if(!lstatSync(path).isFile())fail("BootstrapRegularFileRequired");return path;}
function verifyFile(record,maximum){if(!record||Object.keys(record).sort().join()!=="bytes,path,sha256"||!Number.isSafeInteger(record.bytes)||record.bytes<0||record.bytes>maximum||typeof record.sha256!=="string"||!/^[0-9a-f]{64}$/.test(record.sha256))fail("StrictBootstrapBindingRequired");const path=canonicalFile(record.path),before=statSync(path,{bigint:true});if(before.size!==BigInt(record.bytes))fail("BootstrapFileSizeMismatch");const digest=createHash("sha256").update(readFileSync(path)).digest("hex"),after=statSync(path,{bigint:true});if(digest!==record.sha256||["dev","ino","size","mtimeNs","ctimeNs"].some(key=>before[key]!==after[key]))fail("BootstrapFileIdentityMismatch");return path;}
export function validateBootstrap(envelope,argv){
  const boundStudy=envelope?.schema==="cigar.acceptance-actor-envelope.v4",study=boundStudy||envelope?.schema==="cigar.acceptance-actor-envelope.v3";
  const keys="execution_registration,output,protocol_sha256,registered_case,registered_case_binding,schema,snapshot_python"+(boundStudy?",study_resource_binding":study?",study_resource":"");
  if(!envelope||Object.keys(envelope).sort().join()!==keys||(!study&&envelope.schema!=="cigar.acceptance-actor-envelope.v2"))fail("ClosedControlledEnvelopeRequired");
  if(argv.length!==4||argv[0]!=="--snapshot-bootstrap"||!Number.isSafeInteger(Number(argv[3])))fail("RegisteredBootstrapArgumentsRequired");
  const registrationPath=verifyFile(envelope.execution_registration,4*1024*1024),registration=JSON.parse(readFileSync(registrationPath,"utf8"));
  const combined=registration.schema===combinedExecutionSchema;
  const checkpoint=registration.schema===checkpointExecutionSchema||combined;
  const compact=registration.schema==="cigar.acceptance-execution-registration.v5"||combined;
  if(!compact&&!checkpoint&&registration.schema!=="cigar.acceptance-execution-registration.v3")fail("VersionedExecutionProfileRequired");
  if(compact&&registration.schedule_profile!=="compact-copy-maintenance-resume.v4")fail("VersionedCompactionProfileRequired");
  const preparedPath=verifyFile(registration.prepared,4*1024*1024),preparedBody=JSON.parse(readFileSync(preparedPath,"utf8"));
  const rulePath=verifyFile(registration.analysis_rules,512*1024),ruleBody=JSON.parse(readFileSync(rulePath,"utf8")),ruleIdentity=registration.analysis_rules_identity,ruleStat=statSync(rulePath,{bigint:true});
  const ruleFields=["authentication","execution_schema","ordered_cases","original_reducer_plan","prepared_registration","rules","rules_sha256","schedule_profile","schema","source_closure",...(compact?["matched_compactor"]:[]),...(checkpoint?["storage_contract"]:[])].sort().join();
  if(Object.keys(ruleBody).sort().join()!==ruleFields||ruleBody.authentication!=="external original-run review required, never a hash verdict"||readFileSync(rulePath,"utf8")!==canonical(ruleBody)+"\n")fail("ClosedProspectiveAnalysisRecordRequired");
  if(!checkpoint&&Object.hasOwn(registration,"store_max_checkpoint_bytes"))fail("LegacyCheckpointOverrideRefused");
  if(!ruleIdentity||Object.keys(ruleIdentity).sort().join()!=="bytes,ctime_ns,device,inode,mtime_ns,path,sha256"||canonical({path:ruleIdentity.path,bytes:ruleIdentity.bytes,sha256:ruleIdentity.sha256})!==canonical(registration.analysis_rules))fail("ProspectiveRuleIdentityBindingMismatch");
  for(const [key,statKey]of[["device","dev"],["inode","ino"],["mtime_ns","mtimeNs"],["ctime_ns","ctimeNs"]])if(typeof ruleIdentity[key]!=="string"||!/^(0|[1-9][0-9]{0,19})$/.test(ruleIdentity[key])||ruleIdentity[key]!==String(ruleStat[statKey]))fail("ProspectiveRulesBindingChanged");
  let policyHash=registeredRulesSha256;
  if(compact){
    if(canonical(registration.compactor.worker)!==canonical(registration.inventory.variants.candidate.worker))fail("MatchedCandidateCompactorRequired");
    const policy=ruleBody.rules,base={...policy};
    if(policy.schema!=="cigar.acceptance-analysis-rules.v3"||policy.profile!=="compact-copy-maintenance-resume.v4"||policy.maintenance!=="closed source20 / actual compact-copy / independently verified closed output20 / explicit reopen Resume21"||policy.maintenance_cost!=="close + gated preflight + actual copy + retained hashes + independent verification + reopen + authority"||policy.compact_bridge!=="same-sequence full unnormalized cell/receipt comparison; never a primary ledger entry")fail("ClosedCompactionAnalysisPolicyRequired");
    if(policy.completion_protocol!=="owned-stdio-release-byte.v2")fail("ClosedCompactorCompletionProtocolRequired");delete base.completion_protocol;delete base.maintenance_cost;delete base.compact_bridge;base.schema="cigar.acceptance-analysis-rules.v1";base.profile="checkpoint-maintenance-resume.v2";base.maintenance="checkpoint close/load/reopen/Resume; compaction unsupported";
    if(createHash("sha256").update(canonical(base)+"\n").digest("hex")!==registeredRulesSha256||canonical(ruleBody.matched_compactor)!==canonical(registration.compactor))fail("CompactionBasePolicyMismatch");
    policyHash=createHash("sha256").update(canonical(policy)+"\n").digest("hex");verifyFile(registration.compactor.worker,512*1024*1024);
  }
  if(ruleBody.rules_sha256!==policyHash||createHash("sha256").update(canonical(ruleBody.rules)+"\n").digest("hex")!==policyHash||canonical(ruleBody.original_reducer_plan)!==canonical(preparedBody.reducer_plan)||canonical(ruleBody.ordered_cases)!==canonical(preparedBody.cases))fail("ProspectiveAnalysisPolicyMismatch");
  if(ruleBody.schema!==(combined?"cigar.prospective-analysis-registration.v5":compact?"cigar.prospective-analysis-registration.v3":checkpoint?"cigar.prospective-analysis-registration.v4":"cigar.prospective-analysis-registration.v1")||ruleBody.execution_schema!==registration.schema||ruleBody.schedule_profile!==registration.schedule_profile||canonical(ruleBody.prepared_registration)!==canonical(registration.prepared)||canonical(ruleBody.source_closure)!==canonical(registration.sources)||canonical(ruleBody.ordered_cases.map(item=>item.config))!==canonical(registration.cases.map(item=>item.prepared_config)))fail("ProspectiveRulesContentMismatch");
  const python=registration.inventory.runtimes.python.resolved,node=registration.inventory.runtimes.node.resolved;
  if(python.path!==envelope.snapshot_python||python.path!==argv[1]||python.sha256!==argv[2]||python.bytes!==Number(argv[3]))fail("RegisteredBootstrapInterpreterMismatch");
  if(!Array.isArray(registration.sources)||registration.sources.length<4||registration.sources.length>128)fail("RegisteredBootstrapSourcesRequired");
  const admittedSources=new Map();
  for(const record of registration.sources){const path=verifyFile(record,1024*1024);if(admittedSources.has(path))fail("DuplicateBootstrapSource");admittedSources.set(path,record);}
  for(const name of ["durable_acceptance_actor.mjs","durable_acceptance_protocol.py","durable_acceptance_controller.py","durable_acceptance_resources.py","durable_acceptance_rules.py",...(checkpoint?["durable_acceptance_checkpoint_contract.mjs"]:[]),...(combined?["durable_acceptance_checkpoint_contract.py","durable_acceptance_compaction.py"]:[])]){if(!admittedSources.has(join(peerDirectory,name)))fail("ExecutingBootstrapSourceUnbound");}
  if(checkpoint){const registeredStorage=storageContract(registration);if(canonical(ruleBody.storage_contract)!==canonical(registeredStorage))fail("RegisteredStorageAnalysisJoinRequired");}
  if(admittedSources.get(join(peerDirectory,"durable_acceptance_protocol.py")).sha256!==envelope.protocol_sha256)fail("RegisteredProtocolDigestMismatch");
  verifyFile(python,512*1024*1024);verifyFile(node,512*1024*1024);if(realpathSync(process.execPath)!==node.path)fail("RegisteredNodeRuntimeMismatch");
  return python.path;
}
export function compactContext(context, documents) {
  const expected=new Map(documents.map(doc=>[doc.id,doc])), blocks=context.context.snapshot.blocks;
  if(blocks.length!==expected.size)fail("RestrictedContextBlockCount");
  return {blocks:blocks.map(block=>{
    if(block.citations.length!==1)fail("RestrictedCitationCount");
    const citation=block.citations[0], doc=expected.get(citation.node_id);
    if(!doc || block.text!==doc.text)fail("RestrictedContextBytes");
    expected.delete(doc.id);
    const end=doc.start_line+doc.text.split(/\r\n|\n|\r/).length-1-(doc.text.endsWith("\n")||doc.text.endsWith("\r")?1:0);
    const digest=createHash("sha256").update("cigar.document.v1\0").update(JSON.stringify({id:doc.id,source:doc.source,text:doc.text,start_line:doc.start_line})).digest("hex");
    const required={node_id:doc.id,source:doc.source,start_line:doc.start_line,end_line:end,document_digest:digest};
    if(!Number.isSafeInteger(citation.start_line)||!Number.isSafeInteger(citation.end_line)||Object.keys(citation).length!==5||Object.entries(required).some(([key,value])=>citation[key]!==value))fail("RestrictedCitationEvidence");
    return {node_id:doc.id,text_sha256:createHash("sha256").update(doc.text).digest("hex"),citation};
  })};
}
export async function seed(owner, state, seedVersions) {
  for(const source of ["small","corpus"]){
    const revision=await owner.sourceRevision(source);
    if(revision.version!=="0")fail("FreshSeedRevisionRequired");
    await owner.replaceSource(source,revision,state.documents.filter(doc=>doc.source===source),state.sources.find(item=>item.source===source).provenance);
  }
  for(const [from,to,kind] of [["doc-00000","doc-00020","requires"],["doc-00001","doc-00020","supports"],["doc-00000","doc-00021","contradicts"]]){
    const sources=kind==="contradicts"?["small","corpus"]:["small"];
    const revisions=Object.fromEntries(await Promise.all(sources.map(async source=>[source,await owner.sourceRevision(source)])));
    await owner.setEdge(from,to,kind,true,revisions);
  }
  for(const source of ["small","corpus"])if((await owner.sourceRevision(source)).version!==String(seedVersions[source]))fail("SeedVersionMismatch");
}
export function errorWitness(error) {
  const code=typeof error?.code==="string"?error.code:null,dispatched=typeof error?.dispatched==="boolean"?error.dispatched:null;
  return {outcome:["Transport","Timeout"].includes(code)&&dispatched!==false?"unknown":"error",error_class:error?.constructor?.name??"Error",code,dispatched};
}
export async function mutate(owner,variant,planned,raw,clock=stamp,revision=null) {
  if(!["reference","candidate"].includes(variant))fail("ExplicitActorVariantRequired");
  const intent=planned.intent, before=revision??await owner.sourceRevision(intent.source);
  if(before.version!==String(intent.before))fail("MutationPreconditionMismatch");
  const witness={index:intent.index,phase:intent.phase,source:intent.source,outcome:"pending",started_ns:String(clock()),finished_ns:null,accounting_eligible:false};
  raw.updates.push(witness);
  try{
    if(variant==="candidate")await owner.patchSource(intent.source,before,planned.upserts,intent.removed,planned.provenance);
    else await owner.replaceSource(intent.source,before,planned.replacement,planned.provenance);
  }catch(error){Object.assign(witness,{outcome:"error",finished_ns:String(clock()),...errorWitness(error)});throw error;}
  // A decoded ACK survives every subsequent observer failure.
  Object.assign(witness,{outcome:"ok",finished_ns:String(clock())});
  const after=await owner.sourceRevision(intent.source);
  if(after.version!==String(intent.after)||after.epoch!==before.epoch)fail("MutationResultMismatch");
  witness.revision=after;return witness;
}
export async function read(client,document,clock=stamp,readerIndex=null) {
  if(readerIndex!==null&&(!Number.isSafeInteger(readerIndex)||readerIndex<0||readerIndex>3))fail("RegisteredPublicReaderIndexRequired");
  const started=String(clock()), context=await client.compile({query:"",required:[document.id],max_tokens:512,max_blocks:1});
  const finished=String(clock());
  let primary=null,witness;
  try{witness=compactContext(context,[document]);}catch(error){primary=error;throw error;}
  finally{try{await client.forgetTicket(context.ticket);}catch(error){if(!primary)throw error;}}
  return {status:"ok",started_ns:started,finished_ns:finished,cleanup_finished_ns:String(clock()),witness,...(readerIndex===null?{}:{reader_index:readerIndex})};
}
export async function grant(owner,id,sources) {
  return await owner.grant({id,allowed_sources:sources,policy_revision:"acceptance-v1"},{limits:{max_proposal_documents:8}});
}
export async function maintenanceReaders(owner,sdk,documents){
  return Promise.all(documents.map(async(document,index)=>new sdk.LocalContextClient(await grant(owner,"maintenance-reader-"+index,[document.source]),{timeoutMs:120000})));
}
export class FileBackend {
  constructor(admitted,protocolPath) {this.admitted=admitted;this.protocolPath=protocolPath;this.failure=null;this.nextApplied=0;this.serial=0;}
  call(mode,request,label) {
    if(this.failure)fail("ObservationCaseTerminal");
    try{
      const body=JSON.stringify(request)+"\n";
      if(Buffer.byteLength(body)>16*1024)fail("CompactProtocolRequestRequired");
      const prefix=join(this.admitted.output,`protocol-${this.serial++}-${label}`);
      writeFileSync(prefix+".request.json",body,{flag:"wx"});
      const stdout=openSync(prefix+".stdout","wx"),stderr=openSync(prefix+".stderr","wx");
      const started=process.hrtime.bigint();let result;
      try{result=spawnSync(this.admitted.snapshot_python,["-I","-B",this.protocolPath,mode],{input:body,stdio:["pipe",stdout,stderr],timeout:120000});}
      finally{closeSync(stdout);closeSync(stderr);}
      if(result.error||result.status!==0)fail("SeparateObservationProcessFailed");
      if(statSync(prefix+".stdout").size>4*1024*1024||statSync(prefix+".stderr").size>128*1024)fail("TrustedProtocolOutputBound");
      return {value:JSON.parse(readFileSync(prefix+".stdout","utf8")),elapsed:String(process.hrtime.bigint()-started)};
    }catch(error){this.failure=error.constructor.name;throw error;}
  }
  recipeRequest(index){return {registered_case:this.admitted.registered_case,registered_case_binding:this.admitted.registered_case_binding,index};}
  state(index){return this.call("--state",this.recipeRequest(index),"state-"+index).value;}
  mutation(index){return this.call("--mutation",this.recipeRequest(index),"mutation-"+index).value;}
  capture(label,applied,counter){
    if(this.failure)fail("ObservationCaseTerminal");
    try {
    const restored=label==="restored-closed";
    if(!Number.isSafeInteger(applied)||applied<0||applied>38||label!==(restored?"restored-closed":applied===0?"seeded":`ack-${String(applied).padStart(2,"0")}`)||applied!==(restored?38:this.nextApplied)||(restored&&this.nextApplied!==39)){this.failure="ObservationCaseContinuity";fail(this.failure);}
    const request={registered_case:this.admitted.registered_case,registered_case_binding:this.admitted.registered_case_binding,output:this.admitted.output,database:join(this.admitted.output,"store","broker.sqlite3"),label,applied,outcome:"ok",reads_drained:true,native_application_bytes:counter};
    const result=this.call("--observe",request,label),saved=JSON.parse(readFileSync(join(this.admitted.output,"snapshot-"+label,"result.json"),"utf8"));
    if(canonical(result.value.snapshot)!==canonical(saved)||result.value.label!==label){this.failure="SeparateObservationRecordFidelity";fail(this.failure);}
    // Logical equality is key-order independent; protocol emits the saved typed record.
    result.value.observer_elapsed_ns=result.elapsed;if(!restored)this.nextApplied++;return result.value;
    }catch(error){this.failure=error.constructor.name;throw error;}
  }
}
export async function reopen(sdk,domain,options,raw,clock=stamp) {
  const started=String(clock()),owner=await sdk.LocalContextBroker.create(domain,options);
  raw.restore={outcome:"ok",started_ns:started,finished_ns:String(clock())};return owner;
}
export async function runCase(admitted,sdk,backend,hooks) {
  if(Object.keys(hooks).sort().join()!=="phase,process_observation"||typeof hooks.phase!=="function"||typeof hooks.process_observation!=="function")fail("FunctionalAcceptanceHooksRequired");
  const config=admitted.config,recipe=admitted.recipe,domain=config.domain;
  const options={workerPath:config.worker.path,timeoutMs:120000,graph:{max_documents:config.documents+1},storage:{directory:admitted.store_directory??admitted.output+"/store",create_directory:true,max_journal_records:3,...(admitted.execution?storageOptions(admitted.execution):{})},...(config.variant==="candidate"?{storageMode:"sqlite-rows.v1"}:{})};
  const raw={status:"error",updates:[],reads:[],snapshots:[],phase_actions:[],restore:null,primary_mutation_retry:false,release_qualified:false,performance_qualified:false};
  let owner=null,stage="initialize";
  try{
    owner=await sdk.LocalContextBroker.create(domain,options);
    raw.process_observation=await hooks.process_observation(owner);
    const initial=await backend.state(0);
    await seed(owner,initial.state,recipe.seed_versions);
    const selected=[initial.state.documents[19],initial.state.documents.at(-1),initial.state.documents[19],initial.state.documents.at(-1)];
    let clients=await Promise.all(selected.map(async(doc,index)=>new sdk.LocalContextClient(await grant(owner,"acceptance-reader-"+index,[doc.source]),{timeoutMs:120000})));
    raw.snapshots.push(await backend.capture("seeded",0,null));
    for(let index=0;index<38;index++){
      const planned=await backend.mutation(index),phase=planned.intent.phase;
      if([2,14,26].includes(index)){
        stage="phase-"+phase;let action;
        if(admitted.execution&&phase==="maintenance"){
          action={phase:"maintenance",operation:"checkpoint-load-and-resume",outcome:"pending",primary_application_bytes_excluded:true,compaction_performed:false};raw.phase_actions.push(action);
          const handoff=await checkpointMaintenance(owner,sdk,domain,options,recipe,backend,action);
          owner=handoff.owner;action=handoff.action;
          await Promise.all(clients.map(client=>client.close()));
          clients=await maintenanceReaders(owner,sdk,selected);
        }else action=await hooks.phase(phase,owner);
        if(action.status!=="verified"||action.phase!==phase)fail("ActualPhaseActionRequired");if(!(admitted.execution&&phase==="maintenance"))raw.phase_actions.push(action);
      }
      stage="mutation-"+index;
      const revision=await owner.sourceRevision(planned.intent.source);
      if(revision.version!==String(planned.intent.before))fail("MutationPreconditionMismatch");
      if(admitted.execution&&phase==="pressure")await hooks.phase("pressure-check",owner);
      // Start actual reads without artificial padding, retain rejected read outcomes too.
      const readers=index<2?[]:clients.map((client,i)=>read(client,selected[i],stamp,i).then(value=>({ok:true,value}),error=>({ok:false,error,reader_index:i})));
      let witness=null,mutationFailure=null;
      try{witness=await mutate(owner,config.variant,planned,raw,stamp,revision);}catch(error){mutationFailure=error;}
      const mutationStage=stage;
      stage="read-drain-"+index;const drained=await Promise.all(readers);
      for(const result of drained){if(result.ok)raw.reads.push({update_index:index,...result.value});else raw.reads.push({update_index:index,reader_index:result.reader_index,status:"error",...errorWitness(result.error)});}
      if(mutationFailure){stage=mutationStage;throw mutationFailure;}
      const failed=drained.find(result=>!result.ok);if(failed)throw failed.error;
      witness.read_overlap_count=drained.filter(({value})=>BigInt(value.started_ns)<BigInt(witness.finished_ns)&&BigInt(value.finished_ns)>BigInt(witness.started_ns)).length;
      for(const result of raw.reads.filter(item=>item.update_index===index&&item.status==="ok")){result.overlaps_primary=BigInt(result.started_ns)<BigInt(witness.finished_ns)&&BigInt(result.finished_ns)>BigInt(witness.started_ns);result.sampling_class=result.overlaps_primary?"measured-overlap":"nonoverlap-supplemental";}
      if(index>=2&&witness.read_overlap_count===0)fail("ActualReadOverlapNotObserved");
      stage="counter-"+index;let counter=null;
      if(config.variant==="candidate"){counter=(await owner.storageDiagnostics()).last_commit.application_bytes;if(!Number.isSafeInteger(counter)||counter<0)fail("ActualNativeCounterRequired");}
      stage="snapshot-"+index;raw.snapshots.push(await backend.capture(`ack-${String(index+1).padStart(2,"0")}`,index+1,counter));witness.accounting_eligible=true;
      if(admitted.execution&&phase==="pressure")witness.pressure_after=await hooks.phase("pressure-check",owner);
    }
    stage="restore";
    const oldRevision=await owner.sourceRevision(recipe.target_source),old=await grant(owner,"old-reader",["small","corpus"]),oldClient=new sdk.LocalContextClient(old,{timeoutMs:120000});
    const document=selected[1],oldContext=await oldClient.compile({query:"",required:[document.id],max_tokens:512,max_blocks:1}),oldConfig=old.export();
    await owner.close();owner=null;owner=await reopen(sdk,domain,options,raw);
    const current=await owner.sourceRevision(recipe.target_source),fresh=new sdk.LocalContextClient(await grant(owner,"fresh-reader",["small","corpus"]),{timeoutMs:120000});
    if(current.version!==oldRevision.version||current.epoch===oldRevision.epoch)fail("FreshEqualVersionEpochRequired");
    async function refuse(code,dispatched,action){try{await action();}catch(error){if(!(error instanceof sdk.LocalBrokerError)||error.code!==code||error.dispatched!==dispatched)fail("RetiredAuthorityDisposition");return {code,dispatched};}fail("RetiredAuthorityAccepted");}
    const last=await backend.mutation(37),stale=new sdk.LocalContextClient(sdk.LocalBrokerConnection.fromConfig({...oldConfig,port:(await owner.capabilities()).port}),{timeoutMs:5000});
    Object.assign(raw.restore,{old_revision:oldRevision,revision:current,context:await read(fresh,document),old_cas:await refuse("Conflict",true,()=>owner.replaceSource(recipe.target_source,oldRevision,last.replacement,last.provenance)),old_grant:await refuse("Transport",false,()=>stale.compile({query:"",max_tokens:512})),old_ticket:await refuse("AccessDenied",true,()=>fresh.explain(oldContext.ticket))});
    let counter=config.variant==="candidate"?(await owner.storageDiagnostics()).last_commit.application_bytes:null;
    await owner.close();owner=null;raw.snapshots.push(await backend.capture("restored-closed",38,counter));raw.status="ok";
  }catch(error){Object.assign(raw,{failed_stage:stage,...errorWitness(error)});}
  finally{if(owner)try{await owner.close();}catch(error){raw.cleanup_error_class=error.constructor.name;}}
  return raw;
}

export async function checkpointMaintenance(owner,sdk,domain,options,recipe,backend,witness,clock=stamp){
  let fresh=null,primary=null,oldClient=null,actual=null,retired=null;
  try{
    const oldRevision=await owner.sourceRevision(recipe.target_source),old=await grant(owner,"maintenance-old",["small","corpus"]);
    oldClient=new sdk.LocalContextClient(old,{timeoutMs:120000});
    const context=await oldClient.compile({query:"",required:[`doc-${String(recipe.documents-1).padStart(5,"0")}`],max_tokens:512,max_blocks:1}),privateConfig=old.export();
    const compact=backend.admitted.schedule_profile==="compact-copy-maintenance-resume.v4";
    if(!compact)witness.before=await backend.capture("maintenance-before",14,null);
    witness.started_ns=String(clock());await owner.close();Object.assign(witness,{close_outcome:"ok",closed_ns:String(clock())});
    if(compact){
      Object.assign(witness,{profile:"compact-copy-maintenance-resume.v4",operation:"compact-copy-and-resume",activated:false});
      delete witness.compaction_performed;
      witness.before=await backend.capture("source-closed",14,null);
      witness.source_closed_finished_ns=String(clock());
      witness.compaction=await backend.compact(options,recipe,domain);
      if(witness.compaction.status!=="verified-closed-before-activation"||witness.compaction.activated!==false)fail("ClosedCompactionProofBeforeActivationRequired");
      witness.compacted=await backend.capture("compacted-closed",14,null);
      witness.compacted_closed_finished_ns=String(clock());
      witness.activation_check=await backend.activationCheck();
      options.storage.directory=backend.admitted.execution.compacted_store_directory;options.storage.create_directory=false;
    }
    fresh=await sdk.LocalContextBroker.create(domain,options);Object.assign(witness,{reopen_outcome:"ok",reopened_ns:String(clock())});
    if(compact)witness.activated=true;
    const revision=await fresh.sourceRevision(recipe.target_source);
    if(revision.version!==oldRevision.version||revision.epoch===oldRevision.epoch)fail("MaintenanceFreshEqualVersionEpochRequired");
    actual=new sdk.LocalContextClient(await grant(fresh,"maintenance-fresh",["small","corpus"]),{timeoutMs:120000});
    retired=new sdk.LocalContextClient(sdk.LocalBrokerConnection.fromConfig({...privateConfig,port:(await fresh.capabilities()).port}),{timeoutMs:5000});
    async function refuse(code,dispatched,action){try{await action();}catch(error){if(!(error instanceof sdk.LocalBrokerError)||error.code!==code||error.dispatched!==dispatched)fail("MaintenanceRetiredAuthorityDisposition");return {code,dispatched};}fail("MaintenanceRetiredAuthorityAccepted");}
    const planned=await backend.mutation(13);
    witness.authority={old_revision:oldRevision,revision,old_cas:await refuse("Conflict",true,()=>fresh.replaceSource(recipe.target_source,oldRevision,planned.replacement,planned.provenance)),old_grant:await refuse("Transport",false,()=>retired.compile({query:"",max_tokens:512})),old_ticket:await refuse("AccessDenied",true,()=>actual.explain(context.ticket))};
    const counter=backend.admitted.config.variant==="candidate"?(await fresh.storageDiagnostics()).last_commit.application_bytes:null;
    witness.after=await backend.capture("maintenance-after",14,counter);
    Object.assign(witness,{status:"verified",outcome:"ok",finished_ns:String(clock())});return {owner:fresh,action:witness};
  }catch(error){primary=error;Object.assign(witness,{status:"error",error_class:error.constructor.name});if(fresh)try{await fresh.close();witness.fresh_cleanup_outcome="ok";}catch(cleanup){witness.fresh_cleanup_error_class=cleanup.constructor.name;}throw error;}
  finally{let cleanupPrimary=null;for(const client of [oldClient,actual,retired])if(client)try{await client.close();}catch(error){(witness.client_cleanup_errors??=[]).push(error.constructor.name);cleanupPrimary??=error;}if(!primary&&cleanupPrimary){witness.status="error";if(fresh)try{await fresh.close();witness.fresh_cleanup_outcome="ok";}catch(secondary){witness.fresh_cleanup_error_class=secondary.constructor.name;}throw cleanupPrimary;}}
}

function publishControl(path,value,privateControls=false){
  if(typeof privateControls!=="boolean")fail("ExplicitPrivateResourceControlsRequired");
  const body=Buffer.from(canonical(value)+"\n");if(body.length>16*1024)fail("ResourceControlBound");
  const pending=path+".pending",descriptor=openSync(pending,"wx",privateControls?0o600:0o666);try{writeFileSync(descriptor,body);fsyncSync(descriptor);}finally{closeSync(descriptor);}linkSync(pending,path);unlinkSync(pending);
}
const pause=milliseconds=>Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,milliseconds);
export class ResourceBridge{
  constructor(admitted,originalSpawn,privateControls=false){
    if(typeof privateControls!=="boolean"||Object.hasOwn(admitted.execution.observer,"private_control_profile"))fail("ExplicitPrivateResourceControlsRequired");
    this.privateControls=privateControls||Boolean(admitted.study_resource);
    this.admitted=admitted;this.serial=0;this.failure=null;this.identities=new Map();this.directory=join(admitted.output,"resources");mkdirSync(this.directory,{mode:0o700});
    const execution=admitted.execution;
    const specification={...execution.observer,deadline_ns:310000000000,pressure:{specification:execution.pressure.specification,output:execution.pressure_output},actor_pid:process.pid,actor_executable:execution.runtime_bindings.node,execution_registration:execution.execution_registration};
    if(this.privateControls)specification.private_control_profile="cigar.development-private-resource-controls.v1";
    publishControl(join(this.directory,"monitor-config.json"),specification,this.privateControls);
    if(admitted.study_resource){this.studyBootstrap=admitted.study_resource;this.child=null;this.closed=null;this.ready=null;return;}
    let stdout=null,stderr=null;
    try{stdout=openSync(join(this.directory,"monitor.stdout"),"wx",this.privateControls?0o600:0o666);stderr=openSync(join(this.directory,"monitor.stderr"),"wx",this.privateControls?0o600:0o666);this.child=originalSpawn(admitted.snapshot_python,["-I","-B",join(peerDirectory,"durable_acceptance_resources.py"),"--monitor",this.directory],{stdio:["ignore",stdout,stderr]});}finally{if(stdout!==null)closeSync(stdout);if(stderr!==null)closeSync(stderr);}
    this.child.on("error",error=>{this.spawn_error_class=error.constructor.name;});
    this.closed=new Promise(resolve=>this.child.once("close",(code,signal)=>resolve({code,signal})));
    try{this.ready=this.awaitRecord(join(this.directory,"ready.json"),5000);if(this.ready.monitor.pid!==this.child.pid)fail("OriginalMonitorHandleMismatch");}catch(error){this.failure="ResourceInitializationFailed";error.resourceBridge=this;throw error;}
  }
  async startStudy(originalSpawn){
    const bootstrap=this.studyBootstrap;
    let primary=null,stdout=null,stderr=null;
    try{
      validateStudyBootstrap(bootstrap,this.admitted.execution.execution_registration,this.admitted.registered_case_binding,studyBootstrapValidationEnd(this.admitted),this.admitted.config.worker,this.admitted.execution.compactor?.worker);
      const end=await openStudyWindow(bootstrap,this.directory);this.studyEnd=end;
      stdout=openSync(join(this.directory,"monitor.stdout"),"wx",0o600);stderr=openSync(join(this.directory,"monitor.stderr"),"wx",0o600);
      const command=bootstrap.monitor_command;
      this.child=originalSpawn(command[0],command.slice(1),{stdio:["pipe",stdout,stderr]});
      this.child.stdin.on("error",error=>{this.studyInputError=error.constructor.name;});
      this.child.on("error",error=>{this.spawn_error_class=error.constructor.name;});
      this.closed=new Promise(resolve=>this.child.once("close",(code,signal)=>{this.studyTerminal={code,signal};resolve(this.studyTerminal);}));
      const admission=await admitStudyMonitor(bootstrap,this.child,end,this.directory);
      this.studyInput=await releaseStudyMonitor(this.child,admission,end);
      publishControl(join(this.directory,"study-monitor-input.json"),this.studyInput,this.privateControls);
      this.ready=this.awaitRecord(join(this.directory,"ready.json"),5000,end);
      if(this.ready.monitor.pid!==this.child.pid)fail("OriginalMonitorHandleMismatch");
    }catch(error){primary=error;this.failure="ResourceInitializationFailed";this.studyStartupFailure=error;this.studyInput??=error.study_input_attempt??null;error.resourceBridge=this;
      await this.disposeStudy();
      try{publishControl(join(this.directory,"study-monitor-startup-failure.json"),{schema:"cigar.study-monitor-startup-failure.v1",primary_error_class:error.constructor.name,input_attempt:this.studyInput,terminal:this.studyTerminal??null,cleanup_complete:this.studyCleanupComplete===true,cleanup_errors:this.studyCleanupErrors??[],acceptance_authenticated:false},this.privateControls);}catch(secondary){error.study_publication_error_class=secondary.constructor.name;}
      throw primary;
    }finally{for(const fd of [stdout,stderr])if(fd!==null)try{closeSync(fd);}catch(error){if(primary)primary.study_stream_cleanup_error_class=error.constructor.name;else throw error;}}
  }
  async disposeStudy(){
    this.studyCleanupEnd??=process.hrtime.bigint()+5000000000n;this.studyCleanupErrors??=[];
    if(!this.child){this.studyCleanupComplete=true;return;}
    if(!this.studyTerminal)try{this.child.kill("SIGKILL");}catch(error){this.studyCleanupErrors.push(error.constructor.name);}
    let timer;
    try{if(!this.studyTerminal)await Promise.race([this.closed,new Promise((_,reject)=>{const left=this.studyCleanupEnd-process.hrtime.bigint();if(left<=0n){reject(new Error("StudyMonitorCleanupDeadline"));return;}timer=setTimeout(()=>reject(new Error("StudyMonitorCleanupDeadline")),Math.max(1,Number(left/1000000n)));})]);}catch(error){this.studyCleanupErrors.push(error.constructor.name);}finally{clearTimeout(timer);}
    try{this.child.stdin.destroy();}catch(error){this.studyCleanupErrors.push(error.constructor.name);}
    this.studyCleanupComplete=this.studyTerminal!==undefined&&this.studyCleanupErrors.length===0;
  }
  awaitRecord(path,timeout,originalEnd=null){const local=process.hrtime.bigint()+BigInt(Math.ceil(timeout*1e6));const deadline=originalEnd===null||local<originalEnd?local:originalEnd;while(!existsSync(path)){if(process.hrtime.bigint()>=deadline)fail("ResourceControlDeadline");pause(5);}const bytes=readFileSync(path);if(bytes.length>16*1024)fail("ResourceControlBound");const result=JSON.parse(bytes);if(process.hrtime.bigint()>=deadline)fail("ResourceControlDeadline");if(result.status!=="ok"){this.failure="ResourceMonitorFailure";fail(this.failure);}return result;}
  request(value,originalEnd=null){if(this.failure)fail("ResourceCaseTerminal");const serial=this.serial++;publishControl(join(this.directory,`request-${String(serial).padStart(4,"0")}.json`),value,this.privateControls);try{return this.awaitRecord(join(this.directory,`response-${String(serial).padStart(4,"0")}.json`),value.operation==="pressure-start"?this.ready.pressure_timeout_ns/1e6:5000,originalEnd);}catch(error){this.failure=error.constructor.name;throw error;}}
  register(role,child,executable,originalEnd=null){if(child.exitCode!==null||child.signalCode!==null)fail("OriginalLiveSpawnHandleRequired");const identity=this.request({operation:"register",role,pid:child.pid,executable},originalEnd).identity;this.identities.set(role,identity);return identity;}
  beginTerminal(role,child,originalEnd=null){return this.request({operation:"closing",role,pid:child.pid},originalEnd);}
  terminal(role,child,terminal,originalEnd=null){const identity=this.identities.get(role);const returncode=Number.isSafeInteger(terminal.code)?terminal.code:terminal.signal==="SIGKILL"?-9:terminal.signal==="SIGTERM"?-15:null;if(returncode===null)fail("KnownOwnedTerminalRequired");this.request({operation:"terminal",role,pid:child.pid,birth_id:identity.birth_id,returncode},originalEnd);this.identities.delete(role);}
  async close(){if(this.studyStartupFailure){await this.disposeStudy();return {complete:false,observations_complete:false,initialization_failed:true,primary_error_class:this.studyStartupFailure.constructor.name,monitor_terminal:this.child?{pid:this.child.pid,...this.studyTerminal}:null,cleanup_complete:this.studyCleanupComplete,cleanup_errors:this.studyCleanupErrors,input_attempt:this.studyInput??null};}let result={observations_complete:false,complete:false},error=null;try{result=this.request({operation:"stop"});}catch(failure){error=failure;}let timeout;try{const terminal=await Promise.race([this.closed,new Promise((_,reject)=>{timeout=setTimeout(()=>reject(new Error("MonitorTerminalDeadline")),5000)})]);result.monitor_terminal={pid:this.child.pid,...terminal};result.observations_complete=result.observations_complete===true&&terminal.code===0;}catch(failure){error??=failure;result.observations_complete=false;}finally{clearTimeout(timeout);}return {...result,complete:false,actor_terminal_pending:true,ready:this.ready,...(error?{error_class:error.constructor.name}:{})};}
}

export class ControlledFileBackend extends FileBackend{
  recipeRequest(index){return {...super.recipeRequest(index),execution_registration:this.admitted.execution.execution_registration};}
  constructor(admitted,protocolPath,resources,originalSpawn){super(admitted,protocolPath);this.resources=resources;this.originalSpawn=originalSpawn;this.maintenanceStage=0;}
  async call(mode,request,label,until=null){
    if(this.failure)fail("ObservationCaseTerminal");let child=null,terminalPromise=null,terminalRecord=null,role=null,stdout=null,stderr=null,timer;
    try{
      const body=canonical(request)+"\n";if(Buffer.byteLength(body)>16*1024)fail("CompactProtocolRequestRequired");
      const serial=this.serial++,prefix=join(this.admitted.output,`protocol-${serial}-${label}`),gate=prefix+".spawn-gate.json";role=`protocol-${serial}`;
      writeFileSync(prefix+".request.json",body,{flag:"wx"});
      if(this.admitted.study_resource?.protocol){
        mkdirSync(prefix+".study",{mode:0o700});const started=process.hrtime.bigint();
        await runOrdinaryProtocol(this.admitted.study_resource,serial,mode,Buffer.from(body),prefix,this.originalSpawn,this.resources,role,until);
        if(statSync(prefix+".stdout").size>4*1024*1024||statSync(prefix+".stderr").size>128*1024)fail("TrustedProtocolOutputBound");
        return {value:JSON.parse(readFileSync(prefix+".stdout","utf8")),elapsed:String(process.hrtime.bigint()-started)};
      }
      stdout=openSync(prefix+".stdout","wx");stderr=openSync(prefix+".stderr","wx");const started=process.hrtime.bigint();
      child=this.originalSpawn(this.admitted.snapshot_python,["-I","-B",join(peerDirectory,"durable_acceptance_controller.py"),"--protocol-gated",gate,this.protocolPath,mode],{stdio:["pipe",stdout,stderr]});
      terminalPromise=new Promise(resolve=>{child.on("error",error=>{this.spawn_error_class=error.constructor.name;});child.once("close",(code,signal)=>{terminalRecord={code,signal};resolve(terminalRecord);});});
      child.stdin.on("error",error=>{this.stdin_error_class=error.constructor.name;this.failure??="ProtocolInputFailure";});
      const identity=this.resources.register(role,child,this.admitted.execution.runtime_bindings.python);
      publishControl(gate,{pid:child.pid,parent_pid:process.pid,identity,monitor_directory:this.resources.directory,role,...(this.admitted.schedule_profile==="compact-copy-maintenance-resume.v4"?{completion_profile:"compact-copy-maintenance-resume.v4"}:{})},this.resources.privateControls);child.stdin.end(body);
      const milliseconds=until===null?120000:Number((until-process.hrtime.bigint())/1000000n);if(milliseconds<=0)fail("SeparateObservationDeadline");
      const terminal=await Promise.race([terminalPromise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("SeparateObservationDeadline")),milliseconds)})]);
      this.resources.terminal(role,child,terminal);if(this.stdin_error_class)fail("ProtocolInputFailure");if(terminal.code!==0)fail("SeparateObservationProcessFailed");
      if(statSync(prefix+".stdout").size>4*1024*1024||statSync(prefix+".stderr").size>128*1024)fail("TrustedProtocolOutputBound");
      return {value:JSON.parse(readFileSync(prefix+".stdout","utf8")),elapsed:String(process.hrtime.bigint()-started)};
    }catch(error){this.failure=error.constructor.name;throw error;}
    finally{clearTimeout(timer);if(child&&this.failure){try{terminalRecord??=await settle(terminalPromise,5000);if(this.resources.identities.has(role))this.resources.terminal(role,child,terminalRecord);}catch(cleanup){this.cleanup_error_class=cleanup.constructor.name;this.guardian_cleanup_pending=true;}this.failure_detail={pid:child.pid,terminal:terminalRecord,cleanup_error_class:this.cleanup_error_class??null,guardian_cleanup_pending:this.guardian_cleanup_pending??false};}if(stdout!==null)closeSync(stdout);if(stderr!==null)closeSync(stderr);}
  }
  async state(index){return (await this.call("--state",this.recipeRequest(index),"state-"+index)).value;}
  async mutation(index){return (await this.call("--mutation",this.recipeRequest(index),"mutation-"+index)).value;}
  async compact(options,recipe,domain){
    if(this.failure)fail("ObservationCaseTerminal");
    const execution=this.admitted.execution,spec=execution.compactor,directory=join(this.admitted.output,"compaction");
    if(this.admitted.schedule_profile!=="compact-copy-maintenance-resume.v4")fail("ActualCompactionProfileRequired");
    if(execution.schema===combinedExecutionSchema){const registered=storageOptions(execution);for(const key of ["max_checkpoint_bytes","max_database_bytes"])if(options.storage[key]!==registered[key])fail("RegisteredSdkCompactorStorageJoinRequired");}
    mkdirSync(directory,{mode:0o700});
    const request={schema:"cigar.acceptance-compact-control.v1",registered_case:this.admitted.registered_case,
      registered_case_binding:this.admitted.registered_case_binding,execution_registration:execution.execution_registration};
    const witness={profile:this.admitted.schedule_profile,status:"pending",activated:false,native_attempts:[],started_ns:stamp()};
    const until=process.hrtime.bigint()+BigInt(spec.timeout_seconds)*1000000000n,remaining=()=>{const left=Number((until-process.hrtime.bigint())/1000000n);if(left<=0)fail("CompactionMaintenanceDeadline");return left;};
    try{
      const prepared=(await this.call("--observe",{...request,operation:"prepare"},"compact-prepare",until)).value;
      witness.source_pre_operation=prepared.source_pre_operation;
      witness.native_attempts.push(await invokeNativeCompactor(spec.worker,spec.preflight_flag,Buffer.alloc(0),join(directory,"preflight"),this.resources,this.originalSpawn,remaining(),until));
      const capabilities=JSON.parse(readFileSync(join(directory,"preflight/stdout"),"utf8"));
      if(Object.keys(capabilities).sort().join()!=="capability,schema,supported"||capabilities.schema!=="cigar.storage-compact-capabilities.v1"||capabilities.capability!=="storage.compact-copy.v1"||capabilities.supported!==true)fail("ActualCompactCapabilityRequiredBeforeEffects");
      const native=prepared.native_request;
      if(canonical(native.graph)!==canonical(options.graph)||native.domain!==domain)fail("RegisteredCompactorGraphRequired");
      if(execution.schema===combinedExecutionSchema){const registered=storageOptions(execution);for(const side of ["source","destination"])for(const key of ["max_checkpoint_bytes","max_database_bytes"])if(native[side][key]!==registered[key])fail("RegisteredNativeCompactorStorageJoinRequired");}
      witness.native_attempts.push(await invokeNativeCompactor(spec.worker,spec.copy_flag,Buffer.from(canonical(native)+"\n"),join(directory,"copy"),this.resources,this.originalSpawn,remaining(),until));
      const completed=(await this.call("--observe",{...request,operation:"finish"},"compact-finish",until)).value;
      remaining();return completed;
    }catch(error){this.failure=error.constructor.name;witness.status="error";witness.error_class=error.constructor.name;if(error.compactor_witness)witness.failed_native_attempt=error.compactor_witness;error.compaction_witness=witness;throw error;}
  }
  async activationCheck(){
    const request={schema:"cigar.acceptance-compact-control.v1",registered_case:this.admitted.registered_case,
      registered_case_binding:this.admitted.registered_case_binding,execution_registration:this.admitted.execution.execution_registration,
      operation:"activation-check"};
    return (await this.call("--observe",request,"compact-activate")).value;
  }
  async capture(label,applied,counter){
    if(this.failure)fail("ObservationCaseTerminal");
    try{
      const compact=this.admitted.schedule_profile==="compact-copy-maintenance-resume.v4",labels=compact?["source-closed","compacted-closed","maintenance-after"]:["maintenance-before","maintenance-after"];
      const maintenance=labels.includes(label),restored=label==="restored-closed";
      if(maintenance){if(applied!==14||this.nextApplied!==15||this.maintenanceStage!==labels.indexOf(label))fail("ObservationMaintenanceContinuity");}
      else if(!Number.isSafeInteger(applied)||applied!==(restored?38:this.nextApplied)||label!==(restored?"restored-closed":applied===0?"seeded":`ack-${String(applied).padStart(2,"0")}`)||(restored&&this.nextApplied!==39)||(applied>14&&!restored&&this.maintenanceStage!==labels.length))fail("ObservationCaseContinuity");
      const directory=compact&&(["compacted-closed","maintenance-after","restored-closed"].includes(label)||applied>14)?this.admitted.execution.compacted_store_directory:this.admitted.store_directory;
      const request={registered_case:this.admitted.registered_case,registered_case_binding:this.admitted.registered_case_binding,execution_registration:this.admitted.execution.execution_registration,output:this.admitted.output,database:join(directory,"broker.sqlite3"),label,applied,outcome:"ok",reads_drained:true,native_application_bytes:counter};
      const result=await this.call("--observe",request,label),saved=JSON.parse(readFileSync(join(this.admitted.output,"snapshot-"+label,"result.json"),"utf8"));
      if(canonical(result.value.snapshot)!==canonical(saved)||result.value.label!==label)fail("SeparateObservationRecordFidelity");result.value.observer_elapsed_ns=result.elapsed;
      if(maintenance)this.maintenanceStage++;else if(!restored)this.nextApplied++;return result.value;
    }catch(error){this.failure=error.constructor.name;throw error;}
  }
}

export function nativeOwnerSpawn(admitted,originalSpawn,resources,handles){
  const roles=['native-initial','native-maintenance','native-final'];
  return function(...args){
      const selected=args[0]===admitted.config.worker.path,role=roles[handles.length];
      const bootstrap=selected?(role==='native-initial'?admitted.study_resource?.first_init:admitted.study_resource?.first_init_reopens?.[role?.replace('native-','')]):null;
      const end=bootstrap?process.hrtime.bigint()+5000000000n:null;
      if(bootstrap&&(JSON.stringify(args[1])!==JSON.stringify(bootstrap.worker_command.slice(1))||args[2]?.stdio?.[0]!=='pipe'))fail('FirstInitNodeOriginalSpawnContract');
      const child=originalSpawn(...args);
      if(selected){const record={child,terminal:null};handles.push(record);child.on('error',error=>{record.spawn_error_class=error.constructor.name;});child.stdin?.on('error',error=>{record.stdin_error_class=error.constructor.name;});record.closed=new Promise(resolve=>child.once('close',(code,signal)=>{record.terminal={code,signal};resolve(record.terminal);}));
        try{if(handles.length>3)fail('UnexpectedNativeOwnerSpawn');resources.register(role,child,admitted.config.worker,end);if(bootstrap)record.firstInit=holdFirstInit(child,bootstrap,originalSpawn,admitted.output,end);}
        catch(error){record.spawn_gate_error_class=error.constructor.name;try{child.kill('SIGKILL');}catch(cleanup){record.spawn_gate_cleanup_error_class=cleanup.constructor.name;}throw error;}
      }return child;
    };
}

// One latched original cleanup end; SDK close itself is not hard preemptible.
export function closeStudyNativeOwner(record,role,resources,closeOriginal,witness){
  if(record.studyClosePromise)return record.studyClosePromise;
  const clock=()=>process.hrtime.bigint();
  const end=record.studyCloseEnd??(record.firstInit?.record.cleanup_deadline_ns?BigInt(record.firstInit.record.cleanup_deadline_ns):clock()+5000000000n);
  record.studyCloseEnd=end;witness.original_cleanup_end_ns=end.toString();witness.sdk_close_hard_preemptible=false;
  const check=()=>{if(clock()>=end)fail('OwnedTerminalDeadline');};
  const until=async promise=>{let timer;try{check();const value=await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('OwnedTerminalDeadline')),Math.max(1,Number((end-clock()+999999n)/1000000n)));})]);check();return value;}finally{clearTimeout(timer);}};
  record.studyClosePromise=(async()=>{
    let primary=null;
    try{check();resources.beginTerminal(role,record.child,end);check();}catch(error){primary=error;witness.begin_observation_error_class=error.constructor.name;}
    // Always invoke the unchanged owner close once, including after a closing refusal.
    const actualClose=Promise.resolve().then(closeOriginal);
    const observedClose=actualClose.then(()=>{record.studyOwnerClosed=true;witness.sdk_close_joined=true;witness.sdk_closed_ns=stamp();witness.sdk_close_late=clock()>=end;return true;},error=>{witness.sdk_close_joined=true;witness.sdk_close_error_class=error.constructor.name;witness.sdk_close_failed_ns=stamp();throw error;});
    observedClose.catch(()=>{}); // retain late rejection without unhandled events
    try{await until(observedClose);witness.outcome='ok';witness.closed_ns=witness.sdk_closed_ns;}
    catch(error){primary??=error;witness.close_error_class=error.constructor.name;witness.outcome='error';if(record.terminal===null)try{record.child.kill('SIGKILL');witness.owned_kill_requested=true;}catch(cleanup){witness.kill_error_class=cleanup.constructor.name;}}
    try{const terminal=record.terminal??await until(record.closed);witness.terminal=terminal;check();resources.terminal(role,record.child,terminal,end);check();witness.terminal_observation_complete=true;}
    catch(error){primary??=error;witness.terminal_observation_error_class=error.constructor.name;witness.guardian_cleanup_pending=true;if(record.terminal===null&&!witness.owned_kill_requested)try{record.child.kill('SIGKILL');witness.owned_kill_requested=true;}catch(cleanup){witness.kill_error_class=cleanup.constructor.name;}}
    if(record.terminal!==null)witness.terminal=record.terminal;
    witness.finished_ns=stamp();witness.sdk_close_pending=witness.sdk_close_joined!==true;witness.cleanup_complete=record.terminal!==null&&witness.terminal_observation_complete===true&&!witness.sdk_close_pending;
    if(primary){witness.outcome='error';record.studyCloseFailure=primary;throw primary;}
  })();
  return record.studyClosePromise;
}

// Exact production opt-in facade; repeated close returns the same attempt even after SDK close.
export function studyNativeOwnerFacade(owner,record,role,resources,lifecycle,witness){
  return new Proxy(owner,{get(target,key){
    if(key==='close')return ()=>{
      if(record.studyClosePromise)return record.studyClosePromise;
      lifecycle.push(witness);
      return closeStudyNativeOwner(record,role,resources,()=>target.close(),witness);
    };
    const value=Reflect.get(target,key,target);return typeof value==='function'?value.bind(target):value;
  }});
}

export async function runControlledNode(admitted){
  const originalSpawn=childProcess.spawn,roles=["native-initial","native-maintenance","native-final"],handles=[],lifecycle=[];
  let raw={status:"error",release_qualified:false,performance_qualified:false},bootstrapFailure=null,resources=null,backend=null;
  try{
    resources=new ResourceBridge(admitted,originalSpawn);
    if(admitted.study_resource)await resources.startStudy(originalSpawn);
    childProcess.spawn=nativeOwnerSpawn(admitted,originalSpawn,resources,handles);syncBuiltinESMExports();
    const origin=pathToFileURL(join(admitted.execution.sdk_roots.node,"context-api.js")).href,sdk=await import(origin);
    const wrapped={...sdk,LocalContextBroker:{async create(domain,options){
      const before=handles.length;let owner=null;
      try{
        owner=await sdk.LocalContextBroker.create(domain,options);
        if(handles.length!==before+1)fail("ExactlyOneOriginalNativeSpawnRequired");
        const record=handles.at(-1),role=roles[handles.length-1];let closed=false;
        if(record.firstInit)return studyNativeOwnerFacade(owner,record,role,resources,lifecycle,{role,outcome:"pending"});
        return new Proxy(owner,{get(target,key){
          if(key==="close")return async()=>{
            if(closed)return;
            const witness={role,outcome:"pending"};lifecycle.push(witness);let primary=null;
            try{resources.beginTerminal(role,record.child);}catch(error){primary=error;witness.begin_observation_error_class=error.constructor.name;}
            try{await target.close();closed=true;witness.outcome="ok";witness.closed_ns=stamp();}
            catch(error){witness.close_error_class=error.constructor.name;primary??=error;}
            try{const terminal=await settle(record.closed,5000);witness.terminal=terminal;resources.terminal(role,record.child,terminal);}
            catch(error){primary??=error;witness.terminal_observation_error_class=error.constructor.name;witness.guardian_cleanup_pending=true;}
            if(primary)throw primary;
          };
          const value=Reflect.get(target,key,target);return typeof value==="function"?value.bind(target):value;
        }});
      }catch(error){
        const witness={operation:"constructor-failure-cleanup",error_class:error.constructor.name};lifecycle.push(witness);
        if(owner)try{await owner.close();witness.close_outcome="ok";}catch(cleanup){witness.cleanup_error_class=cleanup.constructor.name;}
        for(let index=before;index<handles.length;index++){
          const record=handles[index],role=roles[index];
          await joinStudyFirstInit(record,witness);
          try{const cleanupEnd=record.firstInit?.record.cleanup_deadline_ns?BigInt(record.firstInit.record.cleanup_deadline_ns):null;const remaining=cleanupEnd===null?5000:Math.max(0,Number((cleanupEnd-process.hrtime.bigint())/1000000n));const terminal=await settle(record.closed,remaining);witness.terminal=terminal;if(resources.identities.has(role))resources.terminal(role,record.child,terminal,cleanupEnd);}
          catch(cleanup){witness.terminal_cleanup_error_class=cleanup.constructor.name;witness.guardian_cleanup_pending=true;}
        }
        bootstrapFailure=witness;throw error;
      }
    }}};
    backend=new ControlledFileBackend(admitted,join(peerDirectory,"durable_acceptance_protocol.py"),resources,originalSpawn);
    raw=await runCase(admitted,wrapped,backend,{phase:async phase=>phase==="steady"?{phase,status:"verified",operation:"none"}:phase==="pressure"?resources.request({operation:"pressure-start"}).action:phase==="pressure-check"?resources.request({operation:"pressure-check"}):fail("RegisteredPhaseAdapterRequired"),process_observation:async()=>resources.identities.get("native-initial")});raw.sdk_origin=origin;
  }catch(error){resources??=error.resourceBridge??null;Object.assign(raw,{failed_stage:"bootstrap",...errorWitness(error),...(bootstrapFailure?{bootstrap_failure:bootstrapFailure}:{})});}
  finally{childProcess.spawn=originalSpawn;syncBuiltinESMExports();raw.owner_lifecycle=lifecycle;for(const record of handles)if(record.firstInit){const witness={operation:'final-first-init-settlement',pid:record.child.pid};lifecycle.push(witness);await joinStudyFirstInit(record,witness);}raw.first_init_diagnostics=handles.filter(record=>record.firstInit).map(record=>record.firstInit.retain());if(backend?.failure_detail)raw.protocol_failure=backend.failure_detail;if(resources){raw.resources=await resources.close();if(!raw.resources.observations_complete)raw.status="error";}else raw.resources={complete:false,observations_complete:false,initialization_failed:true};}
  return raw;
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  // Importing the module for strict contract tests never loads an SDK or stdin.
  const bytes=Buffer.alloc(16*1024+1);let length=0;
  while(length<bytes.length){const count=readSync(0,bytes,length,bytes.length-length,null);if(!count)break;length+=count;}
  if(length>16*1024)fail("ActorInputBound");
  // No SDK is imported at the intentionally unavailable standalone entrypoint.
  const envelope=JSON.parse(bytes.subarray(0,length).toString("utf8"));
  if(!["cigar.acceptance-actor-envelope.v2","cigar.acceptance-actor-envelope.v3","cigar.acceptance-actor-envelope.v4"].includes(envelope.schema))fail("FunctionalAcceptanceHooksUnavailable");
  const bootstrap=validateBootstrap(envelope,process.argv.slice(2));
  const protocol=join(peerDirectory,"durable_acceptance_protocol.py"),response=spawnSync(bootstrap,["-I","-B",protocol,"--admit"],{input:bytes.subarray(0,length),encoding:"utf8",timeout:30000,maxBuffer:16*1024});
  if(response.error||response.status!==0)fail("ActorAdmissionFailed");
  process.stdout.write(canonical(await runControlledNode(resolveStudyActorAdmission(JSON.parse(response.stdout),process.hrtime.bigint()+5000000000n)))+"\n");
}
