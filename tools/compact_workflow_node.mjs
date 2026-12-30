/** Actual installed Node SDK workflow; no acceptance or performance verdict. */
import childProcess from "node:child_process";
import {syncBuiltinESMExports} from "node:module";
import {createHash} from "node:crypto";
import {closeSync,existsSync,fsyncSync,lstatSync,mkdirSync,openSync,readdirSync,readFileSync,realpathSync,statSync,writeFileSync} from "node:fs";
import {dirname,join} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {isDeepStrictEqual} from "node:util";
import {Authority} from "./compact_workflow_authority.mjs";

const here=dirname(fileURLToPath(import.meta.url)),helpers=existsSync(join(here,"harness"))?join(here,"harness"):join(here,"../benchmarks");
const {ResourceBridge,checkpointMaintenance,invokeNativeCompactor,mutate,seed}=await import(pathToFileURL(join(helpers,"durable_acceptance_actor.mjs")));
const stamp=()=>String(process.hrtime.bigint());
function encoded(value){return Buffer.from(JSON.stringify(value)+"\n");}
function write(path,body,maximum=4*1024**2){if(body.length>maximum)throw new Error("DevelopmentRecordBound");const fd=openSync(path,"wx",0o600);try{writeFileSync(fd,body);fsyncSync(fd);}finally{closeSync(fd);}}
function publish(path,value){write(path,encoded(value),16*1024);}
const [configPath,digest]=process.argv.slice(2);if(!configPath||!digest||process.argv.length!==4)throw new Error("RegisteredDevelopmentConfigRequired");
if(realpathSync(configPath)!==configPath||statSync(configPath).size>4*1024**2)throw new Error("BoundedDevelopmentConfigRequired");
const body=readFileSync(configPath);if(createHash("sha256").update(body).digest("hex")!==digest)throw new Error("RegisteredDevelopmentConfigChanged");
const value=JSON.parse(body);if(value.schema!=="cigar.compact-workflow-development-case.v1"||value.runtime.path!==realpathSync(process.execPath))throw new Error("DevelopmentProfileRuntimeRequired");
if(value.observer_profile!==undefined&&value.observer_profile!=="cigar.development-independent-observer.v1")throw new Error("DevelopmentObserverProfileRequired");
const fields=["schema","runtime_name","runtime","snapshot_python","snapshot_runtime","worker","compactor","recipe","domain","mode","output","sdk","sdk_package","sdk_entry","sdk_cli","storage_bounds","graph","retention","control","sources","sdk_inventory","artifact"];
if(value.observer_profile!==undefined)fields.push("observer_profile");
if(Object.keys(value).length!==fields.length||fields.some(key=>!Object.hasOwn(value,key))||value.runtime_name!=="node"||!["sqlite-checkpoint.v1","sqlite-rows.v1"].includes(value.mode))throw new Error("ClosedDevelopmentConfigurationRequired");
function checkedBinding(record,maximum=128*1024**2){if(!record||Object.keys(record).sort().join(",")!=="bytes,path,sha256"||typeof record.path!=="string"||!Number.isSafeInteger(record.bytes)||record.bytes<0||record.bytes>maximum||!/^\w{64}$/.test(record.sha256)||realpathSync(record.path)!==record.path)throw new Error("ClosedDevelopmentBindingRequired");const before=lstatSync(record.path,{bigint:true});if(!before.isFile()||before.size!==BigInt(record.bytes))throw new Error("DevelopmentInputChanged");const content=readFileSync(record.path),after=lstatSync(record.path,{bigint:true});if(content.length!==record.bytes||createHash("sha256").update(content).digest("hex")!==record.sha256||["dev","ino","size","mtimeNs","ctimeNs"].some(key=>before[key]!==after[key]))throw new Error("DevelopmentInputChanged");}
for(const name of ["runtime","snapshot_runtime","worker"])checkedBinding(value[name],512*1024**2);
for(const name of ["sources","sdk_inventory"]){if(!Array.isArray(value[name])||value[name].length<1||value[name].length>4096||new Set(value[name].map(item=>item.path)).size!==value[name].length)throw new Error("BoundedDevelopmentInventoryRequired");for(const record of value[name])checkedBinding(record);}
if(!value.sources.some(record=>record.path===fileURLToPath(import.meta.url)))throw new Error("ExecutingActorSourceRequired");
const membership=[];function members(directory){for(const name of readdirSync(directory)){const path=join(directory,name),info=lstatSync(path);if(info.isSymbolicLink())throw new Error("InstalledPackageSymlinkRefused");if(info.isDirectory())members(path);else if(info.isFile()){membership.push(path);if(membership.length>4096)throw new Error("InstalledPackageInventoryBound");}else throw new Error("InstalledPackageFileTypeRequired");}}
members(value.sdk_package);if(JSON.stringify(membership.sort())!==JSON.stringify(value.sdk_inventory.map(record=>record.path).sort()))throw new Error("InstalledPackageMembershipChanged");checkedBinding(value.artifact);
if(value.snapshot_python!==value.snapshot_runtime.path||JSON.stringify(value.compactor.worker)!==JSON.stringify(value.worker)||value.compactor.completion_protocol!=="owned-stdio-release-byte.v2")throw new Error("MatchedDevelopmentCompactorRequired");
const originalSpawn=childProcess.spawn;

class DevelopmentResources{
  constructor(){
    this.serial=0;this.failure=null;this.identities=new Map();this.directory=join(value.output,"resources");mkdirSync(this.directory,{mode:0o700});
    publish(join(this.directory,"monitor-config.json"),{interval_ns:100000000,max_gap_ns:5000000000,max_records:10000,max_bytes:32*1024**2,deadline_ns:310000000000,
      pressure:{specification:{timeout_ns:1000000000},output:join(value.output,"unused-pressure")},actor_pid:process.pid,actor_executable:value.runtime,private_control_profile:"cigar.development-private-resource-controls.v1"});
    let stdout=null,stderr=null;
    try{stdout=openSync(join(this.directory,"monitor.stdout"),"wx",0o600);stderr=openSync(join(this.directory,"monitor.stderr"),"wx",0o600);
      this.child=originalSpawn(value.snapshot_python,["-I","-B",join(helpers,"durable_acceptance_resources.py"),"--monitor",this.directory],{stdio:["ignore",stdout,stderr]});
      this.child.on("error",error=>{this.spawn_error_class=error.constructor.name;});this.closed=new Promise(resolve=>this.child.once("close",(code,signal)=>resolve({code,signal})));
    }finally{if(stdout!==null)closeSync(stdout);if(stderr!==null)closeSync(stderr);}
    this.ready=this.awaitRecord(join(this.directory,"ready.json"),5000);if(this.ready.monitor.pid!==this.child.pid)throw new Error("OriginalMonitorMismatch");
  }
  awaitRecord(...args){return ResourceBridge.prototype.awaitRecord.call(this,...args);}
  request(record,until=null){if(until!==null&&process.hrtime.bigint()>=until)throw new Error("ResourceControlDeadline");if(this.failure)throw new Error("ResourceCaseTerminal");const serial=this.serial++;publish(join(this.directory,`request-${String(serial).padStart(4,"0")}.json`),record);try{const timeout=record.operation==="pressure-start"?this.ready.pressure_timeout_ns/1e6:5000;const response=this.awaitRecord(join(this.directory,`response-${String(serial).padStart(4,"0")}.json`),until===null?timeout:Math.min(timeout,Number(until-process.hrtime.bigint())/1e6));if(until!==null&&process.hrtime.bigint()>=until)throw new Error("ResourceControlDeadline");return response;}catch(error){this.failure=error.constructor.name;throw error;}}
  register(...args){return ResourceBridge.prototype.register.call(this,...args);}
  beginTerminal(...args){return ResourceBridge.prototype.beginTerminal.call(this,...args);}
  terminal(...args){return ResourceBridge.prototype.terminal.call(this,...args);}
  terminalUntil(role,child,terminal,until){const identity=this.identities.get(role);const returncode=Number.isSafeInteger(terminal.code)?terminal.code:terminal.signal==="SIGKILL"?-9:terminal.signal==="SIGTERM"?-15:null;if(returncode===null)throw new Error("KnownOwnedTerminalRequired");this.request({operation:"terminal",role,pid:child.pid,birth_id:identity.birth_id,returncode},until);this.identities.delete(role);}
  beginTerminalUntil(role,child,until){return this.request({operation:"closing",role,pid:child.pid},until);}
  close(...args){return ResourceBridge.prototype.close.call(this,...args);}
}

class Actor{
  constructor(){this.resources=new DevelopmentResources();this.serial=0;this.handles=[];this.gracefulRole=null;this.result={schema:"cigar.compact-workflow-development-result.v1",runtime:"node",mode:value.mode,status:"pending",owners:[],protocols:[],updates:[],snapshots:[],acceptance_qualified:false,performance_qualified:false,release_qualified:false};
    this.admitted={schedule_profile:"compact-copy-maintenance-resume.v4",execution:{compacted_store_directory:join(value.output,"compacted")},config:{variant:value.mode==="sqlite-rows.v1"?"candidate":"reference"}};}
  hook(){const actor=this;childProcess.spawn=function(...args){const child=originalSpawn(...args);if(args[0]===value.worker.path){const role=["native-initial","native-maintenance","native-final"][actor.handles.length],record={child,role};actor.handles.push(record);child.on("error",error=>{record.spawn_error_class=error.constructor.name;});record.closed=new Promise(resolve=>child.once("close",(code,signal)=>resolve({code,signal})));try{if(!role)throw new Error("UnexpectedOwnerSpawn");actor.resources.register(role,child,value.worker);}catch(error){child.kill("SIGKILL");throw error;}}return child;};syncBuiltinESMExports();}
  wrap(owner){
    const record=this.handles.at(-1),actor=this;let closed=false;
    return new Proxy(owner,{get(target,key){
      if(key==="close")return async()=>{
        if(closed)return;
        const gracefulRequested=actor.gracefulRole===record.role;
        if(gracefulRequested)actor.gracefulRole=null;
        const witness={role:record.role,pid:record.child.pid,status:"pending",public_graceful_requested:gracefulRequested};
        actor.result.owners.push(witness);let primary=null;
        try{actor.resources.beginTerminal(record.role,record.child);}catch(error){primary=error;witness.closing_error_class=error.constructor.name;}
        try{
          if(gracefulRequested){await target.closeGracefully({timeoutMs:5000});witness.public_graceful_returned=true;}
          else await target.close();
          const terminal=await bounded(record.closed,5000);
          const joined=record.child.stdin.destroyed&&record.child.stdout.destroyed;
          witness.terminal = terminal;
          witness.original_streams_closed = joined;
          if(gracefulRequested&&(terminal.code!==0||terminal.signal!==null||!joined))throw new Error("OriginalPublicGracefulCleanupRequired");
          closed=true;actor.resources.terminal(record.role,record.child,terminal);witness.status="closed";
        }catch(error){primary??=error;witness.cleanup_error_class=error.constructor.name;}
        if(primary)throw primary;
      };
      const member=Reflect.get(target,key,target);return typeof member==="function"?member.bind(target):member;
    }});
  }
  async disposeObserver(){
    if(!this.observer)return;
    try{await this.observer.close();}
    catch(error){
      this.result.status = "error";
      this.result.observer_cleanup_error_class = error.constructor.name;
      this.result.observer_cleanup_before_final_disposal={...this.observer.receipt};
      try{await this.observer.abort(process.hrtime.bigint()+5000000000n);}
      catch(disposalError){this.result.observer_final_disposal_error_class=disposalError.constructor.name;}
      this.result.observer_cleanup_after_final_disposal={...this.observer.receipt};
    }
  }
  async protocol(operation,args,until=null){
    if(value.observer_profile==="cigar.development-independent-observer.v1"){
      if(!this.observerStart){this.observerStart=(async()=>{const {ObserverClient}=await import("./compact_workflow_observer.mjs");this.observer=new ObserverClient(value,configPath,digest,this.resources,originalSpawn,publish,process.pid,value.output);this.result.observer=this.observer.receipt;await this.observer.start();return this.observer;})();}
      const observer=await this.observerStart;return observer.request(operation,args,until);
    }
    const role=`protocol-${this.serial}`,prefix=join(value.output,`protocol-${this.serial++}-${operation}`),gate=prefix+".spawn-gate.json",body=encoded({config:configPath,config_sha256:digest,operation,arguments:args});
    write(prefix+".request.json",body);let stdout=null,stderr=null,child=null,terminal=null;const record={role,operation,status:"pending"};this.result.protocols.push(record);
    let ended=null;
    try{stdout=openSync(prefix+".stdout","wx",0o600);stderr=openSync(prefix+".stderr","wx",0o600);child=originalSpawn(value.snapshot_python,["-I","-B",value.control,"--protocol-gated",gate],{stdio:["pipe",stdout,stderr]});
      child.on("error",error=>{record.spawn_error_class=error.constructor.name;});ended=new Promise(resolve=>child.once("close",(code,signal)=>resolve({code,signal})));child.stdin.on("error",error=>{record.input_error_class=error.constructor.name;});
      const identity=this.resources.register(role,child,value.snapshot_runtime);record.pid=child.pid;publish(gate,{pid:child.pid,parent_pid:process.pid,identity,monitor_directory:this.resources.directory,role,completion_profile:"compact-copy-maintenance-resume.v4"});child.stdin.end(body);
      const timeout=until===null?60000:Number(until-process.hrtime.bigint())/1e6;if(timeout<=0)throw new Error("DevelopmentProtocolDeadline");terminal=await bounded(ended,timeout);this.resources.terminal(role,child,terminal);
      record.status = "terminal";
      record.terminal = terminal;
      if(terminal.code!==0||terminal.signal!==null||record.input_error_class||statSync(prefix+".stdout").size>4*1024**2||statSync(prefix+".stderr").size>128*1024)throw new Error("OriginalProtocolFailure");return JSON.parse(readFileSync(prefix+".stdout"));
    }finally{if(child&&terminal===null){child.kill("SIGKILL");try{terminal=await bounded(ended,5000);record.cleanup_terminal=terminal;if(this.resources.identities.has(role))this.resources.terminal(role,child,terminal);}catch(error){record.cleanup_pending=true;record.cleanup_error_class=error.constructor.name;}}if(stdout!==null)closeSync(stdout);if(stderr!==null)closeSync(stderr);}
  }
  mutation(index){return this.protocol("mutation",{index});}
  async capture(label,applied,counter){const store=label==="source-closed"||(applied<=14&&!["compacted-closed","maintenance-after"].includes(label))?"source":"output",sequence=["source-closed","compacted-closed"].includes(label)?20:label==="maintenance-after"?21:6+applied+(applied>14?1:0);const result=await this.protocol("capture",{store,label,applied,sequence});this.result.snapshots.push({label,applied,result});return result;}
  async compact(options,recipe,domain){
    await this.maintenance("verify","source",null,cli);
    const until=process.hrtime.bigint()+60000000000n,prepared=await this.protocol("prepare",{},until),directory=join(value.output,"compaction");mkdirSync(directory,{mode:0o700});write(join(directory,"prepare.json"),encoded(prepared));
    const preflight=await invokeNativeCompactor(value.worker,value.compactor.preflight_flag,Buffer.from("\n"),join(directory,"preflight"),this.resources,originalSpawn,60000,until);
    const capability=JSON.parse(readFileSync(join(directory,"preflight/stdout")));if(capability.schema!=="cigar.storage-compact-capabilities.v1"||capability.capability!=="storage.compact-copy.v1"||capability.supported!==true)throw new Error("ActualCompactCapabilityRequired");
    const copy=await invokeNativeCompactor(value.worker,value.compactor.copy_flag,encoded(prepared.request),join(directory,"copy"),this.resources,originalSpawn,60000,until);
    const result=await this.protocol("finalize",{prepared},until);if(!isDeepStrictEqual(result.native_attempts,[preflight,copy]))throw new Error("OriginalNativeTerminalJoinRequired");return result;
  }
  async activationCheck(){await this.maintenance("verify","compacted",null,cli);return this.protocol("activation",{action:this.action});}
  async maintenance(operation,source,destination,cli){
    const directory=join(value.output,`cli-${operation}${operation==="verify"?"-"+this.serial:""}`);mkdirSync(directory,{mode:0o700});let report="";const originalLog=console.log;console.log=(message)=>{report+=String(message)+"\n";if(Buffer.byteLength(report)>65536)throw new Error("CliReportBound");};
    try{const status=await cli.runStoreCommand([operation,"--domain",value.domain,"--mode",value.mode,"--source",join(value.output,source==="restored-final"?"restored":source),...(destination===null?[]:["--destination",join(value.output,destination)]),"--timeout","4","--max-database-bytes",String(value.storage_bounds.max_database_bytes),"--max-checkpoint-bytes",String(value.storage_bounds.max_checkpoint_bytes),"--max-journal-records","3"],{resolve:()=>value.worker.path,execute:async(binary,frame,timeout,flag="--broker-maintenance")=>{
      if(binary!==value.worker.path||flag!=="--broker-maintenance")throw new Error("RegisteredMaintenanceWorkerRequired");
      write(join(directory,"request.json"),frame,65536);
      const role=`protocol-${this.serial++}`,until=performance.now()+timeout*1000;
      const child=originalSpawn(binary,[flag],{stdio:["pipe","pipe","pipe"]}),stdout=[],stderr=[],ioErrors=[],cleanupErrors=[];
      let bytes=0,errorBytes=0,terminal=null,identity=null,registered=false,closing=false,terminalJoined=false,primary=null;
      const witness={role,pid:child.pid,argv:[binary,flag],timeout_seconds:timeout,stdin_sha256:createHash("sha256").update(frame).digest("hex"),worker:value.worker};
      const remaining=()=>{const left=until-performance.now();if(left<=0)throw new Error("OriginalHandleDeadline");return left;};
      child.on("error",error=>ioErrors.push(error.constructor.name));
      for(const stream of [child.stdin,child.stdout,child.stderr])stream.on("error",error=>ioErrors.push(error.constructor.name));
      child.stdout.on("data",chunk=>{bytes+=chunk.length;if(bytes<=65536)stdout.push(chunk);else child.kill("SIGKILL");});
      child.stderr.on("data",chunk=>{errorBytes+=chunk.length;if(errorBytes<=65536)stderr.push(chunk);else child.kill("SIGKILL");});
      const ended=new Promise(resolve=>child.once("close",(code,signal)=>resolve({code,signal})));
      try{
        identity=this.resources.register(role,child,value.worker);registered=true;
        this.resources.beginTerminal(role,child);closing=true;
        child.stdin.end(frame);terminal=await bounded(ended,remaining());
        this.resources.terminal(role,child,terminal);terminalJoined=true;
        if(terminal.code!==0||terminal.signal!==null||bytes>65536||errorBytes>65536||ioErrors.length)throw new Error("OriginalMaintenanceFailure");
      }catch(error){primary=error;witness.error_class=error.constructor.name;witness.error_message=String(error.message??error).slice(0,4096);const trace=Buffer.from(String(error.stack??error));witness.traceback_truncated=trace.length>65536;try{write(join(directory,"executor-traceback.log"),trace.subarray(0,65536),65536);}catch(secondary){cleanupErrors.push({stage:"diagnostic-write",error_class:secondary.constructor.name});}}
      finally{
        if(!terminal){
          if(!closing)try{this.resources.beginTerminal(role,child);closing=true;}catch(error){cleanupErrors.push({stage:"closing",error_class:error.constructor.name});}
          try{child.kill("SIGKILL");terminal=await bounded(ended,5000);}catch(error){cleanupErrors.push({stage:"owned-terminal",error_class:error.constructor.name});}
        }
        if(terminal&&!terminalJoined)try{this.resources.terminal(role,child,terminal);terminalJoined=true;}catch(error){cleanupErrors.push({stage:"resource-terminal",error_class:error.constructor.name});}
        for(const stream of [child.stdin,child.stdout,child.stderr])try{stream.destroy();}catch(error){cleanupErrors.push({stage:"stream-close",error_class:error.constructor.name});}
        write(join(directory,"stdout"),Buffer.concat(stdout),65536);write(join(directory,"stderr"),Buffer.concat(stderr),65536);
        witness.identity = identity;
        witness.registered = registered;
        witness.closing = closing;
        witness.terminal = terminal;
        witness.resource_terminal_joined = terminalJoined;
        witness.stdout_observed_bytes = bytes;
        witness.stderr_observed_bytes = errorBytes;
        witness.io_errors = ioErrors;
        witness.cleanup_errors = cleanupErrors;
        witness.owned_terminal_observed = terminal!==null;
        witness.cleanup_complete = terminal!==null&&terminalJoined&&cleanupErrors.length===0;
        write(join(directory,"terminal.json"),encoded(witness),65536);
      }
      if(primary)throw primary;if(cleanupErrors.length)throw new Error("OriginalMaintenanceCleanupIncomplete");
      return Buffer.concat(stdout);}

    });write(join(directory,"cli-report.json"),Buffer.from(report),65536);if(status!==0)throw new Error("InstalledMaintenanceCliRefused");}finally{console.log=originalLog;}
  }
}
async function bounded(promise,milliseconds){let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("OriginalHandleDeadline")),milliseconds);})]);}finally{clearTimeout(timer);}}

const sdk=await import(pathToFileURL(value.sdk_entry)),cli=await import(pathToFileURL(value.sdk_cli));
const actor=new Actor();let owner=null;
class DevelopmentStatelessClient{
  constructor(...args){let original=new sdk.LocalContextClient(...args);return new Proxy({},{get(target,key){if(key==="close")return async()=>{original=null;(actor.result.stateless_client_forgets??=[]).push({scope:"local-reference-only",os_cleanup_claimed:false});};if(original===null)throw new sdk.LocalBrokerError("Closed",false);const member=Reflect.get(original,key,original);return typeof member==="function"?member.bind(original):member;}});}
}
const adapted={...sdk,LocalContextClient:DevelopmentStatelessClient,LocalContextBroker:{create:async(domain,options)=>{const before=actor.handles.length,created=await sdk.LocalContextBroker.create(domain,options);if(actor.handles.length!==before+1){await created.close();throw new Error("ExactlyOneOriginalOwnerRequired");}return actor.wrap(created);}}};
try{
  actor.hook();const options={storageMode:value.mode,storage:{directory:join(value.output,"source"),create_directory:true,...value.storage_bounds},graph:value.graph,retention:value.retention};owner=await adapted.LocalContextBroker.create(value.domain,options);
  const state=await actor.protocol("state",{applied:0});await seed(owner,state.state,value.recipe.seed_versions);await actor.capture("seeded",0,null);
  let identity,receipt;
  for(let index=0;index<14;index++){const planned=await actor.mutation(index);if(index===13){const revision=await owner.sourceRevision("small");identity=await owner.prepareSourceDelta("small",revision,planned.upserts,[],planned.provenance);await owner.patchSourceChecked(identity,"small",revision,planned.upserts,[],planned.provenance);receipt=await owner.sourceDeltaReceipt(identity);if(receipt.status!=="admitted")throw new Error("CheckedReceiptRequired");actor.result.checked_receipt={identity,receipt};actor.result.updates.push({index,outcome:"ok",checked:true});}else await mutate(owner,actor.admitted.config.variant,planned,actor.result);await actor.capture(`ack-${String(index+1).padStart(2,"0")}`,index+1,null);}
  const at14=await actor.protocol("state",{applied:14}),document=at14.state.documents.find(doc=>doc.id==="doc-00019"),provenance=(await actor.mutation(13)).provenance;
  let pending=await new Authority(owner,adapted,document,"small",provenance,"compact").prepare();const witness={status:"pending"};actor.result.maintenance=witness;
  const originalCompact=actor.compact.bind(actor);actor.compact=async(...args)=>{actor.action=await originalCompact(...args);return actor.action;};
  actor.gracefulRole="native-initial";const handoff=await checkpointMaintenance(owner,adapted,value.domain,options,value.recipe,actor,witness);owner=handoff.owner;actor.result.compact_authority=await pending.check(owner);if(JSON.stringify(await owner.sourceDeltaReceipt(identity))!==JSON.stringify(receipt))throw new Error("CompactionCheckedReceiptChanged");
  let finalIdentity,finalReceipt;
  for(let index=14;index<38;index++){const planned=await actor.mutation(index);if(index===37){const revision=await owner.sourceRevision("small");finalIdentity=await owner.prepareSourceDelta("small",revision,planned.upserts,[],planned.provenance);await owner.patchSourceChecked(finalIdentity,"small",revision,planned.upserts,[],planned.provenance);finalReceipt=await owner.sourceDeltaReceipt(finalIdentity);if(finalReceipt.status!=="admitted"||(await owner.sourceDeltaReceipt(identity)).status!=="unknown")throw new Error("RegisteredReceiptRetentionRequired");actor.result.final_checked_receipt={identity:finalIdentity,receipt:finalReceipt,older_receipt_status:"unknown"};actor.result.updates.push({index,outcome:"ok",checked:true});}else await mutate(owner,actor.admitted.config.variant,planned,actor.result);await actor.capture(`ack-${String(index+1).padStart(2,"0")}`,index+1,null);}
  pending=await new Authority(owner,adapted,document,"small",(await actor.mutation(37)).provenance,"restore").prepare();actor.gracefulRole="native-maintenance";await owner.close();owner=null;
  actor.result.snapshots.push(await actor.protocol("capture",{store:"output",label:"final-closed",applied:38,sequence:45}));await actor.maintenance("verify","compacted",null,cli);await actor.maintenance("backup","compacted","backup",cli);await actor.maintenance("verify","backup",null,cli);await actor.maintenance("restore","backup","restored",cli);
  await actor.maintenance("verify","restored",null,cli);
  const beforeRestore=await actor.protocol("capture",{store:"restored",label:"restored-before-activation",applied:38,sequence:45});actor.result.snapshots.push(beforeRestore);actor.result.restore_activation_check=await actor.protocol("restore-activation",{identity:beforeRestore.source_before.database});
  options.storage.directory = join(value.output, "restored");
  options.storage.create_directory = false;
  owner=await adapted.LocalContextBroker.create(value.domain,options);actor.result.restore_authority=await pending.check(owner);if(JSON.stringify(await owner.sourceDeltaReceipt(finalIdentity))!==JSON.stringify(finalReceipt)||(await owner.sourceDeltaReceipt(identity)).status!=="unknown")throw new Error("RestoreCheckedReceiptChanged");
  actor.result.snapshots.push(await actor.protocol("capture",{store:"restored",label:"restored-after-resume",applied:38,sequence:46}));actor.gracefulRole="native-final";await owner.close();owner=null;await actor.maintenance("verify","restored-final",null,cli);actor.result.snapshots.push(await actor.protocol("capture",{store:"restored",label:"restored-final-closed",applied:38,sequence:46}));actor.result.status="verified-development-workflow";
}catch(error){
  actor.result.status = "error";
  actor.result.error_class = error.constructor.name;
  actor.result.error_code = error.code ?? null;
  actor.result.error_stage = error.workflow_stage ?? null;
  actor.result.error_message = String(error.message ?? error).slice(0, 4096);
  const diagnostic=Buffer.from(String(error.stack??error));actor.result.primary_traceback_truncated=diagnostic.length>65536;try{write(join(value.output,"primary-failure-traceback.log"),diagnostic.subarray(0,65536),65536);}catch(secondary){actor.result.primary_traceback_record_error_class=secondary.constructor.name;}}
finally{childProcess.spawn=originalSpawn;syncBuiltinESMExports();if(owner)try{actor.gracefulRole=null;await owner.close();}catch(error){actor.result.cleanup_error_class=error.constructor.name;actor.result.status="error";}await actor.disposeObserver();actor.result.resources=await actor.resources.close();try{for(const record of [...value.sources,...value.sdk_inventory])checkedBinding(record);}catch(error){actor.result.status="error";actor.result.final_input_error_class=error.constructor.name;}write(join(value.output,"actor-result.json"),encoded(actor.result));}
console.log(JSON.stringify(actor.result));process.exitCode=actor.result.status==="verified-development-workflow"?0:1;
