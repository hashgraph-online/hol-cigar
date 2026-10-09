// ROOT-origin monitor proof for the real Node actor; never acceptance authority.
import {spawn} from 'node:child_process';
import {constants,openSync,closeSync,fstatSync,lstatSync,readSync,realpathSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {canonical,sha,requireValue,verifyEnvelope} from './provider_recorded_verify.mjs';
const LIMIT=65536,clock=()=>process.hrtime.bigint();
const equal=(a,b)=>canonical(a).equals(canonical(b));
const check=end=>requireValue(clock()<end,'StudyMonitorOriginalDeadline');
function closed(value,keys){requireValue(value&&Object.getPrototypeOf(value)===Object.prototype&&Object.keys(value).sort().join('|')===[...keys].sort().join('|'),'StudyMonitorClosedRecord');}
function pinned(pin,end,privateRecord=false){
  closed(pin,['path','bytes','sha256']);check(end);
  requireValue(Number.isSafeInteger(pin.bytes)&&pin.bytes>=0&&pin.bytes<=LIMIT&&realpathSync(pin.path)===pin.path,'StudyMonitorSourcePin');
  const fd=openSync(pin.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const before=fstatSync(fd,{bigint:true}),raw=Buffer.alloc(pin.bytes+1);let total=0;
    requireValue(before.isFile()&&before.size===BigInt(pin.bytes)&&before.uid===BigInt(process.getuid())&&[384n,420n].includes(before.mode&511n),'StudyMonitorSourceFile');
    if(privateRecord)requireValue((before.mode&511n)===384n&&(lstatSync(dirname(pin.path)).mode&511)===448,'StudyMonitorPrivateRecord');
    while(total<raw.length){check(end);const n=readSync(fd,raw,total,raw.length-total,null);if(!n)break;total+=n;}
    const identity=x=>[x.dev,x.ino,x.mode,x.size,x.mtimeNs,x.ctimeNs].join(':');
    requireValue(total===pin.bytes&&sha(raw.subarray(0,total))===pin.sha256&&identity(before)===identity(fstatSync(fd,{bigint:true}))&&identity(before)===identity(lstatSync(pin.path,{bigint:true})),'StudyMonitorSourceDrift');
    check(end);return raw.subarray(0,total);
  }finally{closeSync(fd);}
}
function decoded(raw){requireValue(raw.every(byte=>byte<128),'StudyMonitorAscii');const value=JSON.parse(raw.toString('ascii'));requireValue(canonical(value).equals(raw),'StudyMonitorCanonicalRecord');return value;}
async function bounded(promise,end){check(end);let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('StudyMonitorOriginalDeadline')),Math.max(1,Number((end-clock())/1000000n)));})]);}finally{clearTimeout(timer);}}
function retained(path,raw){writeFileSync(path,raw,{flag:'wx',mode:0o600});return {path,bytes:raw.length,sha256:sha(raw)};}
function validateNativeRoutes(value,execution,worker,end){
  requireValue(!('first_init_reopens' in value)||'first_init' in value,'StudyNativeInitialRequired');
  if(!('first_init' in value))return;
  const sockets=new Set([value.socket]),nonces=new Set([value.nonce,value.open_nonce]);
  const descriptor=pin=>{closed(pin,['path','bytes','sha256']);requireValue(typeof pin.path==='string'&&pin.path.startsWith('/')&&Number.isSafeInteger(pin.bytes)&&pin.bytes>0&&pin.bytes<=512*1024*1024&&/^[0-9a-f]{64}$/.test(pin.sha256),'StudyNativeDescriptor');};
  descriptor(worker);
  const route=(selected,role)=>{
    const reopen=role!=='native-initial';
    closed(selected,['schema','execution_registration','case','socket','socket_pin','root_identity','open_nonce','nonce','worker','worker_command','sources','node_delegate','node_client',...(reopen?['role','ordinal']:[])]);
    requireValue(selected.schema===(reopen?'cigar.study-first-init-frame.v2':'cigar.study-first-init-frame.v1')&&(!reopen||(selected.role===role&&selected.ordinal===0))&&equal(selected.execution_registration,execution)&&selected.case===value.case&&equal(selected.root_identity,value.root_identity)&&equal(selected.worker,worker)&&equal(selected.worker_command,[worker.path,'--broker']),'StudyNativeRegisteredJoin');
    requireValue(typeof selected.socket==='string'&&selected.socket.startsWith('/')&&Buffer.byteLength(selected.socket)<=100&&!sockets.has(selected.socket)&&Array.isArray(selected.socket_pin)&&selected.socket_pin.length===6&&selected.socket_pin.every(x=>Number.isSafeInteger(x)&&x>=0),'StudyNativeSocketJoin');
    requireValue(/^[0-9a-f]{64}$/.test(selected.nonce)&&/^[0-9a-f]{64}$/.test(selected.open_nonce)&&selected.nonce!==selected.open_nonce&&!nonces.has(selected.nonce)&&!nonces.has(selected.open_nonce),'StudyNativeDistinctNonce');
    const names=['provider_study_first_init.py','provider_recorded_verify.mjs','provider_node_first_init.mjs','provider_node_first_init_delegate.py','provider_node_protocol_client.mjs','durable_acceptance_actor.mjs'];
    requireValue(Array.isArray(selected.sources)&&selected.sources.length===6,'StudyNativeSourceClosure');
    const pins=new Map(selected.sources.map(pin=>[pin.path.split('/').at(-1),pin]));
    requireValue(pins.size===6&&names.every(name=>pins.has(name)&&pins.get(name).path===join(dirname(fileURLToPath(import.meta.url)),name)),'StudyNativeExactSourceOrigins');
    for(const pin of selected.sources)pinned(pin,end);
    closed(selected.node_delegate,['python','command','source']);descriptor(selected.node_delegate.python);
    requireValue(equal(selected.node_delegate.python,value.python)&&equal(selected.node_delegate.source,pins.get('provider_node_first_init_delegate.py'))&&equal(selected.node_delegate.command,[value.python.path,'-I','-B',pins.get('provider_node_first_init_delegate.py').path])&&equal(selected.node_client,pins.get('provider_node_first_init.mjs')),'StudyNativeDelegateJoin');
    sockets.add(selected.socket);nonces.add(selected.nonce);nonces.add(selected.open_nonce);check(end);
  };
  route(value.first_init,'native-initial');
  if('first_init_reopens' in value){closed(value.first_init_reopens,['maintenance','final']);route(value.first_init_reopens.maintenance,'native-maintenance');route(value.first_init_reopens.final,'native-final');}
}
export function validateStudyBootstrap(value,execution,casePin,end,worker=null){
  closed(value,['schema','execution_registration','case_config','case','role','ordinal','runtime','socket','socket_pin','root_identity','nonce','open_nonce','monitor_command','python','delegate_command','sources',...('protocol' in value?['protocol']:[]),...('first_init' in value?['first_init']:[]),...('first_init_reopens' in value?['first_init_reopens']:[])]);
  requireValue(value.schema==='cigar.root-study-actor-monitor.v1'&&value.runtime==='node'&&value.role==='resource-monitor'&&value.ordinal===0&&equal(value.execution_registration,execution)&&equal(value.case_config,casePin),'StudyMonitorRegisteredBootstrap');
  requireValue(Array.isArray(value.sources)&&value.sources.length===6,'StudyMonitorSourceClosure');
  const names=['durable_acceptance_resources.py','provider_study_resource.py','provider_study_resource_delegate.py','provider_study_resource_client.py','provider_study_resource_client.mjs','provider_recorded_verify.mjs'];
  const pins=new Map(value.sources.map(pin=>[pin.path.split('/').at(-1),pin]));
  requireValue(pins.size===6&&names.every(name=>pins.has(name)&&pins.get(name).path===join(dirname(fileURLToPath(import.meta.url)),name)),'StudyMonitorExactSourceOrigins');
  for(const pin of value.sources)pinned(pin,end);
  if('protocol' in value){
    const selected=value.protocol;closed(selected,['schema','seed','source','delegate_command','sources','modes']);
    requireValue(selected.schema==='cigar.study-protocol-bootstrap.v1'&&/^[0-9a-f]{64}$/.test(selected.seed)&&Array.isArray(selected.modes)&&selected.modes.length>0&&selected.modes.length<=512&&selected.modes.every(mode=>['--observe','--state','--mutation'].includes(mode))&&Array.isArray(selected.sources)&&selected.sources.length===4,'StudyProtocolClosedBootstrap');
    const names=['provider_study_protocol_client.py','provider_study_protocol_client.mjs','provider_study_protocol_delegate.py','provider_node_protocol_client.mjs'];
    const selectedPins=new Map(selected.sources.map(pin=>[pin.path.split('/').at(-1),pin]));
    requireValue(selectedPins.size===4&&names.every(name=>selectedPins.has(name)&&selectedPins.get(name).path===join(dirname(fileURLToPath(import.meta.url)),name))&&selected.source.path===join(dirname(fileURLToPath(import.meta.url)),'durable_acceptance_protocol.py')&&equal(selected.delegate_command,[value.python.path,'-I','-B',selectedPins.get('provider_study_protocol_delegate.py').path]),'StudyProtocolRegisteredSourceOrigins');
    for(const pin of [...selected.sources,selected.source])pinned(pin,end);
  }
  validateNativeRoutes(value,execution,worker,end);
  closed(value.python,['path','bytes','sha256']);
  requireValue(Array.isArray(value.monitor_command)&&value.monitor_command.length===6&&equal(value.monitor_command.slice(0,5),[value.python.path,'-I','-B',pins.get('durable_acceptance_resources.py').path,'--signed-monitor'])&&value.monitor_command[5].endsWith('/resources')&&equal(value.delegate_command,[value.python.path,'-I','-B',pins.get('provider_study_resource_delegate.py').path]),'StudyMonitorRegisteredCommands');
}
const studyValidationEnds=new WeakMap();
export const studyBootstrapValidationEnd=admitted=>studyValidationEnds.get(admitted)??clock()+5000000000n;
export function resolveStudyActorAdmission(admitted,end){
  if(!('study_resource_binding' in admitted))return admitted;
  requireValue(!('study_resource' in admitted)&&admitted.config.runtime==='node','BoundStudyNodeAdmission');
  const pin=admitted.study_resource_binding;
  closed(pin,['path','bytes','sha256']);
  requireValue(pin.path===join(admitted.output,'study-bootstrap.json'),'ExactStudyBootstrapPathRequired');
  const before=lstatSync(admitted.output,{bigint:true});
  requireValue(before.isDirectory()&&before.uid===BigInt(process.getuid())&&(before.mode&511n)===448n&&realpathSync(admitted.output)===admitted.output,'StudyBootstrapPrivateCase');
  const value=decoded(pinned(pin,end,true));
  const after=lstatSync(admitted.output,{bigint:true});
  requireValue(['dev','ino','uid','mode'].every(key=>before[key]===after[key]),'StudyBootstrapCaseIdentityDrift');
  validateStudyBootstrap(value,admitted.execution.execution_registration,admitted.registered_case_binding,end,admitted.config.worker);
  const {study_resource_binding,...rest}=admitted;
  const resolved={...rest,study_resource:value};studyValidationEnds.set(resolved,end);return resolved;
}
async function delegated(bootstrap,phase,childPid,end,directory){
  check(end);for(const pin of bootstrap.sources)pinned(pin,end);
  const command=bootstrap.delegate_command;
  requireValue(equal(command,[bootstrap.python.path,'-I','-B',bootstrap.sources.find(pin=>pin.path.endsWith('/provider_study_resource_delegate.py')).path]),'StudyMonitorRegisteredDelegate');
  const diagnosticTimes={},diagnosticSecondary=[];
  const mark=name=>{try{diagnosticTimes[name]=clock().toString();}catch(error){try{if(diagnosticSecondary.length<8)diagnosticSecondary.push(error.constructor.name.slice(0,128));}catch{}}};
  mark('started_ns');
  const child=spawn(command[0],command.slice(1),{stdio:['pipe','pipe','pipe'],shell:false});
  mark('spawn_returned_ns');
  let terminal=null,primary=null,outCount=0,errCount=0,truncated=false;const out=[],err=[];
  const ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};mark('terminal_observed_ns');resolve(terminal);}));
  child.on('error',error=>{primary??=error;});child.stdin.on('error',error=>{primary??=error;});
  const capture=(chunks,which)=>chunk=>{const old=which==='out'?outCount:errCount;if(which==='out')outCount+=chunk.length;else errCount+=chunk.length;chunks.push(chunk.subarray(0,Math.max(0,LIMIT-old)));if(old+chunk.length>LIMIT){truncated=true;primary??=new Error('StudyMonitorDelegateOutputBound');try{child.kill('SIGKILL');}catch(error){primary??=error;}}};
  child.stdout.on('data',capture(out,'out'));child.stderr.on('data',capture(err,'err'));
  let reply=null,cleanupError=null;
  try{
    const raw=canonical({schema:'cigar.study-monitor-delegate-input.v1',bootstrap,phase,child_pid:childPid,actor_pid:process.pid,original_deadline_ns:end.toString()});
    mark('input_attempted_ns');
    await bounded(new Promise((resolve,reject)=>child.stdin.end(raw,error=>error?reject(error):resolve())),end);
    mark('input_completed_ns');
    await bounded(ended,end);if(primary)throw primary;
    requireValue(terminal.code===0&&terminal.signal===null&&!truncated,'StudyMonitorDelegateOriginalTerminal');
    reply=decoded(Buffer.concat(out));closed(reply,['schema','reply','delegate','actor']);
    requireValue(reply.schema==='cigar.study-monitor-delegate-output.v1'&&reply.delegate.pid===child.pid&&equal(reply.delegate.argv,command)&&reply.actor.pid===process.pid&&realpathSync(process.execPath)===reply.actor.executable.path,'StudyMonitorDelegateOriginalJoin');
    check(end);
  }catch(error){primary??=error;}
  finally{
    const cleanupEnd=clock()+5000000000n;
    if(terminal===null){try{child.kill('SIGKILL');}catch(error){cleanupError=error.constructor.name;}}
    try{await bounded(ended,cleanupEnd);}catch(error){cleanupError??=error.constructor.name;}
    for(const stream of [child.stdin,child.stdout,child.stderr])try{stream.destroy();}catch(error){cleanupError??=error.constructor.name;}
    if(primary===null&&cleanupError!==null)primary=new Error('StudyMonitorDelegateCleanupIncomplete');
    mark('cleanup_finished_ns');
    const record={schema:'cigar.study-monitor-delegate-terminal.v1',original_end_ns:end.toString(),diagnostic_times:diagnosticTimes,diagnostic_secondary_classes:diagnosticSecondary,pid:child.pid,command,terminal,primary_error:primary?.message??null,cleanup_error_class:cleanupError,cleanup_complete:terminal!==null&&cleanupError===null,output_truncated:truncated,stdout_observed_bytes:outCount,stderr_observed_bytes:errCount,acceptance_authenticated:false};
    try{record.stdout=retained(directory+'/study-'+phase+'-delegate.stdout',Buffer.concat(out));record.stderr=retained(directory+'/study-'+phase+'-delegate.stderr',Buffer.concat(err));retained(directory+'/study-'+phase+'-delegate-terminal.json',canonical(record));}catch(error){if(primary)primary.study_publication_error_class=error.constructor.name;else primary=error;}
    if(primary===null&&cleanupError!==null)primary=new Error('StudyMonitorDelegateCleanupIncomplete');
  }
  if(primary)throw primary;return reply;
}
export async function openStudyWindow(bootstrap,directory){
  const originalEnd=clock()+5000000000n;
  const result=await delegated(bootstrap,'open',null,originalEnd,directory);
  const proof=result.reply;closed(proof,['schema','phase','window','public','completion','root_identity','original_deadline_ns','root_original_deadline_ns','verified_ns']);
  requireValue(proof.phase==='open'&&equal(proof.root_identity,bootstrap.root_identity)&&proof.window.case===bootstrap.case&&proof.window.nonce===bootstrap.nonce&&proof.window.original_deadline_ns===proof.root_original_deadline_ns,'StudyMonitorRootWindowOrigin');
  const rootEnd=BigInt(proof.original_deadline_ns),end=rootEnd<originalEnd?rootEnd:originalEnd;check(end);return end;
}
export async function admitStudyMonitor(bootstrap,child,end,directory){
  requireValue(Number.isSafeInteger(child.pid)&&child.exitCode===null&&child.signalCode===null,'StudyMonitorOriginalHandle');
  const result=await delegated(bootstrap,'admit',child.pid,end,directory);const proof=result.reply;
  closed(proof,['schema','phase','window','public','completion','root_identity','original_deadline_ns','root_original_deadline_ns','verified_ns']);
  requireValue(proof.phase==='admit'&&equal(proof.root_identity,bootstrap.root_identity),'StudyMonitorRootProofOrigin');
  const publicRecord=proof.public;closed(publicRecord,['bootstrap','policy_pin','policy','request','envelope','proof']);
  const key=publicRecord.bootstrap;
  closed(key,['schema','scope','acceptance_enabled','policy_sha256','key_sha256','public_spki','provider_identity']);
  requireValue(key.schema==='cigar.root-public-observation-bootstrap.v1'&&key.scope==='signed-observation-only'&&key.acceptance_enabled===false&&key.policy_sha256===publicRecord.policy_pin.sha256&&sha(canonical(publicRecord.policy))===key.policy_sha256&&equal(publicRecord.policy.provider_identity,key.provider_identity),'StudyMonitorRootKeyOrigin');
  requireValue(equal(decoded(pinned(publicRecord.policy_pin,end,true)),publicRecord.policy),'StudyMonitorOriginalPolicy');
  const request=publicRecord.request;
  requireValue(request.role==='resource-monitor'&&request.ordinal===0&&request.case===bootstrap.case&&request.nonce===bootstrap.nonce&&equal(request.registration,bootstrap.execution_registration)&&request.child.pid===child.pid&&equal(request.child.argv,bootstrap.monitor_command)&&equal(request.child.executable,bootstrap.python)&&request.parent.pid===process.pid&&equal(request.parent,result.actor),'StudyMonitorSignedOriginalJoin');
  requireValue(request.expiry_ns===proof.root_original_deadline_ns&&BigInt(request.started_ns)<BigInt(request.expiry_ns)&&BigInt(proof.original_deadline_ns)<=end,'StudyMonitorSignedOriginalWindow');
  const started=clock();verifyEnvelope(publicRecord.envelope,request,key.public_spki,key.policy_sha256,key.key_sha256,clock());check(end);
  for(const pin of bootstrap.sources)pinned(pin,end);
  requireValue(child.exitCode===null&&child.signalCode===null,'StudyMonitorOriginalBeforeRelease');
  const receipt={schema:'cigar.study-monitor-node-local-verification.v1',started_ns:started.toString(),finished_ns:clock().toString(),request_sha256:sha(canonical(request)),envelope_sha256:sha(canonical(publicRecord.envelope)),policy_sha256:key.policy_sha256,key_sha256:key.key_sha256,proof:publicRecord.proof,original_deadline_ns:end.toString(),acceptance_authenticated:false};
  retained(directory+'/study-monitor-local-verification.json',canonical(receipt));check(end);
  const admission={proof,local_verification:receipt},raw=canonical(admission);
  requireValue(raw.length<=LIMIT,'StudyMonitorAdmissionBound');
  const record=retained(directory+'/study-monitor-admission.json',raw);
  pinned(record,end,true);check(end);return {proof,local_verification:receipt,record};
}
export async function releaseStudyMonitor(child,admission,end){
  check(end);requireValue(child.exitCode===null&&child.signalCode===null,'StudyMonitorOriginalBeforeInput');
  const attempt={attempted_bytes:1,completed_bytes:null,started_ns:clock().toString(),finished_ns:null,error_class:null,admission:admission.record};
  try{await bounded(new Promise((resolve,reject)=>child.stdin.end(Buffer.from('R'),error=>{if(error)reject(error);else{attempt.completed_bytes=1;resolve();}})),end);check(end);return attempt;}
  catch(error){attempt.error_class=error.constructor.name;error.study_input_attempt=attempt;throw error;}
  finally{attempt.finished_ns=clock().toString();}
}
