// ROOT-origin monitor proof for the real Node actor; never acceptance authority.
import {spawn} from 'node:child_process';
import {constants,openSync,closeSync,fstatSync,lstatSync,readSync,realpathSync,writeFileSync,linkSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {canonical,sha,requireValue,verifyEnvelope} from './provider_recorded_verify.mjs';
const LIMIT=65536,clock=()=>process.hrtime.bigint();

const PROTOCOL_DIAGNOSTIC_LABELS=new Set(['sources','open','register','admit','verify','input']);
export class ProtocolChronology {
  constructor(){this.events=[];this.bytes=0;this.secondary=[];}
  event(label,boundary,end){try{requireValue(PROTOCOL_DIAGNOSTIC_LABELS.has(label)&&['start','finish','error'].includes(boundary)&&typeof end==='bigint','ProtocolDiagnosticLabel');const row={p:'node',q:this.events.length,s:label,b:boundary,t:String(clock()),e:String(end)},raw=canonical(row);requireValue(this.events.length<32&&this.bytes+raw.length<=4096,'ProtocolDiagnosticBound');this.events.push(row);this.bytes+=raw.length;}catch(error){if(this.secondary.length<32)this.secondary.push(error.constructor.name);}}
  async run(label,end,call){this.event(label,'start',end);try{const result=await call();this.event(label,'finish',end);return result;}catch(error){this.event(label,'error',end);throw error;}}
  receipt(){return {schema:'cigar.protocol-chronology.v1',events:this.events,diagnostic_bytes:this.bytes,secondary_error_classes:this.secondary};}
}

export function protocolDiagnostics(raw){
  const events=[],secondary=[];let used=0;
  if(!Buffer.isBuffer(raw)||raw.length>4096)return {events,secondary_error_classes:['ProtocolDiagnosticBound']};
  if(raw.some(byte=>byte>=128))return {events,secondary_error_classes:['ProtocolDiagnosticInvalidPrefix']};
  for(const line of raw.toString('ascii').split('\n')){
    if(!line.startsWith('@pc '))continue;
    try{const body=Buffer.from(line.slice(4)+'\n','ascii'),row=decoded(body);closed(row,['p','q','s','b','t','e']);requireValue(['open','admit'].includes(row.p)&&Number.isSafeInteger(row.q)&&row.q===events.length&&['actor','lineage','exchange'].includes(row.s)&&['start','finish','error'].includes(row.b)&&typeof row.t==='string'&&typeof row.e==='string'&&/^[1-9][0-9]{0,19}$/.test(row.t)&&/^[1-9][0-9]{0,19}$/.test(row.e)&&events.length<32&&used+body.length+4<=4096,'ProtocolDiagnosticRecord');events.push(row);used+=body.length+4;}catch(error){secondary.push('ProtocolDiagnosticInvalidTail');break;}
  }
  return {events,secondary_error_classes:secondary};
}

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
function retained(path,raw){const pending=path+'.pending';writeFileSync(pending,raw,{flag:'wx',mode:0o600});linkSync(pending,path);return {path,bytes:raw.length,sha256:sha(raw)};}
async function delegated(bootstrap,phase,childPid,end,directory,ordinal,mode,window){
  check(end);for(const pin of bootstrap.sources)pinned(pin,end);
  const command=bootstrap.protocol.delegate_command;
  requireValue(equal(command,[bootstrap.python.path,'-I','-B',bootstrap.protocol.sources.find(pin=>pin.path.endsWith('/provider_study_protocol_delegate.py')).path]),'StudyMonitorRegisteredDelegate');
  const child=spawn(command[0],command.slice(1),{stdio:['pipe','pipe','pipe'],shell:false});
  let terminal=null,primary=null,outCount=0,errCount=0,truncated=false;const out=[],err=[];
  const ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};resolve(terminal);}));
  child.on('error',error=>{primary??=error;});child.stdin.on('error',error=>{primary??=error;});
  const capture=(chunks,which)=>chunk=>{const old=which==='out'?outCount:errCount;if(which==='out')outCount+=chunk.length;else errCount+=chunk.length;chunks.push(chunk.subarray(0,Math.max(0,LIMIT-old)));if(old+chunk.length>LIMIT){truncated=true;primary??=new Error('StudyMonitorDelegateOutputBound');try{child.kill('SIGKILL');}catch(error){primary??=error;}}};
  child.stdout.on('data',capture(out,'out'));child.stderr.on('data',capture(err,'err'));
  let reply=null,cleanupError=null;
  try{
    const raw=canonical({schema:'cigar.study-protocol-delegate-input.v1',bootstrap,phase,child_pid:childPid,actor_pid:process.pid,ordinal,mode,window,original_deadline_ns:end.toString()});
    await bounded(new Promise((resolve,reject)=>child.stdin.end(raw,error=>error?reject(error):resolve())),end);
    await bounded(ended,end);if(primary)throw primary;
    requireValue(terminal.code===0&&terminal.signal===null&&!truncated,'StudyMonitorDelegateOriginalTerminal');
    reply=decoded(Buffer.concat(out));closed(reply,['schema','reply','delegate','actor']);
    requireValue(reply.schema==='cigar.study-protocol-delegate-output.v1'&&reply.delegate.pid===child.pid&&equal(reply.delegate.argv,command)&&reply.actor.pid===process.pid&&realpathSync(process.execPath)===reply.actor.executable.path,'StudyMonitorDelegateOriginalJoin');
    check(end);
  }catch(error){primary??=error;}
  finally{
    const cleanupEnd=clock()+5000000000n;
    if(terminal===null){try{child.kill('SIGKILL');}catch(error){cleanupError=error.constructor.name;}}
    try{await bounded(ended,cleanupEnd);}catch(error){cleanupError??=error.constructor.name;}
    for(const stream of [child.stdin,child.stdout,child.stderr])try{stream.destroy();}catch(error){cleanupError??=error.constructor.name;}
    if(primary===null&&cleanupError!==null)primary=new Error('StudyMonitorDelegateCleanupIncomplete');
    const record={schema:'cigar.study-protocol-delegate-terminal.v1',pid:child.pid,command,terminal,chronology:protocolDiagnostics(Buffer.concat(err).subarray(0,4096)),chronology_stderr_truncated:errCount>4096,primary_error:primary?.message??null,cleanup_error_class:cleanupError,cleanup_complete:terminal!==null&&cleanupError===null,output_truncated:truncated,stdout_observed_bytes:outCount,stderr_observed_bytes:errCount,acceptance_authenticated:false};
    try{check(cleanupEnd);record.stdout=retained(directory+'/protocol-'+ordinal+'-'+phase+'-delegate.stdout',Buffer.concat(out));record.stderr=retained(directory+'/protocol-'+ordinal+'-'+phase+'-delegate.stderr',Buffer.concat(err));retained(directory+'/protocol-'+ordinal+'-'+phase+'-delegate-terminal.json',canonical(record));check(cleanupEnd);}catch(error){if(primary)primary.study_publication_error_class=error.constructor.name;else primary=error;}
    if(primary===null&&cleanupError!==null)primary=new Error('StudyMonitorDelegateCleanupIncomplete');
  }
  if(primary)throw primary;return reply;
}

export const STUDY_CLOSING_PROFILE='cigar.study-protocol-owned-closing.v1';
export function closingSourcePin(bootstrap){
  const selected=bootstrap.protocol.sources.filter(pin=>pin.path.endsWith('/provider_study_protocol_client.py'));
  requireValue(selected.length===1,'StudyProtocolExactClosingSourceRequired');return selected[0];
}
export function closingSourceBytes(bootstrap,end){
  const source=pinned(closingSourcePin(bootstrap),end);requireValue(source.every(byte=>byte<128),'StudyProtocolClosingSourceAscii');return source;
}
export function closingCapsule(body,source,closingSource,child,identity,resources,role){
  requireValue(Buffer.isBuffer(body)&&Buffer.isBuffer(source)&&Buffer.isBuffer(closingSource)&&Number.isSafeInteger(child.pid)&&identity?.pid===child.pid,'StudyProtocolOriginalClosingIdentityRequired');
  requireValue(body.length<=4*1024*1024&&body.every(byte=>byte<128),'StudyProtocolBoundedAsciiBody');
  requireValue(source.length<=65536&&source.every(byte=>byte<128)&&closingSource.length<=65536&&closingSource.every(byte=>byte<128),'StudyProtocolBoundedAsciiSources');
  // Signature canonicalization keeps its small-string limits. Only the typed
  // capsule carries large base64 fields; the original gate remains canonical.
  const gate=canonical({pid:child.pid,parent_pid:process.pid,identity,monitor_directory:resources.directory,role,completion_profile:STUDY_CLOSING_PROFILE});
  requireValue(gate.length<=16384,'StudyProtocolBoundedClosingGate');
  const packet={closing:JSON.parse(gate.toString('ascii')),closing_source_base64:closingSource.toString('base64'),input_base64:body.toString('base64'),source_base64:source.toString('base64')};
  const raw=Buffer.from(JSON.stringify(packet)+'\n','ascii');
  requireValue(raw.length<=6*1024*1024,'StudyProtocolBoundedClosingCapsule');return raw;
}
function originalClosingRecord(path,end){
  check(end);requireValue(realpathSync(path)===path&&(lstatSync(dirname(path)).mode&511)===448,'StudyProtocolPrivateClosingRecord');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const before=fstatSync(fd,{bigint:true});requireValue(before.isFile()&&before.uid===BigInt(process.getuid())&&(before.mode&511n)===384n&&before.size>0n&&before.size<=16384n,'StudyProtocolBoundedClosingRecord');
    const raw=Buffer.alloc(Number(before.size)+1);let count=0;while(count<raw.length){check(end);const n=readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
    const identity=x=>[x.dev,x.ino,x.mode,x.uid,x.size,x.mtimeNs,x.ctimeNs].join(':');
    requireValue(count===Number(before.size)&&identity(before)===identity(fstatSync(fd,{bigint:true}))&&identity(before)===identity(lstatSync(path,{bigint:true})),'StudyProtocolClosingRecordDrift');
    const body=raw.subarray(0,count);requireValue(body.every(byte=>byte<128),'StudyProtocolClosingAscii');const value=JSON.parse(body.toString('ascii'));requireValue(canonical(value).equals(body),'StudyProtocolCanonicalClosingRecord');check(end);return value;
  }finally{closeSync(fd);}
}
export async function disposeStudyProtocol(child,ended,terminal,resources,role,originalIdentity,cleanupEnd){
  let cleanupError=null;
  const ending=join(resources.directory,role+'.ending.json');
  if(existsSync(ending))try{
    const record=originalClosingRecord(ending,cleanupEnd);closed(record,['pid','role','birth_id','completion_profile','cleanup_deadline_ns']);
    requireValue(originalIdentity&&record.pid===child.pid&&record.role===role&&record.birth_id===originalIdentity.birth_id&&record.completion_profile===STUDY_CLOSING_PROFILE&&/^[0-9]+$/.test(record.cleanup_deadline_ns),'StudyProtocolOriginalCleanupBudgetJoin');
    const childEnd=BigInt(record.cleanup_deadline_ns);requireValue(childEnd<=clock()+5000000000n,'StudyProtocolClosingOriginalDeadline');if(childEnd<cleanupEnd)cleanupEnd=childEnd;
  }catch(error){cleanupError??=error.constructor.name;}
  else if(originalIdentity&&resources.identities.has(role))try{check(cleanupEnd);resources.beginTerminal(role,child,cleanupEnd);check(cleanupEnd);}catch(error){cleanupError??=error.constructor.name;}
  if(terminal===null)try{child.kill('SIGKILL');}catch(error){cleanupError??=error.constructor.name;}
  try{terminal=await bounded(ended,cleanupEnd);}catch(error){cleanupError??=error.constructor.name;}
  try{child.stdin.destroy();}catch(error){cleanupError??=error.constructor.name;}
  if(terminal!==null&&originalIdentity&&resources.identities.has(role))try{check(cleanupEnd);resources.terminal(role,child,terminal,cleanupEnd);check(cleanupEnd);}catch(error){cleanupError??=error.constructor.name;}
  return {terminal,cleanupError,cleanupEnd};
}

import {verifyRootBootstrap} from './provider_node_protocol_client.mjs';
export async function runOrdinaryProtocol(bootstrap,ordinal,mode,body,prefix,originalSpawn,resources,role,operationUntil=null){
  requireValue(Number.isSafeInteger(ordinal)&&ordinal>=0&&ordinal<=511&&['--observe','--state','--mutation'].includes(mode)&&Buffer.isBuffer(body)&&body.length<=4*1024*1024,'StudyProtocolClosedOperation');
  const selected=bootstrap.protocol;closed(selected,['schema','seed','source','delegate_command','sources','modes']);
  requireValue(selected.schema==='cigar.study-protocol-bootstrap.v1'&&/^[0-9a-f]{64}$/.test(selected.seed)&&Array.isArray(selected.modes)&&selected.modes.length<=512&&ordinal<selected.modes.length&&selected.modes[ordinal]===mode,'StudyProtocolRegisteredBootstrap');
  const originalEnd=clock()+5000000000n,directory=prefix+'.study',chronology=new ProtocolChronology();
  chronology.event("sources","start",originalEnd);for(const pin of selected.sources)pinned(pin,originalEnd);chronology.event("sources","finish",originalEnd);
  const opened=await chronology.run('open',originalEnd,()=>delegated(bootstrap,'open',null,originalEnd,directory,ordinal,mode,null));
  const open=opened.reply;closed(open,['schema','phase','window','public','completion','root_identity','original_deadline_ns','root_original_deadline_ns','verified_ns']);
  const window=open.window;closed(window,['schema','case','ordinal','mode','nonce','command','source','executable','original_deadline_ns']);
  const nonce=sha(Buffer.from(selected.seed+':protocol:'+ordinal+':admit','ascii'));
  requireValue(open.phase==='open'&&equal(open.root_identity,bootstrap.root_identity)&&window.schema==='cigar.study-protocol-window.v1'&&window.case===bootstrap.case&&window.ordinal===ordinal&&window.mode===mode&&window.nonce===nonce&&equal(window.source,selected.source)&&equal(window.executable,bootstrap.python)&&window.original_deadline_ns===open.root_original_deadline_ns,'StudyProtocolOriginalRootWindow');
  const rootEnd=BigInt(open.original_deadline_ns),end=rootEnd<originalEnd?rootEnd:originalEnd;check(end);
  const command=window.command,closingPin=closingSourcePin(bootstrap);
  requireValue(Array.isArray(command)&&command.length===11&&equal(command.slice(0,4),[bootstrap.python.path,'-I','-B','-c'])&&equal(command.slice(5),[window.source.path,window.source.sha256,mode,window.original_deadline_ns,closingPin.path,closingPin.sha256])&&typeof command[4]==='string'&&Buffer.byteLength(command[4],'ascii')<=8192,'StudyProtocolRegisteredCommand');
  const source=pinned(window.source,end),closingSource=closingSourceBytes(bootstrap,end);requireValue(source.every(byte=>byte<128)&&closingSource.every(byte=>byte<128),'StudyProtocolSourceAscii');
  let output=null,error=null,child;
  try{output=openSync(prefix+'.stdout','wx',0o600);error=openSync(prefix+'.stderr','wx',0o600);child=originalSpawn(command[0],command.slice(1),{stdio:['pipe',output,error],shell:false});}
  finally{if(output!==null)closeSync(output);if(error!==null)closeSync(error);}
  let terminal=null,primary=null,cleanupError=null,attempt=null,proof=null,originalIdentity=null;
  const ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};resolve(terminal);}));
  child.on('error',error=>{primary??=error;});child.stdin.on('error',error=>{primary??=error;});
  try{
    requireValue(Number.isSafeInteger(child.pid),'StudyProtocolOriginalHandle');
    chronology.event("register","start",end);originalIdentity=resources.register(role,child,bootstrap.python);chronology.event("register","finish",end);check(end);
    const admitted=await chronology.run('admit',end,()=>delegated(bootstrap,'admit',child.pid,end,directory,ordinal,mode,window));proof=admitted.reply;
    closed(proof,['schema','phase','window','public','completion','root_identity','original_deadline_ns','root_original_deadline_ns','verified_ns']);
    requireValue(proof.phase==='admit'&&equal(proof.root_identity,bootstrap.root_identity)&&proof.root_original_deadline_ns===window.original_deadline_ns,'StudyProtocolOriginalRootProof');
    const pub=proof.public;closed(pub,['bootstrap','policy_pin','policy','request','envelope','proof']);
    const request=pub.request;
    requireValue(request.role==='protocol'&&request.ordinal===ordinal&&request.case===bootstrap.case&&request.nonce===nonce&&equal(request.registration,bootstrap.execution_registration)&&request.child.pid===child.pid&&equal(request.child.argv,command)&&equal(request.child.executable,bootstrap.python)&&request.parent.pid===process.pid&&equal(request.parent,admitted.actor),'StudyProtocolSignedOriginalJoin');
    requireValue(request.expiry_ns===window.original_deadline_ns&&BigInt(request.started_ns)<BigInt(request.expiry_ns)&&BigInt(proof.original_deadline_ns)<=end,'StudyProtocolSignedOriginalWindow');
    for(const pin of selected.sources)pinned(pin,end);
    const started=clock();chronology.event("verify","start",end);verifyRootBootstrap(pub,end);chronology.event("verify","finish",end);check(end);
    const verification={schema:'cigar.study-protocol-node-local-verification.v1',request_sha256:sha(canonical(request)),envelope_sha256:sha(canonical(pub.envelope)),policy_sha256:pub.policy_pin.sha256,key_sha256:pub.bootstrap.key_sha256,started_ns:started.toString(),finished_ns:clock().toString(),acceptance_authenticated:false};
    check(end);const admission=retained(directory+'/protocol-admission.json',canonical({...proof,local_verification:verification}));check(end);
    const header=closingCapsule(body,source,closingSource,child,originalIdentity,resources,role),payload=header;
    requireValue(header.length<=6*1024*1024&&child.exitCode===null&&child.signalCode===null,'StudyProtocolOriginalBeforeInput');check(end);
    attempt={schema:'cigar.study-protocol-input-attempt.v1',admission,header_sha256:sha(header),body_sha256:sha(body),body_bytes:body.length,attempted_bytes:payload.length,completed_bytes:null,started_ns:clock().toString(),finished_ns:null,error_class:null};
    await chronology.run("input",end,()=>bounded(new Promise((resolve,reject)=>child.stdin.end(payload,error=>error?reject(error):resolve())),end));
    attempt.completed_bytes=payload.length;attempt.finished_ns=clock().toString();check(end);
    const operationEnd=clock()+120000000000n,until=operationUntil===null?operationEnd:(operationUntil<operationEnd?operationUntil:operationEnd);
    await bounded(ended,until);if(primary)throw primary;
    requireValue(terminal.code===0&&terminal.signal===null,'StudyProtocolOriginalTerminal');
  }catch(error){primary??=error;if(attempt){attempt.finished_ns??=clock().toString();attempt.error_class=error.constructor.name;}}
  finally{
    let cleanupEnd=clock()+5000000000n;
    try{const cleanup=await disposeStudyProtocol(child,ended,terminal,resources,role,originalIdentity,cleanupEnd);terminal=cleanup.terminal;cleanupError=cleanup.cleanupError;cleanupEnd=cleanup.cleanupEnd;}
    catch(error){cleanupError??=error.constructor.name;if(primary)primary.study_cleanup_secondary_error_class=error.constructor.name;else primary=error;}
    if(primary===null&&cleanupError!==null)primary=new Error('StudyProtocolOriginalCleanupIncomplete');
    const record={schema:'cigar.study-protocol-original-terminal.v1',pid:child.pid??null,command,ordinal,mode,terminal,input_attempt:attempt,chronology:chronology.receipt(),primary_error:primary?.message??null,cleanup_error_class:cleanupError,cleanup_complete:terminal!==null&&cleanupError===null,acceptance_authenticated:false};
    try{check(cleanupEnd);const pin=retained(directory+'/protocol-terminal.json',canonical(record));if(primary)primary.study_protocol_terminal=pin;check(cleanupEnd);}catch(error){if(primary)primary.study_publication_error_class=error.constructor.name;else primary=error;}
  }
  if(primary)throw primary;return {pid:child.pid,...terminal};
}
