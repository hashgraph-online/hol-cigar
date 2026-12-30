// POSIX diagnostic adapter. No SDK reader or operational init runs before proof.
import {spawn} from 'node:child_process';
import {verify, createPublicKey} from 'node:crypto';
import {constants, openSync, readSync, closeSync, fstatSync, lstatSync, realpathSync, writeFileSync} from 'node:fs';
import {canonical, sha, requireValue, verifyEnvelope} from './provider_recorded_verify.mjs';

const LIMIT=65536;
const clock=()=>process.hrtime.bigint();
const same=(a,b)=>canonical(a).equals(canonical(b));
function check(end) { requireValue(clock()<end,'OriginalNativeSpawnDeadline'); }
function closed(value,keys) {
  requireValue(value&&Object.getPrototypeOf(value)===Object.prototype&&
    Object.keys(value).sort().join('|')===[...keys].sort().join('|'),'ClosedNativeSpawnRecord');
}
function pinned(pin,end) {
  closed(pin,['path','bytes','sha256']);check(end);
  requireValue(Number.isSafeInteger(pin.bytes)&&pin.bytes>=0&&pin.bytes<=LIMIT&&
    realpathSync(pin.path)===pin.path,'NativeSourcePinRequired');
  const fd=openSync(pin.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const first=fstatSync(fd,{bigint:true});const out=Buffer.alloc(pin.bytes+1);let count=0;
    requireValue(first.isFile()&&first.size===BigInt(pin.bytes),'NativeSourceRegularRequired');
    while(count<out.length){check(end);const n=readSync(fd,out,count,out.length-count,null);if(!n)break;count+=n;}
    const identity=x=>[x.dev,x.ino,x.mode,x.size,x.mtimeNs,x.ctimeNs].join(':');
    requireValue(count===pin.bytes&&identity(first)===identity(fstatSync(fd,{bigint:true}))&&
      identity(first)===identity(lstatSync(pin.path,{bigint:true}))&&sha(out.subarray(0,count))===pin.sha256,
      'NativeSourceDrift');check(end);return out.subarray(0,count);
  } finally {closeSync(fd);}
}
function decode(body) {const value=JSON.parse(body.toString('ascii'));requireValue(same(value,JSON.parse(canonical(value).toString('ascii')))&&canonical(value).equals(body),'NativeCanonicalRecord');return value;}
async function bounded(value,end) {
  check(end);let timer;
  try{return await Promise.race([value,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('OriginalNativeSpawnDeadline')),Math.max(1,Number((end-clock())/1000000n)));})]);}
  finally{clearTimeout(timer);}
}
export function captureOriginal(command) {
  const child=spawn(command[0],command.slice(1),{shell:false,stdio:['pipe','pipe','pipe']});
  const output=[],errors=[];let out=0,err=0,failure=null,terminal=null;const readers=[];
  child.stdin.on('error',error=>{failure??=error;});child.on('error',error=>{failure??=error;});
  const stop=()=>{try{child.kill('SIGKILL');}catch(error){failure??=error;}};
  child.stdout.on('data',chunk=>{const retained=Math.max(0,LIMIT-out);out+=chunk.length;if(retained)output.push(chunk.subarray(0,retained));if(out>LIMIT){failure??=new Error('NativeOutputBound');stop();}for(const wake of readers.splice(0))wake();});
  child.stderr.on('data',chunk=>{const retained=Math.max(0,LIMIT-err);err+=chunk.length;if(retained)errors.push(chunk.subarray(0,retained));if(err>LIMIT){failure??=new Error('NativeOutputBound');stop();}});
  child.stdout.on('error',error=>{failure??=error;for(const wake of readers.splice(0))wake();});
  child.stderr.on('error',error=>{failure??=error;});
  const ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};for(const wake of readers.splice(0))wake();resolve(terminal);}));
  return {child,ended,get terminal(){return terminal;},get failure(){return failure;},
    stdout:()=>Buffer.concat(output),stderr:()=>Buffer.concat(errors),
    counts:()=>({stdout_observed_bytes:out,stderr_observed_bytes:err,output_truncated:out>LIMIT||err>LIMIT}),
    changed:()=>new Promise(resolve=>readers.push(resolve))};
}
const owned=captureOriginal;
async function line(original,offset,end) {
  for(;;){check(end);requireValue(!original.failure,'NativeOriginalIOFailure');const out=original.stdout();const n=out.indexOf(10,offset);
    if(n>=0)return {body:out.subarray(offset,n+1),offset:n+1};
    requireValue(original.terminal===null,'NativeOriginalEarlyExit');await bounded(original.changed(),end);}
}
function retain(path,body){writeFileSync(path,body,{flag:'wx',mode:0o600});return {path,bytes:body.length,sha256:sha(body)};}

// The bootstrap is supplied by ROOT through the already admitted actor work
// input. A delegate response never selects this trusted key or native command.
export async function spawnAdmittedNative(value) {
  requireValue(['darwin','linux'].includes(process.platform),'NativeSpawnPlatformUnsupported');
  closed(value,['schema','window','delegate','sources','records','init_frame']);
  requireValue(value.schema==='cigar.actor-owned-native-spawn.v1','NativeSpawnProfileRequired');
  const window=value.window;const end=BigInt(window.framework_deadline_ns);
  requireValue(window.schema==='cigar.root-native-window-bootstrap.v1'&&window.scope==='signed-observation-only'&&
    window.acceptance_enabled===false&&window.actor.pid===process.pid&&window.ordinal===0&&
    end>BigInt(window.framework_started_ns)&&end-BigInt(window.framework_started_ns)<=5000000000n,'RootNativeOriginalWindowRequired');
  check(end);let native=null,delegate=null,primary=null,cleanup=null,admission=null,firstWriteNs=null,ready=null;
  const inputFrames=[],inputAttempts=[];let modulePins=null;
  try {
    requireValue(value.sources.length>=2&&value.sources.length<=8,'NativeModuleSourceClosureRequired');
    for(const pin of value.sources)pinned(pin,end);modulePins=value.sources;
    pinned(value.delegate.source,end);
    native=owned(window.command);requireValue(Number.isSafeInteger(native.child.pid),'OriginalNativePidRequired');
    const readyLine=await line(native,0,end);ready=JSON.parse(readyLine.body.toString('ascii'));
    requireValue(ready.schema==='cigar.native-initial-ready.v1'&&ready.pid===native.child.pid&&ready.parent_pid===process.pid&&
      ready.case===window.case&&ready.nonce===window.nonce&&ready.mode===window.command[7]&&
      ready.clock_profile==='posix-clock-monotonic.v1'&&String(ready.original_deadline_ns)===window.posix_deadline_ns,
      'OriginalNativeReadyBindingRequired');
    delegate=owned(value.delegate.command);
    delegate.child.stdin.end(canonical({schema:'cigar.native-delegate-request.v1',socket:window.socket,
      socket_pin:window.socket_pin,root_identity:window.root_identity,nonce:window.nonce,case:window.case,
      child_pid:native.child.pid,actor_pid:process.pid,ordinal:0,original_deadline_ns:end.toString()}));
    const delegateExit=await bounded(delegate.ended,end);
    requireValue(delegateExit.code===0&&delegateExit.signal===null&&!delegate.failure,'OriginalNativeDelegateFailed');
    const reply=decode(delegate.stdout());
    closed(reply,['schema','bootstrap','policy_pin','policy','request','envelope','native_release','admission','root_identity','delegate']);
    requireValue(reply.schema==='cigar.root-native-delegated-bootstrap.v1'&&same(reply.root_identity,window.root_identity)&&
      reply.delegate.pid===delegate.child.pid,'RootNativeDelegateJoinRequired');
    const bootstrap=reply.bootstrap;
    requireValue(bootstrap.public_spki===window.public_spki&&bootstrap.key_sha256===window.key_sha256&&
      same(bootstrap.provider_identity,window.provider_identity)&&bootstrap.policy_sha256===reply.policy_pin.sha256&&
      sha(canonical(reply.policy))===reply.policy_pin.sha256&&same(decode(pinned(reply.policy_pin,end)),reply.policy),
      'RootNativeKeyPolicyBindingRequired');
    verifyEnvelope(reply.envelope,reply.request,window.public_spki,bootstrap.policy_sha256,window.key_sha256,clock());check(end);
    requireValue(reply.request.role==='native-initial'&&reply.request.ordinal===0&&reply.request.case===window.case&&
      reply.request.nonce===window.nonce&&reply.request.child.pid===native.child.pid&&same(reply.request.child.argv,window.command)&&
      same(reply.request.child.executable,window.worker)&&same(reply.request.parent,window.actor)&&
      same(reply.native_release.envelope,reply.envelope)&&BigInt(reply.admission.original_deadline_ns)<=end&&
      BigInt(reply.admission.original_deadline_ns)>clock(),
      'RootNativeSignedOriginalChildRequired');
    const message=Buffer.from(['cigar.native-initial-release.v1',String(native.child.pid),String(process.pid),ready.argv_sha256,
      window.case,window.nonce,'native-initial','0',window.command[7],'posix-clock-monotonic.v1',window.posix_deadline_ns,''].join('\n'),'ascii');
    requireValue(sha(message)===reply.native_release.native_message_sha256&&
      /^[0-9a-f]{128}$/.test(reply.native_release.native_signature)&&verify(null,message,
      createPublicKey({key:Buffer.from(window.public_spki,'base64'),format:'der',type:'spki'}),
      Buffer.from(reply.native_release.native_signature,'hex')),'InvalidOriginalNativeSignature');
    for(const pin of modulePins)pinned(pin,end);pinned(value.delegate.source,end);check(end);
    requireValue(native.terminal===null&&!native.failure,'OriginalNativeExitedBeforeWork');
    admission={request:reply.request,proof:reply.admission,verified_ns:clock().toString(),module_pins:modulePins};
    const init=Buffer.from(value.init_frame,'ascii');requireValue(init.length<=LIMIT&&init.at(-1)===10,'NativeInitFrameBound');
    const bytes=Buffer.concat([Buffer.from(reply.native_release.native_signature+'\n','ascii'),init]);
    requireValue(bytes.length<=LIMIT,'NativeCombinedInputBound');
    check(end);firstWriteNs=clock().toString();
    const attempt={frame_hex:bytes.toString('hex'),started_ns:firstWriteNs,completed_bytes:null,
      complete:false,delivery_unknown:true,error_class:null};inputAttempts.push(attempt);
    try{await bounded(new Promise((resolve,reject)=>native.child.stdin.write(bytes,error=>error?reject(error):resolve())),end);
      attempt.completed_bytes=bytes.length;attempt.complete=true;attempt.delivery_unknown=false;
    }catch(error){attempt.error_class=error.name;throw error;}
    finally{attempt.finished_ns=clock().toString();}
    inputFrames.push(bytes.toString('hex'));
    const ackLine=await line(native,readyLine.offset,end);const ack=JSON.parse(ackLine.body.toString('ascii'));
    requireValue(ack.schema==='cigar.native-initial-released.v1'&&ack.pid===native.child.pid&&ack.case===window.case&&ack.nonce===window.nonce,'NativeReleaseAckRequired');
    const initLine=await line(native,ackLine.offset,end);const result=JSON.parse(initLine.body.toString('ascii'));
    requireValue(result.id===1&&(result.ok===true||result.outcome?.status==='ok'),'NativeOriginalInitRequired');check(end);
  } catch(error){primary=error;}
  finally {
    const cleanupEnd=clock()+5000000000n;const handles=[];
    for(const original of [native,delegate])if(original){
      try{original.child.stdin.end();if(original.terminal===null)original.child.kill('SIGKILL');await bounded(original.ended,cleanupEnd);
        handles.push({pid:original.child.pid,terminal:original.terminal,cleanup_complete:!original.failure&&!original.counts().output_truncated});}
      catch(error){handles.push({pid:original.child.pid,terminal:original.terminal,cleanup_complete:false,error_class:error.name});primary??=error;}
    }
    cleanup=handles;
    if(handles.some(handle=>!handle.cleanup_complete))primary??=new Error('NativeOwnedCleanupIncomplete');
    const publicationEnd=clock()+5000000000n;
    try {
      const streams={};for(const [name,original] of [['native',native],['delegate',delegate]])if(original){check(publicationEnd);
        streams[name]={stdout:retain(value.records+'/'+name+'-stdout.log',original.stdout()),stderr:retain(value.records+'/'+name+'-stderr.log',original.stderr()),...original.counts()};}
      retain(value.records+'/terminal.json',canonical({schema:'cigar.actor-owned-native-diagnostic.v1',acceptance_authenticated:false,
        release_qualified:false,completed:primary===null,primary_error:primary?.message??null,cleanup,streams,ready,
        admission,first_write_ns:firstWriteNs,input_frames:inputFrames,input_attempts:inputAttempts}));
    } catch(error){if(primary)primary.publication_error=error.name;else primary=error;}
  }
  if(primary)throw primary;
  return {admission,cleanup,first_write_ns:firstWriteNs,acceptance_authenticated:false};
}
