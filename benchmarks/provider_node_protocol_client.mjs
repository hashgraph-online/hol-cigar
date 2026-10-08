// Diagnostic only: Node retains both original children and verifies ROOT signature before input.
import {spawn} from 'node:child_process';
import {constants, openSync, closeSync, fstatSync, lstatSync, readSync, realpathSync, writeFileSync} from 'node:fs';
import {canonical, sha, requireValue, validateRequest, verifyEnvelope} from './provider_recorded_verify.mjs';

const LIMIT = 65536;
const equal = (a,b) => canonical(a).equals(canonical(b));
const clock = () => process.hrtime.bigint();
function check(end) { requireValue(clock()<end,'OriginalNodeRoleDeadline'); }
function closed(value, keys) {
  requireValue(value && Object.getPrototypeOf(value)===Object.prototype &&
    Object.keys(value).sort().join('|')===[...keys].sort().join('|'),'ClosedNodeDelegateRecord');
}
function readPinned(pin,end) {
  closed(pin,['path','bytes','sha256']);check(end);
  requireValue(Number.isSafeInteger(pin.bytes)&&pin.bytes>=0&&pin.bytes<=LIMIT && realpathSync(pin.path)===pin.path,'NodePublicPinRequired');
  const fd=openSync(pin.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const before=fstatSync(fd,{bigint:true});
    requireValue(before.isFile() && before.size===BigInt(pin.bytes),'NodePinnedRegularFile');
    const raw=Buffer.alloc(pin.bytes+1);let count=0;
    while(count<raw.length) {check(end);const n=readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
    const ident=x=>[x.dev,x.ino,x.mode,x.size,x.mtimeNs,x.ctimeNs].join(':');
    requireValue(count===pin.bytes&&ident(before)===ident(fstatSync(fd,{bigint:true}))&&
      ident(before)===ident(lstatSync(pin.path,{bigint:true}))&&sha(raw.subarray(0,count))===pin.sha256,'NodePinnedReadDrift');
    check(end);return raw.subarray(0,count);
  } finally {closeSync(fd);}
}
function decode(raw) {const value=JSON.parse(raw.toString('ascii'));requireValue(canonical(value).equals(raw),'NodeCanonicalRecord');return value;}
function original(command) {
  const child=spawn(command[0],command.slice(1),{stdio:['pipe','pipe','pipe'],shell:false});
  const out=[],err=[];let outSize=0,errSize=0,failure=null;
  child.stdin.on('error',error=>{failure??=error;});
  child.stdout.on('data',chunk=>{outSize+=chunk.length;if(outSize>LIMIT){failure??=new Error('NodeOriginalOutputBound');child.kill('SIGKILL');child.stdout.destroy();}else out.push(chunk);});
  child.stderr.on('data',chunk=>{errSize+=chunk.length;if(errSize>LIMIT){failure??=new Error('NodeOriginalOutputBound');child.kill('SIGKILL');child.stderr.destroy();}else err.push(chunk);});
  child.on('error',error=>{failure??=error;});
  let terminal=null;
  const ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};resolve(terminal);}));
  return {child,ended,get terminal(){return terminal;},get failure(){return failure;},
    stdout:()=>Buffer.concat(out),stderr:()=>Buffer.concat(err),counts:()=>({stdout_observed_bytes:outSize,stderr_observed_bytes:errSize,output_truncated:outSize>LIMIT||errSize>LIMIT})};
}
async function bounded(promise,end) {
  check(end);let timer;
  try {return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('OriginalNodeRoleDeadline')),Math.max(1,Number((end-clock())/1000000n)));})]);}
  finally {clearTimeout(timer);}
}
function retain(path,body) {writeFileSync(path,body,{flag:'wx',mode:0o600});return {path,bytes:body.length,sha256:sha(body)};}

export function verifyRootBootstrap(publicRecord,end) {
  const bootstrap=publicRecord.bootstrap;
  closed(bootstrap,['schema','scope','acceptance_enabled','policy_sha256','key_sha256','public_spki','provider_identity']);
  requireValue(bootstrap.schema==='cigar.root-public-observation-bootstrap.v1'&&bootstrap.scope==='signed-observation-only'&&
    bootstrap.acceptance_enabled===false&&bootstrap.policy_sha256===publicRecord.policy_pin.sha256&&
    sha(canonical(publicRecord.policy))===bootstrap.policy_sha256&&
    equal(publicRecord.policy.provider_identity,bootstrap.provider_identity),'IndependentRootBootstrapRequired');
  requireValue(equal(decode(readPinned(publicRecord.policy_pin,end)),publicRecord.policy),'IndependentRootPolicyPinRequired');
  verifyEnvelope(publicRecord.envelope,publicRecord.request,bootstrap.public_spki,bootstrap.policy_sha256,bootstrap.key_sha256,clock());
  check(end);
}

export async function runNodeProtocol(value) {
  closed(value,['schema','socket','socket_pin','root_identity','commands','protocols','delegate','case','records',
    'transport_profile','root_registration','actor_source','client_source','verification_source']);
  requireValue(value.schema==='cigar.node-owned-protocol-input.v1'&&value.transport_profile==='node-owned-delegate.v1', 'NodeDiagnosticProfileRequired');
  requireValue(['darwin','linux'].includes(process.platform),'NodeDelegatePlatformUnsupported');
  const end=clock()+5000000000n;let protocol=null,delegate=null,primary=null,inputNs=null,inputWriteCompletedNs=null,publicRecord=null,localVerification=null;
  let protocolCleanup=null,delegateCleanup=null;
  try {
    requireValue(value.commands.length===1&&value.protocols.length===1&&equal(value.commands[0],value.protocols[0].command),'NodeRegisteredProtocolRequired');
    readPinned(value.actor_source,end);readPinned(value.client_source,end);readPinned(value.verification_source,end);
    readPinned(value.delegate.source,end);
    protocol=original(value.commands[0]);
    requireValue(Number.isSafeInteger(protocol.child.pid),'OriginalNodeProtocolPidRequired');
    delegate=original(value.delegate.command);
    const specification=value.protocols[0];
    const request={schema:'cigar.node-delegate-request.v1',socket:value.socket,socket_pin:value.socket_pin,
      root_identity:value.root_identity,nonce:specification.nonce,case:value.case,child_pid:protocol.child.pid,
      actor_pid:process.pid,ordinal:specification.ordinal,original_deadline_ns:end.toString()};
    delegate.child.stdin.end(canonical(request));
    const terminal=await bounded(delegate.ended,end);
    requireValue(terminal.code===0&&terminal.signal===null&&!delegate.failure,'OriginalDelegateTerminalRequired');
    readPinned(value.delegate.source,end);
    publicRecord=decode(delegate.stdout());
    closed(publicRecord,['schema','bootstrap','policy_pin','policy','request','envelope','admission','root_identity','delegate']);
    requireValue(publicRecord.schema==='cigar.root-delegated-bootstrap.v1'&&equal(publicRecord.root_identity,value.root_identity),'IndependentRootBootstrapOriginRequired');
    readPinned(value.verification_source,end);
    const localStarted=clock();
    verifyRootBootstrap(publicRecord,end);
    const localFinished=clock();
    requireValue(realpathSync(process.execPath)===publicRecord.request.parent.executable.path,'OriginalNodeLocalRuntimeRequired');
    localVerification={schema:'cigar.node-local-verification.v1',actor_pid:process.pid,
      root_bound_actor:publicRecord.request.parent,request_sha256:sha(canonical(publicRecord.request)),
      envelope_sha256:sha(canonical(publicRecord.envelope)),policy_sha256:publicRecord.bootstrap.policy_sha256,
      key_sha256:publicRecord.bootstrap.key_sha256,started_ns:localStarted.toString(),finished_ns:localFinished.toString(),
      registered_sources:{actor:value.actor_source,client:value.client_source,verification:value.verification_source}};
    readPinned(value.verification_source,end);
    validateRequest(publicRecord.request);
    const signed=publicRecord.request;
    requireValue(signed.role==='protocol'&&signed.ordinal===specification.ordinal&&signed.nonce===specification.nonce&&
      signed.case===value.case&&equal(signed.registration,value.root_registration)&&signed.child.pid===protocol.child.pid&&
      signed.parent.pid===process.pid&&equal(signed.child.argv,value.commands[0])&&
      equal(signed.child.executable,specification.executable),'OriginalNodeSignedChildJoin');
    requireValue(publicRecord.delegate.pid===delegate.child.pid&&equal(publicRecord.delegate.argv,value.delegate.command)&&
      equal(publicRecord.delegate.executable,value.delegate.executable),'OriginalNodeDelegateHandleJoin');
    const admission=publicRecord.admission;
    requireValue(equal(admission.child,signed.child)&&admission.case===value.case&&admission.ordinal===specification.ordinal,
      'OriginalNodeAdmissionJoin');
    const rootEnd=BigInt(admission.original_deadline_ns),at=end<rootEnd?end:rootEnd;
    requireValue(protocol.child.exitCode===null&&protocol.child.signalCode===null&&!protocol.failure,'OriginalNodeProtocolReservationRequired');
    check(at);inputNs=clock();requireValue(inputNs>=BigInt(admission.verified_ns),'OriginalNodeProofBeforeInput');
    await bounded(new Promise((resolve,reject)=>protocol.child.stdin.write(Buffer.from('w'),error=>error?reject(error):resolve())),at);
    inputWriteCompletedNs=clock();check(at);
    protocol.child.stdin.end(Buffer.from('ork'));
    const protocolTerminal=await bounded(protocol.ended,clock()+5000000000n);
    requireValue(protocolTerminal.code===0&&protocolTerminal.signal===null&&!protocol.failure,'OriginalNodeProtocolTerminalRequired');
  } catch(error) {primary=error;}
  finally {
    // One cleanup end for both original handles, not independent renewed budgets.
    const cleanupEnd=clock()+5000000000n;
    const closeOne=async original=>{
      if(!original)return null;
      let error=null;
      if(!original.terminal) {try{original.child.kill('SIGKILL');}catch(caught){error=caught.constructor.name;}}
      try{await bounded(original.ended,cleanupEnd);}catch(caught){error??=caught.constructor.name;}
      for(const stream of [original.child.stdin,original.child.stdout,original.child.stderr]) {
        try{stream.destroy();}catch(caught){error??=caught.constructor.name;}
      }
      return {pid:original.child.pid??null,terminal:original.terminal,cleanup_error_class:error,cleanup_complete:original.terminal!==null&&error===null};
    };
    [delegateCleanup,protocolCleanup]=await Promise.all([closeOne(delegate),closeOne(protocol)]);
    const streams={};let publicationError=null;
    try {
    for(const [name,original] of [['delegate',delegate],['protocol',protocol]]) {
      if(original)streams[name]={stdout:retain(value.records+'/'+name+'.stdout',original.stdout()),stderr:retain(value.records+'/'+name+'.stderr',original.stderr()),...original.counts()};
    }
    } catch(error) {publicationError=error;primary??=error;}
    const cleanupError=[delegateCleanup,protocolCleanup].some(item=>item!==null&&!item.cleanup_complete)
      ? 'OriginalNodeOwnedCleanupIncomplete' : null;
    const truncated=[delegate,protocol].some(item=>item!==null&&item.counts().output_truncated);
    if(primary===null&&(cleanupError!==null||truncated))primary=new Error(cleanupError??'NodeOriginalOutputBound');
    const receipt={schema:'cigar.node-owned-protocol-terminal.v1',complete:primary===null&&cleanupError===null&&!truncated,
      cleanup_error_class:cleanupError,output_truncated:truncated,
      primary_error_class:primary?.constructor.name??null,primary_error:primary?.message??null,
      input_sent_ns:inputNs?.toString()??null,input_write_completed_ns:inputWriteCompletedNs?.toString()??null,delegate:delegateCleanup,protocol:protocolCleanup,
      public_record:publicRecord,local_verification:localVerification,streams,
      publication_error_class:publicationError?.constructor.name??null,acceptance_authenticated:false};
    try{retain(value.records+'/node-protocol-terminal.json',canonical(receipt));}
    catch(error){publicationError??=error;primary??=error;receipt.complete=false;receipt.publication_error_class=publicationError.constructor.name;}
    if(primary){primary.node_protocol_receipt=receipt;primary.node_protocol_publication_error_class=publicationError?.constructor.name??null;}
  }
  if(primary)throw primary;
  return {complete:true,acceptance_authenticated:false};
}
