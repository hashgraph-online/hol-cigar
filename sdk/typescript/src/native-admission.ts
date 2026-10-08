/** Private POSIX diagnostic bridge. No acceptance or release authority. */
import {spawn} from "node:child_process";
import type {ChildProcessByStdio} from "node:child_process";
import {createHash, createPublicKey, verify} from "node:crypto";
import {constants, openSync, closeSync, fstatSync, lstatSync, readSync, realpathSync, writeSync} from "node:fs";
import type {BigIntStats} from "node:fs";
import type {Readable, Writable} from "node:stream";
import {fileURLToPath} from "node:url";
import {assertUniqueJsonKeys} from "./strict-json.js";

type Record_ = Record<string, unknown>;
export type NativePin = Readonly<{path: string; bytes: number; sha256: string}>;
export type NativeAdmissionOptions = Readonly<{
  schema: "cigar.sdk-root-native-admission.v1";
  window: NativePin;
  root_identity: Readonly<Record_>;
  delegate: Readonly<{command: readonly string[]; source: NativePin; executable: NativePin}>;
  sdk_source: NativePin;
  parser_source: NativePin;
  records: string;
}>;
export type NativeChild = ChildProcessByStdio<Writable, Readable, Readable | null>;
type Cleanup = {code:number|null;signal:NodeJS.Signals|null};
type Window_ = Record_ & {command: string[]; framework_deadline_ns: string};
export type NativePlan = {config: NativeAdmissionOptions; window: Window_; command: string[]; end: bigint; cancelled?: boolean; cleanupEnd?: bigint; terminalReceipt?: Promise<void>; helpers?: Record_[]; writes?: Record_[]};
const LIMIT=65536;
const clock=(): bigint=>process.hrtime.bigint();
function require_(value: unknown, code: string): asserts value {if(!value)throw new Error(code);}
function object(value: unknown): Record_ {require_(value&&typeof value==="object"&&!Array.isArray(value),"NativeObjectRequired");return value as Record_;}
function closed(value: unknown, keys: readonly string[]): Record_ {
  const result=object(value);require_(Object.keys(result).sort().join("|")===[...keys].sort().join("|"),"ClosedNativeAdmissionRecord");return result;
}
function text(value: unknown): string {require_(typeof value==="string","NativeStringRequired");return value;}
function integer(value: unknown): number {require_(Number.isSafeInteger(value),"NativeIntegerRequired");return value as number;}
function check(end: bigint): void {require_(clock()<end,"NativeAdmissionDeadline");}
function canonical(value: unknown): Buffer {
  const json = JSON.stringify(value,(_key, item: unknown)=>{
    if(typeof item==="number")require_(Number.isSafeInteger(item),"NativeCanonicalInteger");
    if(item&&typeof item==="object"&&!Array.isArray(item)){require_(Object.keys(item).every(key=>/^[\x20-\x7e]*$/.test(key)),"NativeCanonicalKey");return Object.fromEntries(Object.entries(item).sort(([a],[b])=>a<b?-1:a>b?1:0));}
    return item;
  });
  return Buffer.from((json+"\n").replace(/[\u007f-\uffff]/g,char=>"\\u"+char.charCodeAt(0).toString(16).padStart(4,"0")),"ascii");
}
function same(a: unknown,b: unknown): boolean {return canonical(a).equals(canonical(b));}
function hash(body: Buffer): string {return createHash("sha256").update(body).digest("hex");}
function decodeWire(body: Buffer): Record_ {
  require_(body.length>0&&body.length<=LIMIT,"NativeAdmissionFrameBound");
  const source=new TextDecoder("utf-8",{fatal:true}).decode(body);assertUniqueJsonKeys(source);
  return object(JSON.parse(source) as unknown);
}
function decode(body: Buffer): Record_ {
  const result=decodeWire(body);require_(canonical(result).equals(body),"NativeCanonicalFrame");return result;
}
function retain(plan: NativePlan,name: string,body: Buffer): NativePin {
  require_(body.length<=LIMIT,"NativeRecordBound");
  const root=plan.config.records,info=lstatSync(root,{bigint:true});
  require_(realpathSync(root)===root&&info.isDirectory()&&(info.mode&0o777n)===0o700n&&info.uid===BigInt(process.getuid!()),"PrivateNativeRecordsRequired");
  const path=root+"/"+name,fd=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  try {let offset=0;while(offset<body.length){const n=writeSync(fd,body,offset,body.length-offset);require_(n>0,"NativeRecordWrite");offset+=n;}}
  finally{closeSync(fd);}
  return {path,bytes:body.length,sha256:hash(body)};
}
function wire(body: Record_,plan: NativePlan,pid: number,ready: boolean): Record_ {
  const fields=["schema","pid","argv_sha256","case","nonce","role","ordinal","mode","clock_profile","original_deadline_ns","acceptance_authenticated"];
  if(ready)fields.push("parent_pid");closed(body,fields);
  require_(body.schema===(ready?"cigar.native-initial-ready.v1":"cigar.native-initial-released.v1")&&integer(body.pid)===pid&&
    (!ready||integer(body.parent_pid)===process.pid)&&body.case===plan.window.case&&body.nonce===plan.window.nonce&&
    body.role==="native-initial"&&integer(body.ordinal)===0&&body.mode===plan.command[7]&&body.clock_profile==="posix-clock-monotonic.v1"&&
    body.original_deadline_ns===plan.window.posix_deadline_ns&&body.acceptance_authenticated===false&&
    body.argv_sha256===hash(canonical(plan.command).subarray(0,-1)),"OriginalNativeWireRequired");return body;
}

function readPin(pin: NativePin,end: bigint,runtime=false): Buffer {
  closed(pin,["path","bytes","sha256"]);check(end);
  require_(Number.isSafeInteger(pin.bytes)&&pin.bytes>=0&&pin.bytes<=(runtime?512*1024**2:LIMIT)&&realpathSync(pin.path)===pin.path,"NativeSourcePinRequired");
  const fd=openSync(pin.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const identity=(x: BigIntStats): string=>[x.dev,x.ino,x.mode,x.uid,x.gid,x.size,x.mtimeNs,x.ctimeNs].join(":");
  try {
    const before=fstatSync(fd,{bigint:true});require_(before.isFile()&&before.size===BigInt(pin.bytes),"NativeSourceRegularRequired");
    const digest=createHash("sha256"),buffer=Buffer.alloc(1024**2),capture: Buffer[]=[];let count=0;
    for(;;){check(end);const size=readSync(fd,buffer,0,buffer.length,null);if(!size)break;count+=size;require_(count<=(runtime?512*1024**2:LIMIT),"NativeSourceGrowth");digest.update(buffer.subarray(0,size));if(!runtime)capture.push(Buffer.from(buffer.subarray(0,size)));}
    require_(count===pin.bytes&&digest.digest("hex")===pin.sha256&&identity(before)===identity(fstatSync(fd,{bigint:true}))&&identity(before)===identity(lstatSync(pin.path,{bigint:true})),"NativeSourceDrift");
    check(end);return Buffer.concat(capture);
  } finally {closeSync(fd);}
}
function pin(value: unknown): NativePin {
  const row=closed(value,["path","bytes","sha256"]);return {path:text(row.path),bytes:integer(row.bytes),sha256:text(row.sha256)};
}
function argv(value: unknown): string[] {require_(Array.isArray(value)&&value.length>0&&value.length<=32,"NativeArgvRequired");return value.map(text);}

export function prepareNativeAdmission(config: NativeAdmissionOptions,binary: string,arguments_: readonly string[]): NativePlan {
  require_(["darwin","linux"].includes(process.platform),"NativeAdmissionPlatformUnsupported");
  closed(config,["schema","window","root_identity","delegate","sdk_source","parser_source","records"]);
  require_(config.schema==="cigar.sdk-root-native-admission.v1","NativeAdmissionProfileRequired");
  const window=closed(decode(readPin(config.window,clock()+5000000000n)),[
    "schema","scope","acceptance_enabled","case","nonce","ordinal","command","worker","actor",
    "framework_started_ns","framework_deadline_ns","posix_started_ns","posix_deadline_ns","public_spki","key_sha256",
    "provider_identity","provider_program","provider_node","socket","socket_pin","root_identity"]);
  const end=BigInt(text(window.framework_deadline_ns)),started=BigInt(text(window.framework_started_ns));check(end);
  require_(end>started&&end-started<=5000000000n&&window.schema==="cigar.root-native-window-bootstrap.v1"&&
    window.scope==="signed-observation-only"&&window.acceptance_enabled===false&&same(window.root_identity,config.root_identity)&&
    integer(object(window.actor).pid)===process.pid,"IndependentRootNativeWindowRequired");
  const command=argv(window.command);const mode=arguments_.length===0?"--graph":arguments_.length===1&&arguments_[0]==="--broker"?"--broker":null;
  require_(mode!==null&&command.length===8&&command[0]===binary&&command[7]===mode&&pin(window.worker).path===binary&&
    command[1]==="--native-initial-root-signed-v1"&&command[3]===window.case&&command[4]===window.nonce&&
    command[5]==="posix-clock-monotonic.v1"&&command[6]===window.posix_deadline_ns&&integer(window.ordinal)===0,"RootNativeWorkerModeRequired");
  require_(config.sdk_source.path===fileURLToPath(import.meta.url),"RootSdkAdmissionSourceRequired");
  require_(config.parser_source.path===fileURLToPath(new URL("./strict-json.js",import.meta.url)),"RootSdkParserSourceRequired");
  readPin(config.parser_source,end);readPin(config.sdk_source,end);readPin(pin(window.worker),end,true);readPin(config.delegate.source,end);readPin(config.delegate.executable,end,true);
  return {config,window:window as Window_,command,end};
}
async function bounded<T>(promise: Promise<T>,end: bigint): Promise<T> {
  check(end);let timer: NodeJS.Timeout|undefined;
  try{return await Promise.race([promise,new Promise<T>((_resolve,reject)=>{timer=setTimeout(()=>reject(new Error("NativeAdmissionDeadline")),Math.max(1,Number((end-clock())/1000000n)));})]);}
  finally{clearTimeout(timer);}
}
function cleanupEnd(plan: NativePlan): bigint {return plan.cleanupEnd ??= clock()+5000000000n;}
async function delegateExchange(plan: NativePlan,packet: Record_): Promise<Buffer> {
  const {config,end}=plan;check(end);
  const command=config.delegate.command;require_(command.length>0&&command[0]===config.delegate.executable.path,"RegisteredNativeDelegateRuntimeRequired");
  const input=canonical(packet);require_(input.length<=LIMIT,"NativeDelegateInputBound");
  const child=spawn(command[0]!,command.slice(1),{stdio:["pipe","pipe","pipe"],shell:false});
  const chunks: Buffer[]=[],errors: Buffer[]=[];let size=0,errorSize=0,failure: Error|undefined,terminal=false;
  const stop=(): void=>{try{child.kill("SIGKILL");}catch(error){failure??=error instanceof Error?error:new Error("NativeDelegateKillError");}};
  child.stdout.on("data",(chunk: Buffer)=>{const prefix=chunk.subarray(0,Math.max(0,LIMIT-size));if(prefix.length)chunks.push(prefix);size+=chunk.length;if(size>LIMIT){failure??=new Error("NativeDelegateOutputBound");stop();}});
  child.stderr.on("data",(chunk: Buffer)=>{const prefix=chunk.subarray(0,Math.max(0,LIMIT-errorSize));if(prefix.length)errors.push(prefix);errorSize+=chunk.length;if(errorSize>LIMIT){failure??=new Error("NativeDelegateOutputBound");stop();}});
  child.on("error",error=>{failure??=error;});child.stdin.on("error",error=>{failure??=error;});
  const ended=new Promise<{code:number|null;signal:NodeJS.Signals|null}>(resolve=>child.once("close",(code,signal)=>{terminal=true;resolve({code,signal});}));
  let primary: unknown;
  try {
    const body=canonical(packet);require_(body.length<=LIMIT,"NativeDelegateInputBound");
    child.stdin.end(body);const result=await bounded(ended,end);
    require_(!failure&&result.code===0&&result.signal===null,"NativeDelegateOriginalFailed");
    const index=(plan.helpers??=[]).length;
    plan.helpers.push({pid:child.pid??null,argv:command,code:result.code,signal:result.signal,cleanup_complete:terminal,
      stdout_observed:size,stderr_observed:errorSize,stdout:retain(plan,`helper-${index}-stdout.bin`,Buffer.concat(chunks)),
      stderr:retain(plan,`helper-${index}-stderr.bin`,Buffer.concat(errors))});
    return Buffer.concat(chunks);
  } catch(error) {primary=error;throw error;} finally {
    if(!terminal) {
      stop();
      try {await bounded(ended,cleanupEnd(plan));}
      catch(cleanupError) {
        if(primary instanceof Error)Object.defineProperty(primary,"nativeDelegateCleanupError",{value:cleanupError});
        else throw cleanupError;
      }
    }
    if(primary!==undefined) {
      try {const index=(plan.helpers??=[]).length;plan.helpers.push({pid:child.pid??null,argv:command,
        code:child.exitCode,signal:child.signalCode,cleanup_complete:terminal,stdout_observed:size,stderr_observed:errorSize,
        stdout:retain(plan,`helper-${index}-stdout.bin`,Buffer.concat(chunks)),stderr:retain(plan,`helper-${index}-stderr.bin`,Buffer.concat(errors))});}
      catch(publicationError){if(primary instanceof Error)Object.defineProperty(primary,"nativePublicationError",{value:publicationError});}
    }
  }
}
function cryptoVerify(public_: Record_,window: Window_,ready: Record_,pid: number,end: bigint,sdkSources: readonly NativePin[]): string {
  closed(public_,["schema","bootstrap","policy_pin","policy","request","envelope","native_release","admission","root_identity","delegate"]);
  const bootstrap=closed(public_.bootstrap,["schema","scope","acceptance_enabled","policy_sha256","key_sha256","public_spki","provider_identity"]),envelope=closed(public_.envelope,["schema","public_spki","signature","verdict"]);
  const request=closed(public_.request,["schema","registration","case","role","ordinal","child","parent","nonce","started_ns","expiry_ns","inventories"]),child=closed(request.child,["pid","birth","executable","argv","boot"]);
  require_(request.schema==="cigar.child-authentication-request.v2"&&BigInt(text(request.started_ns))<=clock()&&clock()<BigInt(text(request.expiry_ns))&&BigInt(text(request.expiry_ns))<=end,"OriginalNativeRequestWindow");
  require_(public_.schema==="cigar.root-native-delegated-bootstrap.v1"&&same(public_.root_identity,window.root_identity)&&
    bootstrap.schema==="cigar.root-public-observation-bootstrap.v1"&&bootstrap.scope==="signed-observation-only"&&bootstrap.acceptance_enabled===false&&bootstrap.public_spki===window.public_spki&&bootstrap.key_sha256===window.key_sha256&&same(bootstrap.provider_identity,window.provider_identity),"IndependentRootNativeProofRequired");
  require_(request.case===window.case&&request.nonce===window.nonce&&request.role==="native-initial"&&integer(request.ordinal)===0&&integer(child.pid)===pid&&
    same(request.parent,window.actor)&&same(child.argv,window.command)&&same(child.executable,window.worker),"OriginalNativeSignedRoleRequired");
  const verdict=closed(envelope.verdict,["schema","scope","acceptance_enabled","request","request_sha256","policy_sha256","key_sha256","issued_ns","expiry_ns"]);
  const keyBytes=Buffer.from(text(window.public_spki),"base64"),key=createPublicKey({key:keyBytes,format:"der",type:"spki"});
  require_(keyBytes.toString("base64")===window.public_spki,"PinnedPublicKeyRequired");
  const policyPin=pin(public_.policy_pin),policyBody=canonical(public_.policy);
  require_(policyPin.sha256===bootstrap.policy_sha256&&hash(policyBody)===policyPin.sha256&&readPin(policyPin,end).equals(policyBody),"RootNativePolicyOriginRequired");
  const policy=object(public_.policy);
  const policySources=policy.sources;
  require_(Array.isArray(policySources),"RootNativeSourceClosureRequired");
  require_(sdkSources.every(source=>policySources.some((row:unknown)=>same(row,source))),"RootNativeSourceClosureRequired");
  const signature=Buffer.from(text(envelope.signature),"base64");
  require_(envelope.schema==="cigar.root-signed-observation-envelope.v1"&&envelope.public_spki===window.public_spki&&hash(keyBytes)===window.key_sha256&&
    signature.length===64&&signature.toString("base64")===envelope.signature&&key.asymmetricKeyType==="ed25519"&&verify(null,canonical(verdict),key,signature),"InvalidOriginalSignature");
  require_(verdict.schema==="cigar.root-signed-observation-verdict.v1"&&verdict.scope==="signed-observation-only"&&verdict.acceptance_enabled===false&&
    same(verdict.request,request)&&hash(canonical(request))===verdict.request_sha256&&verdict.policy_sha256===bootstrap.policy_sha256&&verdict.key_sha256===window.key_sha256&&
    BigInt(text(verdict.issued_ns))<=clock()&&clock()<BigInt(text(verdict.expiry_ns))&&BigInt(text(verdict.expiry_ns))<=BigInt(text(request.expiry_ns)),"OriginalNativeSignedLeaseRequired");
  const signed=closed(public_.native_release,["schema","envelope","native_signature","native_message_sha256"]);
  require_(signed.schema==="cigar.original-issuer-native-initial.v1","OriginalNativeReleaseRequired");
  require_(same(signed.envelope,envelope),"NativeEnvelopeJoinRequired");
  const message=Buffer.from(["cigar.native-initial-release.v1",String(pid),String(process.pid),text(ready.argv_sha256),text(window.case),text(window.nonce),
    "native-initial","0",window.command[7]!,"posix-clock-monotonic.v1",text(window.posix_deadline_ns),""].join("\n"),"ascii");
  require_(hash(message)===signed.native_message_sha256&&/^[0-9a-f]{128}$/.test(text(signed.native_signature))&&verify(null,message,key,Buffer.from(text(signed.native_signature),"hex")),"InvalidOriginalNativeSignature");
  check(end);return text(signed.native_signature);
}

export async function admitNative(child: NativeChild,plan: NativePlan): Promise<bigint> {
  const {window,config,end}=plan;let buffer=Buffer.alloc(0),wake: (()=>void)|undefined,error: Error|undefined,ended=false;
  const data=(chunk: Buffer): void=>{const prefix=chunk.subarray(0,Math.max(0,LIMIT-buffer.length));buffer=Buffer.concat([buffer,prefix]);if(prefix.length!==chunk.length)error=new Error("NativeAdmissionResponseBound");wake?.();};
  let primary: unknown,nativeObserved=0,stderrObserved=0;
  const frames: Buffer[]=[],stderr: Buffer[]=[];
  const stderrData=(chunk: Buffer): void=>{const prefix=chunk.subarray(0,Math.max(0,LIMIT-stderrObserved));if(prefix.length)stderr.push(prefix);stderrObserved+=chunk.length;if(stderrObserved>LIMIT){error=new Error("NativeAdmissionStderrBound");wake?.();try{child.kill("SIGKILL");}catch{}}};
  const close=(): void=>{ended=true;wake?.();};
  const originalEnded=new Promise<Cleanup>(resolve=>child.once("close",(code,signal)=>{ended=true;wake?.();resolve({code,signal});}));
  child.stderr?.on("data",stderrData);
  child.stdout.on("data",data);child.once("close",close);
  const line=async(): Promise<Record_>=>{
    for(;;){check(end);if(error)throw error;const newline=buffer.indexOf(10);if(newline>=0){const frame=buffer.subarray(0,newline+1);buffer=buffer.subarray(newline+1);frames.push(Buffer.from(frame));nativeObserved+=frame.length;return decodeWire(frame);}
      require_(!ended,"NativeAdmissionEarlyExit");await bounded(new Promise<void>(resolve=>{wake=resolve;}),end);wake=undefined;}
  };
  try {
    require_(child.pid!==undefined,"OriginalNativePidRequired");const ready=wire(await line(),plan,child.pid,true);
    require_(!plan.cancelled,"NativeAdmissionCancelled");
    require_(ready.schema==="cigar.native-initial-ready.v1"&&integer(ready.pid)===child.pid&&integer(ready.parent_pid)===process.pid&&ready.case===window.case&&
      ready.nonce===window.nonce&&ready.original_deadline_ns===window.posix_deadline_ns,"OriginalNativeReadyRequired");
    const reply=decode(await delegateExchange(plan,{schema:"cigar.native-delegate-request.v1",socket:window.socket,socket_pin:window.socket_pin,
      root_identity:config.root_identity,nonce:window.nonce,case:window.case,child_pid:child.pid,actor_pid:process.pid,ordinal:0,original_deadline_ns:window.framework_deadline_ns}));
    const signature=cryptoVerify(reply,window,ready,child.pid,end,[config.sdk_source,config.parser_source]);
    readPin(config.sdk_source,end);readPin(config.parser_source,end);readPin(config.delegate.source,end);check(end);
    const signedFrame=Buffer.from(signature+"\n","ascii"),attempt: Record_={bytes:signedFrame.length,sha256:hash(signedFrame),started_ns:clock().toString(),completed_bytes:null,error_class:null};
    (plan.writes??=[]).push(attempt);
    try {await bounded(new Promise<void>((resolve,reject)=>child.stdin.write(signedFrame,failure=>failure?reject(failure):resolve())),end);attempt.completed_bytes=signedFrame.length;}
    catch(writeError){attempt.error_class=writeError instanceof Error?writeError.name:"Unknown";throw writeError;}
    finally{attempt.finished_ns=clock().toString();}
    const ack=wire(await line(),plan,child.pid,false);require_(ack.schema==="cigar.native-initial-released.v1"&&integer(ack.pid)===child.pid&&ack.case===window.case&&ack.nonce===window.nonce,"NativeAdmissionAckRequired");
    require_(buffer.length===0,"NativeAdmissionTrailingBytes");check(end);
    retain(plan,"admission.json",canonical({schema:"cigar.sdk-native-admission-receipt.v1",handed_off:true,pid:child.pid,
      acceptance_authenticated:false,release_qualified:false,sdk_clock_profile:"node-hrtime.v1",root_clock_profile:"python-monotonic.v1",native_clock_profile:"posix-clock-monotonic.v1",original_deadline_ns:end.toString(),ready_ack:retain(plan,"native-ready-ack.bin",Buffer.concat(frames)),
      stderr:retain(plan,"native-handshake-stderr.bin",Buffer.concat(stderr)),stderr_observed:stderrObserved,helpers:plan.helpers??[],writes:plan.writes??[]}));
    check(end);return end;
  } catch(failure) {
    primary=failure;
    const cleanup=cleanupEnd(plan);const cleanupErrors: string[]=[];
    try{child.stdin.end();}catch{cleanupErrors.push("StdinEndError");}
    if(!ended){try{child.kill("SIGKILL");}catch{cleanupErrors.push("NativeKillError");}}
    try{if(!ended)await bounded(originalEnded,cleanup);}catch{cleanupErrors.push("NativeWaitError");}
    try {
      retain(plan,"admission-failure.json",canonical({schema:"cigar.sdk-native-admission-failure.v1",pid:child.pid??null,code:child.exitCode,signal:child.signalCode,
        primary_class:failure instanceof Error?failure.name:"Unknown",primary_error:failure instanceof Error?failure.message.slice(0,128):"Unknown",
        cleanup_complete:ended&&cleanupErrors.length===0,cleanup_errors:cleanupErrors,original_cleanup_deadline_ns:cleanup.toString(),
        acceptance_authenticated:false,release_qualified:false,handed_off:false,
        stdout:retain(plan,"native-failed-stdout.bin",Buffer.concat([...frames,buffer])),stdout_observed:nativeObserved+buffer.length,
        stderr:retain(plan,"native-failed-stderr.bin",Buffer.concat(stderr)),stderr_observed:stderrObserved,stderr_truncated:stderrObserved>LIMIT,
        helpers:plan.helpers??[],writes:plan.writes??[]}));
    } catch(secondary){if(primary instanceof Error)Object.defineProperty(primary,"nativePublicationError",{value:secondary});}
    throw primary;
  } finally {
    child.stdout.off("data",data);child.off("close",close);
    if(primary!==undefined)child.stderr?.off("data",stderrData);
    else {
      // Keep a bounded original stderr owner through normal channel shutdown.
      plan.terminalReceipt = originalEnded.then(result=>{
        child.stderr?.off("data",stderrData);
        retain(plan,"native-terminal.json",canonical({schema:"cigar.sdk-native-terminal.v1",pid:child.pid??null,...result,
          stderr:retain(plan,"native-final-stderr.bin",Buffer.concat(stderr)),stderr_observed:stderrObserved,stderr_truncated:stderrObserved>LIMIT,
          cleanup_complete:ended&&stderrObserved<=LIMIT,release_qualified:false}));
      });
      void plan.terminalReceipt.catch(()=>undefined);
    }
  }
}

export async function finishNativeReceipt(plan: NativePlan): Promise<void> {if(plan.terminalReceipt)await plan.terminalReceipt;}

export function nativeInitialAttempt(plan: NativePlan, frame: Buffer): Record_ {
  check(plan.end);
  const attempt: Record_={sdk_init:true,bytes:frame.length,sha256:hash(frame),started_ns:clock().toString(),accepted_bytes:null,error_class:null};
  (plan.writes??=[]).push(attempt);return attempt;
}
export function finishNativeInitialAttempt(plan: NativePlan,attempt: Record_,error: Error|null|undefined): void {
  attempt.finished_ns=clock().toString();attempt.accepted_bytes=error?null:attempt.bytes;attempt.error_class=error?.name??null;
  retain(plan,"first-init-attempt.json",canonical(attempt));
}
export const nativeCanonical = canonical;
export const nativeDecode = decode;
export const nativeWireDecode = decodeWire;

export const nativeCleanupDeadline = cleanupEnd;
export const nativeBounded = bounded;
export function retainNativeClose(plan: NativePlan,child: NativeChild,error: unknown): void {
  retain(plan,"native-close.json",canonical({schema:"cigar.sdk-native-close.v1",pid:child.pid??null,code:child.exitCode,signal:child.signalCode,
    original_cleanup_deadline_ns:cleanupEnd(plan).toString(),primary_class:error instanceof Error?error.name:null,
    cleanup_complete:error===undefined&&(child.exitCode!==null||child.signalCode!==null)&&child.stdout.readableEnded&&(child.stderr===null||child.stderr.readableEnded),release_qualified:false}));
}
