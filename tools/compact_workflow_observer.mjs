/** SDK-free persistent development transport. No authority/acceptance verdict. */
import {createHash,randomBytes} from "node:crypto";
import {closeSync,existsSync,openSync,writeFileSync,writeSync} from "node:fs";
import {join} from "node:path";
export const PROFILE="cigar.development-independent-observer.v1",ROLE="protocol-512",MAX_FRAME=4*1024**2;
function ordered(value){if(Array.isArray(value))return value.map(ordered);if(value!==null&&typeof value==="object")return Object.fromEntries(Object.keys(value).sort().map(key=>[key,ordered(value[key])]));return value;}
export function encoded(value){return Buffer.from(JSON.stringify(ordered(value))+"\n");}
const sha=raw=>createHash("sha256").update(raw).digest("hex");
function decode(raw){if(raw.length>MAX_FRAME||raw.at(-1)!==10)throw new Error("ObserverFrameBound");const value=JSON.parse(raw.toString("utf8"));if(!encoded(value).equals(raw)||!value||Array.isArray(value)||typeof value!=="object")throw new Error("ObserverCanonicalEnvelope");return value;}
function closed(value,fields){if(!value||Array.isArray(value)||typeof value!=="object"||Object.keys(value).sort().join(",")!==[...fields].sort().join(","))throw new Error("ObserverClosedEnvelope");return value;}
async function bounded(promise,at){let timer;const remaining=Number(at-process.hrtime.bigint())/1e6;if(remaining<=0)throw new Error("ObserverOriginalDeadline");try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error("ObserverOriginalDeadline")),remaining);})]);}finally{clearTimeout(timer);}}
export class ObserverClient{
 constructor(value,configPath,digest,resources,spawn,publish,parentPid,output){
  Object.assign(this,{value,configPath,digest,resources,spawn,publish,parentPid,output,serial:0,busy:false,closingDeadline:null,cleanupSerial:0,failure:null,closed:false,child:null,identity:null,buffer:Buffer.alloc(0),pending:null,stderrBytes:0,errorFd:null});
  this.receipt={profile:PROFILE,role:ROLE,requests:[],cleanup_complete:false};
 }
 fail(error){this.failure??=error;this.pending?.reject(this.failure);this.pending=null;}
 async start(){
  if(!["darwin","linux"].includes(process.platform))throw new Error("DevelopmentObserverPlatformUnavailable");
  if(this.failure||this.child)throw new Error("ObserverStickyTerminal");
  const gate=join(this.output,"observer.spawn-gate.json");
  try{
   this.errorFd=openSync(join(this.output,"observer.stderr"),"wx",0o600);
   this.child=this.spawn(this.value.snapshot_python,["-I","-B",this.value.control,"--development-observer-gated",gate],{stdio:["pipe","pipe","pipe"]});
   this.ended=new Promise(resolve=>this.child.once("close",(code,signal)=>resolve({code,signal})));
   this.child.on("error",error=>this.fail(error));this.child.stdin.on("error",error=>this.fail(error));this.child.stdout.on("error",error=>this.fail(error));this.child.stderr.on("error",error=>this.fail(error));
   this.child.stdout.on("data",raw=>{
    if(this.failure)return;
    if(this.buffer.length+raw.length>MAX_FRAME){this.fail(new Error("ObserverFrameBound"));return;}
    this.buffer=Buffer.concat([this.buffer,raw]);this.deliver();
   });
   this.child.stdout.on("end",()=>{if(!this.closed)this.fail(new Error("ObserverOriginalEOF"));});
   this.child.stderr.on("data",raw=>{const allowed=Math.min(raw.length,128*1024-this.stderrBytes);try{if(this.errorFd!==null)writeSync(this.errorFd,raw.subarray(0,allowed));this.stderrBytes+=allowed;if(allowed!==raw.length)this.fail(new Error("ObserverStderrBound"));}catch(error){this.fail(error);}});
   this.identity=this.resources.register(ROLE,this.child,this.value.snapshot_runtime);this.receipt.pid=this.child.pid;this.receipt.original_identity=this.identity;this.receipt.argv=[this.value.snapshot_python,"-I","-B",this.value.control,"--development-observer-gated",gate];
   this.publish(gate,{pid:this.child.pid,parent_pid:this.parentPid,identity:this.identity,monitor_directory:this.resources.directory,role:ROLE,completion_profile:"compact-copy-maintenance-resume.v4",transport_profile:PROFILE,config:this.configPath,config_sha256:this.digest});
   const ready=decode(await this.read(process.hrtime.bigint()+5000000000n));
   const expected={schema:PROFILE,kind:"ready",pid:this.child.pid,birth_id:this.identity.birth_id,parent_pid:this.parentPid};
   if(!encoded(ready).equals(encoded(expected))||this.buffer.length)throw new Error("ObserverOriginalReadyIdentity");this.receipt.ready=ready;
  }catch(error){this.fail(error);await this.abort();throw error;}
 }
 deliver(){if(!this.pending)return;const end=this.buffer.indexOf(10);if(end<0)return;const raw=this.buffer.subarray(0,end+1);this.buffer=this.buffer.subarray(end+1);const pending=this.pending;this.pending=null;pending.resolve(raw);}
 async read(at){if(this.failure)throw this.failure;if(this.pending)throw new Error("ObserverConcurrentRead");const promise=new Promise((resolve,reject)=>{this.pending={resolve,reject};this.deliver();});return bounded(promise,at);}
 async request(operation,args,until=null,closing=false){
  if(this.failure||this.closed)throw new Error("ObserverStickyTerminal");
  if(this.busy)throw new Error("ObserverConcurrentRequest");
  if(this.buffer.length){this.fail(new Error("ObserverOriginalIdleOutput"));await this.abort(this.closingDeadline);throw this.failure;}
  this.busy=true;
  const at=until??(process.hrtime.bigint()+60000000000n),nonce=randomBytes(32).toString("hex");
  const envelope={schema:PROFILE,kind:closing?"close":"request",serial:this.serial++,nonce,deadline_ns:String(at),request:{config:this.configPath,config_sha256:this.digest,operation,arguments:args}},raw=encoded(envelope);
  const record={serial:envelope.serial,operation,nonce,request_sha256:sha(raw),pid:this.child.pid,birth_id:this.identity.birth_id,status:"pending"};this.receipt.requests.push(record);
  try{
   if(raw.length>MAX_FRAME)throw new Error("ObserverFrameBound");
   await bounded(new Promise((resolve,reject)=>this.child.stdin.write(raw,error=>error?reject(error):resolve())),at);
   const reply=closed(decode(await this.read(at)),["schema","kind","serial","nonce","request_sha256","pid","birth_id","parent_pid","body"]);
   const expected={schema:PROFILE,kind:"response",serial:record.serial,nonce,request_sha256:sha(raw),pid:this.child.pid,birth_id:this.identity.birth_id,parent_pid:this.parentPid};
   if(this.buffer.length||Object.entries(expected).some(([key,value])=>reply[key]!==value)||!reply.body||Array.isArray(reply.body)||typeof reply.body!=="object")throw new Error("ObserverOriginalResponseBinding");
   if(process.hrtime.bigint()>=at)throw new Error("ObserverOriginalDeadline");
   record.status="verified-response";if(closing)this.closed=true;return reply.body;
  }catch(error){record.status="failed";this.fail(error);await this.abort(this.closingDeadline);throw error;}finally{this.busy=false;}
 }
 async close(){
  if(this.failure)throw new Error("ObserverStickyTerminal");if(this.closed)return;
  this.closingDeadline=process.hrtime.bigint()+5000000000n;
  try{
   const reply=await this.request("observer-close",{},this.closingDeadline,true);
   if(!encoded(reply).equals(encoded({status:"observer-closing"})))throw new Error("ObserverClosingReply");
   this.child.stdin.end();const terminal=await bounded(this.ended,this.closingDeadline);
   this.receipt.terminal=terminal;
   if(terminal.code!==0||terminal.signal!==null)throw new Error("ObserverOriginalClosingTerminal");
   this.resources.terminalUntil(ROLE,this.child,terminal,this.closingDeadline);Object.assign(this.receipt,{terminal,terminal_joined:true});
  }catch(error){this.fail(error);throw error;}finally{await this.abort(this.closingDeadline);}
  if(!this.receipt.cleanup_complete){this.fail(new Error("ObserverCleanupIncomplete"));throw this.failure;}
 }
 async abort(until=null){
  const at=until??(process.hrtime.bigint()+5000000000n),errors=[];
  if(this.child){
   try{if(!this.receipt.terminal){if(this.child.exitCode===null&&this.child.signalCode===null){if(this.resources.identities.has(ROLE)&&!existsSync(join(this.resources.directory,ROLE+".ending.json"))){try{this.resources.beginTerminalUntil(ROLE,this.child,at);}catch(error){errors.push(error.constructor.name);}}this.child.kill("SIGKILL");}this.receipt.terminal=await bounded(this.ended,at);}if(this.resources.identities.has(ROLE))this.resources.terminalUntil(ROLE,this.child,this.receipt.terminal,at);}catch(error){errors.push(error.constructor.name);}
   finally{for(const stream of [this.child.stdin,this.child.stdout,this.child.stderr])try{stream.destroy();}catch(error){errors.push(error.constructor.name);}}
  }
  if(this.errorFd!==null){try{closeSync(this.errorFd);}catch(error){errors.push(error.constructor.name);}this.errorFd=null;}
  Object.assign(this.receipt,{cleanup_errors:errors,cleanup_complete:Boolean(this.receipt.terminal)&&errors.length===0});
  if(++this.cleanupSerial<=514){const body=encoded(this.receipt);if(body.length>MAX_FRAME)throw new Error("ObserverReceiptBound");try{writeFileSync(join(this.output,`observer-cleanup-${String(this.cleanupSerial).padStart(4,"0")}.json`),body,{flag:"wx",mode:0o600});}catch(error){Object.assign(this.receipt,{receipt_write_error:error.constructor.name,cleanup_complete:false});}}
 }
}
