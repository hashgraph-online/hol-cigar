// Accelerated single-client memory diagnosis. No inspector, forced GC or heap snapshot.
import {createInterface} from "node:readline";
import {createHash} from "node:crypto";
import {validCitation} from "./citation_oracle.mjs";
import {pathToFileURL} from "node:url";
import {appendFileSync,writeFileSync,statSync} from "node:fs";
import {join,isAbsolute} from "node:path";
import {resourceSample} from "./node_resources.mjs";
const [sdkFile,output]=process.argv.slice(2);
if(process.argv.length!==4 || !isAbsolute(sdkFile) || !isAbsolute(output)) throw Error("ExplicitInputsRequired");
const {LocalBrokerConnection,LocalContextClient}=await import(pathToFileURL(sdkFile).href);
const lines=createInterface({input:process.stdin,crlfDelay:Infinity});
const input=lines[Symbol.asyncIterator]();
const first=await input.next();
if(first.done || Buffer.byteLength(first.value)>4*1024**2) throw Error("InitialControlRequired");
const config=JSON.parse(first.value);
const client=new LocalContextClient(LocalBrokerConnection.fromConfig(config.connection),{timeoutMs:30000,maxPending:4});
const expected=new Map(config.required_documents.map(d=>[d.id,d]));
const samplesPath=join(output,"samples.jsonl");
writeFileSync(samplesPath,'',{flag:'wx',mode:0o600});
let cycles=0;
const total=config.phase_cycles.reduce((a,b)=>a+b,0);
if(!config.phase_cycles.every(x=>Number.isSafeInteger(x)&&x>0)||!Number.isSafeInteger(config.sample_every)||config.sample_every<1)throw Error("RegisteredCyclesRequired");
function sample(){
 const result=resourceSample();
 // Default harness allocation counters are synthetic zeros, not independent retention.
 result.resource_counters_observed=false;
 result.forced_gc=false;result.profiler=false;
 const d=typeof client.diagnostics==="function"?client.diagnostics():null;
 result.client_lifecycle=d===null?null:{pending:d.pending,max_pending:d.max_pending,cleanup_failures:d.cleanup_failures};
 if(d!==null && (d.pending!==0 || d.cleanup_failures!==0))throw Error("UnexpectedPendingOrCleanup");
 if(result.memory_bytes.rss>512*1024**2)throw Error("DiagnosticRssLimit");
 return result;
}
function retainSample(){
 const result={cycles,elapsed_ns:process.hrtime.bigint().toString(),sample:sample()};
 const body=JSON.stringify(result)+'\n';
 if(Buffer.byteLength(body)>65536||statSync(samplesPath).size+Buffer.byteLength(body)>8*1024**2)throw Error('SampleOutputLimit');
 appendFileSync(samplesPath,body);return result;
}
function check(context){
 const snapshot=context.context.snapshot,selected=new Set();
 for(const block of snapshot.blocks)for(const citation of block.citations){
  const d=expected.get(citation.node_id);
  if(!d || selected.has(d.id) || block.text!==d.text || citation.source!==d.source)throw Error("EvidenceMismatch");
  if(!validCitation(d,citation))throw Error("CitationDigestOrLineMismatch");
  selected.add(d.id);
 }
 if(selected.size!==expected.size || snapshot.stats.documents!==config.scope_documents ||
    snapshot.stats.rendered_tokens>config.request.max_tokens)throw Error("ScopeOrBudgetMismatch");
 return createHash("sha256").update(context.rendered).digest("hex");
}
async function phase(count){
 let digest=null;
 const start=performance.now();
 for(let i=0;i<count;i++){
  const context=await client.compile(config.request);
  try{const d=check(context);if(digest!==null && digest!==d)throw Error("ContextDrift");digest=d;}
  finally{await client.forgetTicket(context.ticket);}
  cycles++;if(cycles%config.sample_every===0)retainSample();
 }
 return {cycles,rendered_sha256:digest,elapsed_ms:performance.now()-start};
}
async function emit(value){
 const body=JSON.stringify(value)+"\n";
 if(Buffer.byteLength(body)>65536)throw Error("ObservationLimit");
 await new Promise((resolve,reject)=>process.stdout.write(body,e=>e?reject(e):resolve()));
}
try{
 const initial=retainSample();
 await emit({status:"ready",pid:process.pid,runtime:process.version,initial:initial.sample,forced_gc:false,profiler:false,release_qualified:false});
 for await(const line of input){
  if(Buffer.byteLength(line)>65536)throw Error("ControlLimit");
  const command=JSON.parse(line);
  if(command.op==="close"){
   if(cycles!==total)throw Error('CompleteEqualCallCountRequired');
   const final=retainSample();
   await emit({status:"closed",cycles,final_sample:final.sample,samples:{name:'samples.jsonl',bytes:statSync(samplesPath).size},forced_gc:false,profiler:false});break;
  }
  if(command.op!=="phase" || !config.phase_cycles.includes(command.count) || cycles+command.count>total)throw Error("RegisteredPhaseRequired");
  const result=await phase(command.count);
  await emit({status:"ok",...result,sample:sample(),forced_gc:false,profiler:false,release_qualified:false});
 }
}finally{lines.close();}
