// Private acceptance actor primitives. No default collectors or execution admission.
import {createHash} from "node:crypto";
import {readFileSync,readSync,writeFileSync,openSync,closeSync,statSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

const fail = code => {throw new Error(code);};
const canonical=value=>JSON.stringify(value,(_key,item)=>item&&typeof item==="object"&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const stamp = () => process.hrtime.bigint().toString();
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
export async function mutate(owner,variant,planned,raw,clock=stamp) {
  if(!["reference","candidate"].includes(variant))fail("ExplicitActorVariantRequired");
  const intent=planned.intent, before=await owner.sourceRevision(intent.source);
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
export async function read(client,document,clock=stamp) {
  const started=String(clock()), context=await client.compile({query:"",required:[document.id],max_tokens:512,max_blocks:1});
  const finished=String(clock());
  let primary=null,witness;
  try{witness=compactContext(context,[document]);}catch(error){primary=error;throw error;}
  finally{try{await client.forgetTicket(context.ticket);}catch(error){if(!primary)throw error;}}
  return {status:"ok",started_ns:started,finished_ns:finished,cleanup_finished_ns:String(clock()),witness};
}
export async function grant(owner,id,sources) {
  return await owner.grant({id,allowed_sources:sources,policy_revision:"acceptance-v1"},{limits:{max_proposal_documents:8}});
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
  const options={workerPath:config.worker.path,timeoutMs:120000,graph:{max_documents:config.documents+1},storage:{directory:admitted.output+"/store",create_directory:true,max_journal_records:3},...(config.variant==="candidate"?{storageMode:"sqlite-rows.v1"}:{})};
  const raw={status:"error",updates:[],reads:[],snapshots:[],phase_actions:[],restore:null,primary_mutation_retry:false,release_qualified:false,performance_qualified:false};
  let owner=null,stage="initialize";
  try{
    owner=await sdk.LocalContextBroker.create(domain,options);
    raw.process_observation=await hooks.process_observation(owner);
    const initial=await backend.state(0);
    await seed(owner,initial.state,recipe.seed_versions);
    const selected=[initial.state.documents[19],initial.state.documents.at(-1),initial.state.documents[19],initial.state.documents.at(-1)];
    const clients=await Promise.all(selected.map(async(doc,index)=>new sdk.LocalContextClient(await grant(owner,"acceptance-reader-"+index,[doc.source]),{timeoutMs:120000})));
    raw.snapshots.push(await backend.capture("seeded",0,null));
    for(let index=0;index<38;index++){
      const planned=await backend.mutation(index),phase=planned.intent.phase;
      if([2,14,26].includes(index)){
        stage="phase-"+phase;const action=await hooks.phase(phase,owner);
        if(action.status!=="verified"||action.phase!==phase)fail("ActualPhaseActionRequired");raw.phase_actions.push(action);
      }
      stage="mutation-"+index;
      // Start actual reads without artificial padding, retain rejected read outcomes too.
      const readers=index<2?[]:clients.map((client,i)=>read(client,selected[i]).then(value=>({ok:true,value}),error=>({ok:false,error})));
      let witness=null,mutationFailure=null;
      try{witness=await mutate(owner,config.variant,planned,raw);}catch(error){mutationFailure=error;}
      const mutationStage=stage;
      stage="read-drain-"+index;const drained=await Promise.all(readers);
      for(const result of drained){if(result.ok)raw.reads.push({update_index:index,...result.value});else raw.reads.push({update_index:index,status:"error",...errorWitness(result.error)});}
      if(mutationFailure){stage=mutationStage;throw mutationFailure;}
      const failed=drained.find(result=>!result.ok);if(failed)throw failed.error;
      witness.read_overlap_count=drained.filter(({value})=>BigInt(value.started_ns)<BigInt(witness.finished_ns)&&BigInt(value.finished_ns)>BigInt(witness.started_ns)).length;
      if(index>=2&&witness.read_overlap_count===0)fail("ActualReadOverlapNotObserved");
      stage="counter-"+index;let counter=null;
      if(config.variant==="candidate"){counter=(await owner.storageDiagnostics()).last_commit.application_bytes;if(!Number.isSafeInteger(counter)||counter<0)fail("ActualNativeCounterRequired");}
      stage="snapshot-"+index;raw.snapshots.push(await backend.capture(`ack-${String(index+1).padStart(2,"0")}`,index+1,counter));witness.accounting_eligible=true;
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

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  // Importing the module for strict contract tests never loads an SDK or stdin.
  const bytes=Buffer.alloc(16*1024+1);let length=0;
  while(length<bytes.length){const count=readSync(0,bytes,length,bytes.length-length,null);if(!count)break;length+=count;}
  if(length>16*1024)fail("ActorInputBound");
  // No SDK is imported at the intentionally unavailable standalone entrypoint.
  JSON.parse(bytes.subarray(0,length).toString("utf8"));
  fail("FunctionalAcceptanceHooksUnavailable");
}
