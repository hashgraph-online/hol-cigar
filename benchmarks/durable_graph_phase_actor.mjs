/** Synthetic-only permanent graph phase actor, no mutation retries. */
import {readFileSync,realpathSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {spawnSync} from "node:child_process";
const input=readFileSync(0);
if(input.length>4*1024*1024||input.at(-1)!==10)throw Error("BoundedConfigurationRequired");
const config=JSON.parse(input);
const entry=realpathSync(join(config.sdk,"context-api.js"));
const {LocalContextBroker,LocalContextClient,LocalBrokerConnection,LocalBrokerError}=await import(pathToFileURL(entry).href);
const raw={status:"error",operations:[],snapshots:[],refusals:[],sdk_loaded_from:entry,restore:null};
const options={workerPath:config.worker,timeoutMs:30000,graph:{max_documents:8},storage:{directory:config.directory,create_directory:true,max_journal_records:3},...(config.variant==="candidate"?{storageMode:"sqlite-rows.v1"}:{})};
let broker;let stage="initialization";
const equal=(a,b)=>JSON.stringify(Object.entries(a).sort())===JSON.stringify(Object.entries(b).sort());
async function grant(id,sources){return broker.grant({id,allowed_sources:sources,policy_revision:"graph-phase"},{limits:{max_proposal_documents:8}});}
async function refuse(label,action){
  try{await action();}catch(error){if(!(error instanceof LocalBrokerError))throw error;raw.refusals.push({label,code:error.code,dispatched:error.dispatched});const code=label==="old-cas"?"Conflict":label==="old-grant"?"Transport":["hijack","last-reference-hijack","old-ticket"].includes(label)?"AccessDenied":"RequiredUnavailable";if(error.code!==code||error.dispatched!==(code==="Transport"?false:true))throw Error("UnexpectedRefusalDisposition");return;}
  throw Error(`ExpectedRefusal:${label}`);
}
function capture(label){
  const request={database:join(config.directory,"broker.sqlite3"),output:join(config.output,`snapshot-${label}`),label,expected:config.expectations[label],quiescence:{primary_status:"ok",reads_drained:true,proofs_drained:true,next_mutation_blocked:true}};
  writeFileSync(join(config.output,`snapshot-helper-${label}.config.json`),JSON.stringify(request)+"\n",{flag:"wx"});
  const result=spawnSync(config.snapshot_python,["-I","-B",config.snapshot_helper],{input:JSON.stringify(request),timeout:120000,maxBuffer:128*1024,encoding:"utf8"});
  const prefix=join(config.output,`snapshot-helper-${label}`);
  writeFileSync(`${prefix}.stdout`,result.stdout??"",{flag:"wx"});writeFileSync(`${prefix}.stderr`,result.stderr??"",{flag:"wx"});
  if(result.error)throw result.error;
  const record=JSON.parse(result.stdout);raw.snapshots.push(record);
  if(result.status!==0||record.status!=="verified-development-evidence")throw Error("SnapshotRefused");
}
async function context(client,ids,expected){
  const response=await client.compile({query:"",required:ids,max_tokens:16384,max_blocks:8});
  try{
    const observed={};
    for(const block of response.context.snapshot.blocks)for(const citation of block.citations){
      const id=citation.node_id;if(id in observed||!(id in expected)||block.text!==expected[id].text)throw Error("ContextEvidenceMismatch");
      observed[id]={text:block.text,citation};
    }
    if(!equal(Object.fromEntries(Object.keys(observed).map(k=>[k,true])),Object.fromEntries(Object.keys(expected).map(k=>[k,true]))))throw Error("ContextClosureMismatch");
    return observed;
  }finally{await client.forgetTicket(response.ticket);}
}
try{
  broker=await LocalContextBroker.create(config.fixture.domain,options);
  for(const [index,operation] of config.fixture.operations.entries()){
    stage=`operation-${index}`;
    const before={};for(const source of Object.keys(operation.before))before[source]=await broker.sourceRevision(source);
    if(!equal(Object.fromEntries(Object.entries(before).map(([k,v])=>[k,v.version])),Object.fromEntries(Object.entries(operation.before).map(([k,v])=>[k,String(v)]))))throw Error("RegisteredPreconditionMismatch");
    let revisions;
    if(operation.op==="edge")revisions=await broker.setEdge(operation.from,operation.to,operation.kind,operation.present,before);
    else{
      const reply=operation.op==="replace"?await broker.replaceSource(operation.source,before[operation.source],operation.documents,operation.provenance):config.variant==="reference"?await broker.replaceSource(operation.source,before[operation.source],[...operation.documents,...config.fixture.operations[0].documents.filter(d=>d.id!=="a")],operation.provenance):await broker.patchSource(operation.source,before[operation.source],operation.documents,operation.removed,operation.provenance);
      revisions={[operation.source]:reply.revision};
    }
    if(!equal(Object.fromEntries(Object.entries(revisions).map(([k,v])=>[k,v.version])),Object.fromEntries(Object.entries(operation.after).map(([k,v])=>[k,String(v)]))))throw Error("RegisteredResultMismatch");
    raw.operations.push({index,revisions});
    if(operation.op==="edge"&&operation.kind==="requires"&&!operation.present){
      const beforeRefusal={};for(const source of config.fixture.sources)beforeRefusal[source]=await broker.sourceRevision(source);
      await refuse("last-reference-hijack",()=>broker.replaceSource("replacement",beforeRefusal.replacement,[config.fixture.hijack_document],config.fixture.operations[0].provenance));
      const afterRefusal={};for(const source of config.fixture.sources)afterRefusal[source]=await broker.sourceRevision(source);
      if(!equal(beforeRefusal,afterRefusal))throw Error("RefusalMutatedSource");
      raw.last_reference_revisions=afterRefusal;
    }
    if(operation.snapshot){
      const label=operation.snapshot;
      const full=new LocalContextClient(await grant(`full-${label}`,config.fixture.sources),{timeoutMs:30000});
      const narrow=new LocalContextClient(await grant(`narrow-${label}`,["independent"]),{timeoutMs:30000});
      await refuse(`scope-${label}`,()=>narrow.compile({query:"",required:["a"],max_tokens:1024}));
      if(label==="withdrawn"){
        await refuse("withdrawn-required",()=>full.compile({query:"",required:["a"],max_tokens:1024}));
        const zero={};for(const source of config.fixture.sources)zero[source]=await broker.sourceRevision(source);
        await refuse("hijack",()=>broker.replaceSource("replacement",zero.replacement,[config.fixture.hijack_document],operation.provenance));
        const after={};for(const source of config.fixture.sources)after[source]=await broker.sourceRevision(source);raw.hijack_revisions={before:zero,after};if(!equal(after,zero))throw Error("RefusalMutatedSource");
      }else raw[`${label}_context`]=await context(full,["a","c","b"],Object.fromEntries(config.expectations[label].state.documents.map(d=>[d.id,d])));
      capture(label);
    }
  }
  stage="recovery";
  const oldRevision=await broker.sourceRevision("left");const connection=await grant("old-owner",config.fixture.sources);
  const oldClient=new LocalContextClient(connection,{timeoutMs:30000});const oldTicket=(await oldClient.compile({query:"",required:["c"],max_tokens:1024})).ticket;const oldConfig=connection.export();
  await broker.close();broker=await LocalContextBroker.create(config.fixture.domain,options);
  const fresh=new LocalContextClient(await grant("fresh-owner",config.fixture.sources),{timeoutMs:30000});
  const narrow=new LocalContextClient(await grant("narrow-restored",["independent"]),{timeoutMs:30000});
  await refuse("scope-restored-closed",()=>narrow.compile({query:"",required:["a"],max_tokens:1024}));
  const recovered=await context(fresh,["a","c","b"],Object.fromEntries(config.expectations.updated.state.documents.map(d=>[d.id,d])));
  const current=await broker.sourceRevision("left");if(current.version!=="8"||oldRevision.version!=="8"||current.epoch===oldRevision.epoch)throw Error("RecoveryRevisionMismatch");
  await refuse("old-cas",()=>broker.replaceSource("left",oldRevision,[],config.fixture.operations[0].provenance));
  const stale=new LocalContextClient(LocalBrokerConnection.fromConfig({...oldConfig,port:(await broker.capabilities()).port}),{timeoutMs:5000});
  await refuse("old-grant",()=>stale.compile({query:"",max_tokens:1024}));await refuse("old-ticket",()=>fresh.explain(oldTicket));
  raw.restore={old_revision:oldRevision,current_revision:current,context:recovered};raw.status="ok";
}catch(error){raw.error={class:error.constructor.name,code:typeof error.code==="string"?error.code:null,stage};}
finally{
  if(broker)try{await broker.close();raw.owner_closed=true;if(raw.status==="ok")capture("restored-closed");}catch(error){raw.cleanup_error={class:error.constructor.name,code:typeof error.code==="string"?error.code:null,stage:"cleanup"};raw.status="error";}
  process.stdout.write(JSON.stringify(raw)+"\n");
}
process.exitCode=raw.status==="ok"?0:1;
