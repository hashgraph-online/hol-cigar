/** Installed SDK copied-store activation; never fabricates historical handles. */
import {readFileSync, realpathSync} from 'node:fs';
import {join} from 'node:path';
import {pathToFileURL} from 'node:url';
const body=readFileSync(process.argv[2]);
if(body.length>65536)throw Error('ActivationConfigurationBound');
const config=JSON.parse(body.toString('utf8'));
const entry=realpathSync(join(config.sdk,'context-api.js'));
if(entry!==join(config.sdk,'context-api.js'))throw Error('ActivationInstalledImportRequired');
const {LocalContextBroker,LocalContextClient}=await import(pathToFileURL(entry).href);
const observations=[];
const publicError=error=>{
 if(error===null)return null;
 const name=error.constructor.name,code=typeof error.code==='string'&&/^[A-Za-z0-9_.]{1,128}$/.test(error.code)?error.code:name;
 return {class:name,code};
};
for(let attempt=0;attempt<1;attempt++){
 const options={workerPath:config.worker,timeoutMs:10000,graph:{max_documents:4},
  storage:{directory:config.directory,create_directory:false,max_database_bytes:8*1024**2,
   max_checkpoint_bytes:1024**2,max_journal_records:3},
  ...(config.codec===3?{storageMode:'sqlite-rows.v1'}:{})};
 let broker,primary=null,secondary=null,row={};
 try{
  broker=await LocalContextBroker.create('fixture',options);
  const sources={};for(const source of ['a','b'])sources[source]={revision:await broker.sourceRevision(source),provenance:await broker.provenance(source)};
  row={epoch:broker.capabilities().epoch,sources};
  const connection=await broker.grant({id:'copied-store-observer',allowed_sources:['b'],writable_sources:[],policy_revision:'synthetic-copy-only'},{limits:{max_proposal_documents:4}});
  const client=new LocalContextClient(connection,{timeoutMs:10000});
  let counterevidenceRefusal=null;
  try{await client.compile({query:'',required:['two'],allowed:['two'],max_tokens:1024,max_blocks:1});}
  catch(error){counterevidenceRefusal=error.code??error.constructor.name;}
  row.counterevidence_refusal=counterevidenceRefusal;
  if(counterevidenceRefusal!=='RequiredUnavailable')throw Error('CopiedCounterevidenceClosureRequired');
  const context=await client.compile({query:'',required:['independent'],allowed:['independent'],max_tokens:1024,max_blocks:1});
  row.blocks=context.context.snapshot.blocks;await client.forgetTicket(context.ticket);
  const stale=await broker.grant({id:'copied-store-stale-observer',allowed_sources:['a'],writable_sources:[],policy_revision:'synthetic-copy-only'},{limits:{max_proposal_documents:4}});
  let refusal=null;try{await new LocalContextClient(stale,{timeoutMs:10000}).compile({query:'',required:['one'],allowed:['one'],max_tokens:1024,max_blocks:1});}
  catch(error){refusal=error.code??error.constructor.name;}
  row.dependency_refusal=refusal;if(refusal!=='Stale')throw Error('CopiedDependencyUncertaintyRequired');
 }catch(error){primary=error;}
 finally{
  const start=process.hrtime.bigint(),end=start+5000000000n;
  let complete=false;
  try{if(broker!==undefined){await broker.closeGracefully({timeoutMs:Number(end-process.hrtime.bigint())/1e6});complete=true;}}
  catch(error){secondary=error;if(primary===null)primary=error;}
  const finish=process.hrtime.bigint();row.cleanup={started_ns:String(start),original_end_ns:String(end),finished_ns:String(finish),performed:broker!==undefined,complete};
  if(primary===null&&(!complete||finish>end))primary=Error('ActivationOriginalCleanupRequired');
 }
 observations.push(row);
 if(primary!==null){
  console.log(JSON.stringify({schema:'cigar.copied-store-sdk-activation.v2',sdk:'node',codec:config.codec,
   status:'error',observations,primary:publicError(primary),cleanup_secondary:publicError(secondary),
   old_authority_rejection_qualified:false,release_qualified:false}));
  throw primary;
 }
}
console.log(JSON.stringify({schema:'cigar.copied-store-sdk-activation.v2',sdk:'node',codec:config.codec,status:'ok',
 observations,old_authority_rejection_qualified:false,release_qualified:false}));
