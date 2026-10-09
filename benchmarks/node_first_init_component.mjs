// Component executes the exact production spawn adapter and unchanged SDKs.
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {join} from 'node:path';
import {canonical,sha,requireValue} from './provider_recorded_verify.mjs';
import {holdFirstInit} from './provider_node_first_init.mjs';
import {nativeOwnerSpawn,studyNativeOwnerFacade,joinStudyFirstInit} from './durable_acceptance_actor.mjs';
const value=JSON.parse(readFileSync(0,'utf8')),config=JSON.parse(readFileSync(value.config.path,'utf8'));
requireValue(sha(readFileSync(value.config.path))===value.config.sha256,'NodeComponentConfigChanged');
const selected=config[value.variant];
for(const pin of selected.sdk_files){const raw=readFileSync(pin.path);requireValue(raw.length===pin.bytes&&sha(raw)===pin.sha256,'OriginalNodeSdkChanged');}
const bootstrap=JSON.parse(readFileSync(value.bootstrap_path,'utf8'));if(value.mode==='default'){delete bootstrap.first_init;delete bootstrap.first_init_reopens;}const original=childProcess.spawn,handles=[],calls=[];
const resources={identities:new Map(),beginTerminal(role,child,end){calls.push({operation:'closing',role,pid:child.pid,original_cleanup_end_ns:end.toString()});},terminal(role,child,terminal,end){calls.push({operation:'terminal',role,pid:child.pid,terminal,original_cleanup_end_ns:end.toString()});this.identities.delete(role);},register(role,child,worker,end){requireValue(child.exitCode===null&&child.signalCode===null&&worker.path===selected.worker.path,'ComponentOriginalRegister');calls.push({operation:'register',role,pid:child.pid,original_deadline_ns:end?.toString()??null});this.identities.set(role,{pid:child.pid});return {pid:child.pid};}};
const admitted={config:{worker:selected.worker},study_resource:bootstrap,output:value.records};
let primary=null,active=null,completed=0,firstSuccess=null;
try{
  childProcess.spawn=nativeOwnerSpawn(admitted,original,resources,handles);syncBuiltinESMExports();
  const sdk=await import(pathToFileURL(join(selected.sdk_root,'context-api.js')).href);
  if(['expired','foreign'].includes(value.mode)){
    const child=value.mode==='foreign'?original(process.execPath,['-e','setTimeout(()=>{},60000)'],{stdio:['pipe','pipe','ignore']}):original(selected.worker.path,['--broker'],{stdio:['pipe','pipe','ignore']});
    const record={child,terminal:null};handles.push(record);child.on('error',()=>{});child.stdin.on('error',()=>{});record.closed=new Promise(resolve=>child.once('close',(code,signal)=>{record.terminal={code,signal};resolve(record.terminal);}));
    record.firstInit=holdFirstInit(child,bootstrap.first_init,original,value.records,value.mode==='expired'?process.hrtime.bigint()-1n:process.hrtime.bigint()+5000000000n);
    await new Promise((resolve,reject)=>child.stdin.write(Buffer.from(JSON.stringify({id:1,command:{op:'init',domain:'foreign'}})+'\n'),error=>error?reject(error):resolve()));
    throw new Error('ExpectedNativeRefusalMissing');
  }
  if(value.mode==='publication-collision')writeFileSync(join(value.records,'native-initial-node-first-init.json'),Buffer.from('exclusive collision fixture\n'),{flag:'wx',mode:0o600});
  const count=value.mode==='default'?1:3;
  for(let index=0;index<count;index++){
    const directory=join(value.records,'store');
    if(index===0)requireValue(!existsSync(join(directory,'broker.sqlite3')),'NativeWorkBeforeGrant');
    if(value.mode==='source-drift')bootstrap.first_init.node_client.sha256='0'.repeat(64);
    const database=join(directory,'broker.sqlite3');writeFileSync(join(value.records,['native-initial','native-maintenance','native-final'][index]+'-before.json'),canonical({database_exists:existsSync(database),database_sha256:existsSync(database)?sha(readFileSync(database)):null}),{flag:'wx',mode:0o600});
    active=await sdk.LocalContextBroker.create('node-first-init-component',{workerPath:selected.worker.path,timeoutMs:120000,...(value.variant==='candidate'?{storageMode:'sqlite-rows.v1'}:{}),storage:{directory,create_directory:true,max_journal_records:3,max_checkpoint_bytes:1048576,max_database_bytes:3145728}});
    requireValue(existsSync(join(directory,'broker.sqlite3')),'ActualInitDatabaseRequired');
    if(value.mode==='replay'){
      const row=handles.at(-1);firstSuccess=row.firstInit.record;
      row.firstInit=holdFirstInit(row.child,bootstrap.first_init,original,value.records,BigInt(firstSuccess.original_deadline_ns));
      await new Promise((resolve,reject)=>row.child.stdin.write(Buffer.from(JSON.stringify({id:99,command:{op:'init',domain:'replay'}})+'\n'),error=>error?reject(error):resolve()));
      throw new Error('ExpectedReplayRefusalMissing');
    }
    const closing=handles.at(-1);if(closing.firstInit){closing.closeWitness={role:['native-initial','native-maintenance','native-final'][index],outcome:'pending'};await studyNativeOwnerFacade(active,closing,closing.closeWitness.role,resources,[],closing.closeWitness).close();}else await active.close();active=null;const terminal=await handles.at(-1).closed;requireValue(terminal.code===null&&terminal.signal==='SIGKILL','OriginalNodeAbortiveCloseTerminal');completed++;
  }
}catch(error){primary={class:error.constructor.name,code:error.code??null,message:error.message,outcome:error.outcome??null,dispatched:error.dispatched??null};}
finally{
  childProcess.spawn=original;syncBuiltinESMExports();
  const end=process.hrtime.bigint()+5000000000n;
  if(active)try{await active.close();}catch(error){calls.push({operation:'owner-close-error',error_class:error.constructor.name});}
  for(const record of handles){if(record.firstInit){record.settlementWitness={operation:'component-first-init-settlement',pid:record.child.pid};await joinStudyFirstInit(record,record.settlementWitness);}const cleanupEnd=record.studyCloseEnd??end;if(record.terminal===null)try{record.child.kill('SIGKILL');}catch(error){calls.push({operation:'kill-error',pid:record.child.pid,error_class:error.constructor.name});}
    let timer;try{await Promise.race([record.closed,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('OwnedCleanupDeadline')),Math.max(1,Number((cleanupEnd-process.hrtime.bigint())/1000000n)));})]);}catch(error){record.cleanup_error_class=error.constructor.name;}finally{clearTimeout(timer);}
    for(const stream of [record.child.stdin,record.child.stdout,record.child.stderr])try{stream?.destroy();}catch(error){record.cleanup_error_class??=error.constructor.name;}
  }
  const raw={schema:'cigar.node-first-init-component-result.v1',variant:value.variant,mode:value.mode,completed,primary,calls,first_success:firstSuccess,handles:handles.map(row=>({pid:row.child.pid,terminal:row.terminal,cleanup_error_class:row.cleanup_error_class??null,first_init:row.firstInit?.retain()??null,close_witness:row.closeWitness??null,settlement_witness:row.settlementWitness??null})),full_workflow_qualified:false,real_monitor:false,acceptance_authenticated:false};
  const body=Buffer.from(JSON.stringify(raw)+'\n');requireValue(body.length<=2*1024*1024,'ComponentResultBound');writeFileSync(value.result,body,{flag:'wx',mode:0o600});process.exitCode=primary===null?0:1;
}
