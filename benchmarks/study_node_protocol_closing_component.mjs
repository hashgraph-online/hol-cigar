// Real Node parent / Python capsule / monitor components; no signed-study authority.
import {spawn} from 'node:child_process';
import {readFileSync,writeFileSync,openSync,closeSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {ResourceBridge} from './durable_acceptance_actor.mjs';
import {closingSourceBytes,closingCapsule,disposeStudyProtocol} from './provider_study_protocol_client.mjs';
const config=JSON.parse(readFileSync(process.argv[2],'utf8')),root=config.root;
const record={schema:'cigar.node-protocol-closing-component.v1',mode:config.mode,children:[],monitor:null,primary:null,cleanup_error_class:null,release_qualified:false};
const clock=()=>process.hrtime.bigint();
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function until(promise,end){let timer;try{if(clock()>=end)throw new Error('OriginalComponentMonitorCleanupDeadline');return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('OriginalComponentMonitorCleanupDeadline')),Math.max(1,Number((end-clock())/1000000n)));})]);}finally{clearTimeout(timer);}}
let resources=null,child=null,ended=null,terminal=null,identity=null,stdout=null,stderr=null;
try{
  const selected={protocol:{sources:[config.helper]}};
  if(config.mode==='source-tamper'){const bytes=readFileSync(config.helper.path);bytes[0]=bytes[0]===35?32:35;writeFileSync(config.helper.path,bytes,{mode:0o600});}
  const helper=closingSourceBytes(selected,clock()+5000000000n);
  const admitted={output:root,snapshot_python:config.python.path,execution:{observer:{interval_ns:10000000,max_gap_ns:5000000000,max_records:10000,max_bytes:2097152},pressure:{specification:config.pressure},pressure_output:join(root,'pressure-output'),runtime_bindings:{node:config.node},execution_registration:config.execution_registration}};
  if(config.mode==='positive'){
    record.private_flag_refusals=[];
    for(const [label,flag] of [['null',null],['number',1],['string','true']]){
      const output=join(root,'invalid-private-'+label);
      let refusal=null;
      try{new ResourceBridge({...admitted,output},spawn,flag);}catch(error){refusal=error.message;}
      if(refusal!=='ExplicitPrivateResourceControlsRequired'||existsSync(output))throw new Error('PrivateFlagMustRefuseBeforeEffects');
      record.private_flag_refusals.push({label,error:refusal,output_created:false});
    }
  }
  resources=new ResourceBridge(admitted,spawn,true);
  stdout=openSync(join(root,'protocol.stdout'),'wx',0o600);stderr=openSync(join(root,'protocol.stderr'),'wx',0o600);
  child=spawn(config.command[0],config.command.slice(1),{stdio:['pipe',stdout,stderr],shell:false});
  closeSync(stdout);stdout=null;closeSync(stderr);stderr=null;
  ended=new Promise(resolve=>child.once('close',(code,signal)=>{terminal={code,signal};resolve(terminal);}));
  child.on('error',error=>{record.primary??=error.message;});child.stdin.on('error',error=>{record.primary??=error.message;});
  identity=resources.register('protocol-0',child,config.python);
  const gateIdentity=config.mode==='stale-birth'?{...identity,birth_id:'f'.repeat(64)}:identity;
  const source=readFileSync(config.source.path);
  const packet=closingCapsule(Buffer.alloc(0),source,helper,child,gateIdentity,resources,'protocol-0');
  writeFileSync(join(root,'original-capsule.raw'),packet,{flag:'wx',mode:0o600});
  if(config.mode==='late-helper-mutation')writeFileSync(config.helper.path,"raise RuntimeError('LateHelperMustNotExecute')\n",{mode:0o600});
  if(config.mode==='ack-loss'){
    resources.child.kill('SIGKILL');record.monitor_killed_before_input=true;
    await until(resources.closed,clock()+5000000000n);
  }
  if(config.mode==='refused-before-input'){
    record.input_delivered=false;
  }else{
    await new Promise((resolve,reject)=>child.stdin.end(packet,error=>error?reject(error):resolve()));
    record.input_delivered=true;record.input_bytes=packet.length;
    const operationEnd=clock()+120000000000n;
    while(terminal===null&&clock()<operationEnd)await wait(5);
    if(terminal===null)throw new Error('OriginalComponentOperationDeadline');
    if(terminal.code!==0||terminal.signal!==null)record.primary??='OriginalComponentTerminalFailure';
  }
}catch(error){resources??=error.resourceBridge??null;record.primary??=error.message;record.primary_class=error.constructor.name;}
finally{
  if(stdout!==null)closeSync(stdout);if(stderr!==null)closeSync(stderr);
  if(child){
    try{const cleanup=await disposeStudyProtocol(child,ended,terminal,resources,'protocol-0',identity,clock()+5000000000n);terminal=cleanup.terminal;record.cleanup_error_class=cleanup.cleanupError;record.cleanup_end_ns=cleanup.cleanupEnd.toString();}
    catch(error){record.cleanup_error_class??=error.constructor.name;record.primary??=error.message;}
    record.children.push({pid:child.pid,terminal,identity,input_delivered:record.input_delivered??false});
  }
  if(resources){
    try{record.resources=await resources.close();}catch(error){record.monitor_cleanup_error_class=error.constructor.name;}
    if(resources.child){
      let monitorTerminal=null;const monitorCleanupEnd=clock()+5000000000n;
      try{if(record.monitor_cleanup_error_class)resources.child.kill('SIGKILL');monitorTerminal=await until(resources.closed,monitorCleanupEnd);}
      catch(error){record.monitor_cleanup_error_class??=error.constructor.name;try{resources.child.kill('SIGKILL');monitorTerminal=await until(resources.closed,monitorCleanupEnd);}catch(secondary){record.monitor_cleanup_secondary_class=secondary.constructor.name;}}
      record.monitor_cleanup_end_ns=monitorCleanupEnd.toString();
      record.monitor={pid:resources.child.pid,terminal:monitorTerminal};
    }
  }
  record.finished_ns=clock().toString();
  writeFileSync(join(root,'node-component-result.json'),JSON.stringify(record)+'\n',{flag:'wx',mode:0o600});
}
