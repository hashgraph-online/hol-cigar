// Original child handle and bytes; Node signature verification precedes ROOT ACK and Init.
import {constants,openSync,closeSync,fstatSync,lstatSync,readSync,realpathSync,writeFileSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {canonical,sha,requireValue} from './provider_recorded_verify.mjs';
import {verifyRootBootstrap} from './provider_node_protocol_client.mjs';
const clock=()=>process.hrtime.bigint(),LIMIT=65536;
const equal=(a,b)=>canonical(a).equals(canonical(b));
const check=end=>requireValue(clock()<end,'NodeFirstInitOriginalDeadline');
async function bounded(promise,end){check(end);let timer;try{return await Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('NodeFirstInitOriginalDeadline')),Math.max(1,Number((end-clock())/1000000n)));})]);}finally{clearTimeout(timer);}}
function pinned(pin,end){
  check(end);requireValue(pin&&Object.keys(pin).sort().join(',')==='bytes,path,sha256'&&Number.isSafeInteger(pin.bytes)&&pin.bytes>0&&pin.bytes<=LIMIT&&realpathSync(pin.path)===pin.path,'NodeFirstInitSourcePin');
  const fd=openSync(pin.path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const before=fstatSync(fd,{bigint:true});requireValue(before.isFile()&&before.uid===BigInt(process.getuid())&&before.size===BigInt(pin.bytes)&&[384n,420n].includes(before.mode&511n),'NodeFirstInitSourceFile');
    const raw=Buffer.alloc(pin.bytes+1);let count=0;while(count<raw.length){check(end);const n=readSync(fd,raw,count,raw.length-count,null);if(!n)break;count+=n;}
    const identity=x=>[x.dev,x.ino,x.mode,x.uid,x.size,x.mtimeNs,x.ctimeNs].join(':');requireValue(count===pin.bytes&&sha(raw.subarray(0,count))===pin.sha256&&identity(before)===identity(fstatSync(fd,{bigint:true}))&&identity(before)===identity(lstatSync(pin.path,{bigint:true})),'NodeFirstInitSourceDrift');check(end);
  }finally{closeSync(fd);}
}
function decode(raw){requireValue(raw.every(b=>b<128),'NodeFirstInitAscii');const value=JSON.parse(raw.toString('ascii'));requireValue(canonical(value).equals(raw),'NodeFirstInitCanonical');return value;}
function retain(path,value){requireValue((lstatSync(dirname(path)).mode&511)===448,'NodeFirstInitPrivateDirectory');const raw=canonical(value);requireValue(raw.length<=LIMIT,'NodeFirstInitRecordBound');writeFileSync(path,raw,{flag:'wx',mode:0o600});return {path,bytes:raw.length,sha256:sha(raw)};}
function roleOf(bootstrap){return bootstrap.role??'native-initial';}
const publicErrorCodes=new Set(["NodeFirstInitAscii","NodeFirstInitBoundedSingleFrame","NodeFirstInitCanonical","NodeFirstInitConcurrentWrite","NodeFirstInitDelegateCleanupIncomplete","NodeFirstInitDelegateCommand","NodeFirstInitDelegateEOF","NodeFirstInitDelegateOutputBound","NodeFirstInitEndBeforeTransferComplete","NodeFirstInitNoRenewal","NodeFirstInitOriginalChildExited","NodeFirstInitOriginalCompletion","NodeFirstInitOriginalDeadline","NodeFirstInitOriginalDelegateJoin","NodeFirstInitOriginalDelegateTerminal","NodeFirstInitOriginalHandle","NodeFirstInitOriginalInitRequired","NodeFirstInitOriginalWindow","NodeFirstInitPrivateDirectory","NodeFirstInitRecordBound","NodeFirstInitSignedOriginalChild","NodeFirstInitSourceDrift","NodeFirstInitSourceFile","NodeFirstInitSourcePin"]);
function publicErrorCode(error){return error instanceof SyntaxError?'NodeFirstInitInvalidJson':publicErrorCodes.has(error.message)?error.message:'NodeFirstInitFailure';}
export function firstInitChronology(raw,phase,originalEnd){
 const events=[];let secondary=null,active=null;
 try{requireValue(Buffer.isBuffer(raw)&&raw.length<=4096,'NodeFirstInitDiagnosticBound');for(const line of raw.toString('utf8').split('\n')){if(!line.startsWith('@fi '))continue;
  const row=JSON.parse(line.slice(4));requireValue(canonical(row).equals(Buffer.from(line.slice(4)+'\n')),'NodeFirstInitDiagnosticCanonical');requireValue(Object.keys(row).sort().join(',')===(row.b==='error'?'b,c,e,p,q,s,t':'b,e,p,q,s,t'),'NodeFirstInitDiagnosticSchema');
  requireValue(row.p===phase&&row.q===events.length&&["bootstrap","self","root-pre","reply","root-post","worker","signature","offer-peer","offer","decision","root-ack","ack","derive","open-check","reserve","before-child","authorize","after-child"].includes(row.s)&&['start','finish','error'].includes(row.b)&&typeof row.t==='string'&&/^[1-9][0-9]{0,19}$/.test(row.t)&&typeof row.e==='string'&&/^[1-9][0-9]{0,19}$/.test(row.e)&&BigInt(row.e)<=originalEnd&&(!events.length||BigInt(row.t)>=BigInt(events.at(-1).t)),'NodeFirstInitDiagnosticJoin');
  if(row.b==='error')requireValue(typeof row.c==='string'&&/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(row.c),'NodeFirstInitDiagnosticClass');
  requireValue(!events.length||BigInt(row.e)<=BigInt(events.at(-1).e),'NodeFirstInitDiagnosticNoRenewal');
  if(row.b==='start'){requireValue(active===null,'NodeFirstInitDiagnosticOrder');active=row;}else{requireValue(active!==null&&active.s===row.s&&active.e===row.e,'NodeFirstInitDiagnosticOrder');active=null;}
  requireValue(events.length<32,'NodeFirstInitDiagnosticBound');events.push(row);
 }}catch(error){secondary=error.constructor.name;}
 return {schema:'cigar.first-init-chronology.v1',events,secondary_error_class:secondary};
}
async function delegated(bootstrap,phase,child,end,originalSpawn,record){
  const diagnosticEnd=end;
  for(const pin of bootstrap.sources)pinned(pin,end);pinned(bootstrap.node_client,end);
  const command=bootstrap.node_delegate.command;
  requireValue(equal(command,[bootstrap.node_delegate.python.path,'-I','-B',bootstrap.node_delegate.source.path]),'NodeFirstInitDelegateCommand');
  const helper=originalSpawn(command[0],command.slice(1),{stdio:['pipe','pipe','pipe'],shell:false});
  const receipt={phase,pid:helper.pid??null,command,terminal:null,primary_error_class:null,cleanup_error_class:null,stdout_observed_bytes:0,stderr_observed_bytes:0,cleanup_complete:false};record.delegates.push(receipt);
  let failure=null,buffer=Buffer.alloc(0),ended=false;const stderrChunks=[];const lines=[],waiting=[];
  const fail=error=>{failure??=error;while(waiting.length)waiting.shift().reject(failure);};
  const terminal=new Promise(resolve=>helper.once('close',(code,signal)=>{receipt.terminal={code,signal};ended=true;resolve(receipt.terminal);if(waiting.length)fail(new Error('NodeFirstInitDelegateEOF'));}));
  helper.on('error',fail);helper.stdin.on('error',fail);helper.stdout.on('error',fail);helper.stderr.on('error',fail);
  helper.stderr.on('data',chunk=>{const old=receipt.stderr_observed_bytes;stderrChunks.push(chunk.subarray(0,Math.max(0,LIMIT-old)));receipt.stderr_observed_bytes+=chunk.length;if(receipt.stderr_observed_bytes>LIMIT)fail(new Error('NodeFirstInitDelegateOutputBound'));});
  helper.stdout.on('data',chunk=>{receipt.stdout_observed_bytes+=chunk.length;if(receipt.stdout_observed_bytes>2*LIMIT){fail(new Error('NodeFirstInitDelegateOutputBound'));return;}buffer=Buffer.concat([buffer,chunk]);let index;while((index=buffer.indexOf(10))>=0){const line=buffer.subarray(0,index+1);buffer=buffer.subarray(index+1);if(line.length>LIMIT){fail(new Error('NodeFirstInitDelegateOutputBound'));return;}if(waiting.length)waiting.shift().resolve(line);else lines.push(line);}});
  const line=()=>bounded(new Promise((resolve,reject)=>{if(failure)reject(failure);else if(lines.length)resolve(lines.shift());else if(ended)reject(new Error('NodeFirstInitDelegateEOF'));else waiting.push({resolve,reject});}),end);
  const send=raw=>bounded(new Promise((resolve,reject)=>helper.stdin.write(raw,error=>error?reject(error):resolve())),end);
  let primary=null,result=null;
  try{
    await send(canonical({schema:'cigar.node-first-init-delegate-input.v1',bootstrap,phase,child_pid:phase==='admit'?child.pid:null,actor_pid:process.pid,original_deadline_ns:end.toString()}));
    const raw=await line(),offer=decode(raw);
    requireValue(offer.schema==='cigar.node-first-init-offer.v1'&&offer.phase===phase&&offer.delegate.pid===helper.pid&&equal(offer.delegate.argv,command)&&equal(offer.delegate.executable,bootstrap.node_delegate.python)&&offer.actor.pid===process.pid&&offer.actor.executable.path===realpathSync(process.execPath)&&equal(offer.root_identity,bootstrap.root_identity),'NodeFirstInitOriginalDelegateJoin');
    const tighter=BigInt(offer.original_deadline_ns);requireValue(tighter<=end,'NodeFirstInitNoRenewal');end=tighter;check(end);
    if(phase==='open')requireValue(offer.window.schema==='cigar.study-first-init-window.v1'&&offer.window.nonce===bootstrap.nonce&&offer.window.case===bootstrap.case&&BigInt(offer.window.original_deadline_ns)<=end,'NodeFirstInitOriginalWindow');
    else{
      const publicRecord=offer.public;verifyRootBootstrap(publicRecord,end);const signed=publicRecord.request;
      requireValue(signed.role===roleOf(bootstrap)&&signed.ordinal===0&&signed.case===bootstrap.case&&signed.nonce===bootstrap.nonce&&equal(signed.registration,bootstrap.execution_registration)&&signed.child.pid===child.pid&&signed.parent.pid===process.pid&&equal(signed.child.argv,bootstrap.worker_command)&&equal(signed.child.executable,bootstrap.worker),'NodeFirstInitSignedOriginalChild');
      requireValue(child.exitCode===null&&child.signalCode===null,'NodeFirstInitOriginalChildExited');
      record.identity=signed.child;record.local_verification={request_sha256:sha(canonical(signed)),verified_ns:clock().toString(),acceptance_authenticated:false};
    }
    check(end);await send(canonical({schema:'cigar.node-first-init-local-verified.v1',nonce:offer.nonce,request_sha256:offer.request_sha256,response_sha256:offer.response_sha256,offer_sha256:sha(raw)}));
    const completed=decode(await line());requireValue(completed.schema==='cigar.node-first-init-completed.v1'&&completed.proof.phase===phase&&equal(completed.proof.public,offer.public)&&equal(completed.proof.window,offer.window),'NodeFirstInitOriginalCompletion');
    helper.stdin.end();const actual=await bounded(terminal,end);requireValue(actual.code===0&&actual.signal===null&&!failure&&buffer.length===0&&lines.length===0,'NodeFirstInitOriginalDelegateTerminal');check(end);result=completed.proof;
  }catch(error){primary=error;receipt.primary_error_class=error.constructor.name;receipt.primary_error=publicErrorCode(error);record.cleanup_deadline_ns??=(clock()+5000000000n).toString();try{child.kill('SIGKILL');}catch(cleanup){record.cleanup_error_class??=cleanup.constructor.name;}}
  finally{
    const cleanupEnd=record.cleanup_deadline_ns?BigInt(record.cleanup_deadline_ns):clock()+5000000000n;
    if(receipt.terminal===null)try{helper.kill('SIGKILL');}catch(error){receipt.cleanup_error_class??=error.constructor.name;}
    try{await bounded(terminal,cleanupEnd);}catch(error){receipt.cleanup_error_class??=error.constructor.name;}
    for(const stream of [helper.stdin,helper.stdout,helper.stderr])try{stream.destroy();}catch(error){receipt.cleanup_error_class??=error.constructor.name;}
    receipt.cleanup_complete=receipt.terminal!==null&&receipt.cleanup_error_class===null;receipt.chronology=firstInitChronology(Buffer.concat(stderrChunks).subarray(0,4096),phase,diagnosticEnd);receipt.stderr_prefix_base64=Buffer.concat(stderrChunks).subarray(0,4096).toString('base64');receipt.stderr_prefix_truncated=receipt.stderr_observed_bytes>4096;
    if(primary===null&&!receipt.cleanup_complete)primary=new Error('NodeFirstInitDelegateCleanupIncomplete');
  }
  if(primary)throw primary;return result;
}
export function holdFirstInit(child,bootstrap,originalSpawn,directory,originalEnd){
  requireValue(child&&Number.isSafeInteger(child.pid)&&child.stdin&&child.exitCode===null&&child.signalCode===null,'NodeFirstInitOriginalHandle');
  const end=originalEnd,stream=child.stdin,write=stream.write.bind(stream),originalEndMethod=stream.end.bind(stream);
  const record={schema:'cigar.node-first-init-input.v1',role:roleOf(bootstrap),pid:child.pid,original_deadline_ns:end.toString(),identity:null,delegates:[],attempted:false,accepted_bytes:null,write_callback_completed:false,delivery_uncertain:false,started_ns:null,finished_ns:null,input_sha256:null,primary_error_class:null,publication_error_class:null};
  let first=true,pending=false,failure=null,retained=false,task=null;
  record.settlement_complete=false;
  function publish(){if(pending||!record.settlement_complete)return;if(retained)return;retained=true;try{record.public_record=retain(join(directory,record.role+'-node-first-init.json'),record);}catch(error){record.publication_error_class=error.constructor.name;if(!failure)failure=error;}}
  function refuse(error,callback){record.cleanup_deadline_ns??=(clock()+5000000000n).toString();failure??=error;record.primary_error_class=failure.constructor.name;record.primary_error=publicErrorCode(failure);publish();try{child.kill('SIGKILL');}catch(cleanup){record.cleanup_error_class=cleanup.constructor.name;}if(callback)callback(failure);else stream.emit('error',failure);}
  stream.on('error',error=>{if(pending){failure??=error;record.delivery_uncertain=record.attempted;}});
  stream.write=function(chunk,encoding,callback){
    if(typeof encoding==='function'){callback=encoding;encoding=undefined;}
    if(failure){if(callback)queueMicrotask(()=>callback(failure));return false;}
    if(!first){requireValue(!pending,'NodeFirstInitConcurrentWrite');return write(chunk,encoding,callback);}
    first=false;pending=true;let frame;
    try{frame=Buffer.isBuffer(chunk)?Buffer.from(chunk):Buffer.from(chunk,encoding);requireValue(frame.length>0&&frame.length<=4*1024*1024&&frame.at(-1)===10&&frame.subarray(0,-1).indexOf(10)===-1,'NodeFirstInitBoundedSingleFrame');const packet=JSON.parse(frame.toString('utf8'));requireValue(packet.command&&['init','init_rows'].includes(packet.command.op),'NodeFirstInitOriginalInitRequired');check(end);record.input_sha256=sha(frame);}
    catch(error){task=Promise.resolve().then(()=>refuse(error,callback)).finally(()=>{pending=false;record.settlement_complete=true;publish();});task.catch(()=>{});return false;}
    task=(async()=>{
      try{
        const opened=await delegated(bootstrap,'open',child,end,originalSpawn,record);const admittedEnd=BigInt(opened.original_deadline_ns)<end?BigInt(opened.original_deadline_ns):end;
        record.open=opened;record.admission=await delegated(bootstrap,'admit',child,admittedEnd,originalSpawn,record);check(admittedEnd);requireValue(child.exitCode===null&&child.signalCode===null,'NodeFirstInitOriginalChildExited');
        record.attempted=true;record.started_ns=clock().toString();record.delivery_uncertain=true;
        await bounded(new Promise((resolve,reject)=>{write(frame,error=>error?reject(error):resolve());record.accepted_bytes=frame.length;}),admittedEnd);
        record.finished_ns=clock().toString();record.write_callback_completed=true;check(admittedEnd);record.delivery_uncertain=false;pending=false;record.settlement_complete=true;publish();if(failure)throw failure;if(callback)callback();stream.emit('drain');
      }catch(error){refuse(error,callback);}
      finally{pending=false;record.settlement_complete=true;publish();}
    })();task.catch(()=>{});return false;
  };
  stream.end=function(...args){requireValue(!pending&&!first&&!failure,'NodeFirstInitEndBeforeTransferComplete');return originalEndMethod(...args);};
  return {record,get failure(){return failure;},get settled(){return task??Promise.resolve();},async join(originalCleanupEnd){if(task!==null&&!record.settlement_complete)await bounded(task,originalCleanupEnd);record.settlement_complete=true;publish();return record;},retain(){publish();return record;}};
}

export async function joinStudyFirstInit(record,witness){
  if(!record.firstInit)return;
  const end=record.studyCloseEnd??(record.firstInit.record.cleanup_deadline_ns?BigInt(record.firstInit.record.cleanup_deadline_ns):process.hrtime.bigint()+5000000000n);
  record.studyCloseEnd=end;record.firstInit.record.cleanup_deadline_ns??=end.toString();
  witness.original_cleanup_end_ns=end.toString();
  try{await record.firstInit.join(end);witness.first_init_settlement_complete=true;}
  catch(error){witness.first_init_settlement_error_class=error.constructor.name;witness.first_init_settlement_complete=record.firstInit.record.settlement_complete;witness.guardian_cleanup_pending=true;}
}
