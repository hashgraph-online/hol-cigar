/** Public owned-fixture checkpoint; all genuine authority remains actor-local. */
import {constants, openSync, closeSync, readSync, writeSync, fstatSync, statSync,
  lstatSync, realpathSync, linkSync, unlinkSync, existsSync} from 'node:fs';
import {dirname, join, isAbsolute, basename} from 'node:path';
import {createHash} from 'node:crypto';
import {syncBuiltinESMExports} from 'node:module';
import childProcess from 'node:child_process';
const LIMIT=65536, DATABASE_LIMIT=8*1024**2;
export const PROFILE='cigar.signed-copy-authority-handoff.v1';
const require=(value,code)=>{if(!value)throw Error(code);};
const hex64=value=>require(typeof value==='string'&&/^[0-9a-f]{64}$/.test(value),'AuthorityHandoffDigest');
const keys=(value,wanted)=>value!==null&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).sort().join('|')===wanted.slice().sort().join('|');
const canonical=value=>JSON.stringify(value,(_,item)=>item!==null&&typeof item==='object'&&!Array.isArray(item)?Object.fromEntries(Object.keys(item).sort().map(key=>[key,item[key]])):item);
const deadline=end=>require(process.hrtime.bigint()<end,'AuthorityHandoffOriginalDeadline');
export function decodeFrame(raw){
 require(Buffer.isBuffer(raw)&&raw.length<=LIMIT,'AuthorityHandoffFrameBound');let value;
 try{value=JSON.parse(raw.toString('utf8'));}catch{throw Error('AuthorityHandoffInvalidJson');}
 require(value!==null&&typeof value==='object'&&!Array.isArray(value)&&Buffer.from(canonical(value)+'\n').equals(raw),'AuthorityHandoffCanonicalFrame');return value;
}

export function observeWorkers(paths){
 const original=childProcess.spawn,records=[];
 childProcess.spawn=function(command,args,options){
  if(!paths.includes(command))return original(command,args,options);
  require(Array.isArray(args)&&args.length===1&&args[0]==='--broker'&&records.length<2,'AuthorityWorkerCommand');
  const child=original(command,args,options),record={pid:child.pid,command:[command,...args],started_ns:String(process.hrtime.bigint()),terminal:null};
  records.push({child,record});
  child.once('close',(code,signal)=>{record.terminal={code,signal,finished_ns:String(process.hrtime.bigint())};});
  return child;
 };
 syncBuiltinESMExports();
 return {snapshot:()=>records.map(({child,record})=>({...record,streams_closed:[child.stdin,child.stdout,child.stderr].every(stream=>stream===null||stream.destroyed&&stream.closed)})),
  waitClosed:async end=>{
   for(const {child,record} of records){
    if(record.terminal===null)await new Promise((resolve,reject)=>{
     const remaining=Number(end-process.hrtime.bigint())/1e6;
     if(remaining<=0){reject(Error('AuthorityWorkerOriginalCleanupDeadline'));return;}
     const closed=()=>{clearTimeout(timer);resolve();};
     const timer=setTimeout(()=>{child.removeListener('close',closed);reject(Error('AuthorityWorkerOriginalCleanupDeadline'));},remaining);
     child.once('close',closed);
    });
    require(record.terminal!==null&&[child.stdin,child.stdout,child.stderr].every(stream=>stream===null||stream.destroyed&&stream.closed),'AuthorityWorkerNotClosed');
   }
  },
  restore:()=>{childProcess.spawn=original;syncBuiltinESMExports();}};
}
const stable=value=>['dev','ino','mode','uid','gid','size','nlink','mtimeNs','ctimeNs'].map(key=>String(value[key])).join(':');
function privateDirectory(path){
 require(isAbsolute(path)&&realpathSync(path)===path&&!lstatSync(path).isSymbolicLink(),'AuthorityHandoffCanonicalDirectory');
 const value=statSync(path);require(value.isDirectory()&&value.uid===process.getuid()&&(value.mode&0o777)===0o700,'AuthorityHandoffPrivateDirectory');
}
export function readFile(path,limit,end){
 deadline(end);require(isAbsolute(path)&&realpathSync(path)===path&&!lstatSync(path).isSymbolicLink(),'AuthorityHandoffCanonicalFile');
 const before=statSync(path,{bigint:true});
 require(before.isFile()&&before.uid===BigInt(process.getuid())&&before.nlink===1n&&(before.mode&0o077n)===0n&&before.size<=BigInt(limit),'AuthorityHandoffPrivateFile');
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  require(stable(before)===stable(fstatSync(fd,{bigint:true})),'AuthorityHandoffFileDrift');
  const hash=createHash('sha256'),parts=[],buffer=Buffer.alloc(65536);let size=0,n;
  while((n=readSync(fd,buffer,0,buffer.length,null))!==0){deadline(end);size+=n;require(size<=limit,'AuthorityHandoffFrameBound');const part=Buffer.from(buffer.subarray(0,n));hash.update(part);parts.push(part);}
  require(stable(before)===stable(fstatSync(fd,{bigint:true}))&&stable(before)===stable(statSync(path,{bigint:true}))&&realpathSync(path)===path&&!lstatSync(path).isSymbolicLink()&&BigInt(size)===before.size,'AuthorityHandoffFileDrift');deadline(end);
  return {pin:{path,bytes:size,sha256:hash.digest('hex')},body:Buffer.concat(parts)};
 }finally{closeSync(fd);}
}
export function checkPin(value,end,expectedPath=null){
 require(keys(value,['path','bytes','sha256'])&&typeof value.path==='string'&&Number.isSafeInteger(value.bytes)&&value.bytes>=0&&value.bytes<=DATABASE_LIMIT,'AuthorityHandoffPin');hex64(value.sha256);
 require(expectedPath===null||value.path===expectedPath,'AuthorityHandoffPathJoin');
 const actual=readFile(value.path,DATABASE_LIMIT,end).pin;require(canonical(actual)===canonical(value),'AuthorityHandoffBodyDrift');return actual;
}
export function publish(path,value){
 privateDirectory(dirname(path));require(!existsSync(path)&&!isSymlink(path),'AuthorityHandoffOccupiedFile');
 const body=Buffer.from(canonical(value)+'\n');require(body.length<=LIMIT,'AuthorityHandoffFrameBound');
 const partial=join(dirname(path),'.'+basename(path)+'.partial');
 const fd=openSync(partial,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
 let primary=null;
 try{let offset=0;while(offset<body.length)offset+=writeSync(fd,body,offset,body.length-offset);closeSync(fd);linkSync(partial,path);}
 catch(error){primary=error;try{closeSync(fd);}catch{}}
 finally{try{unlinkSync(partial);}catch(error){if(primary===null)primary=error;}}
 if(primary!==null)throw primary;
 return {path,bytes:body.length,sha256:createHash('sha256').update(body).digest('hex')};
}
function isSymlink(path){try{return lstatSync(path).isSymbolicLink();}catch(error){if(error.code==='ENOENT')return false;throw error;}}
export function configuration(value,directory){
 privateDirectory(directory);require(keys(value,['schema','nonce','original_end_ns'])&&value.schema===PROFILE,'AuthorityHandoffConfiguration');hex64(value.nonce);
 require(typeof value.original_end_ns==='string'&&/^[1-9][0-9]{0,18}$/.test(value.original_end_ns)&&BigInt(value.original_end_ns)<(1n<<63n),'AuthorityHandoffClock');
 const end=BigInt(value.original_end_ns);deadline(end);return {nonce:value.nonce,end};
}
export function resume(value,{directory,nonce,pid,source,end}){
 require(keys(value,['schema','nonce','actor_pid','source','signed_output','target'])&&value.schema==='cigar.signed-copy-authority-resume.v1'&&value.nonce===nonce&&Number.isSafeInteger(value.actor_pid)&&value.actor_pid===pid,'AuthorityHandoffResumeJoin');
 require(canonical(value.source)===canonical(source),'AuthorityHandoffSourceJoin');
 checkPin(source,end,join(directory,'source/broker.sqlite3'));checkPin(value.signed_output,end);
 require(![source.path,join(directory,'target/broker.sqlite3')].includes(value.signed_output.path),'AuthorityHandoffDistinctOutput');
 checkPin(value.target,end,join(directory,'target/broker.sqlite3'));return value;
}
export async function closedCheckpoint(spec,directory,oldEpoch,cleanup){
 const {nonce,end}=configuration(spec,directory);hex64(oldEpoch);
 const source=readFile(join(directory,'source/broker.sqlite3'),DATABASE_LIMIT,end).pin;
 require(cleanup.complete===true&&BigInt(cleanup.finished_ns)<=BigInt(cleanup.original_end_ns),'AuthorityHandoffClosedOwnerRequired');
 const ready={schema:'cigar.signed-copy-authority-closed.v1',nonce,actor_pid:process.pid,old_epoch:oldEpoch,source,closed_ns:String(process.hrtime.bigint()),cleanup,scope:'public-owned-fixture-checkpoint-not-admission'};
 publish(join(directory,'closed-ready.json'),ready);
 const path=join(directory,'resume.json');
 while(!existsSync(path)&&!isSymlink(path)||existsSync(path)&&!isSymlink(path)&&statSync(path).nlink===2){deadline(end);await new Promise(resolve=>setTimeout(resolve,Math.min(20,Math.max(0,Number(end-process.hrtime.bigint())/1e6))));}
 const raw=readFile(path,LIMIT,end).body,value=decodeFrame(raw);
 const accepted=resume(value,{directory,nonce,pid:process.pid,source,end});
 resume(accepted,{directory,nonce,pid:process.pid,source,end});
 return {ready,resume:accepted,resumed_ns:String(process.hrtime.bigint())};
}
