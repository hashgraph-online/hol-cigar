/** Optional file-only diagnostics. No CIGAR/OTel imports or native calls. */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { createHash } from 'node:crypto';
import { types } from 'node:util';

const TARGETS: Record<string,string> = {
  'darwin-arm64':'aarch64-apple-darwin','darwin-x64':'x86_64-apple-darwin',
  'linux-x64-gnu':'x86_64-unknown-linux-gnu','linux-arm64-gnu':'aarch64-unknown-linux-gnu',
  'linux-x64-musl':'x86_64-unknown-linux-musl','linux-arm64-musl':'aarch64-unknown-linux-musl',
  'win32-x64':'x86_64-pc-windows-msvc',
};
const DEFAULTS = {max_checkpoint_bytes:64*1024*1024,max_database_bytes:256*1024*1024,max_journal_records:1024};
class InspectionError extends Error {}
function fail(code:string): never { throw new InspectionError(code); }
function publicResult<T>(action:()=>T):T {
  try{return action();}catch(error){throw new InspectionError(error instanceof InspectionError?error.message:'DoctorInspection');}
}
function data(value:unknown, maximum:number,code='DoctorMetadata'): Record<string,unknown> {
  if (typeof value !== 'object' || value === null || types.isProxy(value) ||
      Object.getPrototypeOf(value)!==Object.prototype) fail(code);
  const keys=Reflect.ownKeys(value);
  if(keys.length>maximum || keys.some(k=>typeof k!=='string')) fail(code);
  const output:Record<string,unknown>={};
  for(const key of keys as string[]) {
    const descriptor=Object.getOwnPropertyDescriptor(value,key)!;
    if(!Object.hasOwn(descriptor,'value')) fail(code);
    Object.defineProperty(output,key,{value:descriptor.value,enumerable:true});
  }
  return output;
}
function checkedPath(value:unknown):string {
  if(typeof value!=='string' || !value || Buffer.byteLength(value)>4096 || value.includes('\0') ||
      !path.isAbsolute(value) || value.split(path.sep).slice(1).some(p=>p===''||p==='.'||p==='..') ||
      value.split(path.sep).length>65) fail('DoctorPath');
  return value;
}
function noAliases(value:string):void {
  if(process.platform==='win32') fail('DoctorOwnershipUnsupported');
  let current=path.parse(value).root;
  for(const part of value.split(path.sep).slice(1)) {
    current=path.join(current,part);
    if(fs.lstatSync(current).isSymbolicLink()) fail('DoctorAliasUnsupported');
  }
}
function readFile(value:string,maximum:number,digestOnly=false): Buffer|string {
  value=checkedPath(value); noAliases(value);
  const fd=fs.openSync(value,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try {
    const before=fs.fstatSync(fd);
    if(!before.isFile() || before.nlink!==1 || before.size>maximum) fail('DoctorFileBound');
    const digest=createHash('sha256'), blocks:Buffer[]=[];
    const buffer=Buffer.alloc(1024*1024); let total=0;
    while(true) {
      const size=fs.readSync(fd,buffer,0,Math.min(buffer.length,maximum+1-total),null);
      if(!size) break;
      total+=size;
      if(total>maximum) fail('DoctorFileBound');
      if(digestOnly) digest.update(buffer.subarray(0,size)); else blocks.push(Buffer.from(buffer.subarray(0,size)));
    }
    const after=fs.fstatSync(fd);
    if(before.dev!==after.dev || before.ino!==after.ino || before.size!==after.size ||
       before.mtimeMs!==after.mtimeMs || total!==before.size) fail('DoctorFileChanged');
    return digestOnly?digest.digest('hex'):Buffer.concat(blocks,total);
  } finally { fs.closeSync(fd); }
}
/** Small bounded JSON scanner detects duplicate fields before JSON.parse. */
function parseMetadata(body:Buffer):Record<string,unknown> {
  const text=body.toString('utf8');
  if(!Buffer.from(text).equals(body)) fail('DoctorMetadata');
  let i=0, tokens=0;
  function ws(){while(/[\x20\t\r\n]/.test(text[i]??'X'))i++;}
  function string():string {
    const start=i++;let escape=false;
    while(i<text.length) {
      const c=text[i++];
      if(!escape&&c==='"'){try{return JSON.parse(text.slice(start,i)) as string;}catch{fail('DoctorMetadata');}}
      if(!escape&&c==='\\')escape=true;else escape=false;
    }
    fail('DoctorMetadata');
  }
  function scan(depth:number):void {
    if(depth>16||++tokens>16384)fail('DoctorMetadata');ws();
    const c=text[i];
    if(c==='{'||c==='[') {
      const object=c==='{',end=object?'}':']',keys=new Set<string>();i++;ws();
      if(text[i]===end){i++;return;}
      while(true){
        if(object){if(text[i]!=='"')fail('DoctorMetadata');const key=string();
          if(keys.has(key)||keys.size>=128)fail('DoctorMetadata');keys.add(key);ws();
          if(text[i++]!==':')fail('DoctorMetadata');}
        scan(depth+1);ws();if(text[i]===end){i++;return;}
        if(text[i++]!==',')fail('DoctorMetadata');ws();
      }
    } else if(c==='"')string();
    else {const match=/^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(i));
      if(!match)fail('DoctorMetadata');i+=match[0].length;}
  }
  scan(0);ws();if(i!==text.length)fail('DoctorMetadata');
  let parsed:unknown;try{parsed=JSON.parse(text);}catch{fail('DoctorMetadata');}
  return data(parsed,32);
}
function metadata(value:string){return parseMetadata(readFile(value,65536) as Buffer);}
function settingsCore(value:unknown=undefined):Record<string,unknown> {
  const source=value===undefined?'source-default':'caller-declared';
  const owned=data(value===undefined?{...DEFAULTS}:value,3,'DoctorSettings'),keys=Object.keys(DEFAULTS);
  if(Object.keys(owned).length!==3||Object.keys(owned).some(k=>!keys.includes(k)))fail('DoctorSettings');
  const checkpoint=owned.max_checkpoint_bytes,database=owned.max_database_bytes,journal=owned.max_journal_records;
  if(typeof checkpoint!=='number'||!Number.isSafeInteger(checkpoint)||checkpoint<1024||checkpoint>512*1024*1024||
     typeof database!=='number'||!Number.isSafeInteger(database)||database<2*checkpoint+65536||database>2*1024*1024*1024||
     typeof journal!=='number'||!Number.isSafeInteger(journal)||journal<1||journal>4096)fail('DoctorSettings');
  return {source,native_applied:false,...owned};
}
function directoryCore(value:string,ownershipProfile='posix-static-no-alias-v1'):Record<string,unknown> {
  value=checkedPath(value);
  if(typeof ownershipProfile!=='string')fail('DoctorOwnershipUnsupported');
  if(ownershipProfile!=='posix-static-no-alias-v1'||process.platform==='win32'||!process.geteuid)
    return {profile:'unsupported',private_directory:null,trusted_ancestry:null,database_inspected:false};
  noAliases(value);
  const euid=process.geteuid();let current=path.parse(value).root;
  const parts=value.split(path.sep).slice(1);
  for(const part of parts){
    const parent=fs.lstatSync(current);
    if(!parent.isDirectory()||(parent.uid!==0&&parent.uid!==euid)||((parent.mode&0o022)!==0&&(parent.mode&0o1000)===0))
      fail('DoctorAncestry');
    current=path.join(current,part);
  }
  const fd=fs.openSync(value,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try {
    const m=fs.fstatSync(fd);
    if(m.uid!==euid||(m.mode&0o7777)!==0o700)fail('DoctorDirectoryPrivate');
    return {profile:ownershipProfile,private_directory:true,
      trusted_ancestry:true,database_inspected:false};
  } finally{fs.closeSync(fd);}
}
/** Fixed-name metadata only. Static POSIX profile: not a malicious same-UID race defense. */
function storeSizeCore(value:string,ownershipProfile='posix-static-no-alias-v1'):Record<string,unknown> {
  value=checkedPath(value);
  const directory=directoryCore(value,ownershipProfile);
  const base={schema:'cigar.store-file-size.v1',ownership_profile:directory.profile,unit:'By',measurement:'logical-file-length',
    allocated_bytes:null,atomic_snapshot:false,database_opened:false,health_verified:false,native_layout_compatible:null};
  if(directory.profile==='unsupported')return {...base,status:'unsupported',total_bytes:null,files:null};
  const fd=fs.openSync(value,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try {
    const before=fs.fstatSync(fd,{bigint:true});
    if(before.uid!==BigInt(process.geteuid!())||(before.mode&0o7777n)!==0o700n)fail('DoctorDirectoryPrivate');
    const names=['broker.sqlite3','broker.sqlite3-journal','broker.sqlite3-wal','broker.sqlite3-shm'];
    function sweep() {
      return names.map(name=>{
        let m:fs.BigIntStats;
        try {m=fs.lstatSync(path.join(value,name),{bigint:true});}
        catch(error){if((error as NodeJS.ErrnoException).code==='ENOENT')return null;throw error;}
        if(!m.isFile()||m.nlink!==1n||m.uid!==BigInt(process.geteuid!())||(m.mode&0o7777n)!==0o600n||
           m.size<0n||m.size>9007199254740991n)fail('DoctorStoreFileMetadata');
        return {identity:[m.dev,m.ino,m.size,m.mtimeNs,m.ctimeNs,m.uid,m.mode,m.nlink].join(':'),bytes:m.size};
      });
    }
    const first=sweep(),second=sweep();
    const after=fs.fstatSync(fd,{bigint:true});noAliases(value);
    const lexical=fs.lstatSync(value,{bigint:true});
    const identity=(m:fs.BigIntStats)=>[m.dev,m.ino,m.uid,m.mode,m.mtimeNs,m.ctimeNs].join(':');
    if(first.some((row,index)=>row?.identity!==second[index]?.identity)||identity(before)!==identity(after)||identity(after)!==identity(lexical))
      fail('DoctorStoreChanged');
    const total=first.reduce((sum,row)=>sum+(row?.bytes??0n),0n);
    if(total>9007199254740991n)fail('DoctorStoreFileMetadata');
    const roles=['database','rollback_journal','wal','shared_memory'];
    return {...base,status:first[0]===null?'unavailable':'observed',total_bytes:first[0]===null?null:Number(total),
      files:Object.fromEntries(roles.map((role,index)=>[role,{present:first[index]!==null,bytes:first[index]===null?null:Number(first[index]!.bytes)}])),
      native_layout_compatible:first[0]===null?null:first[2]===null&&first[3]===null};
  } finally {fs.closeSync(fd);}
}
export function inspectStoreSize(value:string,ownershipProfile='posix-static-no-alias-v1') {
  return publicResult(()=>storeSizeCore(value,ownershipProfile));
}

function adapterCore(value:string|undefined):Record<string,unknown> {
  if(value===undefined)return {metadata_checked:false,provider_importability:'unverified',version:null};
  const m=metadata(value),version=m.version;
  if(m.name!=='@opentelemetry/sdk-metrics'||typeof version!=='string'||
    !/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,64})?$/.test(version))fail('DoctorAdapterMetadata');
  return {metadata_checked:true,provider_importability:'unverified',version};
}
export interface OperationalOptions {
  worker:string;manifest:string;platformKey:string;store?:string;storageMode?:string;
  settings?:unknown;adapterMetadata?:string;ownershipProfile?:string;includeStoreSize?:boolean;
}
function operationalCore(input:OperationalOptions):Record<string,unknown> {
  const o=data(input,9),platformKey=o.platformKey,storageMode=o.storageMode??'memory';
  if(Object.keys(o).some(k=>!['worker','manifest','platformKey','store','storageMode','settings','adapterMetadata','ownershipProfile','includeStoreSize'].includes(k)))fail('DoctorArguments');
  if(typeof platformKey!=='string'||!Object.hasOwn(TARGETS,platformKey))fail('DoctorPlatform');
  if(typeof storageMode!=='string'||!['memory','checkpoint','rows'].includes(storageMode)||
    (storageMode==='memory')!==(o.store===undefined))fail('DoctorStorageProfile');
  if(o.includeStoreSize!==undefined&&(typeof o.includeStoreSize!=='boolean'||(o.includeStoreSize&&o.store===undefined)))fail('DoctorStorageProfile');
  const m=metadata(checkedPath(o.manifest));
  const required=['protocol','core_version','sdk_release','target','sha256'];
  const allowed=[...required,'source_archive_sha256','source_archives_sha256','source_commit','development_native_build_commit','development_only'];
  if(required.some(k=>!Object.hasOwn(m,k))||Object.keys(m).some(k=>!allowed.includes(k))||
    m.protocol!=='cigar.context-worker.v1'||m.target!==TARGETS[platformKey]||
    ['core_version','sdk_release'].some(k=>typeof m[k]!=='string'||!/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(m[k] as string))||
    typeof m.sha256!=='string'||!/^[0-9a-f]{64}$/.test(m.sha256))fail('DoctorManifest');
  for(const key of ['source_archive_sha256','source_commit','development_native_build_commit'])
    if(Object.hasOwn(m,key)&&(typeof m[key]!=='string'||!(key==='source_archive_sha256'?/^[0-9a-f]{64}$/:/^[0-9a-f]{40}$/).test(m[key] as string)))fail('DoctorManifest');
  if(Object.hasOwn(m,'development_only')&&typeof m.development_only!=='boolean')fail('DoctorManifest');
  if(Object.hasOwn(m,'source_archives_sha256')){
    const archives=data(m.source_archives_sha256,128,'DoctorManifest');
    if(Object.entries(archives).some(([key,value])=>Buffer.byteLength(key)<1||Buffer.byteLength(key)>256||typeof value!=='string'||!/^[0-9a-f]{64}$/.test(value)))fail('DoctorManifest');}
  if(readFile(checkedPath(o.worker),512*1024*1024,true)!==m.sha256)fail('DoctorWorkerDigest');
  const directory=o.store===undefined?null:inspectDirectory(checkedPath(o.store),o.ownershipProfile as string|undefined);
  const compatible=m.core_version==='0.15.0'&&m.sdk_release==='0.15.0',partial=directory!==null&&directory.profile==='unsupported';
  return {schema:'cigar.local-operational-diagnostics.v1',status:!compatible?'incompatible':partial?'partial':'inspected',mode:'read-only',
    runtime:{kind:'node',version:process.versions.node},worker:{bytes_match_manifest:true,declared_core_version:m.core_version,
      declared_sdk_release:m.sdk_release,declared_protocol:m.protocol,target_matches_declared_platform:true,
      platform_source:'caller-declared',release_compatible:compatible,expected_release:'0.15.0',live_version_verified:false},
    storage:{requested_mode:storageMode,native_support_verified:false,directory,settings:inspectSettings(o.settings),physical_size:null,
      ...(o.includeStoreSize?{file_size:inspectStoreSize(checkedPath(o.store),o.ownershipProfile as string|undefined)}:{})},
    adapter:inspectAdapter(o.adapterMetadata as string|undefined),live_capabilities:null,worker_handshake_verified:false,
    compile_verified:false,storage_opened:false,live_readiness:'unverified',native_recovery:'unverified'};
}
export function inspectSettings(value:unknown=undefined){return publicResult(()=>settingsCore(value));}
export function inspectDirectory(value:string,ownershipProfile='posix-static-no-alias-v1'){return publicResult(()=>directoryCore(value,ownershipProfile));}
export function inspectAdapter(value:string|undefined){return publicResult(()=>adapterCore(value));}
export function inspectOperational(input:OperationalOptions){return publicResult(()=>operationalCore(input));}
export function operationalMain(argv:string[]):number {
  let report:Record<string,unknown>,result:number;
  try {
    if(!Array.isArray(argv)||types.isProxy(argv)||argv.length>32)fail('DoctorArguments');
    const args:string[]=[];
    for(let i=0;i<argv.length;i++){
      const descriptor=Object.getOwnPropertyDescriptor(argv,String(i));
      if(!descriptor||!Object.hasOwn(descriptor,'value')||typeof descriptor.value!=='string'||Buffer.byteLength(descriptor.value)>4096)fail('DoctorArguments');
      args.push(descriptor.value);}
    const values:Record<string,string|boolean>={},flags=['--operational','--read-only','--json','--store-size'];
    const resourceKeys:Record<string,string>={'--max-checkpoint-bytes':'max_checkpoint_bytes',
      '--max-database-bytes':'max_database_bytes','--max-journal-records':'max_journal_records'};
    const names=['--worker','--manifest','--platform','--store','--storage-mode','--adapter-metadata',...Object.keys(resourceKeys)];
    if(args.shift()!=='doctor')fail('DoctorArguments');
    while(args.length){const key=args.shift()!;if(Object.hasOwn(values,key)||![...flags,...names].includes(key))fail('DoctorArguments');
      if(flags.includes(key))values[key]=true;else if(!args.length)fail('DoctorArguments');else values[key]=args.shift()!;}
    if(!values['--operational']||!values['--read-only']||['--worker','--manifest','--platform'].some(k=>!Object.hasOwn(values,k)))fail('DoctorArguments');
    let settings:unknown=undefined;
    if(Object.keys(resourceKeys).some(k=>Object.hasOwn(values,k))){
      if(Object.keys(resourceKeys).some(k=>typeof values[k]!=='string'||! /^[0-9]{1,10}$/.test(values[k] as string)))fail('DoctorArguments');
      settings=Object.fromEntries(Object.entries(resourceKeys).map(([key,field])=>[field,Number(values[key])]));}
    report=inspectOperational({worker:values['--worker'] as string,manifest:values['--manifest'] as string,
      platformKey:values['--platform'] as string,includeStoreSize:values['--store-size']===true,...(values['--store']===undefined?{}:{store:values['--store'] as string}),
      ...(values['--storage-mode']===undefined?{}:{storageMode:values['--storage-mode'] as string}),settings,...(values['--adapter-metadata']===undefined?{}:{adapterMetadata:values['--adapter-metadata'] as string})});result=report.status==='inspected'?0:1;
  } catch(error){report={schema:'cigar.local-operational-diagnostics.v1',status:'unavailable',
    error_code:error instanceof InspectionError?error.message:'DoctorInspection'};result=1;}
  console.log(JSON.stringify(report));return result;
}
