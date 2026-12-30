/** Fixed-name metadata only; no worker, database engine or provider. */
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {inspectStoreSize,inspectOperational,operationalMain} from '../operational-doctor.js';
import {createHash} from 'node:crypto';

const POSIX_SIZE_PROFILE=process.platform!=='win32'&&typeof process.geteuid==='function';

function fixture(run:(directory:string)=>void) {
  const directory=fs.realpathSync(fs.mkdtempSync(join(tmpdir(),'cigar-doctor-size-')));
  fs.chmodSync(directory,0o700);
  try {run(directory);} finally {fs.rmSync(directory,{recursive:true});}
}
function owned(directory:string,name:string,body='private-not-database') {
  const file=join(directory,name);fs.writeFileSync(file,body,{mode:0o600});return file;
}
test('absent database is unavailable rather than zero',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  const r=inspectStoreSize(directory);assert.equal(r.status,'unavailable');assert.equal(r.total_bytes,null);
  assert.equal(r.atomic_snapshot,false);assert.equal(r.database_opened,false);assert.equal(r.health_verified,false);
  for(const row of Object.values(r.files as Record<string,{present:boolean;bytes:null}>))assert.deepEqual(row,{present:false,bytes:null});
}));
test('active files report content-free logical lengths and incompatible WAL explicitly',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  owned(directory,'broker.sqlite3','privateprivateprivate');owned(directory,'broker.sqlite3-journal','journal');
  owned(directory,'unrelated-private-name');const r=inspectStoreSize(directory);
  assert.equal(r.total_bytes,28);assert.equal(r.measurement,'logical-file-length');assert.equal(r.allocated_bytes,null);
  assert.equal(r.native_layout_compatible,true);assert.ok(!JSON.stringify(r).includes('private'));assert.ok(!JSON.stringify(r).includes(directory));
  owned(directory,'broker.sqlite3-wal','wal');assert.equal(inspectStoreSize(directory).native_layout_compatible,false);
}));
test('unsupported profile does not inspect a nonexistent directory',()=>{
  const r=inspectStoreSize('/cigar-absent-size-fixture','unsupported');assert.equal(r.status,'unsupported');assert.equal(r.files,null);
  if(!POSIX_SIZE_PROFILE){const defaultProfile=inspectStoreSize('/cigar-absent-size-fixture');assert.equal(defaultProfile.status,'unsupported');assert.equal(defaultProfile.total_bytes,null);assert.equal(defaultProfile.files,null);}
});
test('symlink type hardlink and file permissions refuse',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  const file=join(directory,'broker.sqlite3');fs.symlinkSync('missing',file);assert.throws(()=>inspectStoreSize(directory),/DoctorStoreFileMetadata/);
  fs.unlinkSync(file);fs.mkdirSync(file);assert.throws(()=>inspectStoreSize(directory));fs.rmdirSync(file);
  owned(directory,'broker.sqlite3');fs.chmodSync(file,0o644);assert.throws(()=>inspectStoreSize(directory));fs.chmodSync(file,0o600);
  fs.linkSync(file,join(directory,'retained'));assert.throws(()=>inspectStoreSize(directory));
}));
test('actual same-bytes replacement between metadata sweeps refuses',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  const file=owned(directory,'broker.sqlite3'),replacement=owned(directory,'replacement');
  const original=fs.lstatSync,descriptor=Object.getOwnPropertyDescriptor(fs,'lstatSync')!;let calls=0;
  // Instrument only the boundary; every returned observation is an actual native stat.
  const observed:typeof fs.lstatSync=((...args:Parameters<typeof fs.lstatSync>)=>{
    const value=Reflect.apply(original,fs,args);
    if(args[0]===file&&++calls===1)fs.renameSync(replacement,file);
    return value;
  }) as typeof fs.lstatSync;
  Object.defineProperty(fs,'lstatSync',{...descriptor,value:observed});syncBuiltinESMExports();
  try {assert.throws(()=>inspectStoreSize(directory),/DoctorStoreChanged/);assert.equal(calls,2);}
  finally {Object.defineProperty(fs,'lstatSync',descriptor);syncBuiltinESMExports();}
}));
test('structural safe integer and total overflow refuse without huge files',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  const file=owned(directory,'broker.sqlite3'),journal=owned(directory,'broker.sqlite3-journal');
  const original=fs.lstatSync,descriptor=Object.getOwnPropertyDescriptor(fs,'lstatSync')!;
  for(const size of [9007199254740992n,4503599627370496n]) {
    Object.defineProperty(fs,'lstatSync',{...descriptor,value:((...args:Parameters<typeof fs.lstatSync>)=>{
      const value=Reflect.apply(original,fs,args);
      if(args[0]===file||args[0]===journal) {
        const copy=Object.create(Object.getPrototypeOf(value)) as fs.BigIntStats;
        Object.defineProperties(copy,Object.getOwnPropertyDescriptors(value));Object.defineProperty(copy,'size',{value:size});return copy;
      }
      return value;
    }) as typeof fs.lstatSync});syncBuiltinESMExports();
    try {assert.throws(()=>inspectStoreSize(directory),/DoctorStoreFileMetadata/);}
    finally {Object.defineProperty(fs,'lstatSync',descriptor);syncBuiltinESMExports();}
  }
}));
test('opt-in report preserves defaults and rejects memory profile',{skip:!POSIX_SIZE_PROFILE},()=>fixture(directory=>{
  const worker=owned(directory,'worker','worker');const manifest=owned(directory,'manifest',JSON.stringify({protocol:'cigar.context-worker.v1',core_version:'0.15.0',sdk_release:'0.15.0',target:'aarch64-apple-darwin',sha256:createHash('sha256').update('worker').digest('hex')}));
  const options={worker,manifest,platformKey:'darwin-arm64'};
  assert.equal(Object.hasOwn(inspectOperational(options).storage as object,'file_size'),false);
  assert.throws(()=>inspectOperational({...options,includeStoreSize:true}),/DoctorStorageProfile/);
  owned(directory,'broker.sqlite3','db');const r=inspectOperational({...options,store:directory,storageMode:'rows',includeStoreSize:true});
  assert.equal((r.storage as {file_size:{total_bytes:number}}).file_size.total_bytes,2);
  assert.equal(r.storage_opened,false);
  // CLI parsing is tested with a bounded synchronous console capture, no subprocess.
  const original=console.log;const lines:string[]=[];console.log=(line:unknown)=>{lines.push(String(line));};
  try {assert.equal(operationalMain(['doctor','--operational','--read-only','--json','--worker',worker,'--manifest',manifest,'--platform','darwin-arm64','--store',directory,'--storage-mode','rows','--store-size']),0);}
  finally {console.log=original;}
  assert.equal(JSON.parse(lines[0]!).storage.file_size.total_bytes,2);
}));
