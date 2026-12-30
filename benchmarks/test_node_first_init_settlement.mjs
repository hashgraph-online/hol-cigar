// Actual original child and stream; controlled settlement boundary, no monitor/workflow proof.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtempSync,chmodSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {holdFirstInit} from './provider_node_first_init.mjs';
import {joinStudyFirstInit} from './durable_acceptance_actor.mjs';
const clock=()=>process.hrtime.bigint();
async function owned(t){
 const child=spawn(process.execPath,['-e','setInterval(()=>{},60000)'],{stdio:['pipe','pipe','pipe']});
 const record={child,terminal:null};child.on('error',()=>{});child.stdin.on('error',()=>{});child.stdout.resume();child.stderr.resume();
 record.closed=new Promise(resolve=>child.once('close',(code,signal)=>{record.terminal={code,signal};resolve(record.terminal);}));
 await new Promise((resolve,reject)=>{child.once('spawn',resolve);child.once('error',reject);});
 const directory=mkdtempSync(join(tmpdir(),'cigar-first-init-settlement-'));chmodSync(directory,0o700);
 record.firstInit=holdFirstInit(child,{role:'native-initial'},spawn,directory,clock()+5000000000n);
 t.after(async()=>{if(record.terminal===null)child.kill('SIGKILL');let timer;try{await Promise.race([record.closed,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('TestOwnedCleanupDeadline')),5000);})]);}finally{clearTimeout(timer);for(const stream of [child.stdin,child.stdout,child.stderr])stream.destroy();}t.diagnostic(JSON.stringify({schema:'cigar.node-first-init-settlement-test-terminal.v1',pid:child.pid,terminal:record.terminal,directory}));});
 return {record,directory};
}
test('queued first-frame refusal is joined before immutable publication',async t=>{
 const {record,directory}=await owned(t);let originalFailure;
 record.child.stdin.write(Buffer.from('not-json\n'),error=>{originalFailure=error;});
 assert.equal(record.firstInit.retain().public_record,undefined);
 const witness={};await joinStudyFirstInit(record,witness);
 assert.equal(witness.first_init_settlement_complete,true);assert.equal(record.firstInit.failure,originalFailure);
 assert.equal(record.firstInit.record.primary_error_class,originalFailure.constructor.name);
 const published=JSON.parse(readFileSync(join(directory,'native-initial-node-first-init.json')));
 assert.equal(published.settlement_complete,true);assert.equal(published.primary_error_class,originalFailure.constructor.name);
 assert.equal(published.primary_error,'NodeFirstInitInvalidJson');assert.equal(published.publication_error_class,null);
 const publicBytes=readFileSync(join(directory,'native-initial-node-first-init.json'));assert.equal(publicBytes.includes(Buffer.from('not-json')),false);assert.equal(publicBytes.includes(Buffer.from(originalFailure.message)),false);
 assert.equal(published.accepted_bytes,null);assert.equal(published.attempted,false);
 const end=record.studyCloseEnd;await joinStudyFirstInit(record,{});assert.equal(record.studyCloseEnd,end);
});
test('no Init resolves settlement without waiting or inventing input',async t=>{
 const {record}=await owned(t),witness={};await joinStudyFirstInit(record,witness);
 assert.equal(witness.first_init_settlement_complete,true);assert.equal(record.firstInit.record.attempted,false);
 assert.equal(record.firstInit.record.accepted_bytes,null);assert.equal(record.firstInit.record.primary_error_class,null);
 assert.equal(record.terminal,null);assert.equal(record.firstInit.record.delegates.length,0);
});
test('expired settlement retains secondary without renewing original end or primary',async t=>{
 const {record}=await owned(t);let originalFailure;
 record.child.stdin.write(Buffer.from('not-json\n'),error=>{originalFailure=error;});
 const end=clock()-1n;record.firstInit.record.cleanup_deadline_ns=end.toString();
 const sdkPrimary=new Error('ControlledOriginalSdkTransport'),witness={};
 try{throw sdkPrimary;}catch(primary){await joinStudyFirstInit(record,witness);assert.equal(primary,sdkPrimary);}
 assert.equal(record.studyCloseEnd,end);assert.equal(witness.first_init_settlement_error_class,'Error');
 await record.firstInit.settled;assert.equal(record.firstInit.failure,originalFailure);
 assert.equal(record.firstInit.record.cleanup_deadline_ns,end.toString());assert.equal(record.firstInit.record.accepted_bytes,null);
});
