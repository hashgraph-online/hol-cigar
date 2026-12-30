/** Real public-file refusals and owned-child observation; no SDK authority. */
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,symlinkSync,readFileSync,statSync,realpathSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import childProcess from 'node:child_process';
import {configuration,readFile,checkPin,publish,resume,decodeFrame,observeWorkers,PROFILE} from './store_restore_authority_handoff.mjs';
const root=realpathSync(mkdtempSync(join(tmpdir(),'cigar-authority-node-')));chmodSync(root,0o700);
const directory=join(root,'public-é');mkdirSync(directory,{mode:0o700});
for(const name of ['source','signed','target']){mkdirSync(join(directory,name),{mode:0o700});writeFileSync(join(directory,name,'broker.sqlite3'),'synthetic-public-state',{flag:'wx',mode:0o600});}
const end=process.hrtime.bigint()+5000000000n,source=readFile(join(directory,'source/broker.sqlite3'),1024,end).pin;
const value={schema:'cigar.signed-copy-authority-resume.v1',nonce:'a'.repeat(64),actor_pid:process.pid,source,signed_output:readFile(join(directory,'signed/broker.sqlite3'),1024,end).pin,target:readFile(join(directory,'target/broker.sqlite3'),1024,end).pin};
const options={directory,nonce:value.nonce,pid:process.pid,source,end},checks=[];
function check(name,action){action();checks.push(name);}
check('fresh-complete-body',()=>assert.deepEqual(resume(value,options),value));
check('nonce-pid',()=>{for(const change of [{nonce:'b'.repeat(64)},{actor_pid:process.pid+1},{actor_pid:true}])assert.throws(()=>resume({...value,...change},options),/AuthorityHandoffResumeJoin/);});
check('canonical-duplicate-trailing',()=>{for(const body of ['{"public":true,"public":false}\n','{ "public":true}\n','{"public":true}\n{}\n','{"public":true}','{"public":NaN}\n'])assert.throws(()=>decodeFrame(Buffer.from(body)));});
check('unicode-roundtrip',()=>{const path=join(directory,'unicode.json');publish(path,{public:directory});assert.deepEqual(decodeFrame(readFileSync(path)),{public:directory});assert.equal(statSync(path).nlink,1);});
if(process.argv[2]!==undefined){check('python-to-node-canonical-frame',()=>{const value=decodeFrame(readFileSync(process.argv[2]));assert.equal(value.schema,'public-unicode-unit');assert.ok(value.path.includes('é'));publish(join(directory,'node-frame.json'),value);});}
check('occupied-and-size',()=>{const path=join(directory,'occupied.json');publish(path,{public:'original'});assert.throws(()=>publish(path,{public:'replacement'}),/AuthorityHandoffOccupiedFile/);assert.deepEqual(decodeFrame(readFileSync(path)),{public:'original'});assert.throws(()=>publish(join(directory,'huge.json'),{public:'x'.repeat(65536)}),/AuthorityHandoffFrameBound/);});
check('canonical-private-files',()=>{const path=join(directory,'alias');symlinkSync(source.path,path);assert.throws(()=>checkPin({...source,path},end),/AuthorityHandoffCanonicalFile/);chmodSync(source.path,0o644);assert.throws(()=>checkPin(source,end),/AuthorityHandoffPrivateFile/);chmodSync(source.path,0o600);});
check('source-and-target-drift',()=>{writeFileSync(value.target.path,'mutated-target');assert.throws(()=>resume(value,options),/AuthorityHandoffBodyDrift/);writeFileSync(value.target.path,'synthetic-public-state');writeFileSync(source.path,'mutated-source');assert.throws(()=>resume(value,options),/AuthorityHandoffBodyDrift/);writeFileSync(source.path,'synthetic-public-state');});
check('clock-and-expiry',()=>{const spec={schema:PROFILE,nonce:value.nonce,original_end_ns:String(end)};assert.deepEqual(configuration(spec,directory),{nonce:value.nonce,end});for(const original_end_ns of [true,'0','01','9223372036854775808'])assert.throws(()=>configuration({...spec,original_end_ns},directory),/AuthorityHandoffClock/);assert.throws(()=>configuration({...spec,original_end_ns:String(process.hrtime.bigint()-1n)},directory),/AuthorityHandoffOriginalDeadline/);});
const workers=observeWorkers(['/usr/bin/true']);
try{
 const child=childProcess.spawn('/usr/bin/true',['--broker'],{stdio:['pipe','pipe','ignore']});child.stdin.end();const [code,signal]=await once(child,'close');assert.equal(code,0);assert.equal(signal,null);
 const snapshot=workers.snapshot();assert.equal(snapshot.length,1);assert.equal(snapshot[0].pid,child.pid);assert.equal(snapshot[0].terminal.code,0);assert.equal(snapshot[0].terminal.signal,null);assert.equal(snapshot[0].streams_closed,true);checks.push('actual-owned-worker-terminal-pipes');
}finally{workers.restore();}
console.log(JSON.stringify({schema:'cigar.authority-handoff-node-unit.v1',passed:true,checks,root,unicode_frame:process.argv[2]===undefined?null:join(directory,'node-frame.json'),scope:'public synthetic files and one inert owned child; no SDK or signed admission'}));
