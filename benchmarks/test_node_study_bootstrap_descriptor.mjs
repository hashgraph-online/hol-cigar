// Exact production entry resolver in an owned Node child; synthetic joins, no SDK/grants.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync,mkdirSync,chmodSync,rmSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {dirname,join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {canonical} from './provider_recorded_verify.mjs';
const folder=dirname(fileURLToPath(import.meta.url));
const digest=character=>character.repeat(64),descriptor=path=>({path,bytes:1,sha256:digest('a')});
const pin=name=>{const path=join(folder,name),raw=readFileSync(path);return {path,bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex')};};
const clone=value=>structuredClone(value);
function fixture(){
 const execution=descriptor('/synthetic/registration'),casePin=descriptor('/synthetic/case'),worker=descriptor('/synthetic/worker'),python=descriptor('/synthetic/python');
 const root={pid:1,birth:digest('b'),executable:python,argv:['/synthetic/python'],boot:'00000000-0000-0000-0000-000000000000'};
 const names=['durable_acceptance_resources.py','provider_study_resource.py','provider_study_resource_delegate.py','provider_study_resource_client.py','provider_study_resource_client.mjs','provider_recorded_verify.mjs'];
 const value={schema:'cigar.root-study-actor-monitor.v1',execution_registration:execution,case_config:casePin,case:digest('c'),role:'resource-monitor',ordinal:0,runtime:'node',socket:'/synthetic/m.sock',socket_pin:[1,2,3,4,5,6],root_identity:root,nonce:digest('1'),open_nonce:digest('2'),python,sources:names.map(pin),monitor_command:[python.path,'-I','-B',join(folder,names[0]),'--signed-monitor','/synthetic/resources'],delegate_command:[python.path,'-I','-B',join(folder,names[2])]};
 const sources=['provider_study_first_init.py','provider_recorded_verify.mjs','provider_node_first_init.mjs','provider_node_first_init_delegate.py','provider_node_protocol_client.mjs','durable_acceptance_actor.mjs'].map(pin);
 const make=(role,index)=>({schema:index===0?'cigar.study-first-init-frame.v1':'cigar.study-first-init-frame.v2',...(index?{role,ordinal:0}:{}),execution_registration:execution,case:value.case,socket:`/synthetic/i${index}.sock`,socket_pin:[1,2+index,3,4,5,6],root_identity:root,nonce:digest(String(index*2+3)),open_nonce:digest(String(index*2+4)),worker,worker_command:[worker.path,'--broker'],sources,node_delegate:{python,command:[python.path,'-I','-B',join(folder,'provider_node_first_init_delegate.py')],source:sources[3]},node_client:sources[2]});
 value.first_init=make('native-initial',0);value.first_init_reopens={maintenance:make('native-maintenance',1),final:make('native-final',2)};
 return {value,execution,casePin,worker};
}

function ownedCase(change=()=>{},expired=false){
 const directory=mkdtempSync(join(tmpdir(),'cigar-bootstrap-entry-'));chmodSync(directory,0o700);
 const f=fixture();
 f.value.protocol={schema:'cigar.study-protocol-bootstrap.v1',seed:digest('a'),source:pin('durable_acceptance_protocol.py'),delegate_command:[f.value.python.path,'-I','-B',join(folder,'provider_study_protocol_delegate.py')],sources:['provider_study_protocol_client.py','provider_study_protocol_client.mjs','provider_study_protocol_delegate.py','provider_node_protocol_client.mjs'].map(pin),modes:Array(512).fill('--observe')};
 f.value.root_identity.argv.push('/synthetic/'+ 'x'.repeat(2048));
 for(const route of [f.value.first_init,f.value.first_init_reopens.maintenance,f.value.first_init_reopens.final])route.root_identity=f.value.root_identity;
 const raw=canonical(f.value);assert.ok(raw.length>16384&&raw.length<=65536);
 const path=join(directory,'study-bootstrap.json');writeFileSync(path,raw,{flag:'wx',mode:0o600});
 const binding={path,bytes:raw.length,sha256:createHash('sha256').update(raw).digest('hex')};
 const admitted={output:directory,config:{runtime:'node',worker:f.worker},execution:{execution_registration:f.execution},registered_case_binding:f.casePin,study_resource_binding:binding};
 const program=join(directory,'entry.mjs');
 writeFileSync(program,`import {resolveStudyActorAdmission,studyBootstrapValidationEnd,validateStudyBootstrap} from ${JSON.stringify(pathToFileURL(join(folder,'provider_study_resource_client.mjs')).href)};import {readFileSync} from 'node:fs';const value=JSON.parse(readFileSync(0,'utf8'));try{const end=process.hrtime.bigint()+(process.argv[2]?500000000n:5000000000n),resolved=resolveStudyActorAdmission(value,end);if(process.argv[2]){const remaining=Number((end-process.hrtime.bigint())/1000000n);if(remaining>0)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,remaining+2);validateStudyBootstrap(resolved.study_resource,resolved.execution.execution_registration,resolved.registered_case_binding,studyBootstrapValidationEnd(resolved),resolved.config.worker);}process.stdout.write(JSON.stringify({resolved:!!resolved.study_resource,roles:resolved.study_resource?3:0,shared_end:resolved.study_resource?studyBootstrapValidationEnd(resolved)===end:false})+String.fromCharCode(10));}catch(error){process.stderr.write(error.message+String.fromCharCode(10));process.exitCode=1;}`,{flag:'wx',mode:0o600});
 try{change({admitted,path,raw,binding,directory});const input=canonical(admitted);assert.ok(input.length<=16384);const result=spawnSync(process.execPath,[program,...(expired?['expired']:[])],{input,env:{},timeout:30000,maxBuffer:16384});assert.equal(result.error,undefined);assert.equal(result.signal,null);return result;}finally{rmSync(directory,{recursive:true});}
}
test('large canonical bootstrap resolves through compact actual entry reader before SDK',()=>{const result=ownedCase();assert.equal(result.status,0);assert.deepEqual(JSON.parse(result.stdout),{resolved:true,roles:3,shared_end:true});});
test('private bootstrap drift refuses before SDK',()=>{const result=ownedCase(({path})=>writeFileSync(path,'{}\n'));assert.equal(result.status,1);assert.match(result.stderr.toString(),/StudyMonitorSource/);assert.equal(result.stdout.length,0);});
test('foreign path and nonprivate mode refuse before SDK',()=>{for(const change of [x=>x.admitted.study_resource_binding.path=join(x.directory,'foreign.json'),x=>chmodSync(x.path,0o644)]){const result=ownedCase(change);assert.equal(result.status,1);assert.match(result.stderr.toString(),/ExactStudyBootstrapPathRequired|StudyMonitorPrivateRecord/);assert.equal(result.stdout.length,0);}});
test('duplicate JSON fields refuse canonical transport',()=>{const result=ownedCase(({path,raw,binding})=>{const bytes=Buffer.concat([Buffer.from('{"schema":"foreign",'),raw.subarray(1)]);writeFileSync(path,bytes);binding.bytes=bytes.length;binding.sha256=createHash('sha256').update(bytes).digest('hex');});assert.equal(result.status,1);assert.match(result.stderr.toString(),/StudyMonitorCanonicalRecord/);assert.equal(result.stdout.length,0);});
test('legacy admitted object without descriptor remains unchanged',()=>{const result=ownedCase(({admitted})=>delete admitted.study_resource_binding);assert.equal(result.status,0);assert.deepEqual(JSON.parse(result.stdout),{resolved:false,roles:0,shared_end:false});});

test('read and later monitor validation retain one expired original end',()=>{const result=ownedCase(()=>{},true);assert.equal(result.status,1);assert.match(result.stderr.toString(),/StudyMonitorOriginalDeadline/);assert.equal(result.stdout.length,0);});
