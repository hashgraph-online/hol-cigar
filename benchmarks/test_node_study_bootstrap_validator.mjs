// Synthetic schema joins + real freshly pinned source files. No process/authority/workflow.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {dirname,join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
const folder=dirname(fileURLToPath(import.meta.url));
const {validateStudyBootstrap}=await import(pathToFileURL(join(folder,'provider_study_resource_client.mjs')));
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
const validate=f=>validateStudyBootstrap(f.value,f.execution,f.casePin,process.hrtime.bigint()+5000000000n,f.worker);
test('legacy monitor schema remains valid without native routes',()=>{const f=fixture();delete f.value.first_init;delete f.value.first_init_reopens;validate(f);});
test('three distinct registered Node routes pass exact joins',()=>validate(fixture()));
test('initial only passes while orphan reopens refuse',()=>{const f=fixture();delete f.value.first_init_reopens;validate(f);const orphan=fixture();delete orphan.value.first_init;assert.throws(()=>validate(orphan),/StudyNativeInitialRequired/);});
test('closed records reject unknown keys and foreign profiles',()=>{for(const mutate of [f=>f.value.extra=true,f=>f.value.first_init.extra=true,f=>f.value.first_init_reopens.extra={},f=>f.value.first_init_reopens.maintenance.role='native-final',f=>delete f.value.first_init.node_delegate]){const f=fixture();mutate(f);assert.throws(()=>validate(f));}});
test('registration case ROOT worker command and delegate joins refuse independently',()=>{for(const mutate of [f=>f.value.first_init.execution_registration=descriptor('/foreign/registration'),f=>f.value.first_init.case=digest('d'),f=>f.value.first_init.root_identity={...f.value.first_init.root_identity,pid:2},f=>f.value.first_init.worker=descriptor('/foreign/worker'),f=>f.value.first_init.worker_command=['/foreign/worker','--broker'],f=>f.value.first_init.node_delegate.command[0]='/foreign/python',f=>f.value.first_init.node_client=pin('provider_recorded_verify.mjs')]){const f=fixture();f.value=clone(f.value);mutate(f);assert.throws(()=>validate(f));}});
test('source drift and socket or nonce reuse refuse before workload',()=>{for(const mutate of [f=>f.value.first_init.sources[0].sha256=digest('0'),f=>f.value.first_init_reopens.final.socket=f.value.first_init.socket,f=>f.value.first_init_reopens.final.nonce=f.value.first_init.nonce,f=>f.value.first_init.open_nonce=f.value.first_init.nonce]){const f=fixture();f.value=clone(f.value);mutate(f);assert.throws(()=>validate(f));}});
