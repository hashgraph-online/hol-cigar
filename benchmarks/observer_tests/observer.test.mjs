/** Real benign Python observer children through exact Node client; no SDK/native. */
import test from "node:test";
import assert from "node:assert/strict";
import {spawn,spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync,readFileSync,realpathSync,statSync,writeFileSync} from "node:fs";
import {join,dirname} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {tmpdir} from "node:os";
import {resources as originalResources} from "./node_fixture_resources.mjs";
const fixtures=dirname(fileURLToPath(import.meta.url)),sourceRoot=process.env.CIGAR_OBSERVER_SOURCE_ROOT??join(fixtures,"../../tools"),harnessRoot=process.env.CIGAR_OBSERVER_HARNESS_ROOT??join(fixtures,".."),recordsRoot=process.env.CIGAR_OBSERVER_RECORDS??mkdtempSync(join(tmpdir(),"cigar-observer-tests-"));
const {ObserverClient,PROFILE,encoded}=await import(pathToFileURL(join(sourceRoot,"compact_workflow_observer.mjs")));
const discovery=process.env.CIGAR_OBSERVER_TEST_PYTHON?null:spawnSync("python3",["-I","-B","-c","import sys;print(sys.executable)"],{encoding:"utf8",timeout:3000,maxBuffer:65536});
const python=process.env.CIGAR_OBSERVER_TEST_PYTHON??discovery?.stdout.trim();
if(!python||(!process.env.CIGAR_OBSERVER_TEST_PYTHON&&discovery.status!==0))throw new Error("RequiredObserverTestPythonUnavailable");
function publish(path,value){writeFileSync(path,encoded(value),{flag:"wx",mode:0o600});}
function binding(path){path=realpathSync(path);return {path,bytes:statSync(path).size,sha256:createHash("sha256").update(readFileSync(path)).digest("hex")};}
async function fixture(mode="production",start=true){
 const parent=realpathSync(mkdtempSync(join(recordsRoot,"node-case-"))),out=join(parent,"case");
 const prepared=spawnSync(python,["-I","-B",join(fixtures,"node_fixture_config.py"),out],{encoding:"utf8",timeout:30000,maxBuffer:4*1024**2});
 assert.equal(prepared.status,0,prepared.stderr);const {value,path,digest}=JSON.parse(prepared.stdout);
 const monitorValue={...value,runtime:binding(process.execPath)};
 const resources=originalResources(monitorValue,harnessRoot);
 const original=(...args)=>{args[2]={...args[2],env:{PATH:"/usr/bin:/bin",CIGAR_SYNTHETIC_OBSERVER_MODE:mode,CIGAR_OBSERVER_SOURCE_ROOT:sourceRoot,CIGAR_OBSERVER_HARNESS_ROOT:harnessRoot}};return spawn(...args);};
 const client=new ObserverClient(value,path,digest,resources,original,publish,process.pid,out);
 try{if(start)await client.start();}catch(error){await resources.close();throw error;}
 return {client,resources,value,path,digest,original};
}
async function finished(state){await state.client.abort();const result=await state.resources.close();if(state.resources.child.exitCode===null&&state.resources.child.signalCode===null){state.resources.child.kill("SIGKILL");result.test_original_cleanup_kill=true;await state.resources.closed;}writeFileSync(join(state.resources.directory,"test-monitor-terminal.json"),encoded(result),{flag:"wx",mode:0o600});}

test("original same PID two fresh requests true closing terminal",async()=>{
 const state=await fixture();try{
  const first=await state.client.request("state",{applied:0});assert.equal(first.state.domain,"durable-acceptance-development-observer");
  await state.client.request("state",{applied:14});await state.client.close();
  const rows=readFileSync(join(state.resources.directory,"samples.jsonl"),"utf8").trim().split("\n").map(JSON.parse).filter(row=>row.role==="protocol-512");
  assert.equal(rows.filter(row=>row.kind==="start").length,1);assert.equal(rows.filter(row=>row.kind==="closing").length,1);
  const terminals=rows.filter(row=>row.kind==="terminal");assert.equal(terminals.length,1);assert.equal(terminals[0].returncode,0);
  assert.equal(terminals[0].birth_id,state.client.identity.birth_id);assert.equal(state.client.receipt.cleanup_complete,true);
  await assert.rejects(state.client.request("state",{applied:0}),/StickyTerminal/);
 }finally{await finished(state);}
});
for(const [mode,pattern] of [["wrong-nonce",/ResponseBinding/],["eof",/EOF/],["overflow",/FrameBound/],["huge",/EOF/]]){
 test(`actual ${mode} sticky original cleanup`,async()=>{const state=await fixture(mode);try{
  await assert.rejects(state.client.request("state",{applied:0}),pattern);assert.ok(state.client.receipt.terminal);
  assert.equal(state.client.child.stdout.destroyed,true);assert.ok(state.client.buffer.length<=4*1024**2);
  await assert.rejects(state.client.request("state",{applied:0}),/StickyTerminal/);
 }finally{await finished(state);}});
}
test("bad startup birth refuses and reaps original",async()=>{await assert.rejects(fixture("bad-ready"),/ReadyIdentity/);});
test("original short operation deadline",async()=>{const state=await fixture("slow");try{
 await assert.rejects(state.client.request("state",{applied:0},process.hrtime.bigint()+50000000n),/Deadline/);assert.ok(state.client.receipt.terminal);
}finally{await finished(state);}});
test("fresh config byte drift refuses second request",async()=>{const state=await fixture();try{
 await state.client.request("state",{applied:0});writeFileSync(state.path,Buffer.concat([readFileSync(state.path),Buffer.from(" ")]));
 await assert.rejects(state.client.request("state",{applied:0}),/EOF/);assert.ok(state.client.receipt.terminal);
}finally{await finished(state);}});
test("fresh SDK membership drift refuses second request",async()=>{const state=await fixture();try{
 await state.client.request("state",{applied:0});writeFileSync(join(state.value.sdk_package,"extra.txt"),"extra");
 await assert.rejects(state.client.request("state",{applied:0}),/EOF/);
}finally{await finished(state);}});
test("fresh SDK same-size body drift refuses second request",async()=>{const state=await fixture();try{
 await state.client.request("state",{applied:0});const path=state.value.sdk_inventory[0].path;writeFileSync(path,Buffer.alloc(statSync(path).size,88));
 await assert.rejects(state.client.request("state",{applied:0}),/EOF/);
}finally{await finished(state);}});
test("canonical request envelope includes original deadline/profile",()=>{
 const body=encoded({schema:PROFILE,deadline_ns:"123",serial:0});assert.equal(body.toString(),'{"deadline_ns":"123","schema":"cigar.development-independent-observer.v1","serial":0}\n');
});

test("prewrite concurrent guard preserves serial and original first request",async()=>{const state=await fixture("slow");try{
 const first=state.client.request("state",{applied:0});
 await assert.rejects(state.client.request("state",{applied:14}),/ConcurrentRequest/);
 assert.equal(state.client.serial,1);assert.equal(state.client.receipt.requests.length,1);
 await first;await state.client.close();
}finally{await finished(state);}});
test("valid alternate config refuses lifetime substitution",async()=>{const state=await fixture();try{
 await state.client.request("state",{applied:0});const alternative=join(state.value.output,"valid-alternative.json");writeFileSync(alternative,readFileSync(state.path),{flag:"wx",mode:0o600});assert.equal(statSync(alternative).mode&0o777,0o600);state.client.configPath=alternative;
 await assert.rejects(state.client.request("state",{applied:0}),/EOF/);
}finally{await finished(state);}});
test("actual actor method startup latch preserves caught failure",async()=>{
 const state=await fixture("bad-ready",false);const {createMethodFixture}=await import("./actor_method_fixture.mjs");const {MethodFixture,setContext}=await createMethodFixture(sourceRoot,state.value.output);
 setContext(state.value,state.path,state.digest,state.original,publish);const actor=new MethodFixture();actor.resources=state.resources;actor.result={protocols:[]};
 try{await assert.rejects(actor.protocol("state",{applied:0}),/ReadyIdentity/);state.client=actor.observer;
 await assert.rejects(actor.protocol("state",{applied:0}),/ReadyIdentity/);
 const rows=readFileSync(join(state.resources.directory,"samples.jsonl"),"utf8").trim().split("\n").map(JSON.parse).filter(row=>row.role==="protocol-512");assert.equal(rows.filter(row=>row.kind==="start").length,1);
 }finally{if(actor.observer)state.client=actor.observer;await finished(state);}
});
test("actual actor parallel startup shares one original child",async()=>{
 const state=await fixture("slow",false);const {createMethodFixture}=await import("./actor_method_fixture.mjs");const {MethodFixture,setContext}=await createMethodFixture(sourceRoot,state.value.output);
 setContext(state.value,state.path,state.digest,state.original,publish);const actor=new MethodFixture();actor.resources=state.resources;actor.result={protocols:[]};
 try{const settled=await Promise.allSettled([actor.protocol("state",{applied:0}),actor.protocol("state",{applied:14})]);state.client=actor.observer;
 assert.equal(settled.filter(row=>row.status==="fulfilled").length,1);assert.equal(settled.filter(row=>row.status==="rejected").length,1);
 const rows=readFileSync(join(state.resources.directory,"samples.jsonl"),"utf8").trim().split("\n").map(JSON.parse).filter(row=>row.role==="protocol-512");assert.equal(rows.filter(row=>row.kind==="start").length,1);
 await actor.observer.close();
 }finally{if(actor.observer)state.client=actor.observer;await finished(state);}
});

test("observable delayed output refuses before next request effect",async()=>{const state=await fixture("delayed-extra");try{
 await state.client.request("state",{applied:0});await new Promise(resolve=>setTimeout(resolve,150));
 await assert.rejects(state.client.request("state",{applied:14}),/IdleOutput/);
 assert.equal(state.client.serial,1);assert.equal(state.client.receipt.requests.length,1);
 assert.equal(readFileSync(join(state.value.output,"fixture-dispatch.jsonl"),"utf8"),"request\n");
 assert.ok(state.client.receipt.terminal);
}finally{await finished(state);}});

test("actual actor final disposal after exhausted original cleanup",async()=>{const state=await fixture();try{
 const original=state.client.child;state.resources.beginTerminal("protocol-512",original);
 state.client.fail(new Error("SyntheticExhaustedCleanup"));await state.client.abort(process.hrtime.bigint()-1n);
 assert.equal(state.client.receipt.cleanup_complete,false);
 const {MethodFixture}=await (await import("./actor_method_fixture.mjs")).createMethodFixture(sourceRoot,state.value.output);
 const actor=new MethodFixture();actor.observer=state.client;actor.result={status:"error",error_class:"OriginalWorkflowFailure"};
 await actor.disposeObserver();
 assert.equal(actor.result.status,"error");assert.equal(actor.result.error_class,"OriginalWorkflowFailure");assert.equal(state.client.failure.message,"SyntheticExhaustedCleanup");assert.equal(actor.result.observer_cleanup_before_final_disposal.cleanup_complete,false);
 assert.equal(actor.result.observer_cleanup_after_final_disposal.cleanup_complete,true);
 assert.equal(state.client.child,original);assert.ok(state.client.receipt.terminal);assert.equal(state.client.serial,0);
 assert.ok([original.stdin,original.stdout,original.stderr].every(stream=>stream.destroyed));
}finally{await finished(state);}});
