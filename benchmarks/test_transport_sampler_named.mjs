import assert from "node:assert/strict";
import test from "node:test";
import {mkdtempSync,writeFileSync,readFileSync,existsSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
import {sdkResourceSample,TRANSPORT_PROFILE as profile} from "./node_sdk_resources.mjs";
const kinds=["sockets","timers","abort_listeners","event_handlers","write_callbacks"];
const counts=()=>Object.fromEntries(kinds.map(k=>[k,0]));
function sample(){return {schema:"cigar.client-transport-ownership.v1",enabled:true,
  scope:"individual_client_registered_resources",coverage_complete:true,saturated:false,
  omitted_socket_observations:0,active:counts(),peak:counts(),tracked_active:counts(),tracked_peak:counts()};}
const lifecycle=()=>({schema:"cigar.client-lifecycle.v1",pending:0,max_pending:4,cleanup_failures:0});
function client(v=sample()){return {diagnostics:lifecycle,transportDiagnostics:()=>v};}
test("published014-style absent API retains exact historical nulls",()=>{
  assert.deepEqual(sdkResourceSample({}),{schema:"cigar.sdk-resource-diagnostic.v1",
    transport_ownership:{status:"unobserved",sockets:null,listeners:null,timers:null},
    status:"unavailable",pending:null,max_pending:null,cleanup_failures:null});
});
test("default never requests public transport snapshot",()=>{
  const c=client();c.transportDiagnostics=()=>{throw Error("must not call");};
  assert.equal(sdkResourceSample(c).transport_ownership.status,"unobserved");
});
test("explicit enabled profile selects v2 complete scalar counts",()=>{
  assert.equal(sdkResourceSample(client(),profile).schema,"cigar.sdk-resource-diagnostic.v2");
});
test("requested profile requires lifecycle and enabled transport methods",()=>{
  assert.throws(()=>sdkResourceSample({},profile),/SdkLifecycleDiagnosticsRequired/);
  assert.throws(()=>sdkResourceSample({diagnostics:lifecycle},profile),/SdkTransportDiagnosticsRequired/);
  assert.throws(()=>sdkResourceSample(client({schema:"cigar.client-transport-ownership.v1",enabled:false}),profile),/InvalidSdkTransportDiagnostics/);
});
test("incomplete and saturated coverage retain null exact counts and lowerbounds",()=>{
  for (const saturated of [false,true]) {
    const v=sample();Object.assign(v,{coverage_complete:false,omitted_socket_observations:saturated?0:1,
      saturated,active:null,peak:null});
    assert.deepEqual(sdkResourceSample(client(v),profile).transport_ownership,v);
  }
});
test("incomplete coverage cannot claim exact counters",()=>{
  const v=sample();v.coverage_complete=false;v.omitted_socket_observations=1;
  assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportCoverage/);
});
test("unknown scope and nonboolean flags refuse",()=>{
  for (const [key,value] of [["scope","all_processes"],["coverage_complete",1],["saturated",0]]) {
    const v=sample();v[key]=value;
    assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportDiagnostics/);
  }
});
test("boolean negative and unsafe-integer counters refuse",()=>{
  for (const number of [true,-1,2**53,NaN,Infinity]) {
    const v=sample();v.tracked_active.sockets=number;
    assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportCounters/);
  }
});
test("active above peak and inconsistent complete snapshots refuse",()=>{
  let v=sample();v.tracked_active.sockets=1;
  assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportPeak/);
  v=sample();v.active.sockets=1;
  assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportCoverage/);
});
test("arbitrary public extras are not retained and unknown count kinds refuse",()=>{
  let v=sample();v.private_field="not retained";
  assert.equal(Object.hasOwn(sdkResourceSample(client(v),profile).transport_ownership,"private_field"),false);
  v=sample();v.tracked_active.extra=0;
  assert.throws(()=>sdkResourceSample(client(v),profile),/InvalidSdkTransportCounters/);
});
test("unknown profile refuses before calling any SDK method",()=>{
  assert.throws(()=>sdkResourceSample({diagnostics(){throw Error("called");}},"foreign"),/InvalidSdkResourceProfile/);
});
test("real actor entry rejects unknown profile before synthetic client construction",()=>actorControl("foreign",false));
test("real actor replacement forwards opt-in to both clients without history",()=>actorControl(profile,true));
test("real actor default replacement does not opt into public diagnostics",()=>actorControl(null,true));
function actorControl(selected,positive) {
  const directory=mkdtempSync(join(tmpdir(),"cigar-sampler-control-"));
  try {
    const log=join(directory,"constructors.jsonl"),sdk=join(directory,"sdk.mjs");
    writeFileSync(sdk,`import {appendFileSync} from "node:fs";
export class LocalBrokerError extends Error {}
export class LocalBrokerConnection {static fromConfig(value){return value;}}
export class LocalContextClient {constructor(connection,options){appendFileSync(${JSON.stringify(log)},JSON.stringify(options)+"\\n");}}
`,{mode:0o600});
    const config={call_timeout_ms:5000,connection:{},request:{},required_documents:[],scope_documents:0};
    if (selected!==null) config.resource_diagnostic_profile=selected;
    const input=[config,{op:"configure",connection:{},required_documents:[],scope_documents:0},{op:"close"}]
      .map(v=>JSON.stringify(v)+"\n").join("");
    const actor=fileURLToPath(new URL("./broker_load_actor.mjs",import.meta.url));
    const result=spawnSync(process.execPath,[actor,sdk],{input,encoding:"utf8",timeout:5000,maxBuffer:65536,
      env:{PATH:"/usr/bin:/bin",LANG:"C",TZ:"UTC"}});
    assert.equal(result.error,undefined);assert.equal(result.signal,null);
    assert.equal(result.status,positive?0:1);
    if (!positive) {assert.equal(existsSync(log),false);return;}
    const options=readFileSync(log,"utf8").trim().split("\n").map(JSON.parse);
    assert.equal(options.length,2);
    for (const v of options) {
      assert.equal(v.timeoutMs,5000);assert.equal(v.maxPending,4);
      assert.equal(Object.hasOwn(v,"transportDiagnostics"),selected!==null);
      if (selected!==null) assert.equal(v.transportDiagnostics,true);
    }
    assert.deepEqual(result.stdout.trim().split("\n").map(JSON.parse).map(v=>v.status),["ready","ok","closed"]);
  } finally {rmSync(directory,{recursive:true});}
}
