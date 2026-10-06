import assert from "node:assert/strict";
import test from "node:test";
import {LocalBrokerConnection,LocalBrokerError,LocalContextBroker,LocalContextClient} from "../context-api.js";
import {LocalTelemetryBuffer,OpenTelemetryBridge,type LocalTelemetryObservation} from "../telemetry.js";

const observation:LocalTelemetryObservation={operation:"compile",outcome:"ok",dispatch:"completed",
  total_ms:1,queue_us:2,service_us:3,pending:0};
const cancelled=()=>{const controller=new AbortController();controller.abort("PRIVATE");return controller.signal;};
const refusal=(error:unknown)=>error instanceof LocalBrokerError && error.code==="Cancelled" && error.dispatched===false;

test("failed event preparation preserves queued events, counts drops and never retries",()=>{
  const buffer=new LocalTelemetryBuffer(3);buffer.record(observation);
  const original=Object.freeze;let attempts=0;
  try {
    Object.freeze=((value:unknown)=>{
      if(typeof value==="object" && value!==null && Object.hasOwn(value,"sequence")) {
        attempts++;throw new Error("PRIVATE_CREDENTIAL");
      }
      return original(value);
    }) as typeof Object.freeze;
    buffer.record(observation);
    for(let i=0;i<1000;i++)buffer.record(observation);
  } finally {Object.freeze=original;}
  assert.equal(attempts,1);
  assert.deepEqual(buffer.diagnostics(),{schema:"cigar.telemetry-buffer.v1",capacity:3,queued:1,observed:1002,dropped:1001});
  assert.deepEqual(buffer.captureDiagnostics(),{schema:"cigar.telemetry-capture.v1",circuit_open:true,capture_failures:1});
  const batch=buffer.drain();assert.deepEqual(batch.events.map(event=>event.sequence),[1]);
  assert.ok(!JSON.stringify([batch,buffer.captureDiagnostics()]).includes("PRIVATE"));
});
test("throwing input access opens capture circuit without reading the input again",()=>{
  const buffer=new LocalTelemetryBuffer();let calls=0;
  const input={get total_ms(){calls++;throw new Error("PRIVATE");}} as unknown as LocalTelemetryObservation;
  buffer.record(input);buffer.record(input);
  assert.equal(calls,1);assert.equal(buffer.diagnostics().dropped,2);assert.equal(buffer.diagnostics().observed,2);
  assert.equal(buffer.captureDiagnostics().capture_failures,1);
});
test("known invalid input and capacity pressure do not open the capture circuit",()=>{
  const buffer=new LocalTelemetryBuffer(1);
  buffer.record({...observation,pending:129});buffer.record(observation);buffer.record(observation);
  assert.equal(buffer.diagnostics().dropped,2);assert.equal(buffer.captureDiagnostics().circuit_open,false);
  assert.equal(buffer.drain().events[0]?.sequence,2);buffer.record(observation);assert.equal(buffer.drain().events[0]?.sequence,4);
});
for(const after of [false,true])test(`escaped hook fault after retention=${after} preserves uncertainty`,async()=>{
  const buffer=new LocalTelemetryBuffer();
  const client=new LocalContextClient(new LocalBrokerConnection(1,"a".repeat(64),"b".repeat(64)),{telemetry:buffer});
  const original=LocalTelemetryBuffer.prototype.record;let attempts=0;
  try {
    LocalTelemetryBuffer.prototype.record=function(event){attempts++;if(after)original.call(this,event);throw new Error("PRIVATE");};
    for(let i=0;i<2;i++)await assert.rejects(client.compile({query:"PRIVATE"},{signal:cancelled()}),refusal);
  } finally {LocalTelemetryBuffer.prototype.record=original;}
  assert.equal(attempts,1);
  assert.deepEqual(client.telemetryDiagnostics(),{schema:"cigar.client-telemetry.v1",enabled:true,hook_circuit_open:true,
    unconfirmed_captures:1,suppressed:1});
  const batch=buffer.drain();assert.equal(batch.events.length,Number(after));assert.equal(batch.dropped,0);
  assert.equal(client.diagnostics().pending,0);assert.ok(!JSON.stringify([batch,client.telemetryDiagnostics()]).includes("PRIVATE"));
});
test("known capture loss reaches the drop metric once without invented operations",()=>{
  const buffer=new LocalTelemetryBuffer();
  const input={get total_ms(){throw new Error("PRIVATE");}} as unknown as LocalTelemetryObservation;
  buffer.record(input);buffer.record(observation);
  const values=new Map<string,number>();
  const instrument=(name:string)=>({add(value:number){values.set(name,(values.get(name)??0)+value);},
    record(){throw new Error("no operation may be published");}});
  const bridge=new OpenTelemetryBridge({createCounter:instrument,createHistogram:instrument});
  assert.equal(bridge.recordBatch(buffer.drain()).partial,0);
  bridge.recordBatch(buffer.drain());assert.deepEqual([...values],[["cigar.client.telemetry.dropped",2]]);
});
test("native success and cancelled admission survive capture failure",async()=>{
  await using broker=await LocalContextBroker.create("capture-fault",process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{});
  for(const internal of [false,true]) {
    const buffer=new LocalTelemetryBuffer();
    const client=new LocalContextClient(await broker.grant({id:`capture-${internal}`,allowed_sources:[],policy_revision:"one"}),{telemetry:buffer});
    const record=LocalTelemetryBuffer.prototype.record,freeze=Object.freeze;let attempts=0;
    try {
      if(internal)Object.freeze=((value:unknown)=>{
        if(typeof value==="object" && value!==null && Object.hasOwn(value,"sequence")){attempts++;throw new Error("PRIVATE");}
        return freeze(value);
      }) as typeof Object.freeze;
      else LocalTelemetryBuffer.prototype.record=()=>{attempts++;throw new Error("PRIVATE");};
      assert.ok((await client.capabilities()).length);assert.ok((await client.capabilities()).length);
      await assert.rejects(client.compile({query:"PRIVATE"},{signal:cancelled()}),refusal);
    } finally {LocalTelemetryBuffer.prototype.record=record;Object.freeze=freeze;}
    assert.equal(attempts,1);assert.equal(client.diagnostics().pending,0);
    if(internal){assert.equal(buffer.diagnostics().dropped,3);assert.equal(client.telemetryDiagnostics().unconfirmed_captures,0);}
    else {assert.equal(client.telemetryDiagnostics().unconfirmed_captures,1);assert.equal(client.telemetryDiagnostics().suppressed,2);}
  }
});
test("mutation acknowledgement and exact pending proposal survive hook fault",async()=>{
  await using broker=await LocalContextBroker.create("capture-mutation",process.env.CIGAR_TEST_WORKER?{workerPath:process.env.CIGAR_TEST_WORKER}:{});
  const buffer=new LocalTelemetryBuffer();
  const client=new LocalContextClient(await broker.grant({id:"author",allowed_sources:["docs"],writable_sources:["docs"],
    policy_revision:"one"}),{telemetry:buffer});
  const expected=await broker.sourceRevision("docs"),documents=[{id:"doc",source:"docs",text:"synthetic proposal"}];
  const original=LocalTelemetryBuffer.prototype.record;let attempts=0;
  try {
    LocalTelemetryBuffer.prototype.record=()=>{attempts++;throw new Error("PRIVATE");};
    const status=await client.proposeSource("once","docs",expected,documents);
    assert.equal(status.outcome.status,"pending");
    assert.deepEqual((await broker.proposal(status.proposal_id)).documents,[{...documents[0],start_line:1}]);
    assert.deepEqual(await client.proposalStatus("once"),status);assert.equal(attempts,1);
  } finally {LocalTelemetryBuffer.prototype.record=original;}
  assert.deepEqual(await broker.sourceRevision("docs"),expected);
  assert.equal(client.telemetryDiagnostics().unconfirmed_captures,1);assert.equal(client.telemetryDiagnostics().suppressed,1);
});
test("disabled telemetry reports fixed zero state",()=>{
  const client=new LocalContextClient(new LocalBrokerConnection(1,"a".repeat(64),"b".repeat(64)));
  assert.deepEqual(client.telemetryDiagnostics(),{schema:"cigar.client-telemetry.v1",enabled:false,hook_circuit_open:false,
    unconfirmed_captures:0,suppressed:0});
});
