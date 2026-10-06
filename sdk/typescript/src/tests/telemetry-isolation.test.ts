import assert from "node:assert/strict";
import test from "node:test";
import {IsolatedTelemetryExporter} from "../telemetry-isolation.js";
import {LocalTelemetryBuffer} from "../telemetry.js";
import {decode,encodeBatch,validateResult} from "../telemetry-wire.js";
import {LocalContextBroker,LocalContextClient} from "../context-api.js";
const fixture = (name:string)=>new URL(`./telemetry-fixtures/${name}.js`,import.meta.url);
const record = (buffer:LocalTelemetryBuffer)=>buffer.record({operation:"compile",outcome:"ok",dispatch:"completed",
  total_ms:1,queue_us:1,service_us:1,pending:0});
const options = ()=>process.env.CIGAR_TEST_WORKER ? {workerPath:process.env.CIGAR_TEST_WORKER} : {};
async function wait(consumer:IsolatedTelemetryExporter,condition:(value:ReturnType<typeof consumer.diagnostics>)=>boolean,timeout=5000) {
  const deadline=performance.now()+timeout;
  do {
    const value=consumer.diagnostics();if (condition(value)) return value;
    await new Promise<void>(resolve=>setTimeout(resolve,10));
  } while (performance.now()<deadline);
  throw new Error(`telemetry wait: ${JSON.stringify(consumer.diagnostics())}`);
}

test("actual SDK worker flush, bounded metadata and cleanup",async()=>{
  const buffer=new LocalTelemetryBuffer(8);
  for (let i=0;i<9;i++) record(buffer);
  const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture("good"),batchSize:3});
  try {
    assert.ok(await consumer.flush());
    const data=consumer.diagnostics();
    assert.equal(data.submitted,8);assert.equal(data.recorded,8);assert.equal(data.unknown,0);assert.equal(data.partial,0);
    assert.equal(data.buffer.dropped,1);
    assert.deepEqual(Object.keys(data.resource).sort(),["runtime_version","sdk_language","sdk_version"]);
  } finally {assert.ok(await consumer.close());}
  assert.ok(consumer.diagnostics().cleanup_complete);assert.ok(await consumer.close());
  assert.equal(buffer.drain().events.length,0);
});

test("exclusive buffer lease refuses second consumer/manual drain",async()=>{
  const buffer=new LocalTelemetryBuffer();
  const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture("good")});
  try {
    assert.throws(()=>new IsolatedTelemetryExporter(buffer,{meterModule:fixture("good")}),/TelemetryConsumerAlreadyAttached/);
    assert.throws(()=>buffer.drain(),/TelemetryConsumerAttached/);
    assert.ok(await consumer.flush());
  } finally {assert.ok(await consumer.close());}
  assert.equal(buffer.drain().events.length,0);
});

for (const [name,reason] of [["startup-hang","timeout"],["startup-fail","startup"],["malformed","protocol"]] as const)
  test(`startup ${name} leaves unsent events queued`,async()=>{
    const buffer=new LocalTelemetryBuffer(2);record(buffer);
    const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture(name),timeoutMs:1000});
    try {
      const data=await wait(consumer,value=>value.state === "failed");
      assert.equal(data.reason,reason);assert.equal(data.submitted,0);assert.equal(data.buffer.queued,1);
      assert.ok(!await consumer.flush(100));assert.ok(!JSON.stringify(data).includes("PRIVATE"));
    } finally {assert.ok(await consumer.close());}
    assert.equal(buffer.drain().events.length,1);
  });

test("blocked exporter keeps native calls usable, queue bounded, timeout result unknown",async()=>{
  const buffer=new LocalTelemetryBuffer(2);record(buffer);
  const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture("hang"),timeoutMs:2000,batchSize:1});
  try {
    await wait(consumer,value=>value.in_flight === 1);
    await using broker=await LocalContextBroker.create("isolated-telemetry",options());
    const client=new LocalContextClient(await broker.grant({id:"agent",allowed_sources:[],policy_revision:"one"}),{telemetry:buffer});
    assert.ok((await client.capabilities({timeoutMs:3000})).length);
    for (let i=0;i<1000;i++) record(buffer);
    assert.equal(buffer.diagnostics().queued,2);assert.equal(buffer.diagnostics().dropped,999);
    const data=await wait(consumer,value=>value.state === "failed");
    assert.equal(data.reason,"timeout");assert.equal(data.submitted,1);assert.equal(data.unknown,1);assert.equal(data.recorded,0);
  } finally {assert.ok(await consumer.close());}
});

test("Meter fault preserves exact partial/discarded disposition without retry",async()=>{
  const buffer=new LocalTelemetryBuffer();for (let i=0;i<3;i++) record(buffer);
  const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture("fail")});
  try {
    const data=await wait(consumer,value=>value.state === "failed");
    assert.equal(data.reason,"meter");assert.equal(data.partial,1);assert.equal(data.discarded,2);assert.equal(data.unknown,0);
    assert.ok(!JSON.stringify(data).includes("PRIVATE"));
  } finally {assert.ok(await consumer.close());}
});

test("close during flight counts unknown and releases lease/resources",async()=>{
  const buffer=new LocalTelemetryBuffer();record(buffer);
  const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:fixture("hang")});
  await wait(consumer,value=>value.in_flight === 1);
  assert.ok(await consumer.close());assert.equal(consumer.diagnostics().unknown,1);assert.equal(consumer.diagnostics().state,"closed");
  assert.equal(buffer.drain().events.length,0);
});

for (const changes of [{batchSize:0},{batchSize:1025},{timeoutMs:99},{intervalMs:0}]) test(`invalid consumer ${JSON.stringify(changes)}`,()=>{
  assert.throws(()=>new IsolatedTelemetryExporter(new LocalTelemetryBuffer(),{meterModule:fixture("good"),...changes}),/InvalidTelemetryConsumerOptions/);
});

test("bounded bytes, duplicate keys, UTF8 and response count identity",()=>{
  for (const frame of [new Uint8Array(512*1024+1),new TextEncoder().encode('{"kind":1,"kind":2}'),new Uint8Array([0xff])])
    assert.throws(()=>decode(frame),/InvalidTelemetryFrame/);
  const buffer=new LocalTelemetryBuffer(1024);for (let i=0;i<1024;i++) record(buffer);
  assert.ok(encodeBatch(1,buffer.drain(1024)).byteLength < 512*1024);
  assert.throws(()=>validateResult({schema:"cigar.telemetry-export.v1",recorded:1,partial:0,discarded:0,circuit_open:false},2));
  assert.throws(()=>validateResult({schema:"cigar.telemetry-export.v1",recorded:0,partial:1,discarded:1,circuit_open:false},2));
});
