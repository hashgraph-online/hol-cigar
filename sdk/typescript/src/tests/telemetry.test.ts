import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createRequire} from "node:module";
import {once} from "node:events";
import {Worker} from "node:worker_threads";
import test from "node:test";
import {LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient} from "../context-api.js";
import {LocalTelemetryBuffer, OpenTelemetryBridge, validateTelemetryBatch} from "../telemetry.js";
import type {LocalTelemetryBatch, LocalTelemetryObservation, TelemetryMeter} from "../telemetry.js";

const {AggregationTemporality, InMemoryMetricExporter, MeterProvider, PeriodicExportingMetricReader} =
  createRequire(process.env.CIGAR_TEST_OTEL_PACKAGE ?? new URL("../../package.json",import.meta.url))("@opentelemetry/sdk-metrics") as
    typeof import("@opentelemetry/sdk-metrics");

const fixture = JSON.parse(readFileSync(process.env.CIGAR_TEST_TELEMETRY_FIXTURE ??
  new URL("../../../fixtures/telemetry-v1.json",import.meta.url),"utf8")) as
  {observations:LocalTelemetryObservation[];batch:LocalTelemetryBatch};
const record = (buffer:LocalTelemetryBuffer,changes:Partial<LocalTelemetryObservation> = {}) =>
  buffer.record({...fixture.observations[0]!,...changes});
const options = () => process.env.CIGAR_TEST_WORKER ? {workerPath:process.env.CIGAR_TEST_WORKER} : {};

test("paired golden and closed vocabulary",()=>{
  const buffer = new LocalTelemetryBuffer(3);
  for (const event of fixture.observations) buffer.record(event);
  assert.deepEqual(buffer.drain(),fixture.batch);
  assert.deepEqual(validateTelemetryBatch(fixture.batch),fixture.batch);
  assert.deepEqual(buffer.diagnostics(),{schema:"cigar.telemetry-buffer.v1",capacity:3,queued:0,observed:3,dropped:0});
});

test("bounded drop-new ring survives wraparound and releases consumed references",()=>{
  const buffer = new LocalTelemetryBuffer(2);
  for (let i = 0;i < 1000;i++) record(buffer);
  assert.equal(buffer.diagnostics().queued,2); assert.equal(buffer.diagnostics().dropped,998);
  const first = buffer.drain(1);
  assert.ok(Object.isFrozen(first.events[0]));
  record(buffer);
  assert.deepEqual(buffer.drain().events.map(event=>event.sequence),[2,1001]);
  assert.equal(buffer.diagnostics().queued,0);
});

for (const capacity of [0,1025,1.5,NaN]) test(`capacity/batch limit rejects ${capacity}`,()=>{
  assert.throws(()=>new LocalTelemetryBuffer(capacity),/InvalidTelemetryCapacity/);
  assert.throws(()=>new LocalTelemetryBuffer().drain(capacity),/InvalidTelemetryBatchLimit/);
});

for (const changes of [{pending:129},{total_ms:NaN},{total_ms:Infinity},{queue_us:-1},{service_us:2**53}])
  test(`invalid observation drops ${JSON.stringify(changes)}`,()=>{
    const buffer = new LocalTelemetryBuffer(); record(buffer,changes);
    assert.equal(buffer.diagnostics().dropped,1); assert.equal(buffer.drain().events.length,0);
  });

test("private extra input fields are never retained",()=>{
  const buffer = new LocalTelemetryBuffer();
  const input = {...fixture.observations[0]!,query:"PRIVATE_QUERY",ticket:"PRIVATE_TICKET",source:"PRIVATE_SOURCE"};
  buffer.record(input);
  assert.ok(!JSON.stringify(buffer.drain()).includes("PRIVATE"));
});

for (const [field,value] of [["source","PRIVATE_SOURCE"],["operation","PRIVATE_QUERY"],["outcome","PRIVATE_ERROR"],
  ["sequence",0],["dispatch","ticket"],["pending",129],["total_ms",NaN],["queue_us",-1]] as const)
  test(`whole-batch validation rejects ${field}`,()=>{
    const batch = structuredClone(fixture.batch) as unknown as {events:Record<string,unknown>[]};
    batch.events.at(-1)![field] = value;
    assert.throws(()=>validateTelemetryBatch(batch),/InvalidTelemetryBatch/);
  });

test("oversized/duplicate/out-of-order batches reject and validated values are frozen",()=>{
  assert.throws(()=>validateTelemetryBatch({...fixture.batch,events:Array(400).fill(fixture.batch.events).flat()}));
  assert.throws(()=>validateTelemetryBatch({...fixture.batch,events:[fixture.batch.events[1],fixture.batch.events[0]]}));
  assert.throws(()=>validateTelemetryBatch({...fixture.batch,source:"private"}));
  assert.ok(Object.isFrozen(validateTelemetryBatch(fixture.batch).events[0]));
});

test("real OpenTelemetry SDK metrics, units and redacted attributes",async()=>{
  const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
  const reader = new PeriodicExportingMetricReader({exporter,exportIntervalMillis:60_000});
  const provider = new MeterProvider({readers:[reader]});
  try {
    const bridge = new OpenTelemetryBridge(provider.getMeter("cigar.client","development"));
    assert.equal(bridge.recordBatch(fixture.batch).recorded,3);
    await provider.forceFlush();
    const metrics = exporter.getMetrics().flatMap(resource=>resource.scopeMetrics.flatMap(scope=>scope.metrics));
    const names = new Map(metrics.map(metric=>[metric.descriptor.name,metric]));
    assert.equal(names.get("cigar.client.duration")!.descriptor.unit,"ms");
    const calls = names.get("cigar.client.operations")!.dataPoints;
    assert.equal(calls.reduce((sum,point)=>sum+(point.value as number),0),3);
    const queue = names.get("cigar.client.queue.duration")!.dataPoints;
    assert.equal(queue.reduce((sum,point)=>sum+(point.value as {count:number}).count,0),1);
    for (const metric of metrics) for (const point of metric.dataPoints) {
      assert.ok(Object.keys(point.attributes).every(key=>["cigar.operation","cigar.outcome","cigar.dispatch"].includes(key)));
      assert.ok(!JSON.stringify(point.attributes).includes("PRIVATE"));
    }
    assert.throws(()=>bridge.recordBatch(fixture.batch),/RepeatedTelemetryBatch/);
  } finally {await provider.shutdown();}
});

test("faulting Meter opens a permanent circuit and doesn't replay partial metrics",()=>{
  let calls = 0;
  const instrument = {add:()=>{calls++;},record:()=>{throw new Error("PRIVATE_CREDENTIAL");}};
  const meter:TelemetryMeter = {createCounter:()=>instrument,createHistogram:()=>instrument};
  const bridge = new OpenTelemetryBridge(meter);
  const result = bridge.recordBatch(fixture.batch);
  assert.deepEqual(result,{schema:"cigar.telemetry-export.v1",recorded:0,partial:1,discarded:2,circuit_open:true});
  const next = {...fixture.batch,events:fixture.batch.events.map(event=>({...event,sequence:event.sequence+3}))};
  assert.equal(bridge.recordBatch(next).discarded,3); assert.equal(calls,1);
  assert.ok(!JSON.stringify(result).includes("PRIVATE"));
});

test("native operations captured exactly once including overload/cancel without private data",async()=>{
  await using broker = await LocalContextBroker.create("telemetry",options());
  await broker.replaceSource("PRIVATE_SOURCE",await broker.sourceRevision("PRIVATE_SOURCE"),
    [{id:"PRIVATE_NODE",source:"PRIVATE_SOURCE",text:"PRIVATE_DOCUMENT evidence"}],
    {authority:"PRIVATE_EMPLOYEE",upstream_revision:"PRIVATE_REVISION",observed_at_ms:1,valid_until_ms:null,origin:"host",derived_from:[]});
  const buffer = new LocalTelemetryBuffer(32);
  const client = new LocalContextClient(await broker.grant({id:"PRIVATE_EMPLOYEE",allowed_sources:["PRIVATE_SOURCE"],policy_revision:"one"}),
    {telemetry:buffer,maxPending:1});
  const context = await client.compile({query:"PRIVATE_QUERY",required:["PRIVATE_NODE"]});
  await client.forgetTicket(context.ticket);
  await assert.rejects(client.revalidate(context.ticket));
  await assert.rejects(client.compile({query:"PRIVATE_QUERY"},{signal:AbortSignal.abort()}));
  const first = client.compile({query:"PRIVATE_QUERY",required:["PRIVATE_NODE"]});
  await assert.rejects(client.compile({query:"PRIVATE_QUERY"}),error=>error instanceof LocalBrokerError && error.code === "Busy");
  await first;
  const batch = buffer.drain();
  assert.equal(batch.events.length,6);
  assert.ok(batch.events[0]!.queue_us !== null);
  assert.ok(batch.events.some(event=>event.outcome === "overloaded" && event.dispatch === "not_sent"));
  assert.ok(batch.events.some(event=>event.outcome === "cancelled" && event.dispatch === "not_sent"));
  assert.ok(!JSON.stringify(batch).includes("PRIVATE"));
  assert.ok(!JSON.stringify(batch).includes(context.ticket));
});

test("instrumentation faults preserve native admission errors",async()=>{
  const buffer = new LocalTelemetryBuffer();
  const client = new LocalContextClient(new LocalBrokerConnection(1,"a".repeat(64),"b".repeat(64)),{telemetry:buffer});
  const original = LocalTelemetryBuffer.prototype.record;
  try {
    LocalTelemetryBuffer.prototype.record = ()=>{throw new Error("PRIVATE");};
    await assert.rejects(client.compile({query:"private"},{signal:AbortSignal.abort()}),
      error=>error instanceof LocalBrokerError && error.code === "Cancelled" && error.dispatched === false);
  } finally {LocalTelemetryBuffer.prototype.record = original;}
});

test("blocking isolated consumer preserves native operation and bounds the input queue",{timeout:10_000},async()=>{
  const buffer = new LocalTelemetryBuffer(2); record(buffer);
  const signal = new SharedArrayBuffer(4);
  const consumer = new Worker(new URL("./telemetry-consumer.js",import.meta.url),{workerData:{batch:buffer.drain(),signal}});
  const watchdog = setTimeout(()=>{Atomics.store(new Int32Array(signal),0,1);Atomics.notify(new Int32Array(signal),0);},8000);
  try {
    assert.equal((await once(consumer,"message"))[0],"started");
    await using broker = await LocalContextBroker.create("telemetry-blocked",options());
    const client = new LocalContextClient(await broker.grant({id:"agent",allowed_sources:[],policy_revision:"one"}),{telemetry:buffer});
    assert.ok((await client.capabilities({timeoutMs:3000})).length);
    for (let i = 0;i < 1000;i++) record(buffer);
    assert.equal(buffer.diagnostics().queued,2);assert.equal(buffer.diagnostics().dropped,999);
    const completed = once(consumer,"message");
    Atomics.store(new Int32Array(signal),0,1);Atomics.notify(new Int32Array(signal),0);
    assert.equal((await completed)[0].recorded,1);
  } finally {
    clearTimeout(watchdog); Atomics.store(new Int32Array(signal),0,1);Atomics.notify(new Int32Array(signal),0);
    await consumer.terminate();
  }
});

test("async instruments are rejected and circuit prevents repeated pending callbacks",()=>{
  let calls = 0;
  const instrument = {add:async()=>{calls++;throw new Error("private");},record:()=>undefined};
  const bridge = new OpenTelemetryBridge({createCounter:()=>instrument,createHistogram:()=>instrument});
  assert.ok(bridge.recordBatch(fixture.batch).circuit_open);
  const next = {...fixture.batch,events:fixture.batch.events.map(event=>({...event,sequence:event.sequence+3}))};
  assert.equal(bridge.recordBatch(next).discarded,3);assert.equal(calls,1);
});

test("drop-counter failure doesn't mark an unstarted operation as partially exported",()=>{
  const instrument = {add:()=>{throw new Error("private");},record:()=>undefined};
  const bridge = new OpenTelemetryBridge({createCounter:()=>instrument,createHistogram:()=>instrument});
  const result = bridge.recordBatch({...fixture.batch,dropped:2});
  assert.equal(result.partial,0);assert.equal(result.discarded,3);assert.ok(result.circuit_open);
});
