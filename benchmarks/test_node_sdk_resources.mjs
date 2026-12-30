import assert from "node:assert/strict";
import test from "node:test";
import {sdkResourceSample,nodeResourceDiagnostic} from "./node_sdk_resources.mjs";

const valid = () => ({schema:"cigar.client-lifecycle.v1",pending:2,max_pending:8,cleanup_failures:1});

test("published clients without diagnostics keep missing counters unobserved", () => {
  for (const client of [undefined,{}, {diagnostics:undefined}]) {
    const sample=sdkResourceSample(client);
    assert.equal(sample.status,"unavailable");
    assert.equal(sample.pending,null);
    assert.equal(sample.max_pending,null);
    assert.equal(sample.cleanup_failures,null);
    assert.deepEqual(sample.transport_ownership,{status:"unobserved",sockets:null,listeners:null,timers:null});
  }
});

test("public lifecycle counters are selected without reading extra fields", () => {
  const value=valid();
  Object.defineProperty(value,"privatePayload",{enumerable:true,get(){throw new Error("must not read");}});
  const sample=sdkResourceSample({diagnostics:()=>value});
  assert.deepEqual([sample.pending,sample.max_pending,sample.cleanup_failures],[2,8,1]);
  assert.equal(sample.status,"observed");
  assert.ok(!Object.hasOwn(sample,"privatePayload"));
  assert.deepEqual(Object.keys(sample).sort(),
    ["schema","status","pending","max_pending","cleanup_failures","transport_ownership"].sort());
});

test("invalid lifecycle values fail instead of becoming missing or zero", () => {
  const variants=[null,{}, {...valid(),schema:"unknown"},
    ...[true,-1,Infinity,NaN,1.5,2**53].map(pending=>({...valid(),pending})),
    {...valid(),pending:9},{...valid(),max_pending:0},{...valid(),cleanup_failures:-1}];
  for (const value of variants) {
    assert.throws(()=>sdkResourceSample({diagnostics:()=>value}),/InvalidSdkLifecycleDiagnostics/);
  }
});

test("a public diagnostic failure propagates without claiming unavailable", () => {
  const failure=new Error("synthetic diagnostic failure");
  assert.throws(()=>sdkResourceSample({diagnostics(){throw failure;}}),error=>error===failure);
  assert.throws(()=>sdkResourceSample({get diagnostics(){throw failure;}}),error=>error===failure);
});

test("actual process snapshot preserves memory accounting and numeric retained counts", () => {
  const sample=nodeResourceDiagnostic({diagnostics:()=>valid()},
    {tickets:3,contexts:2,rendered_bytes:41,privatePayload:"synthetic excluded value"});
  assert.equal(sample.resources.pid,process.pid);
  assert.equal(sample.resources.runtime,process.version);
  assert.ok(sample.resources.monotonic_ms>=0);
  assert.deepEqual(sample.resources.harness,{tickets:3,contexts:2,rendered_bytes:41});
  assert.equal(sample.resources.array_buffers_included_in_external,true);
  for(const value of Object.values(sample.resources.memory_bytes)) assert.ok(Number.isSafeInteger(value)&&value>=0);
  assert.ok(!JSON.stringify(sample).includes("synthetic excluded value"));
  assert.equal(sample.sdk.transport_ownership.sockets,null);
});
