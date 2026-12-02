import assert from "node:assert/strict";
import {test} from "node:test";
import {encodeFrame, FrameEncodingError} from "../json-frame.js";
import {LocalBrokerConnection, LocalBrokerError, LocalContextClient} from "../context-api.js";

test("unknown negotiation outcome is preserved without retry or capability inference", async () => {
  const client = new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)));
  const unknown = new LocalBrokerError("Transport",null);
  let calls = 0;
  client.capabilities = async () => { calls++; throw unknown; };
  await assert.rejects(client.compile({selection_policy:"ranked",query:"x"}), error => error===unknown);
  assert.equal(calls,1);
  assert.equal(unknown.dispatched,null);
});

test("deadline expiry after validation refuses negotiation as Timeout", async () => {
  const client = new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)));
  let now = 0, calls = 0;
  const original = Object.getOwnPropertyDescriptor(performance,"now");
  Object.defineProperty(performance,"now",{configurable:true,value:()=>now});
  Object.assign(client,{validateBeforeNegotiation(){now=2;}});
  client.capabilities = async () => {calls++; return [];};
  try {
    await assert.rejects(client.compile({selection_policy:"ranked",query:"x"},{timeoutMs:1}),
      error=>error instanceof LocalBrokerError && error.code==="Timeout" && error.dispatched===false);
    assert.equal(calls,0);
  } finally {
    if (original) Object.defineProperty(performance,"now",original);
    else Reflect.deleteProperty(performance,"now");
  }
});

test("wire preserves JSON key order, shared aliases, escapes and sparse arrays", () => {
  const shared = [null, true, false, 1, -0, "😀\n\t\"\\\ud800"];
  const value = {a:shared,b:shared,"2":"two","1":"one",empty:{},sparse:[undefined,,2]};
  const expected = Buffer.from(JSON.stringify(value));
  assert.deepEqual(encodeFrame(value, expected.length, () => {}), expected);
  assert.throws(() => encodeFrame(value, expected.length-1, () => {}), (error:unknown) =>
    error instanceof FrameEncodingError && error.code === "LimitExceeded");
});

test("input hooks and cycles are refused without execution", () => {
  let calls = 0;
  const getter = {get a() {calls++; return 1;}};
  const hook = {toJSON() {calls++; return {};}};
  const proxy = new Proxy({}, {get() {calls++; return 1;}});
  const cycle:unknown[] = []; cycle.push(cycle);
  for (const value of [getter,hook,proxy,cycle,NaN,1.5,new Date()])
    assert.throws(() => encodeFrame(value,1000,()=>{}),FrameEncodingError);
  assert.equal(calls,0);
});

test("UTF-8 frames stay exact across small and large chunk boundaries", () => {
  for (const width of [250, 255, 256, 1023, 4095, 4096]) {
    const value = ["a".repeat(width), "é😀漢".repeat(850), "tail"];
    const expected = Buffer.from(JSON.stringify(value));
    assert.deepEqual(encodeFrame(value, expected.length, () => {}), expected);
    assert.throws(() => encodeFrame(value, expected.length - 1, () => {}),
      (error: unknown) => error instanceof FrameEncodingError && error.code === "LimitExceeded");
  }
});

test("small broker frames fit a single bounded buffer", t => {
  const frame = {command: {op: "forget_ticket", ticket: "a".repeat(64)}};
  const expected = Buffer.from(JSON.stringify(frame));
  const allocate = t.mock.method(Buffer, "allocUnsafe");
  const concatenate = t.mock.method(Buffer, "concat");
  const result = encodeFrame(frame, 2 * 1024 * 1024, () => {});
  assert.deepEqual(result, expected);
  assert.equal(allocate.mock.callCount(), 1);
  assert.ok(allocate.mock.calls[0]!.arguments[0] <= 256);
  assert.equal(concatenate.mock.callCount(), 0);
});

test("large keys/values fail the bound and poll failures retain identity", () => {
  for (const value of [{a:"x".repeat(10000)},{["x".repeat(10000)]:1}])
    assert.throws(() => encodeFrame(value,100,()=>{}), (error:unknown) =>
      error instanceof FrameEncodingError && error.code === "LimitExceeded");
  const error = new Error("poll");
  assert.throws(() => encodeFrame({},100,()=>{throw error;}), actual => actual===error);
});

test("legacy omission streams without copying or modifying the request", () => {
  const request={selection_policy:"legacy",a:1};
  assert.equal(encodeFrame({request},100,()=>{},request).toString(),'{"request":{"a":1}}');
  assert.equal(request.selection_policy,"legacy");
});
