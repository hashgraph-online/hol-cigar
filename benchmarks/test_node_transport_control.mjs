// Execute the exact actor class and outcome wrapper with injected public clients.
// No SDK/private transport, native worker, network, GC or runtime flags are used.
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
import {test} from "node:test";
import assert from "node:assert/strict";
import {performance} from "node:perf_hooks";

const source=readFileSync(new URL("./broker_load_actor.mjs",import.meta.url),"utf8");
const start=source.indexOf("async function observed(operation)"),end=source.indexOf("\ntry {\n",start);
assert.ok(start>0 && end>start,"exact actor framing required");
class LocalBrokerError extends Error {constructor(code,dispatched){super(code);this.code=code;this.dispatched=dispatched;}}
const Actor=runInNewContext(source.slice(start,end)+"\nActor",{Buffer,performance,LocalBrokerError});
function actor(client={}) {
  const value=Object.create(Actor.prototype);
  value.client=client;value.retained=new Map();value.contexts=new Map();
  value.compile=async()=>[{ticket:{opaque:"test-only"},rendered:"checked fixture"},"digest"];
  return value;
}
test("prepare retains checked context without emitting its ticket; successful release clears both",async()=>{
  let releases=0;
  const value=actor({forgetTicket:async()=>{releases++;}});
  const prepared=await value.command({op:"prepare_transport_control"});
  assert.equal(prepared.status,"ok");assert.equal(prepared.rendered_bytes,15);
  assert.equal(JSON.stringify(prepared).includes("opaque"),false);
  assert.equal(value.retained.size,1);assert.equal(value.contexts.size,1);
  await assert.rejects(value.command({op:"prepare_transport_control"}));
  const released=await value.command({op:"release_transport_control"});
  assert.equal(released.release.status,"ok");assert.equal(releases,1);
  assert.equal(value.retained.size,0);assert.equal(value.contexts.size,0);
});
test("two successful public revalidations; first unknown prevents second without retry",async()=>{
  let calls=0;
  const value=actor({revalidate:async()=>{calls++;}});
  await value.command({op:"prepare_transport_control"});
  const success=await value.command({op:"transport_control_cycle"});
  assert.equal(calls,2);assert.equal(success.second.status,"ok");
  value.client.revalidate=async()=>{calls++;throw new LocalBrokerError("Transport",null);};
  const failed=await value.command({op:"transport_control_cycle"});
  assert.equal(calls,3);assert.equal(failed.first.dispatched,null);assert.equal(failed.second,null);
  assert.equal(value.retained.size,1);
});
test("lost release acknowledgement preserves explicit retention and uncertainty",async()=>{
  let calls=0;
  const value=actor({forgetTicket:async()=>{calls++;throw new LocalBrokerError("Transport",null);}});
  await value.command({op:"prepare_transport_control"});
  const failed=await value.command({op:"release_transport_control"});
  assert.equal(calls,1);assert.equal(failed.release.dispatched,null);
  assert.equal(value.retained.size,1);assert.equal(value.contexts.size,1);
});
test("no admission produces no retention; missing-ticket cycle refuses before RPC",async()=>{
  const value=actor({revalidate:async()=>assert.fail("unexpected dispatch")});
  value.compile=async()=>{throw new LocalBrokerError("Quota",false);};
  await assert.rejects(value.command({op:"prepare_transport_control"}));
  assert.equal(value.retained.size,0);assert.equal(value.contexts.size,0);
  await assert.rejects(value.command({op:"transport_control_cycle"}));
});
