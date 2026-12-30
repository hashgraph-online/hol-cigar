import assert from "node:assert/strict";
import { Socket } from "node:net";
import test from "node:test";
import { LocalBrokerConnection, LocalBrokerError, LocalContextClient } from "../context-api.js";
import { WorkerChannel, WorkerTransportError } from "../local-worker.js";
import type { LocalBrokerContext } from "../context-api.js";

test("abort at authentication continuation sends no command and releases admission", async t => {
  const controller = new AbortController();
  const client = new LocalContextClient(new LocalBrokerConnection(12345,"e".repeat(64),"a".repeat(64)),{maxPending:1});
  let writes = 0;
  t.mock.method(Socket.prototype,"connect",function(this: Socket) {
    queueMicrotask(()=>this.emit("connect")); return this;
  });
  t.mock.method(Socket.prototype,"write",()=>{writes++;throw new Error("command transfer must not start");});
  // Gate the authentication continuation itself; no timer scheduling assumptions.
  t.mock.method(Object.getPrototypeOf(client),"authenticate",async()=>{controller.abort();});
  await assert.rejects(client.sourceRevision("docs",{signal:controller.signal}),
    error=>error instanceof LocalBrokerError && error.code==="Cancelled" && error.dispatched===false);
  assert.equal(writes,0);
  assert.equal(client.diagnostics().pending,0);
  t.mock.method(Object.getPrototypeOf(client),"authenticate",async()=>{throw new LocalBrokerError("Authentication");});
  await assert.rejects(client.sourceRevision("docs"),error=>error instanceof LocalBrokerError && error.code==="Authentication");
  assert.equal(client.diagnostics().pending,0);
});

test("expired authentication continuation sends no command",async t=>{
  let clock = 0, writes = 0;
  t.mock.method(performance,"now",()=>clock);
  const client = new LocalContextClient(new LocalBrokerConnection(12345,"e".repeat(64),"a".repeat(64)),{timeoutMs:1000});
  t.mock.method(Socket.prototype,"connect",function(this: Socket) {
    queueMicrotask(()=>this.emit("connect"));return this;
  });
  t.mock.method(Socket.prototype,"write",()=>{writes++;throw new Error("no transfer allowed");});
  t.mock.method(Object.getPrototypeOf(client),"authenticate",async()=>{clock=1001;});
  await assert.rejects(client.sourceRevision("docs"),
    error=>error instanceof LocalBrokerError && error.code==="Timeout" && error.dispatched===false);
  assert.equal(writes,0);
  assert.equal(client.diagnostics().pending,0);
});

test("concurrent channel close distinguishes active transfer from queued work", async()=>{
  let writes = 0;
  const channel = Object.create(WorkerChannel.prototype) as WorkerChannel;
  // Synthetic process owner: isolate promise/transfer races without native execution.
  Object.assign(channel,{closed:false,sequence:0,queued:0,queuedBytes:0,tail:Promise.resolve(),
    fragments:[],received:0,maxPending:4,timeoutMs:30_000,exited:Promise.resolve(),
    child:{kill:()=>true,stdin:{write:()=>{writes++;}}}});
  const active = assert.rejects(channel.call({op:"mutation"}),
    error=>error instanceof WorkerTransportError && error.code==="Closed" && error.dispatched===null);
  const queued = assert.rejects(channel.call({op:"mutation"}),
    error=>error instanceof WorkerTransportError && error.code==="Closed" && error.dispatched===false);
  await Promise.resolve(); // The first call owns the transfer slot; second remains queued.
  assert.equal(writes,1);
  await Promise.all([channel.close(),channel.close(),active,queued]);
  assert.equal(writes,1);
  await assert.rejects(channel.call({op:"mutation"}),error=>error instanceof Error && /Closed/.test(error.message));
});

for (const cleanupFails of [false,true]) test(`scope cleanup remains uncancelled and preserves body error (${cleanupFails})`,async()=>{
  const client = new LocalContextClient(new LocalBrokerConnection(12345,"e".repeat(64),"a".repeat(64)),{timeoutMs:60_000});
  const controller = new AbortController();
  const primary = new Error("application failure");
  let forgets = 0;
  client.compile = async(_request,options)=>{
    assert.equal(options?.signal,controller.signal);
    assert.equal(options?.timeoutMs,1000);
    return {ticket:"fixture-ticket"} as LocalBrokerContext;
  };
  client.forgetTicket = async(ticket,options)=>{
    forgets++;
    assert.equal(ticket,"fixture-ticket");
    assert.deepEqual(options,{timeoutMs:30_000});
    if(cleanupFails) throw new LocalBrokerError("Expired");
  };
  await assert.rejects(client.withContext({query:"fixture"},()=>{controller.abort();throw primary;},
    {signal:controller.signal,timeoutMs:1000}),error=>error===primary);
  assert.equal(forgets,1);
  assert.equal(client.diagnostics().cleanup_failures,Number(cleanupFails));
});

test("synchronous attempted write failure retains unknown transfer without retry",async()=>{
  let writes = 0;
  const channel = Object.create(WorkerChannel.prototype) as WorkerChannel;
  Object.assign(channel,{closed:false,sequence:0,queued:0,queuedBytes:0,tail:Promise.resolve(),
    fragments:[],received:0,maxPending:4,timeoutMs:30_000,exited:Promise.resolve(),
    child:{kill:()=>true,stdin:{write:()=>{writes++;throw new Error("synthetic write failure");}}}});
  await assert.rejects(channel.call({op:"mutation"}),
    error=>error instanceof WorkerTransportError && error.code==="Transport" && error.dispatched===null);
  assert.equal(writes,1);
  await channel.close();
});
