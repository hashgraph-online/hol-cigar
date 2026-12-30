/** Synthetic original channel handles; no native/store qualification. */
import assert from "node:assert/strict";
import test from "node:test";
import {LocalBrokerError, LocalContextBroker} from "../broker.js";
import {WorkerChannel, WorkerTransportError} from "../local-worker.js";

type Terminal = {code: number | null; signal: NodeJS.Signals | null};
type PrivateChannel = {receive(data: Buffer): void};
function fixture(mode = "ok") {
  const channel = Object.create(WorkerChannel.prototype) as WorkerChannel;
  let finish!: (terminal: Terminal) => void;
  const exited = new Promise<Terminal>(resolve => {finish = resolve;});
  const frames: {id: number; command: {op: string}}[] = [];
  let kills = 0;
  const receive = (id: number, result: unknown) => {
    (channel as unknown as PrivateChannel).receive(Buffer.from(JSON.stringify({id, result}) + "\n"));
  };
  const child = {
    kill: () => {kills++; finish({code: null, signal: "SIGKILL"}); return true;},
    stdin: {
      write: (frame: Buffer, callback: (error?: Error) => void) => {
        const request = JSON.parse(frame.toString()) as {id: number; command: {op: string}};
        frames.push(request); callback();
        if (request.command.op === "close" && mode !== "missing") queueMicrotask(() => {
          receive(request.id, mode === "bad-ack" ? true : null);
          if (mode === "extra") (channel as unknown as PrivateChannel).receive(Buffer.from("extra\n"));
        });
      },
      end: () => finish(mode === "nonzero" ? {code: 7, signal: null} : mode === "signal" ? {code: null, signal: "SIGTERM"} : {code: 0, signal: null}),
    },
  };
  Object.assign(channel, {child, exited, timeoutMs: 1000, maxPending: 4, closed: false, closing: false,
    closeSent: false, closeAck: false, killing: false, cleanupFailures: [], sequence: 0, queued: 0, queuedBytes: 0, tail: Promise.resolve(),
    fragments: [], received: 0, decode: (text: string, id: number) => {
      const value = JSON.parse(text) as {id: number; result: unknown};
      if (value.id !== id) throw new Error("WrongId");
      return {ok: true, result: value.result};
    }});
  return {channel, frames, receive, kills: () => kills};
}

test("ACK and original successful terminal coalesce without kill", async () => {
  const value = fixture();
  await Promise.all([value.channel.closeGracefully(1000), value.channel.closeGracefully(1000)]);
  await value.channel.closeGracefully(1000);
  assert.equal(value.frames.length, 1);
  assert.deepEqual(value.frames[0]?.command, {op: "close"});
  assert.equal(value.kills(), 0);
  assert.equal(value.channel.closed, true);
});

test("active reply wins, queued and new work do not dispatch after latch", async () => {
  const value = fixture();
  const active = value.channel.call({op: "active"});
  const queued = assert.rejects(value.channel.call({op: "queued"}), error => error instanceof WorkerTransportError && error.code === "Closed" && error.dispatched === false);
  await Promise.resolve();
  assert.equal(value.frames.length, 1);
  const closing = value.channel.closeGracefully(1000);
  await assert.rejects(value.channel.call({op: "new"}), error => error instanceof WorkerTransportError && error.dispatched === false);
  value.receive(value.frames[0]!.id, {known: true});
  assert.deepEqual(await active, {known: true});
  await Promise.all([closing, queued]);
  assert.deepEqual(value.frames.map(frame => frame.command.op), ["active", "close"]);
});

for (const mode of ["bad-ack", "extra", "nonzero", "signal", "missing"]) test(`sticky close failure (${mode})`, async () => {
  const value = fixture(mode);
  for (let attempt = 0; attempt < 2; attempt++) await assert.rejects(value.channel.closeGracefully(30), error => error instanceof WorkerTransportError && ["Transport", "Timeout"].includes(error.code) && error.dispatched === null);
  assert.equal(value.frames.length, 1);
  assert.ok(value.kills() > 0);
});

test("invalid bound leaves admission and worker untouched", async () => {
  const value = fixture();
  for (const timeout of [0, -1, Infinity, 60_001]) await assert.rejects(value.channel.closeGracefully(timeout), /InvalidInput/);
  assert.equal(value.frames.length, 0);
  assert.equal(value.kills(), 0);
  assert.equal(value.channel.closed, false);
});

test("throwing recursive kill preserves original uncertain timeout and bounded cleanup", {timeout: 8000}, async () => {
  const value = fixture("missing");
  const observed = value.channel as unknown as {
    child: {kill(signal: string): boolean}; fail(code: string): void; cleanupFailures: string[];
  };
  let attempts = 0;
  observed.child.kill = () => {
    attempts++;
    observed.fail("WorkerUnavailable"); // Model synchronous error emission inside kill.
    throw new Error("SyntheticKillFailure");
  };
  const started = performance.now();
  await assert.rejects(value.channel.closeGracefully(30), error => error instanceof WorkerTransportError && error.code === "Timeout" && error.dispatched === null);
  assert.ok(performance.now() - started < 6500);
  assert.equal(value.frames.length, 1);
  assert.ok(attempts >= 1 && attempts <= 2);
  assert.equal(observed.cleanupFailures.length, attempts);
  assert.ok(observed.cleanupFailures.every(error => error === "KillError"));
  await assert.rejects(value.channel.closeGracefully(30), error => error instanceof WorkerTransportError && error.code === "Timeout" && error.dispatched === null);
  assert.equal(value.frames.length, 1);
});

test("follower timeout does not cancel original attempt", async () => {
  const value = fixture();
  const active = value.channel.call({op: "active"});
  await Promise.resolve();
  const original = value.channel.closeGracefully(1000);
  await assert.rejects(value.channel.closeGracefully(1), error => error instanceof WorkerTransportError && error.code === "Timeout" && error.dispatched === null);
  value.receive(value.frames[0]!.id, null);
  await Promise.all([active, original]);
  assert.equal(value.frames.length, 2);
  assert.equal(value.kills(), 0);
});

test("deadline exhausted by drain never sends close", async t => {
  let clock = 0;
  t.mock.method(performance, "now", () => clock);
  const value = fixture();
  const active = value.channel.call({op: "active"});
  await Promise.resolve();
  const original = value.channel.closeGracefully(10);
  clock = 10;
  value.receive(value.frames[0]!.id, null);
  await active;
  await assert.rejects(original, error => error instanceof WorkerTransportError && error.code === "Timeout" && error.dispatched === false);
  assert.deepEqual(value.frames.map(frame => frame.command.op), ["active"]);
});


test("public facade refuses invalid options before accessing any owner", async () => {
  // No private channel slot exists: reaching owner access would throw instead.
  const broker = Object.create(LocalContextBroker.prototype) as LocalContextBroker;
  for (const options of [null, {timeoutMs: null}, {timeoutMs: true}, {timeoutMs: 0}, {extra: 1}])
    await assert.rejects(broker.closeGracefully(options as unknown as {timeoutMs?: number}), error => error instanceof LocalBrokerError && error.code === "InvalidInput" && error.dispatched === false);
  const accessor = Object.defineProperty({}, "timeoutMs", {get: () => {throw new Error("GetterMustNotRun");}});
  await assert.rejects(broker.closeGracefully(accessor), error => error instanceof LocalBrokerError && error.code === "InvalidInput" && error.dispatched === false);
});

const benignResponder = `
const readline=require('node:readline');
const mode=process.argv[1];
readline.createInterface({input:process.stdin}).once('line',line=>{
 const request=JSON.parse(line);
 if(request.command.op!=='close')process.exit(9);
 if(mode==='no-ack'){process.exit(0);return;}
 const reply=mode==='malformed'?'bad\\n':JSON.stringify({id:request.id+(mode==='wrong-id'?1:0),result:null})+'\\n';
 process.stdout.write(reply,()=>{
  if(mode==='no-exit'){setInterval(()=>{},1000);return;}
  if(mode==='signal'){process.kill(process.pid,'SIGTERM');return;}
  process.exit(mode==='nonzero'?7:0);
 });
});
`;

for (const mode of ["ok", "no-ack", "malformed", "wrong-id", "nonzero", "signal", "no-exit"])
  test(`real channel handlers with benign Node responder (${mode})`, {timeout: 8000}, async () => {
    const channel = new WorkerChannel({workerPath: process.execPath, timeoutMs: 2000}, ["-e", benignResponder, mode],
      (text, id) => {
        const value = JSON.parse(text) as {id: number; result: unknown};
        if (value.id !== id) throw new Error("WrongId");
        return {ok: true, result: value.result};
      });
    // Private observation of the original test handle; never a public API claim.
    const observed = channel as unknown as {
      child: import("node:child_process").ChildProcessWithoutNullStreams; closeAck: boolean;
    };
    const child = observed.child;
    const terminal = new Promise<Terminal>(resolve => child.once("close", (code, signal) => resolve({code, signal})));
    let exitBeforeAck = false;
    if (mode === "ok") {
      child.stdout.pause();
      child.once("exit", () => {exitBeforeAck = !observed.closeAck; child.stdout.resume();});
    }
    const started = performance.now();
    try {
      if (mode === "ok") {
        await channel.closeGracefully(2000);
        assert.equal(exitBeforeAck, true);
        assert.deepEqual(await terminal, {code: 0, signal: null});
      } else {
        await assert.rejects(channel.closeGracefully(mode === "no-exit" ? 1000 : 2000),
          error => error instanceof WorkerTransportError && ["Transport", "Timeout"].includes(error.code) && error.dispatched === null);
        const actual = await terminal;
        if (mode === "nonzero") assert.equal(actual.code, 7);
        if (mode === "signal") {
          // Windows terminates a process that signals itself with exit code 1.
          const expected = process.platform === "win32" ? {code: 1, signal: null} : {code: null, signal: "SIGTERM"};
          assert.deepEqual(actual, expected);
        }
        if (mode === "no-exit") {assert.equal(observed.closeAck, true); assert.equal(actual.signal, "SIGKILL");}
      }
    } finally {
      await channel.close();
      const actual = await terminal;
      console.log(JSON.stringify({scope: "benign-node-channel-only", mode, original_pid: child.pid,
        terminal: actual, elapsed_ms: performance.now() - started, cigar_native: false}));
    }
  });
