import { spawn } from "node:child_process";
import type { ChildProcessByStdio } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { LocalContextError, resolveLocalWorker } from "./local-runtime.js";

/** Internal lifecycle shared by the local graph and private broker host. */
export type WorkerOptions = Readonly<{workerPath?: string; timeoutMs?: number; maxPending?: number}>;
export type WorkerReply = {ok: true; result: unknown} | {ok: false; error: Error};
const MAX_FRAME = 32 * 1024 * 1024;
const MAX_RESPONSE = 64 * 1024 * 1024;
type Pending = {id: number; resolve: (value: unknown) => void; reject: (error: Error) => void; timer: NodeJS.Timeout};

/** Private transport witness consumed by the broker facade, not re-exported by the SDK. */
export class WorkerTransportError extends LocalContextError {
  constructor(code: string, readonly dispatched: false | null) { super(code); }
}

export class WorkerChannel implements AsyncDisposable {
  private readonly child: ChildProcessByStdio<Writable, Readable, null>;
  private readonly exited: Promise<{code: number | null; signal: NodeJS.Signals | null}>;
  private closing = false;
  private closeSent = false;
  private closeAck = false;
  private graceful: Promise<void> | undefined;
  private transportFailure: string | undefined;
  private killing = false;
  private readonly cleanupFailures: string[] = [];
  private readonly timeoutMs: number;
  private readonly maxPending: number;
  closed = false;
  private sequence = 0;
  private queued = 0;
  private queuedBytes = 0;
  private tail: Promise<unknown> = Promise.resolve();
  private pending: Pending | undefined;
  private fragments: Buffer[] = [];
  private received = 0;

  constructor(options: WorkerOptions, arguments_: readonly string[], private readonly decode: (text: string, id: number) => WorkerReply) {
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxPending = options.maxPending ?? 32;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0 || this.timeoutMs > 2_147_483_647 ||
        !Number.isInteger(this.maxPending) || this.maxPending < 1 || this.maxPending > 128) {
      throw new LocalContextError("InvalidInput");
    }
    const binary = resolveLocalWorker(options.workerPath);
    this.child = spawn(binary, [...arguments_], {stdio: ["pipe", "pipe", "ignore"], shell: false, windowsHide: true});
    this.exited = new Promise((resolve) => { this.child.once("close", (code, signal) => {
      if (this.closing && this.closeSent && (!this.closeAck || code !== 0 || signal !== null)) this.fail("Transport");
      resolve({code, signal});
    }); });
    this.child.on("error", () => this.fail("WorkerUnavailable"));
    this.child.on("exit", () => { if (!(this.closing && this.closeSent)) this.fail("Transport"); });
    this.child.stdin.on("error", () => this.fail("Transport"));
    this.child.stdout.on("error", () => this.fail("Transport"));
    this.child.stdout.on("data", (data: Buffer) => this.receive(data));
  }

  private fail(code: string): void {
    this.closed = true;
    this.transportFailure ??= code;
    const pending = this.pending;
    this.pending = undefined;
    if (pending) { clearTimeout(pending.timer); pending.reject(new WorkerTransportError(code, null)); }
    this.fragments = [];
    this.received = 0;
    if (!this.killing) {
      this.killing = true;
      try { this.child.kill("SIGKILL"); }
      catch { this.cleanupFailures.push("KillError"); }
      finally { this.killing = false; }
    }
  }

  private receive(data: Buffer): void {
    if (this.closed) return;
    if (!this.pending) { this.fail("Transport"); return; }
    this.received += data.length;
    if (this.received > MAX_RESPONSE) { this.fail("Transport"); return; }
    this.fragments.push(data);
    const newline = data.indexOf(10);
    if (newline < 0) return;
    if (newline !== data.length - 1) { this.fail("Transport"); return; }
    const pending = this.pending;
    let reply: WorkerReply;
    try {
      const text = new TextDecoder("utf-8", {fatal: true}).decode(Buffer.concat(this.fragments, this.received));
      reply = this.decode(text, pending.id);
    } catch { this.fail("Transport"); return; }
    this.pending = undefined;
    clearTimeout(pending.timer);
    this.fragments = [];
    this.received = 0;
    if (reply.ok) {
      if (this.closeSent) { if (reply.result !== null) { this.fail("Transport"); pending.reject(new WorkerTransportError("Transport", null)); return; } this.closeAck = true; }
      pending.resolve(reply.result);
    }
    else pending.reject(reply.error);
  }

  async call<T>(command: Record<string, unknown>): Promise<T> {
    if (this.closed || this.closing) throw new WorkerTransportError("Closed", false);
    if (this.queued >= this.maxPending) throw new LocalContextError("Busy");
    this.sequence = this.sequence % 4_294_967_295 + 1;
    const id = this.sequence;
    let frame: Buffer;
    try {
      frame = Buffer.from(JSON.stringify({id, command}, (_key, value: unknown) => {
        if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error();
        return value;
      }) + "\n", "utf8");
    } catch { throw new LocalContextError("InvalidInput"); }
    if (frame.length > MAX_FRAME) throw new LocalContextError("LimitExceeded");
    if (this.queuedBytes + frame.length > MAX_FRAME * 2) throw new LocalContextError("Busy");
    this.queued++;
    this.queuedBytes += frame.length;
    const result = this.tail.then(() => {
      if (this.closed || this.closing) throw new WorkerTransportError("Closed", false);
      return this.exchange(frame, id, this.timeoutMs);
    });
    this.tail = result.catch(() => undefined);
    try { return await result as T; }
    finally { this.queued--; this.queuedBytes -= frame.length; }
  }

  private exchange(frame: Buffer, id: number, timeoutMs: number): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (this.closed) { reject(new WorkerTransportError("Closed", false)); return; }
      const timer = setTimeout(() => this.fail("Timeout"), timeoutMs);
      this.pending = {id, resolve, reject, timer};
      try { this.child.stdin.write(frame, error => { if (error) this.fail("Transport"); }); }
      catch { this.fail("Transport"); }
    });
  }

  closeGracefully(timeoutMs: number): Promise<void> {
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 60_000)
      return Promise.reject(new LocalContextError("InvalidInput"));
    if (this.graceful) {
      const attempt = this.graceful;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new WorkerTransportError("Timeout", null)), timeoutMs);
        attempt.then(() => {clearTimeout(timer); resolve();}, error => {clearTimeout(timer); reject(error);});
      });
    }
    if (this.closed) return Promise.reject(new WorkerTransportError("Closed", false));
    this.closing = true;
    const deadline = performance.now() + timeoutMs;
    const remaining = () => { const value = deadline - performance.now(); if (value <= 0) throw new WorkerTransportError("Timeout", this.closeSent ? null : false); return value; };
    const wait = async <T>(promise: Promise<T>): Promise<T> => {
      let timer: NodeJS.Timeout | undefined;
      try { return await Promise.race([promise, new Promise<T>((_resolve, reject) => { timer = setTimeout(() => reject(new WorkerTransportError("Timeout", this.closeSent ? null : false)), remaining()); })]); }
      finally { if (timer) clearTimeout(timer); }
    };
    const drained = this.tail;
    this.graceful = (async () => {
      try {
        await wait(drained);
        if (this.closed) throw new WorkerTransportError("Closed", false);
        this.sequence = this.sequence % 4_294_967_295 + 1;
        const id = this.sequence;
        const frame = Buffer.from(JSON.stringify({id, command: {op: "close"}}) + "\n", "utf8");
        const left = remaining();
        this.closeSent = true;
        await wait(this.exchange(frame, id, left));
        this.child.stdin.end();
        const terminal = await wait(this.exited);
        if (!this.closeAck || terminal.code !== 0 || terminal.signal !== null || this.transportFailure)
          throw new WorkerTransportError("Transport", null);
        this.closed = true;
      } catch (error) {
        this.fail(error instanceof LocalContextError ? error.code : "Transport");
        // Cleanup has a separate finite budget; it cannot convert uncertainty into success.
        let timer: NodeJS.Timeout | undefined;
        try { await Promise.race([this.exited, new Promise<void>(resolve => { timer = setTimeout(resolve, 5000); })]); }
        finally { if (timer) clearTimeout(timer); }
        throw error;
      }
    })();
    return this.graceful;
  }

  async close(): Promise<void> { this.fail("Closed"); await this.exited; }
  async [Symbol.asyncDispose](): Promise<void> { await this.close(); }
}
