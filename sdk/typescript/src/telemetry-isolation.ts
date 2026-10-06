/** Optional single-flight export consumer. Never imported by broker call paths. */
import {isAbsolute} from "node:path";
import {fileURLToPath} from "node:url";
import {Worker} from "node:worker_threads";
import {LOCAL_CONTEXT_CORE_VERSION} from "./local-runtime.js";
import {LocalTelemetryBuffer} from "./telemetry.js";
import {decode,encodeBatch,integer,keys,record,TELEMETRY_PROTOCOL,validateResult} from "./telemetry-wire.js";

const add = (a:number,b:number) => Math.min(Number.MAX_SAFE_INTEGER,a+b);
const boundedVersion = (version:string) => /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-alpha\.\d{1,4})?$/u.test(version) ? version : "unknown";
export interface IsolatedTelemetryOptions {
  /** Trusted application file module exporting createTelemetryMeter(resource). */
  readonly meterModule: URL;
  readonly batchSize?: number; readonly intervalMs?: number; readonly timeoutMs?: number;
}
export interface TelemetryConsumerDiagnostic {
  readonly schema:"cigar.telemetry-consumer.v1";
  readonly state:"starting"|"ready"|"failed"|"closed";
  readonly reason:null|"startup"|"timeout"|"transport"|"protocol"|"meter";
  readonly in_flight:number; readonly submitted:number; readonly recorded:number; readonly partial:number;
  readonly discarded:number; readonly unknown:number; readonly cleanup_complete:boolean;
  readonly buffer:ReturnType<LocalTelemetryBuffer["diagnostics"]>;
  readonly resource:Readonly<{sdk_language:"node";sdk_version:string;runtime_version:string}>;
}

/** Owns one Worker, one interval, one watchdog, at most one <=512KiB batch.
 * Meter failures/timeouts stop export without retrying an ambiguous batch.
 * Factory code is trusted application code, not a security sandbox. */
export class IsolatedTelemetryExporter implements AsyncDisposable {
  readonly #buffer:LocalTelemetryBuffer; readonly #worker:Worker;
  readonly #lease = Symbol();
  readonly #batchSize:number; readonly #timeoutMs:number;
  readonly #resource:TelemetryConsumerDiagnostic["resource"];
  #state:TelemetryConsumerDiagnostic["state"] = "starting";
  #reason:TelemetryConsumerDiagnostic["reason"] = null;
  #flight:{id:number;count:number}|null = null;
  #nextId = 0; #lastDropped = 0;
  #submitted = 0; #recorded = 0; #partial = 0; #discarded = 0; #unknown = 0;
  #interval:NodeJS.Timeout|undefined; #watchdog:NodeJS.Timeout|undefined;
  #cleanupComplete = false; #termination:Promise<void>|undefined; #flushing = false;
  constructor(buffer:LocalTelemetryBuffer,options:IsolatedTelemetryOptions) {
    const batchSize = options.batchSize ?? 64, intervalMs = options.intervalMs ?? 250, timeoutMs = options.timeoutMs ?? 5000;
    if (buffer === null || typeof buffer !== "object" || Object.getPrototypeOf(buffer) !== LocalTelemetryBuffer.prototype ||
        !(options.meterModule instanceof URL) ||
        options.meterModule.protocol !== "file:" || options.meterModule.search || options.meterModule.hash ||
        !isAbsolute(fileURLToPath(options.meterModule)) || !integer(batchSize,1024) || !batchSize ||
        !integer(intervalMs,60_000) || intervalMs < 10 || !integer(timeoutMs,30_000) || timeoutMs < 100)
      throw new Error("InvalidTelemetryConsumerOptions");
    this.#buffer = buffer; this.#batchSize = batchSize; this.#timeoutMs = timeoutMs;
    this.#resource = Object.freeze({sdk_language:"node",sdk_version:boundedVersion(LOCAL_CONTEXT_CORE_VERSION),
      runtime_version:boundedVersion(process.versions.node)});
    this.#buffer.claimConsumer(this.#lease);
    try {
      this.#worker = new Worker(new URL("./telemetry-worker.js",import.meta.url),{workerData:{
        meterModule:options.meterModule.href,resource:this.#resource},stdout:true,stderr:true,
        resourceLimits:{maxOldGenerationSizeMb:64,maxYoungGenerationSizeMb:16,stackSizeMb:4}});
    } catch {this.#buffer.releaseConsumer(this.#lease);throw new Error("TelemetryConsumerStartup");}
    // Application exporter output is not CIGAR diagnostics and may contain private text.
    this.#worker.stdout!.resume(); this.#worker.stderr!.resume();
    this.#worker.on("message",(frame:unknown)=>this.receive(frame));
    this.#worker.on("error",()=>this.fail("transport"));
    this.#worker.on("exit",()=>{
      if (this.#state !== "failed" && this.#state !== "closed") this.fail("transport");
      this.#cleanupComplete = true;
      this.#buffer.releaseConsumer(this.#lease);
    });
    this.#interval = setInterval(()=>this.pump(),intervalMs); this.#interval.unref();
    this.arm();
  }
  private arm():void {
    if (this.#watchdog) clearTimeout(this.#watchdog);
    this.#watchdog = setTimeout(()=>this.fail("timeout"),this.#timeoutMs); this.#watchdog.unref();
  }
  private receive(frame:unknown):void {
    if (this.#state === "failed" || this.#state === "closed") return;
    try {
      const value = decode(frame,4096);
      if (!record(value) || value.protocol !== TELEMETRY_PROTOCOL) throw new Error();
      if (value.kind === "failed" && keys(value,["protocol","kind","reason"]) &&
          (value.reason === "startup" || value.reason === "protocol")) {this.fail(value.reason);return;}
      if (this.#state === "starting" && keys(value,["protocol","kind"]) && value.kind === "ready") {
        this.#state = "ready"; if (this.#watchdog) clearTimeout(this.#watchdog); this.pump(); return;
      }
      if (this.#state !== "ready" || !this.#flight || !keys(value,["protocol","kind","id","result"]) ||
          value.kind !== "result" || value.id !== this.#flight.id) throw new Error();
      const result = validateResult(value.result,this.#flight.count);
      this.#recorded = add(this.#recorded,result.recorded);this.#partial = add(this.#partial,result.partial);
      this.#discarded = add(this.#discarded,result.discarded);this.#flight = null;
      if (this.#watchdog) clearTimeout(this.#watchdog);
      if (result.circuit_open) this.fail("meter");
      else this.pump();
    } catch {this.fail("protocol");}
  }
  private pump():void {
    if (this.#state !== "ready" || this.#flight) return;
    let count = 0;
    try {
      const batch = this.#buffer.drainForConsumer(this.#lease,this.#batchSize);
      if (!batch.events.length && batch.dropped === this.#lastDropped) return;
      count = batch.events.length;
      this.#submitted = add(this.#submitted,count);
      if (this.#nextId === Number.MAX_SAFE_INTEGER) throw new Error();
      const id = ++this.#nextId;
      const bytes = encodeBatch(id,batch);
      this.#flight = {id,count:batch.events.length}; this.#lastDropped = batch.dropped;
      this.arm();
      this.#worker.postMessage(bytes,[bytes.buffer]);
    } catch {
      if (!this.#flight) this.#discarded = add(this.#discarded,count);
      this.fail("protocol");
    }
  }
  private fail(reason:NonNullable<TelemetryConsumerDiagnostic["reason"]>):void {
    if (this.#state === "failed" || this.#state === "closed") return;
    this.#reason = reason; this.#state = "failed"; this.stop();
  }
  private stop():void {
    if (this.#interval) clearInterval(this.#interval);if (this.#watchdog) clearTimeout(this.#watchdog);
    if (this.#flight) {this.#unknown = add(this.#unknown,this.#flight.count);this.#flight = null;}
    // Leave undrained events in the bounded buffer; a new consumer isn't an automatic retry.
    this.#termination ??= this.#worker.terminate().then(()=>{this.#cleanupComplete = true;},()=>{this.#termination = undefined;});
  }
  diagnostics():TelemetryConsumerDiagnostic {
    return {schema:"cigar.telemetry-consumer.v1",state:this.#state,reason:this.#reason,in_flight:this.#flight?.count ?? 0,
      submitted:this.#submitted,recorded:this.#recorded,partial:this.#partial,discarded:this.#discarded,unknown:this.#unknown,
      cleanup_complete:this.#cleanupComplete,buffer:this.#buffer.diagnostics(),resource:this.#resource};
  }
  /** Wait for queue/flight to empty, not for collector delivery. Concurrent flush refuses. */
  async flush(timeoutMs = 5000):Promise<boolean> {
    if (!integer(timeoutMs,30_000) || !timeoutMs) throw new Error("InvalidTelemetryFlushTimeout");
    if (this.#flushing) return false;
    this.#flushing = true;
    try {
      const deadline = performance.now()+timeoutMs;
      do {
        if (this.#state === "closed" || this.#state === "failed") return false;
        this.pump();
        if (this.#state === "ready" && !this.#flight && !this.#buffer.diagnostics().queued &&
            this.#lastDropped === this.#buffer.diagnostics().dropped) return true;
        await new Promise<void>(resolve=>setTimeout(resolve,Math.min(10,Math.max(0,deadline-performance.now()))));
      } while (performance.now()<deadline);
      return false;
    } finally {this.#flushing = false;}
  }
  /** Stop/terminate the owned worker; no implicit drain, retry or provider delivery promise. */
  async close(timeoutMs = 5000):Promise<boolean> {
    if (!integer(timeoutMs,30_000) || !timeoutMs) throw new Error("InvalidTelemetryCloseTimeout");
    if (this.#state !== "failed") this.#state = "closed";
    this.stop();
    let timer:NodeJS.Timeout|undefined;
    try {
      await Promise.race([this.#termination,new Promise<void>(resolve=>{timer=setTimeout(resolve,timeoutMs);})]);
      return this.#cleanupComplete;
    } finally {if (timer) clearTimeout(timer);}
  }
  async [Symbol.asyncDispose]():Promise<void> {await this.close();}
}
