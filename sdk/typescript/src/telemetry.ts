/** Bounded content-free events. Broker calls never invoke a Meter or exporter. */
const MAX = Number.MAX_SAFE_INTEGER;
const OPERATIONS = new Set(["compile", "compile_selection", "capabilities", "revalidate", "explain", "citations",
  "source_revision", "propose_source", "proposal_status", "forget_proposal", "forget_ticket", "submit_answer", "other"]);
const CODES = new Map<string, string>(Object.entries({ok:"success", Busy:"overloaded", Cancelled:"cancelled",
  Timeout:"deadline", Stale:"stale", Expired:"expired", AccessDenied:"denied", Conflict:"conflict", InvalidInput:"invalid",
  Quota:"quota", LimitExceeded:"quota", Unavailable:"unavailable", Integrity:"integrity", BaseMismatch:"integrity",
  Closed:"closed", Transport:"transport", IncompatibleWorker:"incompatible", RequiredUnavailable:"selection",
  BudgetUnsatisfiable:"selection", Tokenizer:"selection"}));
const OUTCOMES = new Set([...CODES.values(), "other"]);
const DISPATCH = new Set(["not_sent", "unknown", "completed"]);
const FIELDS = ["sequence", "operation", "outcome", "dispatch", "total_ms", "queue_us", "service_us", "pending"];
const integer = (value: unknown, max = MAX): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
const object = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const keys = (value: Record<string, unknown>, expected: readonly string[]) =>
  Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));

export interface LocalTelemetryObservation {
  readonly operation: string; readonly outcome: string; readonly dispatch: "not_sent" | "unknown" | "completed";
  readonly total_ms: number; readonly queue_us: number | null; readonly service_us: number | null; readonly pending: number;
}
export interface LocalTelemetryEvent extends LocalTelemetryObservation {readonly sequence: number}
export interface LocalTelemetryBatch {
  readonly schema: "cigar.operation-telemetry.v1"; readonly events: readonly LocalTelemetryEvent[]; readonly dropped: number;
}

/** Drop-new FIFO with preallocated ring slots; no callbacks, timers or native resources. */
export class LocalTelemetryBuffer {
  readonly #capacity: number;
  readonly #events: (LocalTelemetryEvent | undefined)[];
  #head = 0; #length = 0; #sequence = 0; #dropped = 0;
  #captureClosed = false; #captureFailures = 0;
  #consumer:symbol|undefined;
  /** Internal exclusive consumer lease; no exporter callback enters this buffer. */
  claimConsumer(token:symbol):void {
    if (this.#consumer !== undefined) throw new Error("TelemetryConsumerAlreadyAttached");
    this.#consumer = token;
  }
  releaseConsumer(token:symbol):void {if (this.#consumer === token) this.#consumer = undefined;}
  constructor(capacity = 256) {
    if (!integer(capacity, 1024) || capacity === 0) throw new Error("InvalidTelemetryCapacity");
    this.#capacity = capacity; this.#events = new Array<LocalTelemetryEvent | undefined>(capacity);
  }
  record(event: LocalTelemetryObservation): void {
    const exhausted = this.#sequence === MAX;
    if (!exhausted) this.#sequence++;
    if (exhausted || this.#captureClosed || this.#length === this.#capacity) {
      this.#dropped = Math.min(MAX, this.#dropped + 1); return;
    }
    try {
      const valid = typeof event.total_ms === "number" && Number.isFinite(event.total_ms) &&
        event.total_ms >= 0 && event.total_ms <= 86_400_000 &&
        (event.queue_us === null || integer(event.queue_us)) && (event.service_us === null || integer(event.service_us)) &&
        integer(event.pending, 128) && typeof event.operation === "string" && typeof event.outcome === "string" &&
        DISPATCH.has(event.dispatch);
      if (!valid) {this.#dropped = Math.min(MAX, this.#dropped + 1); return;}
      // Prepare completely before publishing a ring slot; no partially constructed event.
      const prepared = Object.freeze({sequence: this.#sequence,
        operation: OPERATIONS.has(event.operation) ? event.operation : "other", outcome: CODES.get(event.outcome) ?? "other",
        dispatch: event.dispatch, total_ms: event.total_ms, queue_us: event.queue_us, service_us: event.service_us, pending: event.pending});
      this.#events[(this.#head + this.#length) % this.#capacity] = prepared;
      this.#length++;
    } catch {
      this.#dropped = Math.min(MAX, this.#dropped + 1);
      this.#captureFailures = Math.min(MAX, this.#captureFailures + 1); this.#captureClosed = true;
    }
  }
  /** Fixed capture fault state, separate from the stable buffer/batch schema. */
  captureDiagnostics(): Readonly<{schema:"cigar.telemetry-capture.v1"; circuit_open:boolean; capture_failures:number}> {
    return {schema:"cigar.telemetry-capture.v1",circuit_open:this.#captureClosed,capture_failures:this.#captureFailures};
  }
  diagnostics(): Readonly<{schema:"cigar.telemetry-buffer.v1"; capacity:number; queued:number; observed:number; dropped:number}> {
    return {schema:"cigar.telemetry-buffer.v1",capacity:this.#capacity,queued:this.#length,observed:this.#sequence,dropped:this.#dropped};
  }
  /** Transfer ownership once. Dropped is cumulative, not a per-batch delta. */
  drain(maxEvents = 64): LocalTelemetryBatch {
    return this.take(maxEvents);
  }
  /** Internal lease-aware transfer for the isolated consumer. */
  drainForConsumer(token:symbol,maxEvents = 64):LocalTelemetryBatch {return this.take(maxEvents,token);}
  private take(maxEvents:number,token?:symbol):LocalTelemetryBatch {
    if (!integer(maxEvents, 1024) || maxEvents === 0) throw new Error("InvalidTelemetryBatchLimit");
    if (this.#consumer !== undefined && this.#consumer !== token) throw new Error("TelemetryConsumerAttached");
    const events: LocalTelemetryEvent[] = [];
    const count = Math.min(maxEvents, this.#length);
    for (let i = 0; i < count; i++) {
      events.push(this.#events[this.#head]!); this.#events[this.#head] = undefined;
      this.#head = (this.#head + 1) % this.#capacity; this.#length--;
    }
    return Object.freeze({schema:"cigar.operation-telemetry.v1",events:Object.freeze(events),dropped:this.#dropped});
  }
}

/** Validate a complete deserialized worker batch before any Meter callback. */
export function validateTelemetryBatch(batch: unknown): LocalTelemetryBatch {
  if (!object(batch) || !keys(batch,["schema","events","dropped"]) || batch.schema !== "cigar.operation-telemetry.v1" ||
      !integer(batch.dropped) || !Array.isArray(batch.events) || batch.events.length > 1024) throw new Error("InvalidTelemetryBatch");
  let previous = 0;
  const events: LocalTelemetryEvent[] = [];
  for (const event of batch.events as unknown[]) {
    if (!object(event) || !keys(event,FIELDS) || !integer(event.sequence) || event.sequence <= previous ||
        typeof event.operation !== "string" || !OPERATIONS.has(event.operation) ||
        typeof event.outcome !== "string" || !OUTCOMES.has(event.outcome) ||
        typeof event.dispatch !== "string" || !DISPATCH.has(event.dispatch) || !integer(event.pending,128) ||
        typeof event.total_ms !== "number" || !Number.isFinite(event.total_ms) || event.total_ms < 0 || event.total_ms > 86_400_000 ||
        (event.queue_us !== null && !integer(event.queue_us)) || (event.service_us !== null && !integer(event.service_us)))
      throw new Error("InvalidTelemetryBatch");
    previous = event.sequence;
    events.push(Object.freeze({...event}) as unknown as LocalTelemetryEvent);
  }
  return Object.freeze({schema:"cigar.operation-telemetry.v1",events:Object.freeze(events),dropped:batch.dropped});
}

export interface TelemetryCounter {add(value: number, attributes?: Record<string,string>): void}
export interface TelemetryHistogram {record(value: number, attributes?: Record<string,string>): void}
/** Structural OpenTelemetry API: no mandatory SDK/import, endpoint or resource detector. */
export interface TelemetryMeter {
  createCounter(name: string, options?: {unit?: string}): TelemetryCounter;
  createHistogram(name: string, options?: {unit?: string}): TelemetryHistogram;
}
export interface TelemetryExportResult {
  readonly schema:"cigar.telemetry-export.v1"; readonly recorded:number; readonly partial:number;
  readonly discarded:number; readonly circuit_open:boolean;
}

function completed(result: unknown): void {
  if (result !== undefined) {
    if (result instanceof Promise) void result.catch(()=>undefined);
    throw new Error("AsynchronousTelemetryInstrument");
  }
}

/** One batch stream, on an isolated consumer. API writes aren't atomic; no retries.
 * A failing Meter opens a permanent circuit. A blocking Meter can block this
 * consumer; it must run in a Worker when exporting beside active Node clients. */
export class OpenTelemetryBridge {
  readonly #calls: TelemetryCounter; readonly #drops: TelemetryCounter;
  readonly #total: TelemetryHistogram; readonly #queue: TelemetryHistogram;
  readonly #service: TelemetryHistogram; readonly #pending: TelemetryHistogram;
  #closed = false; #lastSequence = 0; #lastDropped = 0;
  #recording = false;
  constructor(meter: TelemetryMeter) {
    this.#calls = meter.createCounter("cigar.client.operations",{unit:"{operation}"});
    this.#drops = meter.createCounter("cigar.client.telemetry.dropped",{unit:"{event}"});
    this.#total = meter.createHistogram("cigar.client.duration",{unit:"ms"});
    this.#queue = meter.createHistogram("cigar.client.queue.duration",{unit:"us"});
    this.#service = meter.createHistogram("cigar.client.service.duration",{unit:"us"});
    this.#pending = meter.createHistogram("cigar.client.pending",{unit:"{operation}"});
  }
  recordBatch(batch: unknown): TelemetryExportResult {
    if (this.#recording) throw new Error("TelemetryConsumerBusy");
    const data = validateTelemetryBatch(batch);
    if ((data.events.length && data.events[0]!.sequence <= this.#lastSequence) || data.dropped < this.#lastDropped)
      throw new Error("RepeatedTelemetryBatch");
    if (data.events.length) this.#lastSequence = data.events.at(-1)!.sequence;
    let recorded = 0, partial = 0, inEvent = false;
    this.#recording = true;
    if (!this.#closed) {
      try {
        const dropped = data.dropped - this.#lastDropped;
        if (dropped) completed(this.#drops.add(dropped));
        for (const event of data.events) {
          inEvent = true;
          const attributes = {"cigar.operation":event.operation,"cigar.outcome":event.outcome,"cigar.dispatch":event.dispatch};
          completed(this.#calls.add(1,attributes)); completed(this.#total.record(event.total_ms,attributes));
          if (event.queue_us !== null) completed(this.#queue.record(event.queue_us,attributes));
          if (event.service_us !== null) completed(this.#service.record(event.service_us,attributes));
          completed(this.#pending.record(event.pending,attributes)); recorded++; inEvent = false;
        }
      } catch {this.#closed = true; partial = inEvent ? 1 : 0;}
    }
    this.#recording = false;
    this.#lastDropped = data.dropped;
    return {schema:"cigar.telemetry-export.v1",recorded,partial,discarded:data.events.length-recorded-partial,circuit_open:this.#closed};
  }
}
