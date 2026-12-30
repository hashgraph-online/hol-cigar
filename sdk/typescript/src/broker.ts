import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { TransportOwnership } from "./transport-ownership.js";
import { Socket } from "node:net";
import { inspect, types } from "node:util";
import { encodeFrame, FrameEncodingError } from "./json-frame.js";
import { LOCAL_CONTEXT_CORE_VERSION, LocalContextError } from "./local-runtime.js";
import { WorkerChannel, WorkerTransportError } from "./local-worker.js";
import type { WorkerReply } from "./local-worker.js";
import { assertUniqueJsonKeys } from "./strict-json.js";
import { LocalTelemetryBuffer } from "./telemetry.js";
import type {
  LocalAnswerDraft, LocalAnswerPolicy, LocalCitation, LocalClaimReview, LocalContextRequest,
  LocalDocument, LocalEdgeKind, LocalSelectionExplanation, LocalViewAssessment, LocalViewSpec,
} from "./context-types.js";
import type {
  LocalBrokerAgentLimits, LocalBrokerAgentQueueLimits, LocalBrokerCapabilities, LocalBrokerConnectionConfig, LocalBrokerNegotiatedConnectionConfig,
  LocalBrokerContext, LocalBrokerOptions, LocalBrokerProposal, LocalBrokerProposalStatus,
  LocalBrokerSourceProvenance, LocalBrokerSourceReceipt, LocalBrokerSourceRevision, LocalBrokerSourceTransaction, LocalBrokerSubmission,
  LocalBrokerExecutionBinding, LocalBrokerExecutionHandoff, LocalBrokerExecutionReview,
  LocalBrokerStorageDiagnostics,
  LocalBrokerPressureDiagnostics,
  LocalBrokerSourceDeltaIdentity, LocalBrokerSourceDeltaStatus,
  LocalModelBudget, LocalBudgetPreflight, LocalRankedExplanation,
} from "./broker-types.js";

const PROTOCOL = "cigar.context-broker.v1";
const MAX_FRAME = 2 * 1024 * 1024, MAX_RESPONSE = 8 * 1024 * 1024, MAX_HANDSHAKE = 1024;
const ERRORS = new Set(["AccessDenied", "Stale", "Conflict", "Quota", "InvalidInput", "Unavailable",
  "LimitExceeded", "RequiredUnavailable", "BudgetUnsatisfiable", "Tokenizer", "Integrity", "BaseMismatch",
  "Expired", "Cancelled", "Closed"]);

/** null means a sent operation's outcome is unknown. false proves no dispatch;
 * true accompanies a known server failure. No error triggers an automatic retry. */
export class LocalBrokerError extends LocalContextError {
  readonly dispatched: boolean | null;
  constructor(code: string, dispatched: boolean | null = false) {
    super(code); this.name = "LocalBrokerError"; this.dispatched = dispatched;
  }
}

/** A caller abort stops local waiting, not a dispatched server mutation. */
export interface LocalBrokerCallOptions {
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
}
export interface LocalBrokerCallDiagnostic {
  readonly operation: string;
  readonly outcome: string;
  readonly total_ms: number;
  readonly queue_us: number | null;
  readonly service_us: number | null;
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function keys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  return Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));
}
function hex(value: unknown): value is string { return typeof value === "string" && /^[a-f0-9]{64}$/u.test(value); }
function deltaIdentity(value: unknown): value is LocalBrokerSourceDeltaIdentity {
  return record(value) && keys(value,["request_key","nonce","payload_sha256"]) && hex(value.request_key) && hex(value.nonce) && hex(value.payload_sha256);
}
function parse(text: string): unknown {
  assertUniqueJsonKeys(text);
  return JSON.parse(text, (_key, value: unknown) => {
    if (typeof value === "number" && !Number.isSafeInteger(value)) throw new Error();
    return value;
  }) as unknown;
}
function decode(bytes: Buffer): unknown { return parse(new TextDecoder("utf-8", {fatal: true}).decode(bytes)); }
function reply(text: string, id: number, timing?: (queue: number, service: number) => void): WorkerReply {
  const value = parse(text);
  if (!record(value) || !keys(value, ["protocol", "id", "outcome", "timing"]) ||
      value.protocol !== PROTOCOL || value.id !== id || !record(value.timing) ||
      !keys(value.timing, ["queue_us", "service_us"]) ||
      Object.values(value.timing).some(n => typeof n !== "number" || !Number.isSafeInteger(n) || n < 0)) throw new Error();
  const outcome = value.outcome;
  if (!record(outcome)) throw new Error();
  timing?.(value.timing.queue_us as number, value.timing.service_us as number);
  if (outcome.status === "ok" && keys(outcome, ["status", "result"])) return {ok: true, result: outcome.result};
  if (!keys(outcome, ["status", "error", "dispatched"]) || outcome.status !== "error" ||
      typeof outcome.error !== "string" || !ERRORS.has(outcome.error) || typeof outcome.dispatched !== "boolean") throw new Error();
  return {ok: false, error: new LocalBrokerError(outcome.error, outcome.dispatched)};
}

/** One host-issued grant. Inspection/JSON are redacted; export() deliberately exposes protected-IPC material. */
export class LocalBrokerConnection {
  readonly #secret: string;
  constructor(readonly port: number, readonly epoch: string, secret: string, readonly agentCapabilitiesSupported: boolean | null = null) {
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !hex(epoch) || !hex(secret)) throw new LocalBrokerError("InvalidInput");
    if (agentCapabilitiesSupported !== null && typeof agentCapabilitiesSupported !== "boolean") throw new LocalBrokerError("InvalidInput");
    this.#secret = secret;
    Object.freeze(this);
  }
  [inspect.custom](): string { return "LocalBrokerConnection(<redacted>)"; }
  toJSON(): string { return "LocalBrokerConnection(<redacted>)"; }
  toString(): string { return "LocalBrokerConnection(<redacted>)"; }
  /** Sensitive copy for protected IPC to one agent. Never log the returned object. */
  export(): LocalBrokerConnectionConfig {
    return {schema: "cigar.broker-client.v1", host: "127.0.0.1", port: this.port, epoch: this.epoch, secret: this.#secret};
  }
  exportNegotiated(): LocalBrokerNegotiatedConnectionConfig {
    return {schema: "cigar.broker-client.v2", host: "127.0.0.1", port: this.port, epoch: this.epoch,
      secret: this.#secret, agent_capabilities_supported: this.agentCapabilitiesSupported};
  }
  static fromConfig(config: LocalBrokerConnectionConfig | LocalBrokerNegotiatedConnectionConfig): LocalBrokerConnection {
    if (types.isProxy(config) || !record(config) ||
        Object.getPrototypeOf(config) !== Object.prototype && Object.getPrototypeOf(config) !== null) throw new LocalBrokerError("InvalidInput");
    // Inspect only the bounded expected property set, without invoking getters.
    const names = ["schema", "host", "port", "epoch", "secret", "agent_capabilities_supported"];
    const values: Record<string, unknown> = {};
    for (const name of names) {
      const descriptor = Object.getOwnPropertyDescriptor(config, name);
      if (descriptor && !("value" in descriptor)) throw new LocalBrokerError("InvalidInput");
      if (descriptor) values[name] = descriptor.value;
    }
    const expected = values.schema === "cigar.broker-client.v2" ? names : names.slice(0, 5);
    const own = Reflect.ownKeys(config);
    const count = own.length;
    if (count > 6 || own.some(name => typeof name !== "string" || !expected.includes(name))) throw new LocalBrokerError("InvalidInput");
    if (!keys(values, expected) || count !== expected.length ||
        values.schema !== "cigar.broker-client.v1" && values.schema !== "cigar.broker-client.v2" ||
        values.host !== "127.0.0.1") throw new LocalBrokerError("InvalidInput");
    const declaration = values.schema === "cigar.broker-client.v2" ? values.agent_capabilities_supported : null;
    if (declaration !== null && typeof declaration !== "boolean") throw new LocalBrokerError("InvalidInput");
    return new LocalBrokerConnection(values.port as number, values.epoch as string, values.secret as string, declaration);
  }
}

/** Trusted owner of one shared graph. Keep this object and worker pipes outside agent control.
 * Host transport uncertainty closes the worker without automatic restart or retry. */
export class LocalContextBroker implements AsyncDisposable {
  readonly #channel: WorkerChannel;
  #hello: LocalBrokerCapabilities | undefined;
  private constructor(options: LocalBrokerOptions) { this.#channel = new WorkerChannel(options, ["--broker"], reply); }

  static async create(domain: string, options: LocalBrokerOptions = {}): Promise<LocalContextBroker> {
    if (options.storageMode !== undefined && options.storageMode !== "sqlite-checkpoint.v1" && options.storageMode !== "sqlite-rows.v1" || options.storageMode === "sqlite-rows.v1" && options.storage === undefined) throw new LocalBrokerError("InvalidInput");
    let broker: LocalContextBroker;
    try { broker = new LocalContextBroker(options); }
    catch (error) { throw asBrokerError(error, false); }
    try {
      const hello = await broker.call<unknown>({op: options.storageMode === "sqlite-rows.v1" ? "init_rows" : "init", domain, graph: options.graph ?? {},
        retention: options.retention ?? {}, queues: options.queues ?? {}, transport: options.transport ?? {},
        ...(options.storage === undefined ? {} : {storage: options.storage})});
      if (!record(hello) || hello.protocol !== PROTOCOL || hello.core_version !== LOCAL_CONTEXT_CORE_VERSION ||
          hello.host !== "127.0.0.1" || typeof hello.port !== "number" || !Number.isInteger(hello.port) ||
          hello.port < 1 || hello.port > 65535 || !hex(hello.epoch) || hello.max_frame_bytes !== MAX_FRAME ||
          hello.max_response_bytes !== MAX_RESPONSE || hello.host_max_frame_bytes !== 32 * 1024 * 1024 ||
          hello.host_max_response_bytes !== 64 * 1024 * 1024 || hello.requires_hol_services !== false ||
          hello.execution !== "single-owner-fair-dispatch" || !Array.isArray(hello.capabilities) ||
          hello.capabilities.length > 64 || hello.capabilities.some((v: unknown) => typeof v !== "string" || v.length > 128) || !hello.capabilities.includes("mutual_grant_proof.v1")) {
        throw new LocalBrokerError("IncompatibleWorker", null);
      }
      broker.#hello = structuredClone(hello) as LocalBrokerCapabilities;
      if (options.storage !== undefined && (!record(hello.storage) || !keys(hello.storage, ["mode", "restored"]) ||
          hello.storage.mode !== (options.storageMode ?? "sqlite-checkpoint.v1") || typeof hello.storage.restored !== "boolean" ||
          options.storageMode === "sqlite-rows.v1" && !hello.capabilities.includes("storage.sqlite-rows.v1"))) {
        throw new LocalBrokerError("IncompatibleWorker", null);
      }
      return broker;
    } catch (error) { await broker.close(); throw error; }
  }

  private async call<T>(command: Record<string, unknown>): Promise<T> {
    try { return await this.#channel.call<T>(command); }
    catch (error) {
      const uncertain = error instanceof LocalContextError && ["Transport", "Timeout"].includes(error.code);
      throw asBrokerError(error, error instanceof WorkerTransportError ? error.dispatched : uncertain ? null : false);
    }
  }
  capabilities(): LocalBrokerCapabilities {
    if (this.#channel.closed || !this.#hello) throw new LocalBrokerError("Closed");
    return structuredClone(this.#hello);
  }
  /** Host-only fixed-size phase samples; no evidence, identifiers or credentials. */
  async storageDiagnostics(): Promise<LocalBrokerStorageDiagnostics> {
    if (!this.capabilities().capabilities.includes("storage_diagnostics.v1")) throw new LocalBrokerError("IncompatibleWorker");
    return this.call({op: "storage_diagnostics"});
  }
  async pressureDiagnostics(): Promise<LocalBrokerPressureDiagnostics> {
    if (!this.capabilities().capabilities.includes("pressure_diagnostics.v1")) throw new LocalBrokerError("IncompatibleWorker", false);
    return this.call({op:"pressure_diagnostics"});
  }
  async grant(view: LocalViewSpec, options: Readonly<{
    limits?: LocalBrokerAgentLimits; queue?: LocalBrokerAgentQueueLimits; leaseMs?: number;
  }> = {}): Promise<LocalBrokerConnection> {
    const value = await this.call<unknown>({op: "grant", spec: {view, limits: options.limits ?? {}, lease_ms: options.leaseMs ?? 300_000},
      queue: options.queue ?? {}});
    try {
      const hello = this.#hello;
      if (!hello || !record(value) || !keys(value, ["epoch", "secret"]) || value.epoch !== hello.epoch || !hex(value.secret)) throw new Error();
      return new LocalBrokerConnection(hello.port, hello.epoch, value.secret, hello.capabilities.includes("agent_capabilities.v1"));
    } catch { await this.close(); throw new LocalBrokerError("Transport", null); }
  }
  revoke(agent: string): Promise<boolean> { return this.call({op: "revoke", agent}); }
  sourceRevision(source: string): Promise<LocalBrokerSourceRevision> { return this.call({op: "source_revision", source}); }
  replaceSource(source: string, expected: LocalBrokerSourceRevision, documents: readonly LocalDocument[],
    provenance: LocalBrokerSourceProvenance): Promise<LocalBrokerSourceReceipt> {
    return this.call({op: "replace_source", source, expected, documents, provenance});
  }
  /** Host-only named document delta; exact CAS, no retry or cross-source deletion. */
  patchSource(source: string, expected: LocalBrokerSourceRevision, documents: readonly LocalDocument[],
    removed: readonly string[], provenance: LocalBrokerSourceProvenance): Promise<LocalBrokerSourceReceipt> {
    if (!this.capabilities().capabilities.includes("source_delta.v1")) throw new LocalBrokerError("IncompatibleWorker", false);
    return this.call({op: "patch_source", source, expected, documents, removed, provenance});
  }
  private requireDeltaReceipts(): void {
    if (!this.capabilities().capabilities.includes("source_delta_receipts.v1")) throw new LocalBrokerError("IncompatibleWorker", false);
  }
  /** Read-only identity. Retain before checked dispatch; it grants no admission authority. */
  async prepareSourceDelta(source: string, expected: LocalBrokerSourceRevision, documents: readonly LocalDocument[],
    removed: readonly string[], provenance: LocalBrokerSourceProvenance,
    options: Readonly<{nonce?: string}> = {}): Promise<LocalBrokerSourceDeltaIdentity> {
    this.requireDeltaReceipts(); const nonce=options.nonce ?? randomBytes(32).toString("hex");
    const value:unknown=await this.call({op:"identify_source_delta",source,expected,documents,removed,provenance,nonce});
    if(!deltaIdentity(value)||value.nonce!==nonce) throw new LocalBrokerError("Transport",null);
    return value;
  }
  /** One checked dispatch. Uncertainty requires explicit lookup; never retries. */
  patchSourceChecked(identity: LocalBrokerSourceDeltaIdentity, source: string, expected: LocalBrokerSourceRevision,
    documents: readonly LocalDocument[], removed: readonly string[], provenance: LocalBrokerSourceProvenance,
    options: Readonly<{receiptLifetimeMs?: number}> = {}): Promise<LocalBrokerSourceReceipt> {
    this.requireDeltaReceipts();
    return this.call({op:"patch_source_checked",identity,source,expected,documents,removed,provenance,receipt_lifetime_ms:options.receiptLifetimeMs??300_000});
  }
  /** Retained proof or unknown; a current source revision alone is never proof. */
  async sourceDeltaReceipt(identity: LocalBrokerSourceDeltaIdentity): Promise<LocalBrokerSourceDeltaStatus> {
    this.requireDeltaReceipts();
    const value:unknown=await this.call({op:"source_delta_receipt",identity});
    if(!record(value)||value.schema!=="cigar.source-delta-receipt.v1") throw new LocalBrokerError("Transport",null);
    if(value.status==="unknown"&&keys(value,["schema","status"])) return value as LocalBrokerSourceDeltaStatus;
    if(value.status!=="admitted"||!keys(value,["schema","status","receipt"])||!record(value.receipt)) throw new LocalBrokerError("Transport",null);
    const receipt=value.receipt;
    if(!keys(receipt,["identity","admitted_revision","recorded_at_ms","expires_at_ms"])||!deltaIdentity(receipt.identity)
      ||receipt.identity.request_key!==identity.request_key||receipt.identity.nonce!==identity.nonce||receipt.identity.payload_sha256!==identity.payload_sha256
      ||!record(receipt.admitted_revision)||!keys(receipt.admitted_revision,["epoch","version"])||!hex(receipt.admitted_revision.epoch)
      ||typeof receipt.admitted_revision.version!=="string"||!/^(0|[1-9][0-9]{0,19})$/u.test(receipt.admitted_revision.version)
      ||BigInt(receipt.admitted_revision.version)>18446744073709551615n
      ||typeof receipt.recorded_at_ms!=="number"||!Number.isSafeInteger(receipt.recorded_at_ms)||receipt.recorded_at_ms<0
      ||typeof receipt.expires_at_ms!=="number"||!Number.isSafeInteger(receipt.expires_at_ms)||receipt.expires_at_ms<0
      ||receipt.expires_at_ms-receipt.recorded_at_ms<1||receipt.expires_at_ms-receipt.recorded_at_ms>300_000) throw new LocalBrokerError("Transport",null);
    return value as LocalBrokerSourceDeltaStatus;
  }
  /** Stage privately; current evidence remains visible until the one atomic commit. */
  async beginSourceReplace(source: string, expected: LocalBrokerSourceRevision, provenance: LocalBrokerSourceProvenance,
    options: Readonly<{leaseMs?: number}> = {}): Promise<LocalBrokerSourceTransaction> {
    this.requireSourceBatches();
    return this.call({op: "begin_source_replace", source, expected, provenance, lease_ms: options.leaseMs ?? 60_000});
  }
  /** Append a nonempty batch atomically, returning the total staged document count. */
  async appendSourceDocuments(transaction: LocalBrokerSourceTransaction, documents: readonly LocalDocument[]): Promise<number> {
    this.requireSourceBatches();
    return this.call({op: "append_source_documents", transaction, documents});
  }
  /** Consume staging and recheck source CAS/provenance before one atomic replacement. */
  async commitSourceReplace(transaction: LocalBrokerSourceTransaction): Promise<LocalBrokerSourceReceipt> {
    this.requireSourceBatches();
    return this.call({op: "commit_source_replace", transaction});
  }
  /** Discard staging without changing evidence; absent/wrong-epoch handles return false. */
  async abortSourceReplace(transaction: LocalBrokerSourceTransaction): Promise<boolean> {
    this.requireSourceBatches();
    return this.call({op: "abort_source_replace", transaction});
  }
  /** Consume supplied batches then commit once. An empty iterable withdraws the source.
   * Staging shares retention with tickets/proposals and expires within five minutes.
   * Cleanup preserves the primary error. No operation is retried after a lost acknowledgement. */
  async replaceSourceBatches(source: string, expected: LocalBrokerSourceRevision,
    batches: Iterable<readonly LocalDocument[]> | AsyncIterable<readonly LocalDocument[]>, provenance: LocalBrokerSourceProvenance,
    options: Readonly<{leaseMs?: number}> = {}): Promise<LocalBrokerSourceReceipt> {
    const transaction = await this.beginSourceReplace(source, expected, provenance, options);
    try {
      for await (const documents of batches) await this.appendSourceDocuments(transaction, documents);
      return await this.commitSourceReplace(transaction);
    } catch (error) {
      try { await this.abortSourceReplace(transaction); }
      catch { /* Cleanup must never mask a caller failure or uncertain commit outcome. */ }
      throw error;
    }
  }
  private requireSourceBatches(): void {
    if (!this.capabilities().capabilities.includes("source_batches.v1")) throw new LocalBrokerError("IncompatibleWorker");
  }
  provenance(source: string): Promise<LocalBrokerSourceProvenance | null> { return this.call({op: "provenance", source}); }
  /** Host-only preprocessing; source admission and provenance remain explicit. */
  async chunksAtLines(document: LocalDocument, starts: readonly number[]): Promise<LocalDocument[]> {
    if (!this.capabilities().capabilities.includes("document_boundaries.v1")) throw new LocalBrokerError("IncompatibleWorker");
    return this.call({op:"chunks_at_lines",document,starts});
  }
  setEdge(from: string, to: string, kind: LocalEdgeKind, present: boolean,
    expected: Readonly<Record<string, LocalBrokerSourceRevision>>): Promise<Record<string, LocalBrokerSourceRevision>> {
    return this.call({op: "set_edge", from, to, kind, present, expected});
  }
  proposal(proposalId: string): Promise<LocalBrokerProposal> { return this.call({op: "proposal", proposal_id: proposalId}); }
  admitProposal(proposalId: string, provenance: LocalBrokerSourceProvenance): Promise<LocalBrokerSourceReceipt> {
    return this.call({op: "admit_proposal", proposal_id: proposalId, provenance});
  }
  async rejectProposal(proposalId: string): Promise<void> { await this.call({op: "reject_proposal", proposal_id: proposalId}); }
  submission(ticket: string): Promise<LocalBrokerSubmission> { return this.call({op: "submission", ticket}); }
  checkAnswer(ticket: string, submissionId: string, reviews: readonly LocalClaimReview[], policy: LocalAnswerPolicy = {}): Promise<LocalViewAssessment> {
    return this.call({op: "check_answer", ticket, submission_id: submissionId, reviews, policy});
  }
  /** Bind current reviewed context to an independently prepared effect. Does not authorize or send. */
  async bindExecution(ticket: string, submissionId: string, effectId: string, intentDigest: string,
    review: LocalBrokerExecutionReview): Promise<LocalBrokerExecutionBinding> {
    this.requireExecutionHandoff();
    return this.call({op:"bind_execution", ticket, submission_id:submissionId, effect_id:effectId, intent_digest:intentDigest, review});
  }
  /** Consume once using current host review authority. Reconcile uncertain outcomes with the effect authority. */
  async takeExecutionHandoff(binding: LocalBrokerExecutionBinding, review: LocalBrokerExecutionReview): Promise<LocalBrokerExecutionHandoff> {
    this.requireExecutionHandoff();
    return this.call({op:"take_execution_handoff", binding, review});
  }
  private requireExecutionHandoff(): void {
    if (!this.capabilities().capabilities.includes("execution_handoff.v1")) throw new LocalBrokerError("IncompatibleWorker");
  }
  /** Drain host calls and require close acknowledgement plus original successful terminal.
   * Uncertainty is sticky; no close command is retried. close() remains abortive. */
  async closeGracefully(options: Readonly<{timeoutMs?: number}> = {}): Promise<void> {
    if (!record(options) || Reflect.ownKeys(options).some(key => key !== "timeoutMs"))
      throw new LocalBrokerError("InvalidInput", false);
    const descriptor = Object.getOwnPropertyDescriptor(options, "timeoutMs");
    if (descriptor && !("value" in descriptor)) throw new LocalBrokerError("InvalidInput", false);
    const timeout = descriptor?.value === undefined ? 5000 : descriptor.value as unknown;
    if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0 || timeout > 60_000)
      throw new LocalBrokerError("InvalidInput", false);
    try { await this.#channel.closeGracefully(timeout); }
    catch (error) { throw asBrokerError(error, error instanceof WorkerTransportError ? error.dispatched : false); }
  }
  async close(): Promise<void> { await this.#channel.close(); }
  async [Symbol.asyncDispose](): Promise<void> { await this.close(); }
}

function asBrokerError(error: unknown, dispatched: boolean | null): LocalBrokerError {
  if (error instanceof LocalBrokerError) return error;
  return new LocalBrokerError(error instanceof LocalContextError ? error.code : "Transport", dispatched);
}

/** Restricted agent facade. Owns no worker or persistent socket. Each operation authenticates
 * both peers before command transfer and uses one total deadline; no automatic retries. */
export class LocalContextClient {
  readonly #connection: LocalBrokerConnectionConfig;
  readonly #agentCapabilitiesSupported: boolean | null;
  readonly #timeoutMs: number;
  readonly #waitMs: number;
  readonly #maxPending: number;
  #pending = 0;
  #cleanupFailures = 0;
  #telemetryHookClosed = false; #telemetryUnconfirmed = 0; #telemetrySuppressed = 0;
  #lastCleanupCode: string | null = null;
  #lastCall: LocalBrokerCallDiagnostic | null = null;
  #capabilities: readonly string[] | undefined;
  readonly #telemetry: LocalTelemetryBuffer | undefined;
  readonly #transportOwnership: TransportOwnership | undefined;
  constructor(connection: LocalBrokerConnection, options: Readonly<{
    timeoutMs?: number; queueTimeoutMs?: number; maxPending?: number;
    telemetry?: LocalTelemetryBuffer; transportDiagnostics?: boolean;
  }> = {}) {
    this.#timeoutMs = options.timeoutMs ?? 30_000;
    this.#waitMs = options.queueTimeoutMs ?? 30_000;
    this.#maxPending = options.maxPending ?? 4;
    if (!(connection instanceof LocalBrokerConnection) || !Number.isFinite(this.#timeoutMs) ||
        this.#timeoutMs <= 0 || this.#timeoutMs > 300_000 || !Number.isInteger(this.#waitMs) ||
        this.#waitMs < 1 || this.#waitMs > 86_400_000 || !Number.isInteger(this.#maxPending) ||
        this.#maxPending < 1 || this.#maxPending > 128 ||
        (options.telemetry !== undefined && Object.getPrototypeOf(options.telemetry) !== LocalTelemetryBuffer.prototype))
      throw new LocalBrokerError("InvalidInput");
    if (options.transportDiagnostics !== undefined && typeof options.transportDiagnostics !== "boolean")
      throw new LocalBrokerError("InvalidInput");
    this.#transportOwnership = options.transportDiagnostics ? new TransportOwnership() : undefined;
    this.#connection = connection.export();
    this.#agentCapabilitiesSupported = connection.agentCapabilitiesSupported;
    this.#telemetry = options.telemetry;
  }

  private async call<T>(command: Record<string, unknown>, options: LocalBrokerCallOptions = {}, omitPolicy?: object, knownUnsupported = false): Promise<T> {
    const timeout = options.timeoutMs ?? this.#timeoutMs;
    if (!Number.isFinite(timeout) || timeout <= 0 || timeout > 300_000 ||
        (options.signal !== undefined && !(options.signal instanceof AbortSignal))) throw new LocalBrokerError("InvalidInput");
    if (options.signal?.aborted) throw this.admission(command, "Cancelled");
    if (this.#pending >= this.#maxPending) throw this.admission(command, "Busy");
    this.#pending++;
    const started = performance.now();
    let outcome = "ok", queue: number | null = null, service: number | null = null;
    const deadline = performance.now() + timeout;
    let sent = false;
    let dispatch: "not_sent" | "unknown" | "completed" = "not_sent";
    let timedOut = false;
    let cancelled = false;
    let abort: (() => void) | undefined;
    let socket: Socket | undefined;
    let timer: NodeJS.Timeout | undefined;
    let releaseTimer: (() => void) | undefined, releaseAbort: (() => void) | undefined;
    let observation: TransportOwnership | undefined;
    let releaseFrame: (() => void) | undefined;
    try {
      let frame: Buffer;
      try {
        frame = encodeFrame({protocol: PROTOCOL, id: 1, wait_ms: this.#waitMs, command}, MAX_FRAME, () => {
          if (options.signal?.aborted) throw new LocalBrokerError("Cancelled");
          if (performance.now() >= deadline) throw new LocalBrokerError("Timeout");
        }, omitPolicy);
      } catch (error) {
        if (error instanceof LocalBrokerError) throw error;
        if (error instanceof FrameEncodingError) throw new LocalBrokerError(error.code);
        throw new LocalBrokerError("InvalidInput");
      }
      if (frame.length > MAX_FRAME) throw new LocalBrokerError("LimitExceeded");
      releaseFrame = this.#transportOwnership?.byteLease("command_frame", frame.length);
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw new LocalBrokerError("Timeout");
      if (options.signal?.aborted) throw new LocalBrokerError("Cancelled");
      if (knownUnsupported) throw new LocalBrokerError("IncompatibleWorker", false);
      socket = new Socket();
      const peer = socket;
      if (this.#transportOwnership?.observe(peer)) observation = this.#transportOwnership;
      // Keep an error handler installed between individual reads/writes. Each awaiting operation
      // also handles its own error; the outer catch exposes only a content-free SDK error.
      const errorGuard = (): void => undefined;
      peer.on("error", errorGuard);
      if (observation) {
        const releaseGuard = observation.token("event_handlers"), releaseClose = observation.token("event_handlers");
        peer.once("close",() => {peer.off("error",errorGuard);releaseGuard();releaseClose();});
      }
      peer.setNoDelay(true);
      abort = () => { releaseAbort?.(); cancelled = true; peer.destroy(new LocalBrokerError("Cancelled", sent ? null : false)); };
      if (options.signal && observation) releaseAbort = observation.token("abort_listeners");
      options.signal?.addEventListener("abort", abort, {once: true});
      if (options.signal?.aborted) { abort(); throw new LocalBrokerError("Cancelled"); }
      releaseTimer = observation?.token("timers");
      timer = setTimeout(() => { releaseTimer?.(); timedOut = true; peer.destroy(new LocalBrokerError("Timeout", sent ? null : false)); }, remaining);
      const connected = observation ? observedConnect(peer,observation) : once(peer, "connect");
      try {peer.connect({host: "127.0.0.1", port: this.#connection.port, family: 4});}
      catch (error) {
        if (observation) {
          // Drain the opt-in waiter's rejection after an actual close event.
          peer.destroy(); await connected.catch(() => undefined);
        }
        throw error;
      }
      await connected;
      await this.authenticate(peer,observation);
      // Authentication may finish concurrently with abort or an elapsed timer.
      // Recheck before granting permission to transfer any command bytes.
      if (options.signal?.aborted) throw new LocalBrokerError("Cancelled", false);
      if (performance.now() >= deadline) throw new LocalBrokerError("Timeout", false);
      sent = true;
      dispatch = "unknown";
      await writeFrame(peer, frame,observation);
      const bytes = await readFrame(peer, MAX_RESPONSE,observation);
      const result = reply(new TextDecoder("utf-8", {fatal: true}).decode(bytes), 1,
        (queueUs, serviceUs) => { queue = queueUs; service = serviceUs; });
      if (!result.ok) {
        dispatch = result.error instanceof LocalBrokerError && result.error.dispatched === false ? "not_sent" : "completed";
        throw result.error;
      }
      dispatch = "completed";
      return result.result as T;
    } catch (error) {
      outcome = cancelled ? "Cancelled" : timedOut ? "Timeout" : asBrokerError(error, sent ? null : false).code;
      if (cancelled) throw new LocalBrokerError("Cancelled", sent ? null : false);
      if (timedOut) throw new LocalBrokerError("Timeout", sent ? null : false);
      throw asBrokerError(error, sent ? null : false);
    }
    finally {
      if (timer) clearTimeout(timer);
      releaseTimer?.(); releaseAbort?.(); releaseFrame?.();
      if (abort) options.signal?.removeEventListener("abort", abort);
      socket?.destroy(); this.#pending--;
      this.#lastCall = {operation: command.op as string, outcome, total_ms: performance.now() - started,
        queue_us: queue, service_us: service};
      this.recordTelemetry(dispatch);
    }
  }

  private admission(command: Record<string, unknown>, outcome: string): LocalBrokerError {
    this.#lastCall = {operation: command.op as string, outcome, total_ms: 0, queue_us: null, service_us: null};
    this.recordTelemetry("not_sent");
    return new LocalBrokerError(outcome);
  }

  private recordTelemetry(dispatch: "not_sent" | "unknown" | "completed"): void {
    if (this.#telemetry && this.#lastCall) {
      if (this.#telemetryHookClosed) {
        this.#telemetrySuppressed = Math.min(Number.MAX_SAFE_INTEGER,this.#telemetrySuppressed+1);return;
      }
      try {LocalTelemetryBuffer.prototype.record.call(this.#telemetry, {...this.#lastCall,dispatch,pending:this.#pending});}
      catch {
        // May have retained the event: preserve uncertainty instead of counting twice.
        this.#telemetryUnconfirmed = Math.min(Number.MAX_SAFE_INTEGER,this.#telemetryUnconfirmed+1);
        this.#telemetryHookClosed = true;
      }
    }
  }
  /** Fixed hook fault counters, separate from known buffer drops and stable lifecycle schema. */
  telemetryDiagnostics(): Readonly<{schema:"cigar.client-telemetry.v1";enabled:boolean;hook_circuit_open:boolean;
    unconfirmed_captures:number;suppressed:number}> {
    return {schema:"cigar.client-telemetry.v1",enabled:this.#telemetry!==undefined,hook_circuit_open:this.#telemetryHookClosed,
      unconfirmed_captures:this.#telemetryUnconfirmed,suppressed:this.#telemetrySuppressed};
  }

  private async authenticate(socket: Socket, observation?: TransportOwnership): Promise<void> {
    const config = this.#connection;
    const grant = createHash("sha256").update("cigar.broker-grant-id.v1\0" + config.epoch + config.secret).digest("hex");
    const nonce = randomBytes(32).toString("hex");
    await writeFrame(socket, Buffer.from(JSON.stringify({protocol: PROTOCOL, epoch: config.epoch, grant_id: grant, nonce})),observation);
    const server = decode(await readFrame(socket, MAX_HANDSHAKE,observation));
    if (!record(server) || !keys(server, ["protocol", "epoch", "grant_id", "client_nonce", "server_nonce", "proof"]) ||
        server.protocol !== PROTOCOL || server.epoch !== config.epoch || server.grant_id !== grant ||
        server.client_nonce !== nonce || !hex(server.server_nonce) || !hex(server.proof)) throw new LocalBrokerError("Authentication");
    const transcript = config.epoch + grant + nonce + server.server_nonce;
    const key = Buffer.from(config.secret, "hex");
    const expected = createHmac("sha256", key).update("cigar.broker-server-proof.v1\0" + transcript).digest();
    if (!timingSafeEqual(expected, Buffer.from(server.proof, "hex"))) throw new LocalBrokerError("Authentication");
    const proof = createHmac("sha256", key).update("cigar.broker-client-proof.v1\0" + transcript).digest("hex");
    await writeFrame(socket, Buffer.from(JSON.stringify({protocol: PROTOCOL, proof})),observation);
  }

  private negotiationOptions(deadline: number, options: LocalBrokerCallOptions): LocalBrokerCallOptions {
    const remaining = deadline - performance.now();
    if (remaining <= 0) throw new LocalBrokerError("Timeout", false);
    return {...options, timeoutMs: remaining};
  }

  private validateBeforeNegotiation(command: Record<string, unknown>, deadline: number, options: LocalBrokerCallOptions): void {
    if (options.signal !== undefined && !(options.signal instanceof AbortSignal)) throw new LocalBrokerError("InvalidInput");
    if (options.signal?.aborted) throw this.admission(command, "Cancelled");
    if (this.#pending >= this.#maxPending) throw this.admission(command, "Busy");
    this.#pending++;
    try {
      encodeFrame({protocol: PROTOCOL, id: 1, wait_ms: this.#waitMs, command}, MAX_FRAME, () => {
        if (options.signal?.aborted) throw new LocalBrokerError("Cancelled");
        if (performance.now() >= deadline) throw new LocalBrokerError("Timeout");
      });
    } catch (error) {
      if (error instanceof LocalBrokerError) throw error;
      throw new LocalBrokerError(error instanceof FrameEncodingError ? error.code : "InvalidInput");
    } finally { this.#pending--; }
  }

  async preflightBudget(request:LocalContextRequest,budget:LocalModelBudget,options:LocalBrokerCallOptions={}):Promise<LocalBudgetPreflight> {
    if (!record(request) || !record(budget)) throw new LocalBrokerError("InvalidInput",false);
    const timeout = options.timeoutMs ?? this.#timeoutMs;
    if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0 || timeout > 300_000)
      throw new LocalBrokerError("InvalidInput",false);
    const deadline = performance.now()+timeout;
    this.validateBeforeNegotiation({op:"preflight_budget",request,budget}, deadline, options);
    if (!this.#capabilities) await this.capabilities(this.negotiationOptions(deadline, options));
    if (!this.#capabilities?.includes("budget_preflight.v1") ||
      (Object.getOwnPropertyDescriptor(request,"selection_policy")?.value === "ranked" && !this.#capabilities.includes("selection_policy.ranked.v1")))
      throw new LocalBrokerError("IncompatibleWorker",false);
    const remaining = deadline-performance.now();
    if (remaining <= 0) throw new LocalBrokerError("Timeout",false);
    return this.call({op:"preflight_budget",request,budget},{...options,timeoutMs:remaining});
  }
  async compileRankedChecked(request:LocalContextRequest,expected:Readonly<Record<string,LocalBrokerSourceRevision>>,
    options:LocalBrokerCallOptions={}):Promise<LocalBrokerContext> {
    if (!record(request)||types.isProxy(request)||!record(expected)) throw new LocalBrokerError("InvalidInput",false);
    const policy = Object.getOwnPropertyDescriptor(request,"selection_policy");
    if (!policy || !("value" in policy) || policy.value !== "ranked") throw new LocalBrokerError("InvalidInput",false);
    const timeout=options.timeoutMs ?? this.#timeoutMs;
    if (typeof timeout!=="number"||!Number.isFinite(timeout)||timeout<=0||timeout>300_000) throw new LocalBrokerError("InvalidInput",false);
    const deadline=performance.now()+timeout;
    this.validateBeforeNegotiation({op:"compile_ranked_checked",request,expected}, deadline, options);
    if (!this.#capabilities) await this.capabilities(this.negotiationOptions(deadline, options));
    if (!this.#capabilities?.includes("compile_ranked_checked.v1")) throw new LocalBrokerError("IncompatibleWorker",false);
    const remaining=deadline-performance.now();
    if (remaining<=0) throw new LocalBrokerError("Timeout",false);
    return this.call({op:"compile_ranked_checked",request,expected},{...options,timeoutMs:remaining});
  }
  async capabilities(options: LocalBrokerCallOptions = {}): Promise<readonly string[]> {
    let value: unknown;
    try { value = await this.call({op: "capabilities"}, options, undefined, this.#agentCapabilitiesSupported === false); }
    catch (error) {
      if (error instanceof LocalBrokerError && error.code === "InvalidInput" && error.dispatched === true) throw new LocalBrokerError("IncompatibleWorker", true);
      throw error;
    }
    if (!record(value) || !keys(value, ["schema", "capabilities"]) || value.schema !== "cigar.agent-capabilities.v1" ||
        !Array.isArray(value.capabilities) || value.capabilities.length > 64 ||
        value.capabilities.some((item: unknown) => typeof item !== "string" || item.length > 128)) {
      throw new LocalBrokerError("IncompatibleWorker", true);
    }
    this.#capabilities = [...value.capabilities] as string[];
    return [...this.#capabilities];
  }
  async compile(request: LocalContextRequest, options: LocalBrokerCallOptions = {}): Promise<LocalBrokerContext> {
    if (!request || typeof request !== "object" || types.isProxy(request) ||
        Object.getPrototypeOf(request) !== Object.prototype && Object.getPrototypeOf(request) !== null) throw new LocalBrokerError("InvalidInput");
    const policy = Object.getOwnPropertyDescriptor(request, "selection_policy");
    if (policy && !("value" in policy)) throw new LocalBrokerError("InvalidInput");
    if (policy?.value !== "ranked") {
      if (policy?.value === "legacy") return this.call({op: "compile", request}, options, request);
      return this.call({op: "compile", request}, options);
    }
    const deadline = performance.now() + (options.timeoutMs ?? this.#timeoutMs);
    const timeout = options.timeoutMs ?? this.#timeoutMs;
    if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout <= 0 || timeout > 300_000) throw new LocalBrokerError("InvalidInput");
    this.validateBeforeNegotiation({op:"compile_selection",request}, deadline, options);
    if (!this.#capabilities) await this.capabilities(this.negotiationOptions(deadline, options));
    if (!this.#capabilities?.includes("selection_policy.ranked.v1")) throw new LocalBrokerError("IncompatibleWorker");
    const remaining = deadline - performance.now();
    if (remaining <= 0) throw new LocalBrokerError("Timeout");
    return this.call({op: "compile_selection", request}, {...options, timeoutMs: remaining});
  }
  /** Compile for one application scope. Cleanup does not mask an application error.
   * When the body succeeds, failed cleanup is surfaced to the caller. */
  async withContext<T>(request: LocalContextRequest, body: (context: LocalBrokerContext) => T | Promise<T>,
    options: LocalBrokerCallOptions = {}): Promise<T> {
    const context = await this.compile(request, options);
    let failed = false;
    try { return await body(context); }
    catch (error) { failed = true; throw error; }
    finally {
      try { await this.forgetTicket(context.ticket, {timeoutMs: Math.min(this.#timeoutMs, 30_000)}); }
      catch (error) {
        this.#cleanupFailures = Math.min(Number.MAX_SAFE_INTEGER, this.#cleanupFailures + 1);
        this.#lastCleanupCode = asBrokerError(error, null).code;
        if (!failed) throw error;
      }
    }
  }
  /** Fixed-size, content-free local lifecycle state. No ticket or credential material. */
  diagnostics(): Readonly<{schema: "cigar.client-lifecycle.v1"; pending: number; max_pending: number;
    cleanup_failures: number; last_cleanup_code: string | null; last_call: LocalBrokerCallDiagnostic | null}> {
    return {schema: "cigar.client-lifecycle.v1", pending: this.#pending, max_pending: this.#maxPending,
      cleanup_failures: this.#cleanupFailures, last_cleanup_code: this.#lastCleanupCode,
      last_call: this.#lastCall === null ? null : {...this.#lastCall}};
  }
  /** Opt-in registration counts for this client only; does not establish OS or replaced-client cleanup. */
  transportDiagnostics(): ReturnType<TransportOwnership["snapshot"]> | Readonly<{schema:"cigar.client-transport-ownership.v1";enabled:false}> {
    return this.#transportOwnership?.snapshot() ?? {schema:"cigar.client-transport-ownership.v1",enabled:false};
  }
  /** Explain own selected evidence after current grant, provenance and ticket checks. */
  explain(ticket: string, options: LocalBrokerCallOptions = {}): Promise<LocalSelectionExplanation> { return this.call({op: "explain", ticket}, options); }
  async explainRanked(ticket:string,options:LocalBrokerCallOptions={}):Promise<LocalRankedExplanation> {
    const timeout=options.timeoutMs ?? this.#timeoutMs;
    if (typeof timeout !== "number" || !Number.isFinite(timeout) || timeout<=0 || timeout>300_000)
      throw new LocalBrokerError("InvalidInput",false);
    const deadline=performance.now()+timeout;
    if (!this.#capabilities) await this.capabilities(options);
    if (!this.#capabilities?.includes("ranked_explanation.v1")) throw new LocalBrokerError("IncompatibleWorker",false);
    const remaining=deadline-performance.now();
    if (remaining<=0) throw new LocalBrokerError("Timeout",false);
    return this.call({op:"explain_ranked",ticket},{...options,timeoutMs:remaining});
  }
  /** Revalidate and consume one owned ticket atomically. A lost reply leaves the outcome unknown. */
  async consumeTicket(ticket: string, options: LocalBrokerCallOptions = {}): Promise<void> {
    await this.call({op: "consume_ticket", ticket}, options);
  }
  async revalidate(ticket: string, options: LocalBrokerCallOptions = {}): Promise<void> { await this.call({op: "revalidate", ticket}, options); }
  citations(ticket: string, nodeId: string, options: LocalBrokerCallOptions = {}): Promise<readonly LocalCitation[]> { return this.call({op: "citations", ticket, node_id: nodeId}, options); }
  sourceRevision(source: string, options: LocalBrokerCallOptions = {}): Promise<LocalBrokerSourceRevision> { return this.call({op: "source_revision", source}, options); }
  proposeSource(requestKey: string, source: string, expected: LocalBrokerSourceRevision,
    documents: readonly LocalDocument[], options: LocalBrokerCallOptions = {}): Promise<LocalBrokerProposalStatus> {
    return this.call({op: "propose_source", request_key: requestKey, source, expected, documents}, options);
  }
  proposalStatus(requestKey: string, options: LocalBrokerCallOptions = {}): Promise<LocalBrokerProposalStatus> { return this.call({op: "proposal_status", request_key: requestKey}, options); }
  async forgetProposal(requestKey: string, options: LocalBrokerCallOptions = {}): Promise<void> { await this.call({op: "forget_proposal", request_key: requestKey}, options); }
  async forgetTicket(ticket: string, options: LocalBrokerCallOptions = {}): Promise<void> { await this.call({op: "forget_ticket", ticket}, options); }
  async submitAnswer(ticket: string, draft: LocalAnswerDraft, options: LocalBrokerCallOptions = {}): Promise<string> {
    return (await this.call<{submission_id: string}>({op: "submit_answer", ticket, draft}, options)).submission_id;
  }
}

async function writeFrame(socket: Socket, bytes: Buffer, observation?: TransportOwnership): Promise<void> {
  const prefix = Buffer.alloc(4); prefix.writeUInt32BE(bytes.length);
  const release = observation?.token("write_callbacks");
  await new Promise<void>((resolve, reject) => {
    try {socket.write(Buffer.concat([prefix, bytes]), error => {release?.();error ? reject(error) : resolve();});}
    catch (error) {release?.();reject(error);}
  });
}
async function readFrame(socket: Socket, limit: number, observation?: TransportOwnership): Promise<Buffer> {
  const length = (await readExact(socket, 4,observation)).readUInt32BE();
  if (length < 1 || length > limit) throw new Error();
  return readExact(socket, length,observation);
}
async function readExact(socket: Socket, length: number, observation?: TransportOwnership): Promise<Buffer> {
  const result = Buffer.allocUnsafe(length);
  const releaseBytes = observation?.byteLease("active_read_capacity", result.length);
  try {
    let offset = 0;
    while (offset < length) {
      // Consume partial data before waiting again. Re-registering `readable` while
      // a short prefix remains buffered can spin on nextTick and starve deadlines.
      const available = Math.min(length - offset, socket.readableLength);
      if (available > 0) {
        const bytes: unknown = socket.read(available);
        if (!Buffer.isBuffer(bytes) || bytes.length !== available) throw new Error();
        bytes.copy(result, offset);
        offset += bytes.length;
        continue;
      }
      if (socket.destroyed || socket.readableEnded) throw new Error();
      await new Promise<void>((resolve, reject) => {
        const releases = observation ? Array.from({length:4},()=>observation.token("event_handlers")) : [];
        const clean = (): void => { socket.off("readable", ready); socket.off("end", closed); socket.off("close", closed); socket.off("error", failed); for (const release of releases) release(); };
        const ready = (): void => { clean(); resolve(); };
        const closed = (): void => { clean(); reject(new Error()); };
        const failed = (error: Error): void => { clean(); reject(error); };
        socket.once("readable", ready); socket.once("end", closed); socket.once("close", closed); socket.once("error", failed);
      });
    }
    return result;
  } finally { releaseBytes?.(); }
}

function observedConnect(socket: Socket, observation: TransportOwnership): Promise<void> {
  return new Promise<void>((resolve,reject) => {
    const releaseConnect=observation.token("event_handlers"),releaseError=observation.token("event_handlers"),
      releaseClose=observation.token("event_handlers");
    const clean=():void=>{socket.off("connect",connected);socket.off("error",failed);socket.off("close",closed);
      releaseConnect();releaseError();releaseClose();};
    const connected=():void=>{clean();resolve();};
    const failed=(error:Error):void=>{clean();reject(error);};
    const closed=():void=>{clean();reject(new Error("Transport"));};
    socket.once("connect",connected);socket.once("error",failed);socket.once("close",closed);
  });
}
