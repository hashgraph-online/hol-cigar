import type {NativeAdmissionOptions} from "./native-admission.js";
import type { LocalAnswerDraft, LocalAnswerPolicy, LocalClaimReview, LocalContextLimits, LocalDocument, LocalSelectionExplanation, LocalViewAssessment, LocalViewContext } from "./context-types.js";

export interface LocalRankedCandidateDisposition {
  readonly root_id:string;
  readonly disposition:"selected"|"covered"|"missing_dependency"|"candidate_limit"|"budget";
}
export interface LocalRankedExplanation {
  readonly schema:"cigar.ranked-explanation.v1";
  readonly selection:LocalSelectionExplanation;
  readonly candidates:readonly LocalRankedCandidateDisposition[];
}

export interface LocalBrokerPressureCounter {
  readonly limit: number; readonly used: number; readonly peak: number; readonly denied: number;
}
export interface LocalModelBudget {
  readonly model_allowance: number; readonly answer_reserve?: number; readonly tool_reserve?: number;
}
export interface LocalBudgetPreflight {
  readonly schema: "cigar.budget-preflight.v1"; readonly tokenizer:string;
  readonly model_allowance:number; readonly answer_reserve:number; readonly tool_reserve:number; readonly other_reserve:number;
  readonly evidence_allowance:number; readonly required_closure_tokens:number; readonly required_closure_blocks:number;
  readonly minimum_context_allowance:number; readonly minimum_model_allowance:number;
  readonly block_limit_satisfied:boolean; readonly required_fits:boolean; readonly admission_checked:false;
}
/** Private aggregate host accounting; logical retained bytes, not process RSS. */
export interface LocalBrokerPressureDiagnostics {
  readonly schema: "cigar.pressure-diagnostics.v1";
  readonly transport: Readonly<Record<string, LocalBrokerPressureCounter>>;
  readonly queue: Readonly<Record<string, number>>;
  readonly retained: Readonly<Record<string, number>>;
}

export type LocalBrokerLimits = Readonly<Partial<{
  max_agents: number; max_sources: number; max_tickets: number; max_proposals: number;
  max_retained_bytes: number; max_provenance_bytes: number; max_relation_bytes: number;
}>>;
export type LocalBrokerQueueLimits = Readonly<Partial<{
  max_agents: number; max_agent_jobs: number; max_agent_bytes: number;
  max_host_jobs: number; max_host_bytes: number; max_wait_ms: number;
}>>;
export type LocalBrokerTransportLimits = Readonly<Partial<{
  max_connections: number; max_connections_per_agent: number; max_inbound_bytes: number;
  max_outbound_bytes: number; frame_timeout_ms: number; write_timeout_ms: number; response_timeout_ms: number;
}>>;
export type LocalBrokerAgentLimits = Readonly<Partial<{
  max_tokens: number; max_tickets: number; max_proposals: number; max_retained_bytes: number;
  max_proposal_bytes: number; max_proposal_documents: number; ticket_lifetime_ms: number; proposal_lifetime_ms: number;
}>>;
export type LocalBrokerAgentQueueLimits = Readonly<Partial<{max_jobs: number; max_bytes: number}>>;
/** Existing private host directory; only evidence is retained across restarts. */
export type LocalBrokerStorageOptions = Readonly<{
  directory: string; create_directory?: boolean; max_checkpoint_bytes?: number; max_database_bytes?: number; max_journal_records?: number;
}>;
export type LocalBrokerStorageStatus = Readonly<{mode: "memory" | "sqlite-checkpoint.v1" | "sqlite-rows.v1"; restored: boolean}>;
/** Logical payload bytes, not physical disk writes. Durability time includes SQLite sync. */
export type LocalBrokerStorageDiagnostics = Readonly<{
  schema: "cigar.storage-diagnostics.v1"; mode: "memory" | "sqlite-checkpoint.v1" | "sqlite-rows.v1";
  mutation_and_index_us: number;
  last_commit: Readonly<{checkpoint_capture_us: number; checkpoint_encode_us: number;
    checkpoint_hash_us: number; sqlite_statements_us: number; durable_commit_us: number;
    checkpoint_bytes: number; receipt_bytes: number; total_commit_path_us: number; unattributed_us: number}> |
    Readonly<{row_encode_and_hash_us: number; sqlite_statements_us: number; durable_commit_us: number;
      application_bytes: number; source_rows_updated: number; document_rows_updated: number; receipt_bytes: number; total_commit_path_us: number; unattributed_us?: number}> | null;
}>;
export type LocalBrokerOptions = Readonly<{
  /** POSIX development-only ROOT admission, default absent. */
  nativeAdmission?: NativeAdmissionOptions;
  workerPath?: string; timeoutMs?: number; maxPending?: number;
  graph?: LocalContextLimits; retention?: LocalBrokerLimits; queues?: LocalBrokerQueueLimits;
  transport?: LocalBrokerTransportLimits;
  storage?: LocalBrokerStorageOptions;
  storageMode?: "sqlite-checkpoint.v1" | "sqlite-rows.v1";
}>;
/** Sensitive export for protected IPC. Never log or put in argv/environment. */
export type LocalBrokerConnectionConfig = Readonly<{
  schema: "cigar.broker-client.v1"; host: "127.0.0.1"; port: number; epoch: string; secret: string;
}>;
/** Opt-in protected IPC host declaration; not remotely authenticated feature proof. */
export type LocalBrokerNegotiatedConnectionConfig = Readonly<{
  schema: "cigar.broker-client.v2"; host: "127.0.0.1"; port: number; epoch: string; secret: string;
  agent_capabilities_supported: boolean | null;
}>;
/** Canonical decimal string preserves every native u64 revision. */
export type LocalBrokerSourceRevision = Readonly<{epoch: string; version: string}>;
export type LocalBrokerSourceDeltaIdentity = Readonly<{request_key: string; nonce: string; payload_sha256: string}>;
export type LocalBrokerSourceDeltaProof = Readonly<{identity: LocalBrokerSourceDeltaIdentity; admitted_revision: LocalBrokerSourceRevision; recorded_at_ms: number; expires_at_ms: number}>;
export type LocalBrokerSourceDeltaStatus = Readonly<{schema: "cigar.source-delta-receipt.v1"; status: "unknown"}> |
  Readonly<{schema: "cigar.source-delta-receipt.v1"; status: "admitted"; receipt: LocalBrokerSourceDeltaProof}>;
/** Opaque, expiring host staging handle; neither evidence nor agent/execution authority. */
export type LocalBrokerSourceTransaction = Readonly<{epoch: string; id: string}>;
export type LocalBrokerSourceDependency = Readonly<{source: string; revision: LocalBrokerSourceRevision}>;
/** Host declarations, not signatures or semantic truth guarantees. */
export type LocalBrokerSourceProvenance = Readonly<{
  authority: string; upstream_revision: string; observed_at_ms: number; valid_until_ms: number | null;
  origin: "host" | "reviewed_proposal"; derived_from: readonly LocalBrokerSourceDependency[];
}>;
export type LocalBrokerSourceReceipt = Readonly<{
  revision: LocalBrokerSourceRevision; inserted: number; replaced: number; removed: number; unchanged: number;
}>;
export type LocalBrokerContext = Readonly<{ticket: string; context: LocalViewContext; rendered: string}>;
export type LocalBrokerProposalStatus = Readonly<{
  proposal_id: string; request_key: string;
  outcome: {status: "pending"} | {status: "admitted"; receipt: LocalBrokerSourceReceipt} | {status: "rejected"};
}>;
/** Unverified agent material, available only to host admission. */
export type LocalBrokerProposal = Readonly<{
  source: string; expected: LocalBrokerSourceRevision; documents: readonly LocalDocument[];
}>;
export type LocalBrokerSubmission = Readonly<{
  submission_id: string; draft: LocalAnswerDraft; review_keys: readonly string[];
}>;
/** Current host-owned review authority, verdicts and policy; never agent output. */
export type LocalBrokerExecutionReview = Readonly<{
  authority_revision: string; reviews: readonly LocalClaimReview[]; policy: LocalAnswerPolicy;
}>;
/** Retained context precondition for one exact external intent, not effect authorization. */
export type LocalBrokerExecutionBinding = Readonly<{
  schema: "cigar.context-execution-binding.v1"; id: string; epoch: string; ticket: string;
  submission_id: string; context_id: string; snapshot_id: string; source_authority_digest: string;
  review_digest: string; effect_id: string; intent_digest: string;
}>;
/** One consumed, freshly checked binding. Not a durable dispatch receipt. */
export type LocalBrokerExecutionHandoff = Readonly<{
  binding: LocalBrokerExecutionBinding; checked: LocalViewAssessment;
}>;
export type LocalBrokerCapabilities = Readonly<{
  protocol: "cigar.context-broker.v1"; core_version: string; epoch: string; host: "127.0.0.1"; port: number;
  tokenizer: string; max_frame_bytes: number; max_response_bytes: number;
  host_max_frame_bytes: number; host_max_response_bytes: number;
  execution: "single-owner-fair-dispatch"; requires_hol_services: false;
  capabilities: readonly string[]; transport_limits: LocalBrokerTransportLimits;
  storage?: LocalBrokerStorageStatus;
}>;
