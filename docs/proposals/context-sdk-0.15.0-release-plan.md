# CIGAR 0.15.0 release plan from 0.14.0 evidence

Prepared October 5, 2026. Status: authorized implementation scope with proposed acceptance criteria.

CIGAR 0.15.0 should make three improvements that users can measure: retrieve more
useful evidence within the same context budget, keep long-running agents within
predictable resource limits, and reduce the cost of updating durable context as
the graph grows. Operational diagnostics, standards exports and working integration
examples should make those improvements practical to adopt.

The 0.14.0 soak establishes a useful reliability baseline. It does not establish
bounded memory over an indefinite lifetime, uninterrupted worker endurance,
production cloud readiness or better AI answers. The next release should close
those specific gaps and deliver an independently measured retrieval improvement.
Passing more synthetic cycles alone would be an insufficient user benefit.

This plan uses the completed soak, independent replay, load and fault studies,
retrieval evaluation, storage and ingestion measurements, and installed-package
comparison. Proposed numbers below are engineering targets, not measured 0.15.0
results. Implementation, new experiments, cloud deployment and publication are
separate work. Existing release artifacts and historical evidence remain unchanged.

## Release scope and ownership

The core remains a local context graph and broker with scoped access, exact
citations, bounded context compilation, provenance and durable evidence. Python
and Node clients must support the same contracts.

| Responsibility | Owner in this release |
| --- | --- |
| Context selection, source revisions, grant enforcement, ticket freshness, graph integrity and local recovery | CIGAR core |
| Client lifecycle, deadlines, diagnostics, ingestion helpers and capability negotiation | CIGAR SDKs |
| PROV serialization and OpenTelemetry export | Optional CIGAR adapters with versioned contracts |
| Employee identity, Okta groups, application permissions and upstream connector authorization | Application or platform using CIGAR |
| Workflow scheduling, approval policy, execution of external actions and reconciliation | HUMIDOR, AWS services or another explicitly configured execution authority |
| Cloud IAM, encrypted disks, HTTPS, backups outside the host and organization audit retention | Deployment infrastructure |

A CIGAR grant expresses authority already approved by the trusted host. It does
not authenticate an employee or discover upstream permissions. Context evidence,
a successful review and a PROV record do not themselves authorize an external
action. The existing context-to-effect integration must retain these boundaries.

## What the evidence establishes

| Evidence | Observed result | Consequence for 0.15.0 |
| --- | --- | --- |
| Completed 24-hour soak | One SQLite broker; six Python and six Node clients; 1,036,800 successful cycles and 104,561 additional checks; no unexpected routine errors or failed checks | Preserve these contracts and reproduce the study against exact new distribution bytes. |
| Node memory during the soak | Six clients rose from 367.03 to 863.92 MiB combined, approximately 83 MiB growth per client; no demonstrated plateau | Investigate and bound retention. RSS alone does not identify a JavaScript leak or its cause. |
| Worker lifetime | 23 deliberate hourly terminations, with successful recovery; slowest complete recovery phase 288.06 ms | Add a separate run in which the same worker and clients remain alive throughout. |
| Soak latency and memory | Compile median 6.83 ms, p99 16.44 ms; sampled aggregate peak 1.121 GiB against a 2 GiB cap | Keep workload-specific baselines. These percentiles were descriptive, not original percentile release gates. |
| Repeated load | 288 fresh-process cells, 2,379,985 cycles, no unexpected API/scope/cleanup failures; worst client p99 48.254 ms | Retain per-client fairness and tail measurements, and qualify the intended Linux deployment environment. |
| Additional in-flight work | Twelve mixed clients gained about 1.6–2.0% throughput with four rather than one in-flight cycle, while latency rose substantially | Document a conservative concurrency starting point and expose queue pressure. More parallel requests are not automatically useful. |
| Fault matrix | 3,879 passing checks across 18 cells, including revocation, competing writes, quota isolation and durable recovery | Extend these boundaries to every new storage, retrieval and SDK path. |
| Independent retrieval at 2,048 tokens | Annotated evidence recall: default 45.93%; BM25 through the existing hook 64.59%; flat BM25 control 81.34% | Add an explicit policy that respects supplied ranking while preserving authorization, dependency closure and exact budgets. |
| Retrieval across budgets | Flat BM25 exceeded the existing blend at 512, 2,048 and 4,096 tokens; hook gains sometimes reduced annotation precision and added cost | Evaluate complete quality/cost tradeoffs. Do not tune on these exposed labels and describe them as unseen evidence. |
| Durable storage diagnostic | At 5,000 documents, buffer reuse reduced combined sampled RSS from 280.19 to 150.34 MiB; durable updates still took about 35 ms | The earlier optimization is already present. Investigate incremental persistence and indexing costs instead of repeating that work. |
| Batched ingestion | Both SDKs admitted about 34 MiB through bounded batches; durable median commit alone was 445.303 ms for that diagnostic | Batch transport already exists. The next value is cheaper incremental changes, usable ingestion helpers and clearer failure recovery. |
| Installed comparison | 172 compilation outputs and 160 review outcomes preserved; 112/115 performance guardrails passed | Keep compatibility. Three accepted startup exceptions remain failed historical measurements, not universal exemptions. |
| Task and answer evidence | Historical Hiero analysis lacked independent terminal outcomes; no real-model improvement was established | Add independently checked user tasks and report retrieval, answer correctness and action outcomes separately. |
| Publication and platform evidence | Signed 0.14.0 archives and registry readback passed; sustained Windows load remained open | Qualify the new artifacts afresh, including runtime changes made after the immutable 0.14.0 tag. |

Sources: [soak][soak], [load and faults][load], [retrieval][retrieval],
[storage][storage], [ingestion][ingestion], [installed comparison][comparison],
[historical task evidence][hiero] and [publication scope][publication]. These
studies used different fixtures and sometimes different development artifacts.
Their timings cannot be combined into a single release-wide throughput or latency
claim. The soak's fixed 12 cycles/second was an offered load, not maximum capacity.

## Recommended release commitments

### December 29, 2026 decision for the 0.15.0 SDK distribution

The requested exception applies to the twelve remaining study requirements
because previous builds had never satisfied them. None of the fourteen
release-branch workflow runs through `04cc6f31` passed assembly. The published
[0.14.0](https://github.com/hashgraph-online/hol-cigar/releases/tag/v0.14.0)
and [0.14.2](https://github.com/hashgraph-online/hol-cigar/releases/tag/v0.14.2)
SDK distributions disclosed unfinished studies or unmet performance goals.

For 0.15.0 only, the [distribution scope](../release/context-sdk-0.15.0-notes.md#distribution-scope-and-limitations)
takes precedence over the broader pre-assembly requirements below. The
[verifier](../../scripts/release/context_release_assessment.py) lists the twelve
deferrals individually. Retain all original thresholds and failed attempts.
The decision does not establish the three proposed headline improvements.
The original full-plan assessment remains available for independent studies.
Every package, authority regression, compatibility, advisory, provenance,
signature and readback check in the distribution workflow remains required.
Do not extend this decision to another version.

### Maintainer exception for 0.15.0 — October 7, 2026

The maintainer explicitly instructed **“skip that requirement for this release”**
when asked for five unfamiliar developers or independently recorded usability
trials. The five-person trial and its four-of-five/15-minute acceptance gate are
waived for this release only. Retain the original proposed trial below as a
future usability target, with this exception taking precedence for 0.15.0.
This is an approved waiver, not an observed pass. Automated clean-install
positive/negative journeys for every reference application remain required.
Do not claim measured first-result times or unfamiliar-developer usability from
synthetic or agent-run checks. No other work package, numerical threshold,
platform, endurance, authority, artifact or publication gate is waived.

P0 means required for release confidence. P1 means a required user benefit in the
recommended 0.15.0 scope. P2 is valuable follow-on work that must not displace P0
or silently expand the release.

| Work package | Priority | Deliverable | User benefit |
| --- | --- | --- | --- |
| 01 Memory diagnosis and bounded retention | P0 | Explained Node growth, targeted correction where needed, lifecycle regression tests | Agents can run for days without accumulating unexplained memory. |
| 02 Endurance and platform qualification | P0 | Separate uninterrupted and recovery studies, plus supported-platform load evidence | Operators can choose supported deployment profiles using measured limits. |
| 03 Client lifecycle and overload handling | P1 | Context lifetime helpers, per-call cancellation/deadline contract, observable bounded queues | Applications avoid abandoned work and can handle overload predictably. |
| 04 Retrieval policy and budget diagnostics | P1 | Explicit rank-preserving policy, improved packing diagnostics and independent evaluation | More relevant evidence reaches the model for the same token allowance. |
| 05 Incremental durable storage and recovery tools | P1 | Opt-in versioned storage implementation, migration, backup and restore validation | Frequent changes cost less and stores are recoverable without ad hoc scripts. |
| 06 Incremental ingestion and freshness integration | P1 | Host-only delta ingestion, revision-bound receipts and checked ingestion recipes | Applications synchronize changed knowledge without resending entire sources. |
| 07 Operational observability | P1 | Content-free SDK diagnostics and an optional OpenTelemetry adapter | Operators can distinguish queueing, computation, storage and caller errors. |
| 08 PROV interoperability | P1 | Versioned mapping and optional PROV-O/Turtle and JSON serialization adapters | Evidence lineage can move into other tools without replacing CIGAR. |
| 09 Usable examples and task evaluation | P1 | Paired Python/Node reference apps and independently checked user journeys | Developers can build useful applications and assess the benefit themselves. |
| 10 Compatibility and distribution qualification | P0 | Exact-artifact tests, version negotiation, migration guide and signed release evidence | Upgrading does not silently change policy, data or deployment requirements. |

The substantive release requires all three headline improvements: bounded
operation, better measured retrieval, and lower durable update cost. If the
retrieval or storage benefits do not materialize, publish any independently
qualified maintenance fixes under the appropriate maintenance scope and revise
the feature plan. Do not advertise an unfinished benefit because other tests pass.

## Work package 01 Memory diagnosis and bounded retention

**Evidence and current behavior.** The Node increase is the clearest unresolved
soak finding. The inspected client already limits pending requests, clears its
timeout, destroys its per-operation socket in `finally`, and removes listeners
when reads complete. A blanket claim that it simply fails to close sockets would
be unsupported. The broker already supports asynchronous disposal. See
[the Node broker implementation][node-broker].

**Implementation work.**

1. Reproduce the original workload with the frozen 0.14.0 Node executable and
   installed package. Retain a separate control using the supported runtime
   selected for 0.15.0; do not confound SDK and runtime upgrades.
2. Sample RSS, V8 heap usage and capacity, external memory, ArrayBuffer memory,
   active resources, outstanding requests, socket/listener counts, timers,
   ticket counts and retained response bytes. Account for ArrayBuffer memory
   already being included in Node's external-memory total.
3. Compare idle clients, compile only, compile plus ticket release, renewal,
   reconnect, timeout, interrupted response and malformed-response cases. Check
   whether the harness retains results as well as whether the SDK retains them.
4. Use heap/allocation profiles in separate diagnostic runs to identify retained
   objects and native-buffer behavior. Keep profiler overhead out of acceptance
   runs. Node documents that snapshots pause the main thread and can require
   substantial additional memory; use isolated synthetic processes for these
   captures. [Node memory API][node-memory]; [heap snapshot guidance][node-heaps].
5. Correct demonstrated ownership or retention defects. Audit listener cleanup,
   cancelled promises, frame buffers, decoder allocations, bounded caches and
   closed transport references. Add a regression reproducing the identified
   failure, rather than a test that merely checks a cleanup method was called.
6. Investigate connection reuse only if measurements justify a new protocol path.
   A pooled connection must retain per-request grant, epoch, expiry and revocation
   enforcement, bounded queues and uncertain-outcome behavior. Pooling is not
   a prerequisite and is not an established fix for this observation.

**Acceptance.** Pass the memory limits in the qualification table below without
forced garbage collection, scheduled client replacement or hidden restarts. The
report must distinguish live heap growth, external allocation and allocator
retention. Stable RSS alone is not proof that every object lifetime is correct.

**Dependency and effort.** Start first; approximately 3–5 engineering days for
diagnosis and 5–10 for a demonstrated fix and regressions. A root cause is not yet
established, so these are planning ranges rather than completion promises.

## Work package 02 Endurance and platform qualification

Extend the existing `broker_soak.py` and independent replay format to describe
two distinct studies. Reusing the same word “soak” must not conceal different
restart, workload or acceptance policies.

**Uninterrupted endurance.** Keep the broker worker and all twelve mixed-language
clients alive for 72 hours. Continue writes, grant renewal, revocation, competing
proposals and ticket release. Record process identities and restart counters;
an unexpected process replacement invalidates this particular study. Run it on
macOS ARM64 and Linux x86-64, the pilot's deployment architecture.

**Recovery endurance.** Run the original 24-hour recovery schedule on both
platforms, including the 23 within-window hourly worker kills. Add separate
injections for termination around commit and receipt boundaries, storage pressure,
revocation during queued work, dropped acknowledgements and process shutdown.
Never combine an interrupted run's elapsed time with a replacement run.

Sustained Windows tests should cover at least a 24-hour mixed-client run and the
storage fault matrix before making an equivalent Windows endurance claim. Run
installed compatibility and bounded load checks on all seven distributed native
targets; classify each platform by the evidence actually completed.

Use dedicated benchmark hosts. CPU contention, host suspension, clock corrections
and telemetry loss need explicit disposition. Preserve the prior monotonic-clock
correction and independent transcript replay. Platform variation is a reason to
report separate baselines, not to average away a failing platform.

**Deliverables.** Machine-readable plan and result schemas, independent replay,
per-process memory series, per-client latency/fairness, maintenance coverage,
installed-file hashes, environment identity, and an explicit supported-profile
matrix. Diagnostic runs and release qualification must remain distinguishable.

**Dependency and effort.** Begin harness changes alongside memory diagnosis;
approximately 5–8 engineering days plus dedicated elapsed test time. Run full
qualification after the final runtime build, not before a later code change.

## Work package 03 Client lifecycle and overload handling

**Keep what exists.** Both SDKs already provide deadlines, pending-request limits,
grant leases and ticket release; the broker already has fair bounded admission.
The work is to make those controls easier to use and observable, and to define
caller-driven cancellation consistently.

Add an optional scoped-context helper in Python and Node that compiles, exposes
the context, and releases its ticket on normal or exceptional exit. Explicit
ticket ownership must remain available for workflows that intentionally keep a
context alive. Cleanup must preserve the original application error while making
cleanup failure visible through a separate diagnostic.

Add per-call deadline/cancellation options, with `AbortSignal` in Node and an
equivalent documented Python interface. Keep existing calls compatible. Define
three outcomes: cancelled before dispatch, known server completion/refusal, and
unknown after dispatch. A timeout or caller abort after dispatch must not be
reported as proof that a mutation did not occur. Existing error semantics provide
the starting contract.

Expose queue wait and service timing already supplied by the broker, local
pending counts and classified `Busy`/quota outcomes. Add a bounded application
concurrency helper. Recommend one in-flight operation per agent initially for the
measured workload; retain existing defaults unless an explicit compatibility
decision changes them. Never add unbounded retry queues.

Grant renewal remains a host-authorized operation. An optional host helper may
schedule renewal using monotonic deadlines and jitter, but must recheck current
policy and stop after revocation. A client cannot extend its own authority.
Recovery requires new grants and new contexts, not resurrection of old tickets.

**Acceptance.** Race tests cover abort before connect, during authentication,
during queueing, after dispatch, concurrent shutdown and lost acknowledgements.
Other authorized clients continue to make progress while one overloads its quota.
Both SDKs produce equivalent outcome classifications. Scoped helpers leave no
successfully releasable ticket behind; unavailable cleanup is reported and bounded
by the broker's retention policy.

**Dependency and effort.** Coordinate with memory diagnosis and observability;
approximately 5–8 engineering days.

## Work package 04 Retrieval policy and budget diagnostics

This is the largest demonstrated opportunity to improve the context users receive.
The existing `semantic_candidates` hook blends supplied ranks with other signals;
it does not promise to preserve the caller's order. The SciFact comparison found
the simpler flat control stronger at every tested budget. [Retrieval evidence][retrieval].

**Proposed API contract.** Introduce an explicit selection-policy option, such as
`selection_policy = ranked`, behind capability negotiation. This name is a design
proposal, not an existing callable API. The existing selector remains the default
for compatibility. Define an additional versioned policy rather than silently
changing canonical results for existing requests.

The new policy should:

1. Accept stable ordered candidate IDs from an application retriever. Filter and
   index only the caller's authorized view, including corpus statistics. Ranking
   cannot disclose denied content or grant access to it.
2. Preserve relative candidate priority while applying mandatory evidence,
   dependency closure, counterevidence, deduplication and exact rendered token
   accounting. Explain necessary departures from rank order.
3. Specify deterministic tie-breaking, handling of duplicate/unknown IDs, and
   whether packing stops or skips when an optional candidate cannot fit. Required
   evidence that cannot fit must fail explicitly rather than disappear.
4. Expose a bounded, authorized explanation of selected and omitted supplied
   candidates: budget, missing dependency, superseded revision or duplication.
   Do not turn rejection diagnostics into an oracle for unseen private sources.
5. Add a preflight budget report covering model allowance, reserved answer/tool
   tokens, evidence closure and tokenizer identity. Report a minimum only where
   it is actually computed; otherwise provide a clear lower bound or failure.
6. Preserve original text and citation ranges in chunking/packing. Improve the
   existing syntax-aware recipes before considering lossy summarization. A model
   summary, if added later, needs its own derivation and validation contract.

Provide an optional lexical baseline adapter and a documented contract for
external vector or hybrid ranks. CIGAR does not need to operate its own vector
database or call an embedding service to ship this improvement.

**Evaluation.** Reproduce SciFact as a regression/diagnostic set, then freeze an
independent evaluation covering at least scientific evidence, code/documentation
and business knowledge. Separate tuning data from the final evaluation; authors
of the final labels must not expose them to selector tuning. Deduplicate shared
documents across splits and report support, contradiction and unanswerable cases.

Compare released 0.14.0 default, its existing ranking hook, the new policy and a
strong flat lexical control at equal 512/2,048/4,096-token budgets. Where graph
dependencies exist, give controls equivalent authorized evidence and mandatory
closure rules or label that comparison as a different task. Report recall,
annotation precision, evidence hit rate, counterevidence retention, tokens,
latency, memory and ingestion/index cost. Use task/document clusters rather than
individual RPC calls as independent statistical units.

**Acceptance.** The proposed retrieval targets below must pass on the frozen
held-out evaluation. If a stronger external ranker still wins, support it cleanly
and report that result. Do not claim general retrieval superiority or reduced
hallucinations from evidence-selection scores.

**Dependency and effort.** Freeze the evaluation before optimization;
approximately 10–15 engineering days for policy, SDK parity, examples and tests,
with evaluation work in parallel.

## Work package 05 Incremental durable storage and recovery tools

The current SQLite implementation stores a full evidence checkpoint on each
admitted mutation, together with a bounded receipt journal. It already preserves
source revisions, provenance and withdrawal state and restores into a new
authority epoch. The 0.15.0 improvement must reduce repeated serialization and
write amplification while preserving those guarantees.

**Storage design.** Profile graph mutation, index maintenance, checkpoint encoding,
hashing, SQLite commit and durable synchronization separately. Compare two bounded
designs in a short spike: source/document rows updated transactionally, and a
bounded delta log with periodic checkpoints. Prefer a versioned SQLite row store
if it meets the benchmark and simplifies bounded recovery. Retain the existing
storage mode as a supported compatibility path.

A delta-log design would require enough admitted content to reconstruct state;
the existing metadata-only receipt journal is not a replay log. In either design,
enforce bounded database, journal and transient memory use. A Merkle or equivalent
incrementally maintained digest is a possible design choice, not evidence that
integrity or fast updates already exist.

Persist affected documents, edges, source revisions, lineage, expiry/withdrawal
state and the corresponding receipt atomically. Report success only after the
documented durability boundary. An uncertain commit must not become an automatic
retry or a definite failure. Checksums and receipt chains detect some corruption;
they do not prove that a privileged operator has not replaced the whole store.

Add a versioned storage capability and explicit migration command. Migrate a
verified 0.14.0 backup into a new directory, compare canonical evidence and source
versions, then activate it. Do not silently rewrite the only copy or promise an
in-place downgrade. Restore must reject old grants, tickets, reviews, execution
bindings and uncommitted staging.

**Recovery tooling.** Provide an offline backup/verify/restore workflow first,
including an integrity manifest, source/domain identity, store schema and required
capabilities. Fail clearly on an active owner, wrong domain, unexpected path,
truncated/corrupt archive, unsupported schema or insufficient capacity. Verify a
restored copy before it becomes the active store. Encryption and remote retention
remain deployment responsibilities; exported evidence contains sensitive content.

WAL mode is an implementation choice, not a distributed-storage feature. SQLite
documents that WAL requires processes on the same host and does not work across
a network filesystem. Do not imply EFS or shared multi-host ownership is supported.
Changing journal mode alone would not remove CIGAR's full-checkpoint serialization.
[SQLite WAL documentation][sqlite-wal].

**Acceptance.** Compare published 0.14.0 and the new mode at 100, 1,000, 5,000 and
10,000 documents, including a fixed small-source change and a 1% update workload.
Measure bytes written, durable acknowledgement, p99 reads during writes, restore
time and memory. Repeat the existing 34 MiB batched-source case separately.
Use the targets below and inject failures before commit, after commit/before
acknowledgement, during checkpoint/compaction and during migration. Distinguish
process-kill tests from actual power-loss guarantees.

**Dependency and effort.** Requires a storage-format decision and review of
recovery invariants; approximately 15–25 engineering days. This is the largest
implementation and migration risk in the proposed release.

## Work package 06 Incremental ingestion and freshness integration

Batching is already implemented. Add host-only source deltas that atomically
upsert/delete changed documents against an expected source revision. Keep full
source replacement available. The API must define document ownership, deletion
of referenced evidence, edge updates, provenance and derived-source invalidation.
Its wire contract needs a negotiated capability and Python/Node parity.

Expose bounded receipts that let an application reconcile an ambiguous change:
request identity, admitted revision and content digest. A request key must bind
the operation and payload digest; reuse with different content must fail. Define
receipt retention and expiry. If a receipt is unavailable, the result is unknown
and requires application reconciliation, not a guessed success or blind retry.

Provide ingestion recipes for local Markdown/code and a normalized JSONL source
format. Preserve source locators, original line ranges, content digests, parser
versions and upstream revision metadata. Integrate the existing chunk-boundary
and provenance APIs rather than inventing a second source model.

Define the adapter contract needed by future Drive, Slack, GitHub and Notion
connectors: source identity, upstream version, observed time, freshness policy,
upserts, deletions and a trusted authorization mapping. Upstream OAuth tokens and
employee-directory checks stay outside the broker. Source withdrawal or access
revocation must invalidate dependent context; existing application copies cannot
be remotely erased by a library promise.

**Acceptance.** Repeated ingestion is idempotent under the documented receipt
window; competing revisions conflict; partial staging is invisible; restart never
revives staging; deletion/withdrawal prevents subsequent selection; unrelated
scopes retain valid context. Changing one small document should not require the
caller to transmit every other document. Measure storage and reindexing costs
separately rather than assuming delta transport solves both.

**Dependency and effort.** Design alongside the storage format and land after its
transaction contract; approximately 6–10 engineering days.

## Work package 07 Operational observability

The SDKs validate queue/service timing in broker replies but ordinary callers do
not receive a usable operational view of it. Expose a versioned diagnostics hook
with bounded buffering. Provide an optional OpenTelemetry adapter rather than
adding an always-on exporter or a cloud dependency to the core.

Record operation class, outcome class, total duration, queue duration, service
duration, pending count, active tickets, staged bytes, store size, recovery count,
epoch changes and storage commit duration. Include client/runtime versions in a
bounded process resource description. Separate liveness, readiness, overload and
degraded storage conditions so a dashboard can explain what has failed.

Default telemetry must exclude document text, queries, credentials, raw tickets,
employee identifiers and source URLs. Avoid per-request or per-source metric
labels and apply limits before data enters the exporter. OpenTelemetry's metric
SDK supports cardinality controls; CIGAR still needs its own bounded attribute
contract. Slow or failing exporters must not block native work or retain an
unbounded queue. [OpenTelemetry metrics SDK][otel].

Extend the existing doctor tooling with checked diagnostics for native version,
capabilities, store mode, directory ownership, resource settings and optional
adapter availability. Report unsupported profiles explicitly. Keep diagnostic
commands read-only unless the operator invokes a separate maintenance action.

**Acceptance.** An operator can distinguish an overloaded caller, stale ticket,
expired grant, native failure and storage failure without retrieving private
context. Exporter failure leaves native semantics intact; dropped telemetry is
counted. Measure disabled/enabled overhead, bound labels and queue memory, and
test redaction on error paths.

**Dependency and effort.** Add hooks early for diagnosis; complete the optional
exporter after contracts settle; approximately 5–8 engineering days.

## Work package 08 PROV interoperability

CIGAR already has source provenance. The missing reusable deliverable is an
explicit standards mapping and supported serialization adapter, rather than
application-specific code in each pilot.

Map versioned sources and selected evidence to entities, ingestion/compilation to
activities, and declared actors to agents. Represent derivation, usage and
generation using PROV relations while keeping CIGAR digests, revision/epoch and
policy references in a documented extension namespace. Preserve distinctions
between an observed fact, an application assertion and a verification result.
PROV provides an interchange model; it does not establish semantic truth or
authorization. [W3C PROV overview][prov].

Ship PROV-O RDF/Turtle output and a documented PROV-JSON interchange profile in
optional Python and Node adapters. Specify supported relations, namespaces,
timestamps, redaction and information loss. Do not label every JSON format as a
W3C Recommendation or promise full graph round-trip equivalence when extensions
are dropped by another consumer.

Exports must be authorized and bounded. A restricted client may export only its
current permitted context and permitted lineage; unseen private lineage cannot
be exposed through source names or relation targets. Where redaction removes
information, mark the export incomplete. A host export is privileged and must
not include grant secrets, bearer material or execution authority.

Imported provenance starts as untrusted data. Validate types, size, relation
bounds and supported constructs before the trusted host can admit anything.
Preserve unknown fields as opaque metadata only if the profile explicitly permits
them; never interpret a foreign “trusted” label as a CIGAR grant.

**Acceptance.** Golden mappings agree across SDKs; independent RDF/PROV parsers
can read the exports; supported semantic round trips preserve IDs, derivation and
declared limitations. Negative cases cover malformed, oversized, wrong-domain and
restricted-lineage input. Base CIGAR works with the adapters absent.

**Dependency and effort.** Depends on stable revision and export contracts;
approximately 4–7 engineering days.

## Work package 09 Usable examples and task evaluation

Deliver three small applications using the released SDKs, with paired Python and
Node examples where the APIs differ:

1. **Department knowledge assistant.** Two employees have different scopes. A
   question returns cited evidence; a document update makes prior context stale;
   revoked access is denied. Include contradictory and expired documents.
2. **Engineering change review.** A code/docs corpus is updated incrementally.
   Evidence retains file and line identity, preserves required dependencies,
   respects a fixed budget and exports PROV. The evaluator checks the target
   fixture independently of the context selected by CIGAR.
3. **Three-department launch workflow.** Three brokers and six agents exchange
   reviewed evidence through an application coordinator. Demonstrate local
   operation and provide a separate AWS integration recipe. CIGAR supplies
   context and grants; the coordinator owns workflow state and scheduling.

Each example needs pinned dependencies, a one-command local start after documented
prerequisites, synthetic data, expected outputs, denial paths, resource limits and
a cleanup/recovery guide. Test it from a clean installed package outside the
source checkout. Do not require an account or live model for the basic example.

Add a held-out task evaluation that compares exact 0.14.0 and 0.15.0 packages and
strong retrieval controls. Freeze inputs, budgets, tool access and independent
acceptance conditions before execution. Check results against a separate target
state or evaluator, not against assertions emitted by the workflow itself.

If live-model evaluation is authorized later, hold model identity, prompt,
temperature, budget and tool permissions fixed; retain all attempts and report
cost, correct-task rate, unsupported assertions, abstention quality and latency.
Cluster related tasks rather than treating repeated runs as independent examples.
Without that evidence, describe improved evidence retrieval and deterministic
task support, not reduced model hallucination.

**Acceptance.** All three examples install and pass their positive and negative
journeys in CI. An unfamiliar developer should reach a cited, authorized result
within 15 minutes after prerequisites, measured in a small usability trial.
The task suite must include cases where the new selector helps, cases where it
does not, and failures; comparison results cannot be inferred from a demo.

**Dependency and effort.** Begin task design immediately and finish examples as
APIs stabilize; approximately 5–8 engineering days plus separately staffed
evaluation and, if approved, model usage.

## Work package 10 Compatibility and distribution qualification

Use the published, signed 0.14.0 artifacts as the upgrade baseline. The inspected
publication checkout also contains changes after the immutable release tag,
including dependency and Windows integration changes. Inventory those changes
explicitly before selecting the 0.15.0 source freeze; existing 0.14.0 evidence
does not qualify later runtime bytes. [Release notes][release-notes].

Keep legacy graph APIs, scoped views and the current selection default compatible.
Add new broker fields/operations only through negotiated capabilities or a new
versioned message shape that old strict parsers can reject cleanly. Do not assume
that an additive JSON field is compatible with parsers that require exact keys.
The frozen context and remote ABIs need their existing checks unchanged.

Version selection policy, checkpoint/store schema, provenance mapping and optional
adapter contracts independently. Record them in evidence and diagnostics. Unknown
required capabilities must fail clearly; persistence must never silently fall
back to memory. A changed tokenizer or selector must not reuse an old semantic
identity as though its behavior were unchanged.

Requalify native builds on all seven targets, installed Python/Node consumers,
legacy compatibility, dependency advisories, licenses/notices, SBOM and independent
build equality. Preserve full worker SHA-256 verification. Run registry readback
against the signed release hashes after an authorized publication.

Provide upgrade instructions covering backup, new storage opt-in, migration,
grant reissue, unsupported downgrade, policy opt-in and monitoring. Python 3.14
and Node 24 remain the documented starting support set. Additional Python runtime
support is a P2 item requiring syntax/dependency review and installed qualification;
do not expand a version declaration without tests.

**Acceptance.** Existing-result parity holds in legacy mode. New features are
discoverable and rejected cleanly by unsupported combinations. No credential or
execution authority survives a store restore. Exact source/runtime/archive hashes
bind every release claim. All mandatory checks pass for the final candidate, with
any narrowly approved exception recorded as an exception rather than a pass.

**Dependency and effort.** Track continuously; approximately 8–12 engineering
days for final integration, migration verification and release qualification,
plus hosted build and soak elapsed time.

## Proposed quantitative release gates

These are proposed 0.15.0 targets. Register the workload, measurements, hardware,
runtime identities and limits before candidate scoring. Calibration may establish
measurement feasibility using baseline-only runs; it must not use candidate
failures to move a threshold. Preserve a failed gate and its disposition if an
explicit scope decision changes the release requirement.

| Gate | Proposed acceptance | Measurement conditions |
| --- | --- | --- |
| Authority and evidence correctness | Zero unexpected scope, stale-authority, citation, budget, provenance or atomicity failures | Existing suites plus every new code path; expected refusals are successful assertions, not errors to suppress. |
| Uninterrupted endurance | Complete 72 hours with unchanged worker/client identities on macOS ARM64 and Linux x86-64 | Original twelve-client mixed workload, with maintenance but no scheduled worker or client restart; raw observations independently replayable. |
| Recovery endurance | Complete a separate 24-hour run with all scheduled maintenance, including 23 hourly worker recoveries | Original workload and 30-second maintenance cap; add boundary fault tests outside the cadence study. |
| Memory plateau | After two-hour warmup, every process has an hourly-median RSS trend no greater than 0.25 MiB/hour; last two-hour median no more than the larger of 5% or 16 MiB above the first two-hour post-warmup median | Fixed retained corpus and workload; least-squares slope over all post-warmup hourly medians. Inspect heap/external memory as separate diagnostics; no forced GC or process replacement in acceptance runs. |
| Aggregate memory | Sampled total stays below the original 2 GiB cap for the original twelve-client corpus | Measure host, worker and clients. This cap is not automatically applied to larger corpora or 60-agent capacity studies. Retain sampling limitations. |
| Observation continuity | No unexplained gap beyond the existing five-second limit in the cadence study | Registered maintenance accounted for; monotonic time governs duration. Missing observations cannot be silently discarded. |
| Matched performance | Legacy-mode median call latency no more than 10% above released 0.14.0; p99 no more than 20% above its newly measured matched control; sampled RSS no more than 20% above that control, plus the stricter endurance gates | At least eight fresh-process cohorts per registered cell, paired/randomized order and controlled hardware; report absolute values and intervals. Evaluate optional features separately. |
| Fairness and overload | Same-runtime minimum/maximum completion ratio at least 0.80 and each client at least five cycles/second in the retained saturation fixture | Preserve the existing scope and fairness gate; also test one overloaded client while other clients and host maintenance progress. |
| Retrieval benefit | At 2,048 tokens, macro-average annotated-evidence recall at least 10 percentage points above 0.14.0 default on the frozen new evaluation, with a paired cluster interval excluding zero | Improvement is an absolute point difference, not a relative percentage. Report domain strata and at least 512/2,048/4,096-token results. |
| Retrieval control and tradeoffs | New policy no more than two percentage points below the strong flat lexical control on recall and annotation precision in each predeclared domain at 2,048 tokens; counterevidence safety and budgets always hold | Freeze a noninferiority analysis and sufficient independent task clusters first. An inconclusive interval does not establish noninferiority. Do not count unannotated documents as proven false. |
| Incremental durable updates | At least 2x lower median durable acknowledgement latency and at least 80% fewer application bytes written for the fixed small-source update in the 5,000- and 10,000-document fixtures | Compare exact released 0.14.0 with the opt-in new store; same durability settings and storage. Report physical write metrics separately where available. |
| Storage under mixed load | No more than 20% p99 read-latency or restore-time regression versus matched 0.14.0 controls in the claimed operating envelope | Include checkpoint/compaction and disk-pressure intervals. Report any work moved from updates into maintenance. |
| Data recovery | Every acknowledged mutation is recovered in the process-crash matrix; ambiguous outcomes remain explicitly reconcilable | Verify data, source versions and lineage with an independent reader; old authority must fail. These checks alone do not certify arbitrary power-loss behavior. |
| Telemetry | Less than 5% median call-latency overhead in the registered enabled-adapter fixture; bounded exporter queue and attribute cardinality | Compare enabled and disabled modes, include exporter outage, and retain native error/authorization behavior. |
| PROV | Both SDKs pass the same mapping corpus and independent parser checks; zero restricted-lineage disclosures in the test cases | State supported round-trip semantics and redact without claiming complete lineage. |
| Developer journey | All three examples work from clean distributions; first authorized cited result within 15 minutes after prerequisites in at least four of five unfamiliar-developer trials | Record failures and assistance. This is an initial usability target, not a population-level estimate. |

Do not use one pooled percentile to hide a slow client or runtime. Treat process
cohorts and independent task/document clusters as units for uncertainty estimates;
millions of correlated RPC samples do not become millions of independent trials.

For retrieval, define recall per evidence-bearing task and average within each
domain before the domain macro-average. Tasks without annotated evidence have
undefined recall; retain them in the inventory and score their abstention,
selection, budget and error behavior separately. Define annotation precision and
empty-selection handling before scoring. Report both pooled and task-weighted
values so document-rich tasks cannot silently dominate the result.

For a claim of better task completion, preregister a separate task-success gate
and minimum practically useful effect after baseline-only feasibility work. Do
not substitute the ten-point retrieval target for a task or answer-quality gain.
A release can accurately claim measured retrieval improvement without claiming
that every model produces better answers.

## Qualification matrix

| Dimension | Required coverage |
| --- | --- |
| Artifact identity | Released 0.14.0 controls and exact frozen 0.15.0 candidate archives, native workers, SDKs and dependencies |
| Runtime | Python, Node and mixed independent clients; retained comparison runtime and separately declared supported runtime |
| Storage | Memory, legacy SQLite checkpoints, new opt-in storage; fresh, reopened, migrated and restored stores |
| Clients and concurrency | Existing 1/5/12 clients with one/four in flight; additional 20- and 60-agent capacity probes publish operating limits rather than implied guarantees |
| Pilot topology | Three brokers with two agents each, plus a separate five-broker/twelve-agent-per-broker capacity probe if that profile is to be advertised |
| Evidence | Small/large documents, shared/private/overlapping sources, contradictory/expired/withdrawn evidence, dependency closure and large batched ingestion |
| Writes | Idle/read-heavy, steady small changes, burst ingestion, concurrent proposals, deletes and compaction |
| Lifecycle | Normal close, exceptions, abort, timeout, abandoned clients, revocation, renewal, stale epoch and lost acknowledgement |
| Storage faults | Crash boundaries, disk full, denied writes, malformed/truncated state, wrong domain, migration interruption and restore verification |
| Transport faults | Partial frames, slow peers, closed sockets, authentication failure and cancellation races, retaining bounded resource use |
| Platform | Seven-target installed matrix; macOS/Linux endurance; explicit Windows sustained-load qualification |
| Integration | Offline deterministic reference apps first; separately authorized AWS, Okta and model-based acceptance for deployment-specific claims |

The cloud pilot's previous local Python/browser/Terraform/Linux checks establish
different properties from the CIGAR broker soak. Keep those receipts separate.
Actual ALB/Okta login, DynamoDB/Step Functions behavior, IAM credential refresh,
server recovery and employee capacity remain deployment acceptance work. See
[the pilot qualification requirements][pilot-qualification].

## Delivery sequence

Planning assumption: three engineers covering core/storage, SDK/operations and
retrieval/evaluation, with part-time qualification and release review. Allocate
roughly 10–14 calendar weeks including final endurance tests and one correction
cycle. A single engineer should plan for roughly 15–24 engineering weeks before
additional external evaluation or deployment work. These ranges need revision
after memory diagnosis and the storage spike; they are not committed dates.

| Phase | Indicative window | Deliverables and exit decision |
| --- | --- | --- |
| Establish the baseline | Weeks 1–2 | Inventory post-tag changes; reproduce Node growth; freeze the evaluation design; measure storage phases; expose diagnostic timing. Decide the retention fix and storage format. |
| Implement core benefits | Weeks 3–6 | Land targeted memory/lifecycle changes, the opt-in rank policy and transactional storage prototype. Run bounded tests and paired diagnostics after each behavior change. |
| Complete application contracts | Weeks 7–9 | Finish delta ingestion, migration/restore, telemetry, PROV adapters and paired examples. Validate authorization and compatibility across features. |
| Freeze and qualify | Weeks 10–12 | Freeze final runtime bytes; run platform matrix, held-out retrieval/task studies, uninterrupted and recovery endurance, exact installed-package checks and independent replay. |
| Correct and release | Weeks 13–14 if needed | Fix observed failures, rerun affected qualification on exact changed artifacts, finalize upgrade docs and submit the qualified release for publication. |

The critical dependency chain is storage design → atomic mutation/receipt contract
→ delta ingestion → migration/recovery qualification. Memory diagnosis and
retrieval evaluation can proceed alongside that chain. Final endurance cannot
qualify an earlier worker and then be carried forward over runtime changes.

### First sizable implementation milestone

The first two weeks should produce a usable diagnostic candidate with:

- A reproducible Node-growth case and a root-cause report or a clearly bounded set
  of remaining hypotheses, with all measurements retained.
- Exposed queue/service timing and bounded lifecycle diagnostics in both SDKs.
- A scoped-context lifetime helper and cancellation contract with negative tests.
- A preregistered retrieval comparison and a small rank-policy prototype behind
  an experimental capability, without changing the default selector.
- A storage benchmark separating mutation, indexing, checkpoint and durable I/O,
  followed by a written choice between the two incremental designs.
- An initial uninterrupted Linux run to validate the harness; it is not the final
  release soak and must be labeled accordingly.

This milestone gives developers better error handling and diagnostic visibility
while reducing uncertainty in the two largest feature investments. It does not
require publishing 0.15.0 or calling a live model.

## Implementation map

Paths below are relative to the inspected `hol-cigar-0.14.0-pypi` checkout. They
identify existing integration points; new module and public API names must be
settled in design review. The checkout name is not itself a release qualification.

| Work | Existing integration points |
| --- | --- |
| Node memory, cleanup and cancellation | `sdk/typescript/src/broker.ts`, `sdk/typescript/src/local-worker.ts`, `benchmarks/broker_load_actor.mjs` |
| Python parity and lifecycle | `sdk/python/src/cigar_sdk/broker.py`, `broker_types.py`, `sdk/python/tests/test_broker.py` |
| Endurance and independent reductions | `benchmarks/broker_soak.py`, `test_broker_soak.py`, `broker_load.py`, `broker_load_report.py`, `broker_faults.py` |
| Selection policy and packing | `crates/cigar-context/src/select.rs`, SDK context request types and capability manifests |
| Held-out evaluation | `benchmarks/scifact.py`, `run_scifact.py`, `benches/context-evaluation/evaluation.py` and new independent corpus/task producers |
| Incremental storage | `crates/cigar-context/src/broker_worker/persistence.rs`, `persistence/sqlite.rs`, `crates/cigar-context/src/broker/recovery.rs` |
| Source deltas and ingestion | `crates/cigar-context/src/broker/ingestion.rs`, host command definitions, both broker SDKs and `benchmarks/broker_ingestion.py` |
| Operational and standards adapters | New optional modules using existing broker timing, provenance, selection explanation and doctor interfaces |
| Compatibility and user guides | `sdk/LOCAL_BROKER_GUIDE.md`, `sdk/LOCAL_CONTEXT_GUIDE.md`, release workflows and installed-consumer tests |

Before changing a module, carry forward its existing quotas, exact parsing rules,
unavailable-feature behavior and generated-source checks. Test new behavior at
the native and SDK boundaries rather than only in a wrapper fixture.

## Work to defer or keep outside CIGAR core

| Item | Decision and reason |
| --- | --- |
| Full Drive, Slack, GitHub and Notion connectors | Define ingestion/authorization contracts now; ship connectors separately after credentials, source ACLs, deletion and synchronization are qualified. |
| Okta, employee RBAC and an intranet app store | Keep in the application. A library grant should not become a second identity directory. |
| Workflow designer and scheduling service | Keep in HUMIDOR, Step Functions or another coordinator. Provide examples and stable context contracts. |
| Automatic external actions or approvals | Preserve explicit effect authority and uncertain-outcome reconciliation. Do not treat review labels as action permission. |
| Mandatory vector database, embedding or reranking model | Support ranked inputs through optional adapters; require independent quality/cost evidence before choosing a default service. |
| HA multi-host graph or active-active writes | A separate storage/consistency project; the current owner/epoch model and local SQLite tests do not establish it. |
| Mandatory container platform or AWS dependency | Keep native/SDK operation portable; deploy recipes may use AWS without forcing all users to do so. |
| Tamper-proof audit claims | PROV, checksums and receipt chains are not WORM storage or independent attestation. External audit retention/signing is separate integration work. |
| Python 3.13 and other additional runtimes | Useful adoption work after core scope is secure; assess required language features and qualify exact installations before advertising support. |
| Startup micro-optimization | P2: profile the retained millisecond-scale regressions; keep full integrity hashing and prioritize measured retrieval, memory and update benefits first. |
| General claims of superior reasoning or fewer hallucinations | Require authorized live-model/task evidence; scope release claims to the actual evaluated tasks and budgets. |

## Release acceptance record

Use one evidence index for the final candidate with the following sections:

- Source and artifact identities, post-0.14.0 changes, feature/capability versions
  and tested platform/runtime matrix.
- Every registered experiment, including failed, interrupted and inconclusive
  runs, with plans, raw observations or retention locations, hashes and reducers.
- Matched performance, per-client tails/fairness, memory trajectories, durable
  write amplification and all proposed gate decisions.
- Retrieval and task results with baselines, held-out split provenance, budgets,
  independent evaluators, costs and uncertainty. Keep model-free and model-based
  evidence distinguishable.
- Compatibility, migration and restore results. Compare controlled canonical
  evidence fields; fresh authority epochs and random credentials are expected to
  differ and must remain invalid across recovery.
- New API examples, supported-limit documentation, PROV profile and telemetry
  redaction/retention behavior.
- Dependency/license/SBOM checks, independent builds, exact installed consumers,
  signing and authorized publication/readback receipts.
- Known limitations, explicitly approved exceptions and operational follow-ups.

The release decision should answer five concrete questions: Can agents remain
within limits for days? Does the new selector supply better evidence at the same
budget? Do small durable changes become materially cheaper? Can users install,
diagnose, integrate and recover the system? Can each advertised benefit be traced
to the exact shipped artifact and a reproducible result?

## Evidence and technical references

The 0.14.0 reports are retained project evidence. Several describe development
studies, so their source and artifact qualifications remain attached to their
measurements. The publication and soak reports identify which claims reached
the released artifacts. The Node, SQLite, PROV and OpenTelemetry links are primary
documentation supporting implementation constraints, not experimental evidence
for proposed CIGAR improvements.

- [Completed 0.14.0 soak report][soak] and [independent replay receipt][replay].
- [Broker load and fault qualification][load].
- [Independent retrieval results][retrieval].
- [Durable storage profile][storage] and [batched ingestion study][ingestion].
- [Installed-version comparisons][comparison].
- [Historical task evidence limitations][hiero].
- [Context-to-execution integration and boundaries][effects].
- [Published release notes][release-notes] and [publication scope][publication].
- [Existing local broker guide][broker-guide].
- [Node process memory accounting][node-memory] and [heap snapshot guidance][node-heaps].
- [SQLite WAL constraints][sqlite-wal], [W3C PROV overview][prov] and [OpenTelemetry metrics SDK][otel].

[soak]: ../release/context-sdk-0.14.0-soak.md
[replay]: ../../reports/evidence/context-sdk-014-soak/independent-replay.json
[load]: ../release/context-sdk-0.14.0-broker-qualification.md
[retrieval]: ../release/context-sdk-0.14.0-retrieval-evidence.md
[storage]: ../release/context-sdk-0.14.0-storage-profile.md
[ingestion]: ../release/context-sdk-0.14.0-batch-ingestion.md
[comparison]: ../release/context-sdk-0.14.0-installed-comparison.md
[hiero]: ../release/context-sdk-0.14.0-hiero-evidence.md
[effects]: ../release/context-sdk-0.14.0-context-effects.md
[publication]: ../release/context-sdk-0.14.0-pypi-publication.md
[release-notes]: ../release/context-sdk-0.14.0-notes.md
[broker-guide]: ../../sdk/LOCAL_BROKER_GUIDE.md
[node-broker]: ../../sdk/typescript/src/broker.ts
[pilot-qualification]: ../../../../cigar-aws-pilot/docs/qualification.md
[node-memory]: https://nodejs.org/api/process.html#processmemoryusage
[node-heaps]: https://nodejs.org/learn/diagnostics/memory/using-heap-snapshot
[sqlite-wal]: https://sqlite.org/wal.html
[prov]: https://www.w3.org/TR/prov-overview/
[otel]: https://opentelemetry.io/docs/specs/otel/metrics/sdk/
