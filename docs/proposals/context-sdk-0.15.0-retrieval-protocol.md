# CIGAR 0.15.0 retrieval scoring protocol

Status: implemented development scorer and proposed preregistration contract.
No independent held-out benefit is established. Freeze the final corpus, split
protocol, predictions procedure and baseline-only power study before candidate
scoring. The release plan's retrieval targets remain mandatory.

The [independent scorer](../../benchmarks/retrieval_evidence.py) reads task labels
and predictions without loading an SDK, worker, retriever or model. It derives
metrics from selected document IDs rather than trusting a producer's recall or
precision summaries. Its result distinguishes numerical gates from required
independent review; `release_qualified` is always false.

## Study and oracle separation

The comparison has three predeclared domains: scientific evidence, code/docs and
business knowledge. Freeze the questions, corpus, authority, mandatory evidence,
budgets, tokenizer identity, label mapping and strong lexical-control settings.
Final-label authors must keep labels outside selector tuning. Preserve a separate
tuning document inventory and an independent split/cluster review. Content digests
must detect duplicate documents with different IDs across tuning/final splits;
the scorer's ID-overlap check alone cannot detect relabeled duplicates.

Annotate both supporting and contradicting evidence. Preserve unanswerable tasks
and expected authority/budget refusals as explicit tasks. A source shared by related
tasks is a clustering dependency, not an additional independent trial. Review
unannotated background overlap, document families and related tasks before choosing
clusters. The scorer rejects an annotated/mandatory document assigned to different
independent clusters or a cluster spanning domain strata.

Use independent target state/evaluators for task-completion studies. Evidence
recall and annotation precision do not establish answer correctness, fewer
hallucinations or general retrieval superiority. The three reference applications
and the separate task-success preregistration are still required deliverables.

## Fixed comparison and inference

Every task has one primary prediction for each of four treatments at each
512/2,048/4,096-token budget:

1. `released-014-default`: exact published 0.14.0 using its default selector.
2. `released-014-hook`: the same release using its existing candidate-rank hook.
3. `candidate-015-ranked`: the frozen candidate's opt-in rank-preserving policy.
4. `flat-lexical`: the registered strong lexical control with equivalent
   authorized input, mandatory closure and exact budget accounting.

Register the producer and treatment identities, installed archive/native hashes,
runtime and tokenizer, order/randomization, hardware, corpus and inputs. Do not
replace a failed primary attempt with a later success. Missing prediction cells
fail the analysis; `error` and `refused` observations retain failures. Additional
diagnostic attempts need their own retained records and cannot enter this matrix
as independent tasks. A materially different control task must be reported as
such rather than passed off as equivalent.

For an evidence-bearing task, recall is the fraction of annotated supporting or
contradicting document IDs selected. Annotation precision is annotated hits divided
by all selected document IDs. An empty selection on an evidence-bearing task has
recall zero and annotation precision zero. An unannotated selected document counts
toward the annotation-precision denominator; it is not declared false or irrelevant.
The annotation coverage and that limitation must accompany the results.

Tasks with no annotated evidence have undefined recall and annotation precision.
They remain in the inventory, selection/abstention counts and safety checks. They
are excluded only from those metrics' denominators. Expected refusals must refuse;
unexpected refusals and errors are retained violations. `mandatory_ids` must include
all independently required dependencies/counterevidence for that fixture. Additional
contradiction recall is reported as a quality measure, without inventing a guarantee
that every contradictory document always fits every context.

Average recall and precision across evidence-bearing tasks within each domain,
then average the three domain means with equal domain weight. Also report pooled
annotation metrics, task counts, selected unannotated counts, counterevidence hits,
empty selections and token counts. Neither a document-rich task nor a larger domain
can silently dominate the macro-average.

Inference uses a paired percentile cluster bootstrap, with 10,000 draws and the
registered integer seed. Resample whole task clusters separately within each domain
and recompute task-weighted domain means. Preserve each cluster's task count;
equally averaging cluster means would change the registered estimand. Related RPC
calls, repeated tasks and budgets do not increase the cluster count.

At 2,048 tokens, the candidate-minus-default domain macro recall difference must
be at least 0.10, and its paired two-sided 95% interval must exclude zero on the
positive side. For the six predeclared per-domain comparisons against the flat
control (recall and annotation precision in three domains), use one-sided lower
bounds with tail probability `0.05 / 6`. Each lower bound must be at least -0.02.
This Bonferroni allocation addresses multiplicity for that family; bootstrap bounds
remain approximate and require study review.

Fewer than eight eligible clusters in any comparison produces no interval and
cannot pass a confidence gate. Eight is a minimum for computing a descriptive
bootstrap interval, not a claim of adequate power or representative coverage.
Baseline-only feasibility and a preregistered power/coverage review must determine
the sufficient final cluster count before candidate scoring. Wide intervals are
inconclusive for noninferiority; a favorable point estimate cannot replace its
required lower bound. The 512/4,096 metrics are reported even when 2,048 fails.

## Evidence formats

`plan` is a JSON object with exactly:

- `schema`: `cigar.retrieval-plan.v1`.
- `id`: a lower-case ASCII study identifier.
- `purpose`: `development` or `held-out`.
- `seed`: an integer from zero through 2^32-1.
- `domains`, `budgets`, `methods`: the ordered lists defined above.
- `bootstrap_samples`: 10000; `minimum_clusters`: 8.
- `split_protocol_sha256`: SHA-256 of the independently reviewed split/inference
  protocol artifact, including frozen corpus/ranker/cluster/power decisions.

The task inventory has `schema: cigar.retrieval-tasks.v1`, a `tuning_document_ids`
array and a `tasks` array. Each task has exactly `id`, `domain`, `cluster`,
`expectation` (`answerable`, `unanswerable` or `refuse`), `authorized_ids`,
`support_ids`, `contradiction_ids`, and `mandatory_ids`. Arrays contain unique
lower-case ASCII document IDs. Support and contradiction sets are disjoint, and
all annotations/mandatory evidence must belong to the authorized view. Only an
answerable task has a nonempty annotation set. Up to 4,096 tasks and 8,192 authorized
document IDs per task are supported by this bounded scorer.

Predictions are newline-terminated JSONL objects with exactly `task`, `budget`,
`method`, `status`, `selected_ids`, `rendered_tokens` and `error_code`. A successful
prediction uses `status: ok` and `error_code: null`. A refusal/error has no selected
IDs, zero tokens, and a normalized lower-case error code. Duplicate cells/IDs,
nonfinite values, partial lines, producer-supplied metric fields or missing cells
fail validation. Over-budget and denied selections remain explicit scored failures.

The evidence directory's `manifest.json` uses `schema: cigar.retrieval-manifest.v1`
and the fields `plan`, `tasks`, `observations`, `evaluator`, `evaluator_base`,
`split_protocol`, `baseline_package`, `candidate_package`, `baseline_worker`,
`candidate_worker` and `artifacts`. All named fields bind artifact IDs.
Artifact entries have `id`, `role`, contained relative `path`, exact `sha256` and
`bytes`. Roles are `plan`, `tasks`, `observations`, `evaluator`, `oracle`, `package`
and `worker`, respectively. Include additional registered corpus/producer/runtime
artifacts using the base verifier's supported roles.

The `evaluator` bytes must match this scorer. `evaluator_base` must match
[the existing artifact verifier](../../benches/context-evaluation/evaluation.py).
The scorer verifies every artifact before and after scoring and rejects symlinks,
path escape and changed bytes. Packages/workers have explicit distinct baseline
and candidate bindings. Artifact digests provide integrity, not signed provenance
or proof the producer ran those bytes. Independent execution/installed-file checks
and signature review are still necessary. Frozen JSON inputs are limited to 64 MiB,
individual prediction lines to 256 KiB and the observation stream to 256 MiB; the
smaller 64 MiB input-artifact limit applies when replaying a complete bundle.

## Replay and remaining gates

```sh
python3 benchmarks/retrieval_evidence.py --directory /absolute/frozen-study
```

The command reads evidence and prints a JSON report. A failed numerical gate exits
with status 1 while retaining the report; invalid or incomplete evidence raises a
visible error. Preserve all original predictions and logs. It never runs native
code, calls a provider, changes the corpus or writes into the evidence directory.

The producer's `rendered_tokens` is a reported measurement. An independent exact
tokenizer/rendered-text check must verify it, along with citation ranges, original
text, evidence closure, scope and revocation. This scorer does not infer those
properties from document IDs. The report explicitly requires that independent
check plus oracle/split/runtime/power review and always leaves release qualification
unproven. Latency, memory, index/ingestion cost and the independent task suite remain
separate required measurements.

```sh
cd benchmarks
python3 -m unittest test_retrieval_evidence -v
```

Validator fixtures, including placeholder package/worker bytes and perfect label
hits, are synthetic unit tests. They are never held-out CIGAR evaluation results.

Local verification on October 5, 2026: all 14 scorer tests and the workspace Ruff
checks passed. Exact commands, source/runtime hashes and complete output are in
[the development receipt](../../../releases/cigar-0.15.0-development/retrieval-scorer-unit-02/result.json).
The [earlier receipt](../../../releases/cigar-0.15.0-development/retrieval-scorer-unit-01/result.json)
also retains the initial lint failure and its disposition. These workspace files
remain outside the source repository and need inclusion in the final public
evidence bundle. No candidate retrieval scoring was performed by these checks.

## Label-blind producer setup

The development producer in
[retrieval_producer.py](../../benchmarks/retrieval_producer.py) supplies separate
`freeze`, `run` and `export` operations. Its Python and Node actors use the public
`LocalContextGraph` API. Run native cells only on a separately qualified host;
source fixtures do not establish installed-package, runtime or release acceptance.
The current process guardian requires POSIX ownership primitives. Windows
execution and supported-platform qualification remain pending.

Prepare a label-free workload with exactly `schema`, `documents`, `edges` and
`tasks`. The schema is `cigar.retrieval-workload.v1`. A document contains `id`,
`source`, original `text` and a positive integer `start_line`. An edge contains
`from`, `to` and `kind` (`requires`, `contradicts`, `supports` or `related`). Each
task contains `id`, `domain`, `query`, `authorized_ids` and `required_ids`.
Include all three registered domains. Annotation fields such as `support_ids`,
`contradiction_ids`, task expectations and clusters belong in the independently
supplied scorer inventory; the producer does not accept them in this workload.

This producer profile admits at most 4,096 authorized IDs per task, even though
the scorer can validate larger inventories. It fixes `max_candidates` and
`max_blocks` to 4,096, `graph_depth` to 2, `evidence_per_term` to 1, full-text
excerpts and zero reserved tokens. `released-014-default` therefore means the
legacy selector under these registered request settings. It does not mean every
request option retains its library default. Larger or different profiles require
a separate prospective protocol; results must not be relabeled to conceal that
difference.

Provide a treatments JSON object keyed by all four method names. Each value has
`python` and `node` records with `sdk_module`, `sdk_root`, `sdk_files`, `worker`
and `runtime`. `sdk_root` is the canonical absolute SDK directory; the other
fields bind regular files using `{ "path": "/absolute/path", "sha256":
"<64 lowercase hexadecimal digits>", "bytes": <integer> }`, with `sdk_files`
listing the complete directory membership. Use the exact published 0.14.0 SDK
and worker for both released treatments and the flat control. Use the frozen
0.15.0 candidate for the ranked treatment. These bindings detect changed bytes
and membership; they do not authenticate a publisher or establish a fresh install.

The flat control ranks only authorized original documents with independently
implemented BM25 (`k1=1.2`, `b=0.75`, ASCII alphanumeric/underscore terms,
positive scores, rounded score bins and document-ID ties). It greedily tries
ranked roots and retains every trial. The 0.14.0 graph supplies the required
closure renderer and exact budget refusal; it does not supply the flat ranker.
Mandatory failures terminate the cell. Optional budget/unavailable failures skip
that root under the fixed policy. Both native selected IDs and the independent
hard-closure calculation must agree. Content-free placeholders preserve edges
to denied endpoints during construction and are removed before compilation;
denied original text is never ingested. This trusted-host logical view does not
qualify broker grants, employee authentication or revocation.

Register an external ordinary-token counter before running the study. Its JSON
descriptor has exactly `schema`, `command`, `implementation`, `vocabulary`,
`tokenizer` and `mode`. Use schema `cigar.retrieval-external-counter.v1`, mode
`ordinary` and tokenizer `o200k_base.tiktoken-rs-0.12.0.ordinary`.
`implementation` binds the counter executable and its implementation files;
`vocabulary` binds the vocabulary file. The command reads a single JSON request
with `schema: cigar.retrieval-token-request.v1`, `mode: ordinary`, `text` and
the vocabulary binding. It returns exactly `schema`, integer `tokens` and
`tokenizer`, with schema value `cigar.retrieval-token-response.v1`.
Review its implementation, dependency closure and vocabulary independently.
A configured counter establishes an external measurement path; its identity
string alone does not prove tokenizer parity. A fixture counter establishes
only plumbing. Without a counter, raw runs can be retained but cannot be exported
as token-verified predictions.

On the qualified host, use fresh canonical absolute output directories outside
the repository, workload and SDK trees:

```sh
python3 benchmarks/retrieval_producer.py freeze \
  --workload /absolute/input/workload.json \
  --treatments /absolute/input/treatments.json \
  --counter /absolute/input/counter.json --seed 42 \
  --output /absolute/evidence/registration
python3 benchmarks/retrieval_producer.py run \
  --registration /absolute/evidence/registration/registration.json \
  --output /absolute/evidence/run
python3 benchmarks/retrieval_producer.py export \
  --registration /absolute/evidence/registration/registration.json \
  --run-directory /absolute/evidence/run --output /absolute/evidence/export
```

`freeze` retains producer/helper and workload bytes and registers the complete
task × treatment × budget × runtime order before cells execute. `run` retains
one original attempt per cell, bounded event journals, stdout/stderr and original
process-ownership evidence. It does not replace failed cells with retries. The
profile sets a 300-second cell deadline, 8 MiB event-row bound, 256 MiB journal
bound, 16 MiB stdout bound and 1 MiB stderr bound. A bound failure is an error,
not a silently truncated successful prediction. Preserve incomplete run/export
directories for diagnosis; use a new preregistration for any changed procedure.
Each external counter invocation has a 30-second deadline and 64 KiB bounds for
stdout and stderr.

`export` checks original text, full citations, rendered bytes, snapshot
commitments, hard closure and externally counted tokens before successful rows
enter `observations-python.jsonl` or `observations-node.jsonl`. Build and score
two independent evidence manifests with the same independently reviewed labels
and split protocol. Do not pool the runtime streams: the scorer has no runtime
dimension, and repeated runtime cells do not add independent tasks.

The producer and exporter keep `release_qualified: false`. Actual isolated-host
observations, independent label/split/power review, exact tokenizer parity,
latency/RSS/index/ingestion costs, authority tests and the release plan's numerical
gates remain required. Source-contract success cannot substitute for those gates.

## Offline independent ordinary-token counter

[retrieval_token_counter.py](../../benchmarks/retrieval_token_counter.py) implements
the external-counter protocol using OpenAI `tiktoken` 0.12.0. It loads no CIGAR SDK
or worker and calls `Encoding.encode_ordinary` directly with reviewed vocabulary
bytes and the upstream o200k pattern. It avoids `get_encoding`, registry discovery,
network fetches and tokenizer caches. Literal special-token strings are ordinary
text. The compatible target identity in its response describes the intended
comparison; the actual implementation is OpenAI `tiktoken`, and that response
alone does not establish parity with the CIGAR Rust tokenizer.

Prepare a dedicated, canonical absolute directory containing the reviewed,
platform-compatible official 0.12.0 wheel's complete regular-file contents,
including its distribution metadata and MIT license. Verify the wheel against
the version's [PyPI metadata](https://pypi.org/pypi/tiktoken/0.12.0/json) and every
hashed `RECORD` entry before extraction. Retain the wheel, metadata, verification
receipts, interpreter identity and extracted-file bindings outside the source
repository. Do not mix unrelated packages, caches or bytecode into this directory.
This isolated counter environment does not add a production SDK dependency.

Its implementation manifest has exactly these fields:

```json
{
  "schema": "cigar.openai-ordinary-counter-implementation.v1",
  "implementation": "openai/tiktoken",
  "version": "0.12.0",
  "root": "/absolute/counter/implementation",
  "files": [
    {"path": "/absolute/counter/implementation/tiktoken/__init__.py",
     "sha256": "<actual SHA-256>", "bytes": 123}
  ]
}
```

The example entry is illustrative: replace its digest and size and include
**every** extracted file. The counter rejects missing/extra files, symlinks,
nonregular files, changed identities and incorrect digests. The manifest is
limited to 64 KiB, 64 files and 128 directory entries; each bound file is limited
to 64 MiB. Use a reviewed private copy of `o200k_base.tiktoken`, exactly
3,613,922 bytes with SHA-256
`446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d`.
The parser requires all 199,998 unique, contiguous mergeable ranks.

The counter descriptor supplied to the producer's `freeze --counter` uses:

```json
{
  "schema": "cigar.retrieval-external-counter.v1",
  "command": ["/absolute/python3", "-I", "-B",
              "/absolute/source/benchmarks/retrieval_token_counter.py",
              "--implementation", "/absolute/counter/implementation.json"],
  "implementation": ["<file bindings described below>"],
  "vocabulary": {"path": "/absolute/counter/o200k_base.tiktoken",
                 "sha256": "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d",
                 "bytes": 3613922},
  "tokenizer": "o200k_base.tiktoken-rs-0.12.0.ordinary",
  "mode": "ordinary"
}
```

Replace the illustrative `implementation` item with regular-file binding objects
for the resolved interpreter executable, counter source, implementation manifest
and all extracted package files. Bind any additional interpreter/library closure
required by the study's host protocol separately in its evidence manifest. Hash
actual reviewed bytes; do not copy example hashes or label paths as verification.
The counter accepts one JSON request on stdin and exits after one response.
Each invocation must use a fresh `-I -B` interpreter: preloaded tokenizer modules
are refused, and bytecode would change the admitted package membership.

Requests are limited to 4 MiB. Duplicate JSON keys, nonfinite values, invalid UTF-8,
lone surrogates, wrong schemas, extra fields and unpinned vocabulary are refused.
The exporter retains each original invocation under its existing 30-second and
64-KiB stdout/stderr limits. A failure prevents successful prediction export;
preserve the original failure rather than substituting a later count.

The reused upstream pattern retains its MIT notice in the counter source; CIGAR
remains Apache-2.0. Review the pinned
[upstream encoding implementation](https://github.com/openai/tiktoken/blob/0.12.0/tiktoken/core.py)
and [o200k definition](https://github.com/openai/tiktoken/blob/0.12.0/tiktoken_ext/openai_public.py)
as part of dependency admission. The development conformance fixtures cover
fourteen fixed inputs and three published expected token sequences. Their
stdlib byte-BPE reference uses individually reviewed fixed segmentation; it is
not a general Unicode tokenizer. General Unicode conformance, direct comparison
against the actual CIGAR native tokenizer, supported-platform artifacts and the
full isolated retrieval study remain required before release claims.

## Separate structured task-outcome comparison

Retrieval recall does not establish whether a workflow reached its intended
result. The separate task comparison checks retained structured outputs against
externally supplied target conditions. It does not execute an SDK, model, tool
or external action. These targets must be authored and kept separate from the
workflow and selector tuning. Public reference-app fixtures are teaching material
and cannot become held-out targets by changing their study label.

Freeze the three domains, four treatments, three budgets and both runtimes before
execution. Each task has one primary attempt per runtime/treatment/budget cell.
Failures, refusals, abstentions and unknown outcomes remain in the matrix; retries
cannot replace them. Compare task success separately for each runtime and budget.
Repeated Python/Node outputs do not increase the number of independent tasks.

The prospective task plan binds the target inventory, tool-access and authorized
context contracts, exact treatment packages/workers, runtime executables and
producer bytes. Register original attempt and output paths before those files
exist; bind their bytes in the post-run manifest. The manifest's treatment
identities must agree with the prospective plan. For each runtime, the released
default, released hook and flat control use the same released package, worker
and runtime; the candidate has separately identified package and worker bytes.
Independent installed-file, execution-origin and publisher review remain required.

Each target specifies an expected `completed`, `refused` or `abstained` status.
A completed target binds a separate structured state file; successful status
alone cannot satisfy it. Compare the whole state with type-sensitive canonical
JSON: object key order is ignored, array order is preserved, and boolean values
are distinct from integers. Refusal and abstention targets require empty state,
claims and effects. Observed `error` and `unknown` always count as non-success.
They retain their original records and never disappear from the denominator.

Reported claim IDs may be compared with separately supplied supported/unsupported
annotations. An unannotated claim is unknown, not proven false. Without those
annotations, unsupported-claim rates remain undefined. Neither a structured-state
match nor an annotated claim ID establishes free-form answer truth. Reported
effect IDs describe the retained output; they do not authenticate execution or
authorize an action. Real effect reconciliation requires its own independently
observed state and authority contract outside this model-free comparison.

Related tasks share a registered cluster. A related key cannot cross independent
clusters, and clusters cannot cross domain strata. Aggregate task success within
each domain, then give the three domains equal macro weight. Paired uncertainty
resamples whole clusters and preserves their task counts. It must not average
large and small clusters as though each contained one task.

The minimum useful task effect, sufficient independent cluster count and study
power must be chosen after baseline-only feasibility and before candidate scoring.
They are separate from the retrieval recall gate. A development plan can leave
the useful effect and minimum cluster count unset, which cannot yield a numerical
task-benefit pass. A held-out plan requires fixed values and bindings to separate
baseline-feasibility, power and split protocols. A protocol digest supplies
integrity; it does not prove independence, sufficient power or prospective timing.

The evaluator must retain exact target, attempt, output, plan, package, runtime,
producer and evaluator identities. Missing cells, duplicate primaries, changed
bindings, relabelled original cells, malformed inputs or substituted target files
invalidate comparison. Numerical task correspondence remains distinct from
independent target/split review, exact executed-artifact qualification, tokenizer
and evidence correctness, general answer benefit, human usability and release
acceptance. No source fixture or matching state substitutes for those gates.

### Task evidence setup and replay

The [task evaluator](../../benchmarks/task_outcome_evidence.py) takes a closed
`cigar.task-outcome-request.v1` object with `schema`, `evidence_root` and `manifest`.
The root is a canonical absolute directory of immutable study inputs. `manifest`
is a regular-file binding with exactly `path`, `sha256` and integer `bytes`.
All input bindings must name contained files in that root. Keep reports and
requests in a separate operator directory; the CLI refuses to publish inside the
immutable evidence tree or overwrite an existing result.

The post-run `cigar.task-outcome-manifest.v1` contains exactly `schema`, `plan`,
`targets`, `artifacts` and `attempts`. `plan` and `targets` bind their JSON files.
`artifacts` repeats the eight prospective runtime/treatment records. Each has
`runtime`, `method`, `package`, `worker`, `runtime_executable` and
`producer_sources`; all file-valued entries use bindings, and `producer_sources`
is a complete registered list for that producer. A record's hashes are integrity
checks, not proof those bytes executed or that the file list is complete.

The prospective `cigar.task-outcome-plan.v1` fields are:

| Fields | Meaning |
| --- | --- |
| `schema`, `purpose` | Version and `development` or `held-out` study purpose |
| `seed`, `bootstrap_samples`, `minimum_clusters`, `useful_effect` | Frozen inference settings; development effect/count may be null |
| `domains`, `budgets`, `methods`, `runtimes` | Exact ordered lists defined above; runtimes are `python`, `node` |
| `targets_sha256` | Digest of the separately supplied target inventory |
| `tool_access`, `authorized_context` | Bindings to the frozen input/permission contracts |
| `tool_access_sha256`, `authorized_context_sha256` | Digests repeated in each original attempt |
| `baseline_feasibility`, `power`, `split_protocol` | Separate protocol bindings; mandatory distinct files for held-out studies |
| `artifacts`, `evaluator` | Eight frozen treatment records and the exact evaluator source binding |
| `cells` | Complete one-primary-attempt matrix with registered original file paths |

Each cell has `task`, `runtime`, `method`, `budget`, `attempt_path` and
`output_path`. Both paths are unique, contained relative names. Each manifest
attempt has `cell`, `attempt` and `output`. Its `cell` has the four identity fields;
the two bindings must match that cell's prospective paths. Empty output files are
retained only for `error`/`unknown`, with exact zero-byte hashes. They remain failed
tasks. Records and output objects reject extra fields, including substituted
producer success or metric summaries.

The target inventory has exactly `schema`, `purpose` and `tasks`, using schema
`cigar.task-outcome-targets.v1`. Each task has `id`, `domain`, `cluster`,
`related_keys`, `expected_status`, `target` and `claims`. A completed task's target
binds `cigar.task-target-state.v1` with exactly `schema`, `task` and `state`.
Other expectations have null `target`. `claims` is null or an object with disjoint
`supported_ids` and `unsupported_ids` supplied by the target reviewers.

Each original `cigar.task-attempt.v1` has `schema`, `cell`, `attempt_number`,
`status`, `output_sha256`, `started_ns`, `finished_ns`, `tool_access_sha256` and
`authorized_context_sha256`. `attempt_number` is integer zero. Times are canonical
unsigned decimal strings with finishing time at least starting time. This checks
record consistency; it does not authenticate elapsed time or qualify latency.
Each nonempty `cigar.structured-task-output.v1` has `schema`, `cell`, `status`,
`state`, `claim_ids` and `effect_ids`. The cell and status must agree with the
original attempt; labels or later retries cannot relabel it.

Replay without loading an SDK or executing a producer:

```sh
python3 -I -B benchmarks/task_outcome_evidence.py \
  --request /absolute/operator/task-request.json \
  --output /absolute/operator/new-task-report.json
```

The report includes original artifact bindings, every scored attempt, absolute
success/status counts per runtime/budget/method/domain, and paired comparisons.
At 2,048 tokens, candidate versus released default is the primary comparison in
each runtime. The other sixteen comparisons are diagnostic. Intervals are
descriptive; do not select a favorable diagnostic result as a preregistered claim.
The conditional numerical check requires the point difference to meet the frozen
useful effect and the lower paired interval to exceed zero. An unset effect or
insufficient clusters yields no numerical pass. Eight clusters per domain is a
minimum descriptive floor, not proof of sufficient power.

The fixed percentile convention uses sorted draws at
`floor((N-1)*0.025)` and `floor((N-1)*0.975)`. The plan permits 64–10,000 draws;
the independent study protocol must justify its chosen precision. Source fixtures
use small counts to test the algorithm and do not supply experimental intervals.
The report leaves task-success qualification, power adequacy, origin, target
independence and release acceptance unproven even when a conditional numerical
check is true. The CLI's successful exit means the evidence was consistently
processed and a report published; it does not mean a benefit gate passed.

Inputs reject duplicate keys, nonfinite numbers, invalid UTF-8, lone surrogates
and nesting beyond 32 levels. Plans/manifests/inventories have an 8-MiB JSON bound;
individual parsed target/attempt/output bodies have a 2-MiB bound. The inventory
admits at most 1,024 tasks, 4,096 IDs per list and 64 producer files per treatment.
All encoded-file limits still apply to the full matrix. Artifact hashing streams
at most the declared file length plus one byte, with a 512-MiB individual artifact
bound, 50,000 unique-input bound and 2-GiB total-input bound. The reader rechecks
original file identity and hashes; symlinks, special files, changed bytes and
protected credential paths are refused. Final reports are limited to 64 MiB.

## Producing structured tasks from original retrieval

The [structured-task bridge](../../benchmarks/structured_task_producer.py) supplies
a deterministic, model-free producer for the separate task evaluator. It extracts
registered JSON values from selected, authorized, independently replayed evidence.
It does not read target inventories, expected answers, claim annotations or scorer
plans. Its output is an actual assembled state, rather than a supplied success
metric. This profile evaluates evidence extraction; general reasoning and model
answer quality require their own producers and studies.

Before any retrieval run or export exists, prepare a label-free recipe inventory:

```json
{
  "schema": "cigar.structured-task-recipes.v1",
  "tasks": [
    {
      "id": "registered-task-id",
      "fields": [
        {"name": "owner", "document_id": "authorized-record-id", "pointer": "/owner"}
      ]
    }
  ]
}
```

Include exactly one recipe for every registered task. Each field has exactly
`name`, `document_id` and `pointer`; names are unique and document IDs must belong
to that task's authorized view. Every field is required. Recipes must be authored
without access to held-out target labels, then independently reviewed; merely
hashing a recipe does not establish its independence or prospective timing.

Pointers use the string form of [JSON Pointer (RFC 6901)](https://www.rfc-editor.org/rfc/rfc6901.html).
An empty string selects the document root. Tokens decode `~1` to `/` and `~0` to
`~`, with no Unicode normalization. Array indexes are unsigned ASCII decimal
without leading zeros; `-` and URI-fragment pointers are outside this profile.
Invalid syntax is rejected during preparation. Missing members or indexes produce
abstention. Duplicate keys, nonfinite numbers and invalid JSON produce task errors.

Freeze the retrieval registration first, then the bridge plan, before executing
the original retrieval matrix. All paths below are canonical absolute paths;
the four output directories must be fresh, distinct, nonnested and contained in
the evidence root. Their parent directories must already exist.

```sh
python3 -I -B benchmarks/structured_task_producer.py freeze \
  --registration /absolute/study/registration/registration.json \
  --recipes /absolute/study/recipes.json \
  --tool-access /absolute/study/tool-access.json \
  --authorized-context /absolute/study/authorized-context.json \
  --evidence-root /absolute/study \
  --plan-directory /absolute/study/task-plan \
  --run-directory /absolute/study/retrieval-run \
  --export-directory /absolute/study/retrieval-export \
  --output-directory /absolute/study/task-output
```

Preregister the evaluator's independent target/control/artifact plan before the
run as well. Its primary paths can name the bridge's predictable
`task-output/attempt-000000.json` and `task-output/output-000000.json` files in
retrieval registration order. Use those relative paths within the evaluator's
evidence root. Target files and the evaluator plan must remain inaccessible to
the producer. The bridge is a fixed Python assembler for both original retrieval
runtimes: `cell.runtime` identifies retrieval, not a second Node assembler.

After the separately authorized original retrieval run and external-counter
export finish, assemble without invoking an SDK, worker, tokenizer or model:

```sh
python3 -I -B benchmarks/structured_task_producer.py run \
  --plan /absolute/study/task-plan/plan.json
```

The bridge joins the frozen registration and source closure with the original
cell, envelope, attempt, actor command, guardian birth/terminal, process ownership,
stream identities and compile journal. It replays registered requests and flat
trial order, verifies authorization/dependency closure, full text, citations,
canonical rendering and snapshot commitment, then joins the registered counter
request, command, ownership, terminal and raw token response. Exported success
flags or selected-ID summaries alone are insufficient. These joins establish
record consistency; synthetic histories are not evidence of actual OS execution.

Successful extraction emits `cigar.structured-task-output.v1` and
`cigar.task-attempt.v1`, with empty claim/effect lists. Missing selected evidence
or required values abstains with null state. Malformed selected JSON yields an
error while preserving retrieval/counter links. Clean native required/budget
refusals remain refusals; transport uncertainty remains unknown and cleanup
failure prevents success. There is one primary attempt per registered cell and
no retry. A recipe cannot execute document code or external effects.

Each receipt preserves field pointers, citations, text/value digests and original
replay links. The final result retains admitted input bindings and identities.
Changed or inconsistent histories halt publication with an integrity-failure
record and any preceding outputs retained; they are not converted into ordinary
scoreable task errors. Treat a missing final result as an invalid bridge run.

Bounds include 64 fields per recipe, 1,024-byte/32-segment pointers, 1-MiB selected
JSON documents, a 2-MiB assembled state checked incrementally, 16-MiB raw actor
JSON, 256-MiB journals with 8-MiB rows, and the evaluator reader's aggregate input
limits. Original files and source identities are rechecked before final
publication. Assembly timestamps describe offline replay work, not workflow or
model latency. Release/task-benefit qualification stays false until independent
study, executed-artifact origin, tokenizer, platform and release gates pass.
