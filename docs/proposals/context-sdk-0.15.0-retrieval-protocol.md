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
