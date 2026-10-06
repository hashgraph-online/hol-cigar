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
