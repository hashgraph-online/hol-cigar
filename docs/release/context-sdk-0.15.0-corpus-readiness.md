# Retrieval corpus readiness before candidate comparison

Status: independently reviewed static coverage and mapping defects; final oracle,
split, power and safety qualification remain pending. The original baseline and
all corrected native-control artifacts remain unchanged. No candidate scores
were read and no selector was tuned during this review.

## Actual annotation coverage

ROOT `aeb461` checks exact correspondence between all 555 public/scorer tasks,
authorized views, support/mandatory containment, original unknown tasks and
192 source mappings. It freshly rehashes the seven compiled artifacts, all
three original projected input sources, protocol and interpreter.

| Domain | Tasks | Evidence-bearing tasks | Evidence-bearing clusters | Other tasks |
| --- | ---: | ---: | ---: | --- |
| Scientific | 204 | 185 | 63 | 7 unanswerable, 12 unannotated |
| Code | 93 | 93 | 64 | None |
| Business | 258 | 258 | 64 | None |

All 12 original unknown tasks remain in the workload and annotation review.
Undefined recall/annotation precision is not converted to zero or a successful
abstention. Cluster counts alone do not establish power.

The corpus contains zero contradiction annotations, zero required dependency
edges, zero mandatory-input tasks and zero expected-refusal tasks. These gaps
require separate preregistered safety fixtures and independently reviewed
counterevidence annotations before the complete release claim. Public support
annotations cannot certify absence of counterevidence.

## Content and source dependencies

The audit finds 62 exact-text groups spanning current source clusters, three
with annotated evidence, and no exact-query cross-cluster duplicates.
`ac3879` inspects the annotated duplicate groups and computes an intentionally
conservative all-text dependency union: scientific 1 component, code 64,
business 35. Repeated scientific headings explain much of this collapse.
This diagnostic is not an approved clustering rule and does not prove every
paper is dependent. The final review must distinguish generic headings from
shared evidence, source families and related tasks before freezing inference.
Do not remove inconvenient tasks or relabel duplicates after viewing scores.

The supplied tuning inventory has zero units and only held-out source pins.
The importer refuses overlap with supplied tuning inputs; this does not prove
that all historically exposed source units or outside tuning inputs were
excluded. Independently verify the original exposure-filter provenance and
document-content exclusions before declaring the final split.

## QASPER containment mapping defect

ROOT `3f0f7a` independently cross-checks all 204 selected scientific questions
against their original normalized evidence and every authorized native document.
It retains the 12 unknown tasks and finds four mapped tasks missing 23 matching
document IDs, with no unsupported existing IDs in this comparison.

The importer currently prefers exact matches and performs containment only when
no exact match exists. AI2's reference reader applies containment to every
paragraph, so exact and longer matching paragraphs can both receive evidence
labels. See the [official reader](https://raw.githubusercontent.com/allenai/qasper-led-baseline/main/qasper_baselines/dataset_reader.py).
The cross-check preserves the adapter's explicit figure-prefix convention;
it does not certify every source annotation or that convention.

GPT-6.1 Sol has been asked for a separate importer/test correction with an
exact-plus-containing-fact regression and preservation of unknown semantics.
The original labels, corpus, registrations, failures and completed controls
remain untouched. Review a fresh prospective annotation inventory after the
correction; never substitute changed labels into an existing scored study.

## Retained evidence

Under `CIGAR/releases/cigar-0.15.0-development/`:

- `retrieval-corpus-readiness-proposal-root01/plan.json`: 3,509 bytes,
  SHA-256 `edfd5b37b708446f4cae3c5a67099855087f38cfb835daa9b4826ba54e820a0a`.
- `retrieval-corpus-readiness-review-root01/report.json`: 105,949 bytes,
  SHA-256 `0dbcf4b68af9f7ddc8fa98aa6a6a426cb812fa58a36388c9e25aec1442745958`.
- `retrieval-qasper-annotation-crosscheck-root01/report.json`: 13,692 bytes,
  SHA-256 `4500bc856aab2e42d92038d2f7595abf1152359629ef073136e53ba23c32ad72`.
- `retrieval-corpus-readiness-review-root01/original-tools.json`: 67,236 bytes,
  SHA-256 `5ce2dc5ae2edea2f420cfc0bab578e934f5e94381fb527e05d90d60adceec26e`.
  Exact actual tools, audit/cross-check scripts, reader observation and the
  initial dependency-probe syntax failure are retained.

No SDK, native worker, prediction or scorer executes in these static checks.
The full baseline disposition, independent original ownership/token replay,
statistical power assumptions, final four-method registration, distribution
permissions, concrete counterevidence/authority fixtures and all numerical
release gates remain required.
