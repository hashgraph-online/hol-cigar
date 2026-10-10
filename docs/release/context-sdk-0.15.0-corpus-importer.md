# Offline retrieval corpus preparation

`benchmarks/corpus_importer.py` compiles locally supplied original QASPER paper JSON, FinQA entry JSON and CoNaLa curated JSON or JSONL. It makes no network, SDK, selector or model calls. Dataset acquisition, licensing and redistribution permissions remain separate from the Apache-licensed adapter code. No dataset bodies are checked into this repository.

The [distribution review](context-sdk-0.15.0-corpus-distribution.md) records the
current publisher terms, complete source-to-document inventory, missing original
attribution and evidence-package requirements. Corpus compilation does not grant
permission to redistribute its inputs or rendered observations.

Run with absolute canonical input paths and a new output directory whose parent already exists:

```sh
python benchmarks/corpus_importer.py \
  --qasper /data/qasper-test.json \
  --finqa /data/finqa-test.json \
  --conala /data/conala-test.jsonl --conala-format jsonl \
  --seed 1504 --units-per-domain 64 --output /data/new-corpus
```

Optional `--tuning-qasper`, `--tuning-finqa`, `--tuning-conala` and `--tuning-conala-format` inputs establish source-unit and exact fact-content exclusions. Any overlap with selected held-out units fails; the compiler never renames overlapping text to manufacture independence. `tuning-exclusions.json` records actual input hashes, tuning source identities and fact hashes. Omitted tuning inputs describe an empty exclusion set, not proof that an external tuning process used no held-out data.

Each input and the combined inputs are bounded by 64 MiB. Duplicate JSON keys, non-finite JSON constants, non-original schema choices, symlink paths and FD/path/content drift fail explicitly. Outputs use an exclusive directory with mode 0700 and exclusive mode 0600 files. A failed publication leaves its partial artifacts for inspection; it never overwrites, deletes or retries them.

`label-blind-workload.json` contains only original public facts, queries and citation identities. FinQA table rendering is independent of answers/programs/gold indices. QASPER missing or unmapped evidence stays `unannotated` in `scorer-only-inventory.json`; those tasks remain in the workload, and unsupported metrics remain undefined. Partial annotation mappings are retained separately in `scorer-only-annotation-review.json`. Keep scorer files away from actors/selectors.

Selection uses seed 1504 and whole source units, without answer-based filtering. Version `code-exact-snippet-or-query.v2` merges inference clusters for identical code snippets or identical query text, including transitive dependencies, while preserving original source-specific citation IDs. This differs from the earlier external corpus's snippet-only mapping and requires a new prospective corpus registration before scoring. It cannot be applied retrospectively to scored results.

The original retrieval thresholds and 14 scorer regressions remain unchanged. Corpus-format/CLI tests establish development correctness; they establish no retrieval gain, latency, token budget, full 256 storage, endurance or release qualification.

## Native document input compatibility

The versioned `native-nonwhitespace.v1` input profile distinguishes whitespace-only
original fragments from native document inputs. CIGAR's existing document
validator rejects whitespace-only text. The importer uses Rust's Unicode
White_Space classification, including non-ASCII spaces; Python's additional
U+001C through U+001F whitespace classification is deliberately excluded.
Meaningful text keeps every original byte, surrounding whitespace and line ending.

`non-document-fragments.json` retains each non-document fragment verbatim with
its original locator, source unit, source ID, document ID and start line. Source
selection and question inventory remain unchanged. Classification reads no labels.
If an annotation refers to a non-document fragment, its task becomes explicitly
`unannotated`; the annotation review retains its unavailable support IDs. The
importer never turns an unavailable annotation into an unanswerable task.
The sidecar shares the exclusive publication and aggregate output bounds.

ROOT `e127d6` passes all 38 importer tests without skips; `a348ca` passes Ruff and
`2dceb2`, session 90550 → `4d24fa`, passes strict importer mypy. GPT-6.1 Sol's
independent source review `87c7ea` finds no correctness or scope blocker.
Actual CLI `74d5cb`, session 68542 → `52cca0`, exits zero using the same complete
original source projection, selection seed and 64 units per domain. Comparison
`494db2` verifies 7,205 native document inputs plus five original single-space
fragments equal the prior 7,210 documents verbatim. All 555 tasks, 192 source
units, clusters and annotations remain intact; only seven authorized task views
lose the native-invalid fragment IDs.

Evidence under `CIGAR/releases/cigar-0.15.0-development/`:

- `retrieval-corpus-native-document-proposal-root01/plan.json`: SHA-256
  `3a6770b4635c61b12e5ebf4ca11e337ab2fec3add29fca4c241dad1d1972db56`.
- `retrieval-corpus-native-document-tests-root01/report.json`: SHA-256
  `d78213e5042747f0ab635b1d2b56d1eb74aa87c4dcb324aa7639c37ba23ebeab`.
- `retrieval-corpus-native-cli-plan-root01/independent-comparison.json`: SHA-256
  `8d69668a92faf2f651f796d967165dbcee66e6b0c162ef8a842eef4f2244a303`.

The original live baseline registration is unchanged. Observation `2476aa`
records 467 original attempts, 457 successful actors and 467 successful cleanup
receipts. All ten observed actor failures report `InvalidInput` before an ingestion
receipt; probe `518931` joins each affected task to the whitespace fragments.
Keep those failures and the full original run. A new corpus and registration
are required for subsequent native evaluation; do not replace cells or pool
observations across registrations. The affected-task native confirmation below
is now complete; the full final held-out comparison remains pending.

## Affected-task native confirmation

A fresh complete baseline registration retains the original 555-task/9,990-cell
order and uses all 7,205 native-valid inputs. ROOT `4e9722` verifies 225 source,
SDK, runtime, counter and corpus bindings, including the genuine published 0.14
SDKs/worker. No candidate descriptor or labels are admitted.

The controls were preregistered by `a5849f`: every cell for all seven affected
tasks, across three methods, three budgets and both runtimes, in original full
registration order. `ee7aa0` reviews the runner, 200 bindings and available
capacity. The first draft's failed plan-hash review `d43e8a` is preserved;
it executed no native cells. The separate reviewed runner preserves the original
300-second cell, five-second cleanup, 16 MiB stdout, 1 MiB stderr and
256 MiB journal bounds.

Actual `ffe074`, session 74030 → `eb2e01`, exits zero with all 126 controls
and owned cleanups passing. Independent replay `c773c4`, session 86307 →
`77c959`, verifies all 126 native ownership, raw journal, citation, snapshot and
ordinary token-budget proofs. Its offline counters retain 30-second execution,
five-second cleanup and 64 KiB stdout/stderr limits. `9817d6` verifies all
63 Python/Node pairs have identical selected IDs, rendered bytes, token counts
and snapshot IDs. Both completed processes are terminal.

Evidence under `CIGAR/releases/cigar-0.15.0-development/`:

- `retrieval-baseline-full-preparation-root03/registration/registration.json`:
  1,245,734 bytes, SHA-256
  `a20c3fd5faa582fd855fb906503698c3cd4303c3ed8203e6d4a140761a97aee1`.
- Its `independent-preparation.json`: 59,984 bytes, SHA-256
  `2435fe37d8c2929943e50873b5521d013ac648e8dbc3c493af678361394e01ab`.
- `retrieval-baseline-corpus-native-controls-root02/plan.json`: 75,725 bytes,
  SHA-256 `7a38aac984a6d93e9fd2bd590591979cc00b082227d0ffb183000c9259779a0a`.
- `retrieval-baseline-corpus-native-controls-output-root02/result.json`:
  64,649 bytes, SHA-256
  `98b88efbe30e7537029fe888b49ce39c3079fec89e3feab120f5c7bea642b0ff`.
- `retrieval-baseline-corpus-native-controls-independent-root01/report.json`:
  1,424,936 bytes, 2,486 bindings, SHA-256
  `2d7a6737043a3180012e1002ecdb7bdd9b5e716316dc32228782b8ec4a7c86d2`.
- Its `paired-controls.json`: 24,512 bytes, SHA-256
  `682d48792263a0a8ec9ca0ef3693fe25a82744ea28a0729804da5dcfa0f3da5c`.
- `retrieval-corpus-native-controls-original-tools-root01/original-tools.json`:
  190,906 bytes, SHA-256
  `ef8554ab3ae8c87ad93f2a3405f49ac163e05c74bfbd8b59244c3d95053fc3bd`.
  Actual preparation, launches, terminal polls, rejected draft and failed
  diagnostic assertions remain retained; original evidence is never replaced.

The unchanged original live run now has 994 observed attempts:
976 actor successes, 18 original `InvalidInput` failures and 994 cleanup
receipts (`d09e63`). `75479c` joins all 18 observed failures to the original
single-space document inputs; its report SHA-256 is
`822ebd0710f27cd2a69445bfb1731816f0bea28eafd2152ca3d74fcde0fddc51`.
This observation is a completed prefix, not whole-study qualification.

These corrected controls establish functional input compatibility only. The
complete corrected four-method benefit study, final artifact checks, corpus
rights/attribution and split/annotation/power review remain mandatory. No
candidate has run in these controls; no latency, memory or retrieval benefit is
claimed. Original failed runs and corrected controls remain separate.
