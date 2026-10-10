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
