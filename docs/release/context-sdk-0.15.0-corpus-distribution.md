# Retrieval corpus attribution and distribution review

The CIGAR importer remains Apache-2.0 code. Its public benchmark inputs retain
their own terms. The current corpus is a development evaluation input; its
redistribution review is incomplete. Keep the original evaluation scope and all
retained observations while completing this review.

## Publisher evidence

| Dataset | Publisher evidence | Required follow-through |
| --- | --- | --- |
| QASPER | The [AI2 dataset card](https://huggingface.co/datasets/allenai/qasper/raw/main/README.md) declares CC BY 4.0. | Bind the publisher notice to the downloaded version, retain supplied attribution and document transformations. Check notices for the included paper material. |
| FinQA | The [publisher repository license](https://github.com/czyssrs/FinQA/blob/main/LICENSE) is MIT, copyright 2021 Zhiyu Chen. | Preserve the copyright and permission notice from the exact source revision; retain report identities and supplied notices. |
| CoNaLa | Retained `neulab/conala` publisher metadata at revision `fbc749f1c537e5c3834e93b15784302e331debe2` declares MIT. The [project website](https://conala-corpus.github.io/) identifies Stack Overflow as the source. | Resolve the dataset metadata against original contribution terms and complete post-level attribution before distributing snippets. |

Stack Overflow [assigns CC BY-SA versions by contribution revision](https://stackoverflow.com/help/licensing):
before April 8, 2011, version 2.5; April 8, 2011 through May 1, 2018, version
3.0; from May 2, 2018, version 4.0. Question IDs alone do not identify an answer
revision, author, or applicable license. The MIT dataset tag therefore leaves
an upstream rights question unresolved; this review does not infer permission
to relicense snippets under Apache-2.0.

[CC BY 4.0 section 3](https://creativecommons.org/licenses/by/4.0/legalcode.en)
requires retention of supplied attribution/notices, a license reference, and
modification disclosure when sharing. The applicable CC BY-SA terms also need
review for adaptations and their distribution: [3.0](https://creativecommons.org/licenses/by-sa/3.0/legalcode)
and [4.0](https://creativecommons.org/licenses/by-sa/4.0/legalcode.en).

## Current local inventory

ROOT audit `1820a4` joins every document ID to exactly one source unit:

| Dataset | Source units | Documents |
| --- | ---: | ---: |
| QASPER | 64 | 4,639 |
| FinQA | 64 | 2,474 |
| CoNaLa | 64 | 97 |
| Total | 192 | 7,210 |

The unchanged workload contains 555 tasks. The audit reads metadata and the
label-blind workload, starts no SDK/native process, reads no candidate scores,
and copies no dataset bodies. It records CoNaLa question/timeline URLs and
per-unit missing attribution. It does not certify rights from file hashes.

Evidence under `CIGAR/releases/cigar-0.15.0-development/`:

- `retrieval-corpus-distribution-review-root01/plan.json`: 1,416 bytes,
  SHA-256 `f1528b921ad9463355523615da47f6bb4ed64ca8abe3808cfea1f60b967413ef`.
- Its `report.json`: 380,644 bytes,
  SHA-256 `c60f0c1c7805b740e275cfa4268af0c002abf48c4690254859c829c12f669a88`.
- The audit script, original command/results, and primary-source browser
  observations remain beside these artifacts. The unsuccessful browser fetch
  of the revision-specific CoNaLa README is retained; the MIT observation
  comes from the existing pinned publisher metadata.

## Release packaging requirements

For each included source unit, bind its dataset revision and file digest,
original locator/post revision, creator and supplied notices, license reference,
transformation description, and the derived document IDs. Complete any missing
permissions before sharing dataset-derived text or snippets. Review citation
text, journals, golden outputs and rendered observations as well as input files:
all can contain original material.

Distribute reviewed benchmark material in a separately marked evidence bundle
with its own attribution and terms. The SDK's Apache license must not overwrite
those notices. A reproduction recipe should bind the original downloads and
local transformations; it cannot replace permission for an artifact that
actually contains original content. Final wheel, npm archive, source archive and
evidence archive membership still require inspection.

This checkpoint closes the source-to-document inventory step. Version-specific
notices, original contribution attribution, redistribution qualification,
annotation/counterevidence review, tuning exclusions, statistical power and the
four-method held-out benefit gates remain pending.
