# Explicit-input ingestion and freshness

Python `cigar_sdk.ingestion` and Node `@hol-org/cigar/ingestion` prepare bounded
host-supplied text. They do not open files, fetch URLs, admit sources or grant
agents. The host separately supplies the authorized locator, authority,
upstream revision and provenance. JSONL records cannot override that mapping.
OAuth, connector credentials and company-data acquisition remain outside this
helper. Validate authorization before supplying any input.

`prepare_text` / `prepareText` use the native `chunks_at_lines` helper. The
Markdown profile splits at subsequent ATX headings outside backtick/tilde fenced
blocks, keeping the first heading with the preamble. This is a documented
heading partition, not a complete CommonMark parser. Code uses explicit line
boundaries from the host's chosen parser; the existing Python AST adapter is an
example. These profiles preserve exact UTF-8 text, LF/CRLF boundaries, original
start lines and native chunk identifiers. Bare CR and invalid Unicode fail.

`prepare_jsonl` / `prepareJsonl` require one flat object per LF-delimited record,
with exactly `id`, `text` and `start_line`. Duplicate keys or IDs, additional
source/authority fields, unsafe line integers and invalid Unicode fail without
echoing content. IDs use ASCII letters, digits, dot, underscore, colon or hyphen
and have length 1–128. Shared line integers range from 1 to 2^53−1. The profile
allows empty/blank lines and an empty collection (explicit withdrawal only if
the host subsequently admits it). Limits are 1 MiB of UTF-8 input and 4,096
documents. Manifest `content_sha256` hashes the exact supplied bytes, including
JSONL formatting; it is distinct from a checked-delta normalized intent digest.
The manifest retains parser identity and host provenance. Retain that manifest
with the upstream acquisition record; it is host metadata, not a signature or
an authorization proof.

For example, after the host obtains authorized input:

```python
from cigar_sdk.ingestion import freshness, prepare_text

prepared = prepare_text(
    broker, {"id": "manual", "source": locator, "start_line": 1, "text": text},
    host_provenance, parser="markdown-headings.v1",
)
before = broker.source_revision(locator)
receipt = broker.replace_source(
    locator, before, prepared["documents"], prepared["provenance"],
)
```

```typescript
import { prepareText } from "@hol-org/cigar/ingestion";
const prepared = await prepareText(broker,
  { id: "manual", source: locator, start_line: 1, text }, hostProvenance,
  { parser: "markdown-headings.v1" });
const before = await broker.sourceRevision(locator);
const receipt = await broker.replaceSource(locator, before,
  prepared.documents, prepared.provenance);
```

For a partial refresh, compare stable document IDs/content from the retained
manifest, explicitly list changed/new documents and removed existing IDs, and
use `prepare_source_delta` / `prepareSourceDelta` followed once by
`patch_source_checked` / `patchSourceChecked`. Capture the current source
revision before constructing that intent. A conflicting revision requires a
new host decision, not automatic replay. If dispatch outcome is unknown, query
`source_delta_receipt` / `sourceDeltaReceipt` with the exact identity. An
`unknown` proof remains unresolved; current source content/version is not a
substitute. See [the reconciliation contract](context-sdk-0.15.0-source-deltas.md).

`freshness(provenance, now)` returns `fresh` only for an explicit valid interval
whose observation precedes the supplied host wall time. Equality with expiry
is `expired`; absent deadlines, invalid intervals and clock rollback are
`unknown`. It does not override native monotonic expiry, lineage revalidation,
ticket limits or source scope. A refresh recipe must acquire newly authorized
input, preserve parser/upstream/digest metadata, check CAS and let the broker
invalidate stale tickets. Restart requires newly authorized grants and fresh
recovery epochs; historical mutation receipts do not restore authority.

Synthetic paired tests cover exact Markdown/code partitions and compiled
citations, Unicode/digest preservation, host-only source mapping, ambiguous
JSONL refusal and freshness boundaries. Development receipts are retained in
`ingestion-helpers-tests-03/result.json` (including relevant source stability and worker identities); earlier attempts remain retained. Clean-installed examples,
independent task evaluation and exact-distribution/platform qualification are
separate mandatory release gates.
