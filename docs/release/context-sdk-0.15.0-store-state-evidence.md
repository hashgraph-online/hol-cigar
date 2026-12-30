# Independent closed-store state evidence

`benchmarks/store_state_evidence.py` verifies a closed SQLite evidence store
without importing either SDK or invoking the native worker. It decodes published
schema-1 checkpoints and development schema-3 document rows through Python's
standard library. Schema 2 is rejected. Use it on private, synthetic development
snapshots after the owning broker closes:

```text
python benchmarks/store_state_evidence.py --database /absolute/closed-store/broker.sqlite3 --expected /absolute/frozen-expectation.json --output /absolute/new-receipt.json
```

The expectation is a separate input. Freeze it from fixture documents, intended
mutations and expected source versions before examining the database. Deriving
it from the decoded store, SDK readback or a producer's declared final hash would
make the comparison circular. Record the fixture, schedule and expectation
hashes with the study. A retrospective development expectation is useful for
checking correctness, but cannot become a preregistered acceptance oracle.

The verifier requires exact SQL schema objects, application ID and codec version;
canonical JSON with closed fields, correct integer/UTF-8 bounds and no duplicate
keys; the checkpoint's inner and outer hashes or each source/document hash and
the document-row root; and consecutive bounded journal receipts through the
declared anchor and head. It validates document source membership and global ID
uniqueness, source revisions and provenance, acyclic historical lineage, edge
ordering, symmetric contradictions, and exact edge ownership. Edges to withdrawn
documents retain valid source ownership. Historical lineage may name an earlier
source version; future versions and unknown sources fail. JSON hashes reproduce
the native serialization and domain separators, rather than a sorted-key generic
JSON hash.

Stored source-image versions are JSON u64 integers; dependency revisions,
journal CAS revisions and admitted receipt revisions use the native canonical
decimal-string serializer. The verifier rejects rounded, numeric, padded or
non-ASCII alternatives for those revision handles and converts only a validated
string to a lossless comparison integer.

Comparison profile `permanent-evidence.v1` preserves domain, every full document
(including text and start line), source version, provenance, dependency
source/version, edges and owners. It permits only epoch rebinding, capture time
and graph routing revision to differ. Each stored dependency epoch is validated
against its own captured source row before normalization. Finite freshness caps
are decoded and validated but explicitly refused for this comparison profile;
remaining lifetimes cannot be silently dropped or treated as equivalent.

The expectation file is an object with exactly `schema`, `profile` and `state`:

```json
{
  "schema": "cigar.store-state-expectation.v1",
  "profile": "permanent-evidence.v1",
  "state": {
    "domain": "synthetic-example",
    "sources": [{
      "source": "manual", "version": 1,
      "provenance": {
        "authority": "synthetic-host", "upstream_revision": "initial",
        "observed_at_ms": 1, "valid_until_ms": null,
        "origin": "host", "derived_from": []
      }
    }],
    "documents": [{
      "id": "manual-one", "source": "manual",
      "text": "Synthetic evidence.", "start_line": 1
    }],
    "edges": {}, "edge_owners": {}
  }
}
```

A dependency in expected `derived_from` has exactly `source` and integer
`version`. Edge maps use ID keys with `[kind, target]` pairs in native enum order:
requires, contradicts, supports, related, then target ID. Edge and owner maps
must be in sorted-key order. Source/document array ordering is normalized.

The tool opens SQLite with `mode=ro`, query-only enabled, trusted schema disabled
and a bounded query deadline. It requires canonical absolute regular-file paths,
rejects nonempty rollback journals, WAL/shared-memory sidecars and active
exclusive locks, and never
copies a live database or uses an immutable-mode shortcut. It hashes and records
input file identities before and after execution. A retained zero-byte rollback
journal is accepted only as a canonical regular file with a stable identity and
hash, recorded with the inputs. It is never deleted or modified. An output is exclusively
created; existing evidence is never overwritten. The receipt contains hashes,
counts, capture metadata and fixed failure codes, without evidence text,
document IDs, source locators, grant secrets or tickets. Keep receipts private:
hashes are not anonymization or a signature.

Exit zero means internally consistent, stable development bytes matched the
provided expectation. It does not authenticate that expectation, an OS identity,
a publisher or the journal's pruned anchor. `release_qualified`,
`durability_qualified`, `logical_write_bytes_qualified` and
`physical_write_bytes_qualified` remain false. Final database sizes or blob
lengths do not measure writes across intermediate commits. Matched acceptance
cohorts, independent logical-write instrumentation, maintenance/pressure
witnesses, real fault recovery, all platform execution and final artifact
qualification remain required.
