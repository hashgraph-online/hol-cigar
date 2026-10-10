# Offline storage maintenance (development candidate)

The candidate worker accepts `--broker-maintenance` and one JSON request on stdin,
terminated by EOF. Input is limited to 65,536 bytes. This mode never starts an
agent listener. Its single JSON reply reports an allowlisted failure code or a
verified result; it does not echo document content. It requires a build with
`broker-persistence`.

Stop the broker that owns the source directory before maintenance. The tool opens
an existing protected database read-only, holds a SQLite read transaction and
refuses an active exclusive broker owner. It never resumes or updates the source.
Missing paths, symlinks/reparse points, ownership or permission failures, wrong
domains, unknown schemas, corrupt hashes and exceeded bounds fail closed.

For example, save this request to a local file, substitute explicit absolute
paths, and pass the file on stdin to the candidate worker:

```json
{
  "operation": "backup",
  "domain": "my-domain",
  "mode": "sqlite-checkpoint.v1",
  "source": {"directory": "/absolute/owned/source"},
  "destination": {
    "directory": "/absolute/owned/new-backup",
    "create_directory": true
  }
}
```

`verify` checks the database codec and canonical evidence without a destination.
`backup` copies either `sqlite-checkpoint.v1` or `sqlite-rows.v1` into a new
protected directory. `restore` requires a frozen backup bundle and copies it to
another new directory. `migrate_to_rows` requires a frozen checkpoint backup and
creates a new row-store database. Migration is never in place. Source options
must keep `create_directory` false; destination options must set it true and name
an absent directory whose parent exists. Graph and retention limits may be
supplied explicitly; defaults match broker defaults. Database, checkpoint and
journal bounds are those of `BrokerStorageOptions`.

A bundle consists of the database and a bounded `manifest.json`. Restore and
migration validate the manifest's schema, codec, domain, required capabilities,
database SHA-256 and canonical evidence identity. The manifest is written only
after the destination database has been committed, synchronized and independently
decoded. Archives and arbitrary directories without this manifest are rejected.
`verify` alone checks a raw database; it does not certify a frozen bundle manifest.

Every output is newly created; existing outputs are rejected. On any error or
interruption retain the output for diagnosis and do not activate it. A failure
reply reports `output_state: unverified_possible` and `retry: reconcile_output`.
There is no automatic cleanup, overwrite, activation or retry. An incomplete
output without a valid manifest cannot be restored or migrated. A successful
output still requires explicit host activation. Once activated and mutated, its
old backup manifest no longer describes a frozen backup; make a new backup.

Recovery retains source versions, tombstones, evidence, provenance, expiry and
edge ownership while creating fresh broker authority. Old epochs, grants,
tickets, proposals and effect authority are not revived. Canonical evidence
comparison excludes the fresh authority epoch and moving monotonic retention
caps; the underlying codec still enforces expiry and stale lineage.

Local Unix tests cover read-only source hashes, positive backup/restore/migration,
active ownership, cross-domain and existing-output rejection, missing or corrupt
manifests, truncated databases and unwind fault boundaries. These are correctness
checks. Process-kill/power-loss, disk pressure, Windows execution, every supported
platform and final distribution qualification remain required. The current row
store uses document rows in schema 3 and rejects the earlier unreleased schema-2
source-image prototype. Document-delta SDK parity and the preregistered physical
write/performance gates remain unfinished.

## Upgrading a released checkpoint store

Use the matching 0.14 SDK and worker to close an existing 0.14 broker. Do not
attach a 0.15 SDK to a 0.14 worker: the strict core-version handshake rejects
that pair. Preserve the closed original directory. Run the candidate worker's
offline `backup` on that checkpoint source, then `restore` or
`migrate_to_rows` from the validated backup into a new directory. Activate only
the verified new destination with the matching 0.15 SDK and worker. Grant fresh
authority and compile new contexts after activation. Existing contexts, grants,
tickets, reviews, proposals and effect handoffs cannot be reused.

The synthetic Darwin ARM64 upgrade qualification covers checkpoint restore and
checkpoint-to-rows migration from published 0.14 SDKs/workers, plus new row-store
restore with 0.15 on both sides. Both Python and Node retain real old handles in
the same process across recovery and reject all eleven retired-authority
controls. Closed-store evidence, provenance, source versions and fresh citations
are independently checked. Published 0.14 owner close terminates its worker
forcibly; 0.15 close is graceful. Keep that distinction in operational records.

See the current [execution checkpoint](context-sdk-0.15.0-execution.md) for
exact artifacts, retained failed attempts and scope. This six-case qualification
does not establish performance gains, endurance, other supported platforms or
release readiness of the final distributions.
