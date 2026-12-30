# Stored freshness and native recovery controls

`benchmarks/store_freshness_evidence.py` provides an SDK-free, read-only audit of
freshness caps in a closed checkpoint or document-row store. It uses the
[full-store decoder](context-sdk-0.15.0-store-state-evidence.md) to validate SQL
schema, canonical JSON, row hashes, lineage, relationships and journal chains
before projecting lifetimes. The permanent-evidence comparison remains strict:
it refuses finite lifetimes rather than dropping them from a semantic hash.

The caller supplies an explicit hypothetical recovery time in Unix milliseconds.
For each finite source, the restored upper bound is:

```text
min(max(0, declared_expiry - recovery_time),
    max(0, saved_remaining - (recovery_time - source_capture_time)))
```

Document rows use each source row's own capture time. A more recent relation
capture must not refresh an older source's saved lifetime. Checkpoints have one
capture time for the whole state. Any future checkpoint, source or relation
capture makes recovery incompatible with the supplied clock and predicts
`Stale`; the audit emits no lifetime bounds in that case. Missing, duplicate or
unknown source capture records are refused. Exact integer arithmetic avoids
overflow at the unsigned 64-bit boundary.

The output retains hashed source identities, source capture times, declared
expiries, saved lifetimes and restored bounds. Permanent evidence has an explicit
`finite: false` and a null bound. The audit does not determine source usability:
document presence, dependency revisions, scopes and policy still matter. A
withdrawn source with no live documents can have an expired cap without making
every scoped operation stale. The supplied clock is not authenticated.

```text
python benchmarks/store_freshness_evidence.py --database /absolute/closed/broker.sqlite3 --recovery-at-ms 1791264000000 --output /absolute/new-freshness-audit.json
```

The input must have no active writer or nonempty rollback journal. WAL/SHM files
are refused. A canonical empty rollback journal is retained and bound in the
before/after file identities. The audit uses a read-only SQLite URI, query-only
mode, a progress deadline and the decoder's size bounds. A verified audit at an
incompatible hypothetical clock is still an audit of consistent data; inspect
`recovery_clock_compatible` and `expected_recovery_refusal` rather than treating
the command's success as permission to use the evidence.

## Public API recovery experiment

`benchmarks/store_freshness_fixture.py` registers five controls for each of four
conditions: Python and Node with the signed 0.14.0 checkpoint worker and a bound
development document-row worker. It accepts the same explicit runtime/SDK/worker
bindings as the [graph fixture](context-sdk-0.15.0-store-graph-fixture.md).

```text
python benchmarks/store_freshness_fixture.py --bindings /absolute/bindings.json --output /absolute/new-freshness-study
```

Before creating evidence, each owner attempts to admit already-expired
provenance. That must return native `Stale` and leave source version zero. The
owner then admits a source with a registered deadline 180 seconds ahead and
compiles its exact Unicode/CRLF text, document digest and line citations through
a scoped reader. The ticket is forgotten; grants and tickets are not emitted.

After the owner and its process family exit, the coordinator creates separate
private copies of the closed base database, with an 8 MiB bound for this small
synthetic fixture. It never copies a live database or copies journals into a
fixture. The original base stays unchanged. Controls are:

- Live, unchanged evidence: fresh-epoch recovery and exact scoped text/citations.
- Saved remaining lifetime zero with a future declared expiry: recovery may open,
  but scoped compilation must return native `Stale`.
- Saved remaining lifetime one millisecond with a source capture at least one
  second before the registered clock: scoped compilation must return `Stale`.
- A source capture one hour ahead: startup must return `Stale`.
- A relation capture one hour ahead: startup must return `Stale`.

For checkpoint stores the last two controls both change the single capture;
document-row stores exercise the two different persisted envelopes. Fixtures
with deliberate edits have their unkeyed internal hashes and final journal
receipt resealed consistently. This controlled construction tests recovery
semantics. It does not authenticate a publisher, demonstrate resistance to an
attacker who can rewrite a store, or establish physical durability.

Each copy is independently decoded before and after native recovery. Expired
caps must stay expired after reopening. Future-clock refusal must leave the
database and retained empty journal identities unchanged. Transport, timeout and
integrity errors cannot substitute for `Stale`. Fresh epochs and unchanged
source version/provenance are checked where recovery opens. Each actor has an
output watchdog and deadline, and its POSIX process group must disappear after
exit. Raw failures, configuration, closure hashes and receipts are retained.

These are synthetic, graceful-close correctness controls on explicit SDK source
bindings. They do not qualify installed final archives, other operating systems,
uninterrupted endurance, clock authenticity, storage pressure, latency, fsync or
power-loss behavior. All release and durability qualification flags remain false.
