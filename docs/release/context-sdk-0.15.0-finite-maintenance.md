# Finite freshness through offline maintenance

`benchmarks/store_maintenance_freshness.py` verifies finite retention across
backup, restore and checkpoint-to-row migration. It uses the candidate maintenance
and activation worker with signed SDK clients for checkpoint restores and the
candidate SDK for migrated and row stores. It does not claim success for an
unchanged signed native worker.

```text
python benchmarks/store_maintenance_freshness.py --bindings /absolute/bindings.json --output /absolute/new-finite-maintenance-study
```

Before any worker starts, the plan declares the synthetic document, complete
provenance, one-hour absolute expiry, conditions, expected failures, semantic
hash and exact runtime/SDK/native/harness identities. Each Python/Node and
checkpoint/row combination creates a new finite source and confirms expired
provenance is refused at admission. After that original owner closes, the study
creates bounded private copies for six registered controls:

- A healthy source with its original cap.
- A healthy source with a saved three-minute cap, narrower than the declared
  one-hour expiry.
- A zero saved cap while the declared expiry remains in the future.
- A one-millisecond saved cap with its capture deliberately moved into the past.
- A source capture deliberately placed one hour in the future.
- A checkpoint/relation capture deliberately placed one hour in the future.

The synthetic edits reseal the codec and journal hashes. Original databases
remain unchanged. Resealing is explicitly part of fixture construction and is
not proof of authenticated tamper detection.

For the four clock-compatible controls, an SDK-free decoder independently checks
complete document bytes, non-default line locations, source version and every
provenance field, including absolute expiry. Source caps remain separate from
that semantic comparison. At each copy, migration and activation, the evaluator
projects the old and new caps at the same later audit clock using each source's
own capture time. The new upper bound must not exceed the old bound; no numeric
tolerance, rounding allowance or conversion to permanent evidence is accepted.
The unsigned native normalized evidence identity is checked within its own hash
domain and cannot substitute for this cap comparison.

Healthy restored sources must compile the exact document and citations under a
fresh epoch. Zero and elapsed caps must still produce `Stale` on compile even
though absolute expiry remains in the future. Each activation must add exactly
one resume receipt and preserve complete provenance. Original fixture sources
and frozen backups must stay byte-identical. Future-capture controls must fail
offline verification and backup with `Stale`, create no output, and preserve the
source. Every owned process group must exit without a watchdog failure.

The audit clock is explicit local wall time; its authenticity and stability are
not independently attested. This is a permanent-byte and finite-cap correctness
experiment, with retained raw requests, replies, configurations, closed-state
witnesses and failures. It does not establish old-grant/ticket/effect revocation,
process-kill or power-loss durability, physical write savings, restore latency,
all-platform execution or final installed distributions. Required release gates
remain open and all release, performance and durability flags remain false.

## Development checkpoint

The macOS ARM64 development run `store-finite-maintenance-native-01` passed all
four runtime/store combinations and their six conditions: 16 restores, eight
checkpoint-to-row migrations, 24 fresh activations and 16 future-clock refusal
requests. All 100 owned process receipts reported closed families without a
watchdog failure. The source-bound harness checks passed 29 unit tests, Ruff and
strict Mypy. This uses the fixed candidate worker
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`;
it does not qualify the older signed worker for activation.

`store-finite-maintenance-audit-01` independently reopened 68 closed databases,
checked retained raw-output hashes and full input closures, and replayed 128
common-clock cap comparisons. Complete semantic evidence matched
`d17e8d1b5d3c79efc5429053035593ddf2d899295a50e528aa8f797166fa6634`.
The native result SHA-256 is
`189ebb10c5021ff2d13192f2485703220d5319292c5ee51f4f0c7a2b6e3f66de`;
the audit result SHA-256 is
`67f96c385b5fa2e66c9d8add4ddc0b2bbf0de426791a2d344810a90fb175dd48`.
Receipts and protected synthetic stores live under the external development
evidence root, rather than the distributable package. These results establish
the stated graceful correctness controls on this development binding; all
remaining platform, fault, performance and final-distribution gates still apply.
