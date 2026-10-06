# Authority loss after restore and migration

`benchmarks/store_restore_authority.py` exercises actual public SDK boundaries
before and after offline maintenance. It registers six conditions: Python and
Node each restore a checkpoint store, restore a row store, and migrate a
checkpoint backup into rows. Checkpoint source owners use the exact signed
reference worker; row source owners use the candidate worker. Every SDK client,
maintenance operation and restored owner uses its explicit candidate binding.
This is a native-store compatibility experiment, not a claim that final archives
or unchanged signed SDK installations are qualified.

```text
python benchmarks/store_restore_authority.py --bindings /absolute/bindings.json --output /absolute/new-authority-study
```

An initial owner admits one permanent synthetic document. Its agent compiles
that evidence and submits a draft, which the synthetic host reviews. The host
creates an unconsumed execution binding. The agent leaves a proposal pending;
the host leaves one replacement document staged without committing it. The
fixture confirms these transient objects were actually prepared before closing
the original owner. It keeps credentials and opaque handles only in actor memory.

Offline backup and restore/migration create fresh protected outputs. Nested
maintenance children inherit their actor's owned process group, have their own
deadline/output bounds, and start no listener. The outer actor watchdog can close
the entire experiment. After activation, eleven registered outcomes are required:

| Attempt | Required result |
| --- | --- |
| Old grant retargeted to the new endpoint | `Transport`, `dispatched: false` |
| Old ticket under a fresh grant | `AccessDenied` |
| Old submission through the host | `AccessDenied` |
| Old review attached to its old ticket | `AccessDenied` |
| Old unconsumed effect binding | `AccessDenied` |
| Old pending proposal through a fresh agent | `AccessDenied` |
| Old pending proposal through the host | `AccessDenied` |
| Old staged-source commit | `Stale` |
| Old source revision used for replacement | `Conflict` |
| Old review keys applied to a new submission | `InvalidInput` |
| A second take of a newly consumed synthetic handoff | `Conflict` |

No generic exception, unknown transport outcome, timeout, missing control or
retained process can count as a refusal. The old-grant result is a safe
authentication/pre-dispatch boundary; it is not proof that a mutation was sent
and rejected. Old staging abort must return false. A fresh grant must compile
the exact acknowledged document and citations, a fresh submission/review must
release, and a fresh synthetic execution binding must be consumed exactly once.
No model call or external effect is invoked or dispatched.

After all owners close, the independent SDK-free decoder checks the original,
frozen backup and active target against the separately registered complete
evidence expectation. The backup must be an exact original database copy.
Unadmitted proposals and staging text must not appear in the restored graph;
the only target journal change is the resume receipt (or initialization plus
resume for migration). Raw authority secrets, tickets and bindings are never
exported to evidence files; retained output contains synthetic text/citations,
fixed dispositions and source metadata.

These are graceful synthetic correctness controls. They do not establish
company authorization policy, remote effect reconciliation, power-loss or kill
durability, finite-cap preservation, supported-platform coverage, throughput,
or final installed distributions. Those require their own evidence. All
release, durability and performance flags remain false.

## Development checkpoint

The macOS ARM64 development run `store-restore-authority-native-02` passed all
six conditions: 66 required refusals, six fresh review/single-consumption
handoff controls and 18 independent complete closed-state checks. Its six owned
actor families, including 12 nested maintenance children, closed without a
watchdog failure. The source-bound harness checks passed 14 unit tests, Ruff,
strict Mypy and Node syntax validation.

The retained `store-restore-authority-native-01` failed before preparing authority:
the fixture omitted explicit grant limits, so the default 4,096 proposal-document
allowance exceeded its four-document graph. Both actors now set
`max_proposal_documents: 4`; the original failure and frozen harness remain
unchanged. The earlier static-check failure for an optional Python module file
path is also retained. Neither failure counts as a passed refusal control.

`store-restore-authority-audit-01` checked every raw actor-output hash and the
frozen harness, SDK and native closures, replayed the exact ordered outcomes,
and independently reopened the 18 original, backup and activated databases.
All complete permanent evidence matched
`50d33f43f10a24e0605fbc2daac867049c6878bf0855a8e657bf36a00fb67921`.
The native result SHA-256 is
`5a5a2f8eea7f3f773ed6415a3d1b1382898fbe5666a1c9c4ee533c4b88ed7fea`;
the audit result SHA-256 is
`ee689c4b39300889274fbec06569958928e500ada98756705d02100ffeb461b3`.
The decoder checks the current activated database; separate preactivation target
database bytes were not retained. Native manifests are unsigned and are checked
within their own hash domain. No real effect was dispatched. These development
results do not close the remaining release qualification gates.
