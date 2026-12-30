# Installed PROV development verification

## Current 0.15.0 development packages

The packages built from native source commit
`5c5f845857f971e68a440182b0d2a40dc675a61d` now pass the complete installed
PROV suite: **34 Python tests, 33 Node tests, no skips**, and two independent
PROV/RDFLib reader checks. Both SDKs produce the same JSON and Turtle strings
for all three mapping cases, matching the committed golden corpus. Actual native
authority tests cover revoked grants, forgotten contexts, changed metadata,
foreign tickets, forged domains and revocation during export.

The bundled worker SHA256 is
`78dfab1197e245f1cc4b5f049abd51968800ccbddf9249aee183de3117117fd2`.
The wheel SHA256 is
`274aa358138aaae702c7724f3735f134f920ffcd96710ba4e594eed4ccfe5f41`;
the npm archive SHA256 is
`3b7e3cb166cfa79ac967342cf8f20154787df8eff041faa14c776b5e18105d89`.
The installed consumers come from the completed Python 3.14.7/Node 24.19.0
macOS ARM64 compatibility case. The base packages need no PROV/RDF parser
dependency; the independent readers use the separate pinned test environment.

Actual result:
`/Volumes/BlackThread_4/cigar-0.15.0-qualification/mac-current-installed-prov-root02/result.json`,
SHA256 `be73fdfa36c936a4e78e853b7eafef7cc1228a528faece82b5ca80ef876fcb2c`.
Root's separate review, `mac-current-installed-prov-root-review01.json`,
SHA256 `8769458d879ba98dd9d7fbc3c394d041ea84e2c7deec55e9b54a3002f9f5826f`,
freshly joins 2,674 public input/output/log pins and all four terminal owners.

The first launch refused a system Python permission before any tests ran. The
first actual test run retained 11 passes and 23 fixture setup errors because its
copied test file lacked the original relative directory layout. Both failures
remain recorded. The successful successor preserves the complete test bodies and
restores `sdk/python/tests` beside `sdk/fixtures`; no assertion or test count was
reduced. The original 180-second aggregate, 30-second command and five-second
failure cleanup limits remain.

This establishes current unsigned development-package interoperability on macOS
ARM64. Independent parser acceptance does not authenticate provenance or authorize
an external action. Final artifacts, other platforms and the remaining release
gates are still unqualified. Recorded process-group cleanup does not establish a
census of separate-session descendants.

## Historical installed packages

Work package 08 now has a local check against the current development wheel and
npm archive, in addition to its earlier source tests. This is a macOS ARM64
development checkpoint. Final 0.15.0 distributions and other supported platforms
remain unqualified.

### Earlier b6c57e development archives

`installed-prov-qualification-04` uses the clean consumers from
`installed-capability-qualification-01`, built from SDK commit
`b6c57e082e8d42c5c7cbb8e861d599262e3d8352`. The wheel SHA-256 is
`6f6c733800d4596d1b68225121f9ef6c68d9131dfeb2125ea69f5cad4105e274`;
the npm tarball SHA-256 is
`d96c6fd9cefd6ef84765337c466519d6e2cd6898203748b060e8706d3e6c3bf3`.
The worker and separately declared native build remain the identities below;
both packages retain development `0.14.0` metadata.

All 34 Python and 33 Node tests pass with no skips through these installed
packages. Both SDK-free readers accept the three JSON/Turtle mapping pairs;
their serialization strings equal the reviewed goldens. Four bounded commands
exit zero. The study freezes 2,326 inputs, including both Python wrappers before
execution, and verifies source and installed SDK inventories remain unchanged.
Its receipt SHA-256 is
`56ceb20f21fdecc56e2ca37b94f9fdc18c5869787c4534ad6ad21b9b6db66949`.

`installed-prov-closure-audit-02` independently rechecks that source closure,
all 2,326 frozen files, four raw logs, 475 installed inventory files, package
plan, outputs and retained historical receipts. Its result SHA-256 is
`479f970fdad44f0f39916810f4d685c4b69fcb8a926fcde4d2a5a2354d833c73`.
This new replay qualifies these exact development artifacts. Previous artifact
evidence below remains scoped to its original package identities.

## Previous archives

`installed-prov-qualification-03` uses the clean consumers from
`installed-current-qualification-03`. Those consumers contain SDK commit
`973659468be549e0296cb43b811b99bce8a71aa5` and bundled worker SHA-256
`fbaa3e1768dd843e305c1c50b9a079c7af21f1a0a29ba08989a2fa2614b9744d`.
The separately declared native build is `40df9357f908040cca4b82a750977437fb087c54`.
Both archives retain development `0.14.0` metadata. No worker override, source SDK
import, credential, registry request or optional consumer dependency installation
is used in this study. The consumers' SDK files match the archives before and
after execution.

## Coverage

The committed paired tests and shared vectors are frozen separately. Python
imports the installed wheel module. The emitted Node test changes exactly two
import specifiers to the public `@hol-org/cigar/context` and `@hol-org/cigar/prov`
exports; its test body remains unchanged. A new test module lives in the isolated
Node consumer so package export resolution follows the normal installed path.

- All 34 Python and 33 Node tests pass, with no skipped cases. They cover shared
  mapping bytes, redaction and hidden/historical lineage, labels and Unicode,
  concurrent source changes, malformed/domain/namespace/size refusals, and
  actual native revocation, forgotten context, metadata changes, foreign tickets,
  forged domain and revocation during export.
- Each installed SDK emits the three shared mapping cases as JSON and Turtle.
  Corresponding serialization strings match each other and the committed golden
  vectors exactly, including a source revision above JavaScript's integer range.
  The outer artifact JSON formatting differs between languages; artifact file
  hashes therefore differ even though the contained serialization strings agree.
- The separate SDK-free `tools/installed_prov_reader.py` checks each SDK's emitted
  artifacts using locked `prov==3.2.2` and `rdflib==7.6.0` readers. Named entities,
  activities, agents, all four supported relation classes, dates, integers and
  complete RDF graphs retain the reviewed mapping. External blank relation IDs
  may be renamed; exact relation attributes are compared as multisets.
- Eight explicitly selected parser/test distributions are copied into a private
  frozen closure. No editable SDK hooks or `.pth` files are processed. These are
  verification dependencies; the installed base SDKs continue to work without
  RDF/PROV parsers.

The successful study receipt SHA-256 is
`2099d14a5036c4f42621a0c0a74ff6c32fcc37f49159e3344035ee42aa50e7e0`.
Four bounded command attempts, raw logs, 2,325 frozen input files and dependency
versions are retained. `installed-prov-reader-tests-01` passes seven meaningful
reader/refusal tests, Ruff and strict mypy; its receipt SHA-256 is
`af83003c5d9f7d99a965500a9e34130885183bea4860c848bd09a4c1996c278f`.

`installed-prov-closure-audit-01` rechecks all frozen input hashes, four raw
successful command logs, unchanged installed SDK inventories, reader-test logs
and the retained prior failure receipts. Its result SHA-256 is
`c43bd6e99cc781fb75a47439d0bf393c06e3afab69bc221a4952a061114daebb`.

Study 01's native tests passed, but its finalizer expected TAP while Node used
the default reporter. Study 02 refused an existing test-module filename before
executing any subprocess. Both failed directories and scripts remain intact.
Study 03 uses explicit TAP reporting and a filename derived from its new output
directory. The initial reader type-check error and correction are recorded with
their raw-log limitation; they are not silently counted as a successful attempt.

## Use the independent reader

Use a Python 3.14 environment with the repository lockfile's `prov-test` group.
The input is the reviewed three-case mapping corpus with exactly `context`,
`host_subset` and `host_full`, each containing `json` and `turtle` strings:

```bash
sdk/python/.venv/bin/python -I tools/installed_prov_reader.py \
  --actual /absolute/evidence/installed-outputs.json \
  --expected /absolute/reviewed/prov-v1-expected.json
```

Inputs must be canonical regular paths and total at most 16 MiB per file. The
reader refuses duplicate keys, nonfinite values, unknown/missing mapping cases,
changed serialization, parser version changes and input drift. It imports no
CIGAR module and launches no worker. It is a checker for this reviewed mapping
corpus, rather than an arbitrary PROV validator or a Turtle importer into CIGAR.

All receipts retain `release_qualified: false` and
`publisher_authenticated: false`. Synthetic assertions, golden agreement and
independent parser acceptance do not authenticate provenance or grant external
execution authority. Repeat installed checks against the frozen final release
archives on the supported platforms, distribute the adapter guidance, and retain
the remaining release plan gates before making release claims.
