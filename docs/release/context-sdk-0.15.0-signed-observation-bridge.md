# ROOT-pinned signed observation bridge

`provider_signed_bridge.RootPinnedVerifier` is a functional cross-process
verification API. Constructor arguments policy_path, policy_sha256 and
key_sha256 must be supplied through a separately reviewed ROOT bootstrap.
Actor request bodies cannot select a program, Node executable, ROOT policy,
public key or helper source. The API does not authenticate who called it:
ROOT pin delivery is a required external trust boundary, not a file hash claim.

The closed private canonical policy pins the exact Node/provider/verifier/helper
sources, original observed provider PID/birth/executable/argv/boot, role/case/
ordinal/registration/child-parent identity and inventory descriptor enrollment.
Bootstrap public SPKI SHA must match the separately pinned key. A live original
provider is checked during admission and after verification. Each verify call
freshly hashes policy/sources/registration, independently observes actual kernel
lineage and verifies full inventory membership/content. No initial-hash cache is
used. The signing fixture generates its private key in memory and stores no key.

The verifier subprocess uses only built-in Node crypto. Python snapshots the
regular verifier source under O_NOFOLLOW and stable count/fstat/path/hash checks.
A short pinned builtin-only --input-type=module --eval loader starts with only
ROOT sourceSHA/bytecount argv. Before any frame is written, Python observes the
original owned child PID/birth/kernel executable/full argv and binds that record
to the unreaped original handle. A single64KiB-bounded frame carries immutable
source bytes followed by the closed signed packet. The loader checks source hash
and count before importing a data URL; it never executes the mutable source path.
The module verifies its actual data-URL bytes and executable binding, then validates closed canonical envelopes,
Ed25519 SPKI/key/signature, complete request hash/equality, policy/key pins and
issued/expiry chronology. Python then revalidates sources and live identities
and checks the original deadline before returning. All pipes have64KiB caps;
original verifier request budget is at most five seconds plus at most five
seconds reserved cleanup. POSIX only; Windows fails before spawning.

Nonce consumption is sticky for the admitted verifier instance, including
failed verification; no fallback/retry/respawn exists. ROOT must retain one
instance for that original enrollment lifetime. Cross-process/global issuance
replay protection still requires the real issuer's authoritative nonce ledger;
a fresh verifier object does not establish global single-use authority.

Outputs always say signed-observation-only and acceptance_enabled:false.
Signatures authenticate the pinned issuer's envelope, not publisher provenance,
physical host/volume isolation, SDK correctness or endurance. Existing v1 trust
requests and defaultauthenticate_child refusal are unchanged. The controller's
AcceptanceChildAuthenticationUnavailable refusal remains in place.

## Remaining controller connection

Integrate an original issuer lifecycle and out-of-band ROOT policy/key enrollment
with the controller and every original actor/resource/protocol/native role.
Replace the observation fixture with the reviewed real provider; connect signed
full archive/runtime/compiler/helper memberships to independent origin evidence,
actual host/volume/isolation admission and guest-qualified observers. Include
provider private-key lifetime, one enrollment/nonce ledger, complete framed I/O,
true closing and original terminal receipts. Preserve the closed old profiles,
all256 cases and all numerical/platform/endurance gates. No boolean callback
from this observation-only API can satisfy lease_evidence authentication.

Ordinary unittest tests use an actual owned Node signing child, real in-memory
Ed25519 keys, real Python child/kernel lineage, independently hashed synthetic
inventory and pinned real verifier/helper files. They retain original receipts
when CIGAR_PROVIDER_BRIDGE_RECORDS selects an exclusive owned directory.
The prototype's canonical codec remains unchanged. The process runner adds
a pre-input original observation and real first-write timestamp, and starts its
deadline before process creation. Runtime hashing consumes the same original
budget as observation and I/O. All adapted source/test bodies require their
own qualification.

## Runtime trust and next acceptance work

The source-capsule fix closes verifier path swap-and-restore execution. It does
not authenticate the OS, Node loader, mapped shared libraries or a malicious
same-UID runtime writer. Node is a separately pinned ROOT-owned runtime, required
to be a regular root/current-owner file with no group/world write permission;
ROOT must preserve its immutable execution environment. Fresh file hashes and
kernel identity detect observed drift but are not universal loaded-image proofs.
This explicit runtime assumption grants no publisher/physical isolation authority.
No process-observer argc8192/total16384 bounds were increased: the source is in
stdin, the short loader and SHA/count arguments are independently observed.

The next concrete controller connection is an original issuer handle/key
lifecycle and authoritative nonce/enrollment ledger, with ROOT delivery of these
pins to parent and original children. Connect each role's signed self-request
and independently observed spawn reservation to controller/resource/protocol
receipts and actual host/volume/artifact origin admission. Implement this as one
closed opt-in new controller profile; retain old defaults and refuse any missing
role/origin/isolation proof. Then exercise original real-role enrollment before
allowing the full256 matrix. Final0.15 SDK/runtime artifacts remain a separate
shared prerequisite; this observation verifier must not be wired as a bool.

## Local verification

Actual Darwin HOST checks `signed-bridge-repository-checks-04` pass17 ordinary
tests, lint, strict typing for six sources and syntax checks for both Node
programs. ROOT independently verifies1,635 frozen inputs, all six command
terminals/logs,11 original verifier observations before input,10 bounded raw
failure streams and126 witnessed PIDs absent across retained attempts.
Specific signature/request/expiry refusals, controlled mutable-source
substitution, output overflow and original deadline cleanup are exercised.
The delayed prebinding regression preserves a two-second total budget rather
than starting a fresh budget after hashing. Earlier failed attempts remain
recorded in the handoff. This evidence covers the local observation bridge;
acceptance and all final release gates remain pending.
