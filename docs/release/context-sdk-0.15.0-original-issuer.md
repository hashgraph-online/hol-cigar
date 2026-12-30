# Original issuer and role admission

This internal qualification component supplies real Ed25519 observation signatures
and original child-process evidence. It does not enable the full acceptance study
or establish publisher provenance, physical isolation or release qualification.

`benchmarks/provider_issuer.py` owns one original Node process and its private
pipes. The Node process generates its signing key in memory; no private key file
is created. ROOT observes the original executable, arguments, birth and boot
before enrollment. ROOT supplies a policy pin and actual live role enrollments
through its separate pipe. Actor request fields cannot select the executable,
policy, source pins or public key. Enrollment occurs once, and nonce consumption
precedes remaining signing checks. Malformed, unenrolled, replayed or expired
requests close the original session without retry or replacement.

The process has a 30-second lifetime, with at most128 enrollments and issuances,
64KiB frames and separate bounded stdout/stderr. Each startup, enrollment or
issuance has a five-second deadline covering source checks, process observations,
complete inventory reads and exchange. The inventory reader keeps its existing
integer timeout contract and accepts an additional original deadline that can
only shorten the read. Failed postspawn setup retains an original cleanup receipt.
Cleanup sends SIGKILL to the original private group and waits at most five seconds.
A successful kill remains recorded if waiting fails: explicit cleanup retries
reaping without signaling that exited group again. Cleanup failure remains visible.

`provider_role_admission.RootRoleAdmission` receives independently supplied ROOT
pins for host, volume, isolation, candidate origin and publisher origin. Each
private bound admission joins the registration, boot, evidence and lease. These
are externally admitted inputs; their JSON labels cannot authenticate themselves.
A signature alone never supplies those properties. The module consumes the
case/role/ordinal once, calls the real immutable-capsule verifier and retains its
original terminal proof. Its complete-case boundary requires all eight roles:
actor, resource monitor, protocol, three native phases and two compactor phases.

The controller's `admit_original_execution_role` joins the retained proof to its
actual registered256-case configuration. The existing `run_execution` refusal
and reducer acceptance flags remain unchanged. The next integration must connect
every original launcher before releasing work and independently replay recorded
signatures, verification-time leases, original starts/closing/terminals and a
controller-owned ledger across issuer windows. Future processes cannot be enrolled
before their real handles exist. A diagnostic actor connection is being prepared
separately; it is not an acceptance run.

The source files, runtime and OS must remain trusted and immutable during a
session. Fresh source hashes and file identities detect ordinary drift; they do
not universally attest a loaded image against privileged replacement. This
implementation supports Darwin/Linux POSIX observations. Windows refuses before
spawn and remains unqualified.

HOST `original-issuer-repository-checks-04` passes112 ordinary cases:17 bridge,
11 issuer,25 inventory/process/lineage and59 controller/rule/reducer cases.
Lint, strict eight-source typing, three Node syntax checks and exact discovery
pass. ROOT audit `46feb7` verifies1,648 bindings, seven original terminals/logs,
28 fixture cases,11 issuer terminals and88 witnessed PIDs absent. Audit SHA256:
`b773d10fec33afb559c88a494b70eb6a1f67a99f7a8669325c8155b5e3bf06f4`.

Preserve proposal01 unexecuted, proposal02 applied with ROOT corrections, failed
checks01/02 (typing), failed checks03 (pin encoding and cleanup), and the failed
single cleanup diagnostic. Synthetic prerequisite fixtures test the interface;
they are not factual admissions of a production host or archive publisher.
