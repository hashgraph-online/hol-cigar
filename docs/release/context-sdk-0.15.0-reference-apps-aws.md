# AWS integration recipe for the reference applications

## Boundary and status

This is a design recipe for running the synthetic examples in the approved
private pilot architecture. It provisions nothing. The examples run locally
with three native workers and six scripted agents; no live model, company data,
provider token or AWS account is required for local operation.

The context library's release qualification and an application's enterprise
deployment qualification are separate. The examples' coordinator is in-memory.
It is not a production workflow service, employee identity provider, third-party
authorization server or exactly-once external-effect engine.

## Initial private host mapping

For the first synthetic infrastructure demonstration, keep the trusted coordinator
and its three broker owners on one private Linux x86-64 EC2 host. Install reviewed
candidate distributions or build an immutable image from their recorded hashes.
Agents call the existing scoped loopback clients. The host objects/pipes remain
inside the trusted application supervisor. Do not publish CIGAR's loopback listener
as an ALB target or expose broker credentials through environment variables,
command arguments, logs or Terraform outputs.

Operate the host through IAM-authorized Systems Manager Session Manager. AWS
documents interface VPC endpoints as a way to connect private managed nodes to
Systems Manager; endpoint policies, instance permissions and necessary HTTPS
security-group rules must be configured explicitly.
[AWS private endpoint guidance](https://docs.aws.amazon.com/systems-manager/latest/userguide/setup-create-vpc.html),
[Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html).

| IaC component | Pilot responsibility |
| --- | --- |
| VPC/private subnet and security groups | No public broker ingress; explicit permitted operator/service paths |
| EC2 launch template and instance profile | Immutable reviewed image, SSM access, bounded supervisor |
| Encrypted EBS volume | Separate private evidence-store directories for each broker, one owner per store |
| KMS keys and scoped IAM policies | Explicit store/artifact encryption and permitted administrative access |
| Artifact/image repository | Exact wheel/tarball/native/image identities; deployment rollback manifests |
| Log destination | Content-free diagnostics; synthetic evidence journals only in a separate restricted destination |
| Terraform state backend | Restricted encrypted state; no broker grants or provider secrets stored in state |

The demo currently uses memory-only brokers. Persisting an application requires
passing an explicit storage directory and supported storage mode to each broker,
following the storage maintenance guide. Do not copy an actively owned SQLite
store into multiple containers or mount it into multiple writers. Replica count
is not a safe way to scale a single broker owner.

## Employee application boundary

If the existing employee intranet fronts this application, the HTTPS application
boundary must validate Okta authentication and map current employee/group policy
to host-owned grants. Keep scopes and writable sources in that trusted boundary.
Authenticate an employee before issuing an agent-scoped connection; recheck current
application permissions and revoke grants when access changes. Broker grant leases
limit local use but do not replace employee session revocation or identity proof.

Expose authenticated application operations, not raw broker control ports. Browser
clients never receive a host object or native grant export. Separate employee app
access, context source access, host administration and third-party effect authority.
The public fixture reviewer is a deterministic teaching oracle; replace it with
an independently authorized review service before real decisions.

## Durable coordinator work required

Before distributing departments across hosts or enabling real effects, implement
these application-layer contracts:

1. Persist workflow/step identity, transitions, revision witnesses and reviewed
   packet identity in a host-controlled store with conditional state updates.
2. Recheck every origin's current scope, evidence revision and review authority
   before declaring readiness. A received copy's local ticket only establishes
   its recipient context, as the launch example demonstrates.
3. Authenticate packet issuers, protect payload integrity and validate authorized
   recipient admission. A packet SHA-256 identifies bytes; it is not a signature.
4. Assign lease/fencing ownership to scheduled work. Reject duplicate/stale runners
   and preserve uncertain outcomes; a queue delivery must not imply completion.
5. Bind separately authorized external intents to checked context, then dispatch
   through the application's effect authority. Reconcile lost acknowledgements
   against that authority before retry; CIGAR's context handoff is not an effect
   receipt or permission to call a third-party provider.
6. Keep a durable audit trail of who authorized/reviewed each transition, exact
   source revisions and effect dispositions, with explicit retention/redaction.

These contracts require a separate application implementation and test suite.
The reference coordinator checks source witnesses sequentially; it does not
provide atomic cross-broker authorization at the moment of an external effect.

## Restore and infrastructure qualification

Stop or fence the owned broker before offline verification and backup. Verify
the backup through CIGAR's maintenance tool before retaining a restore receipt.
AWS advises pausing volume writes when creating EBS snapshots for consistent,
complete snapshots; application-consistent backup handling needs explicit flush/
freeze and recovery procedures.
[AWS snapshot consistency guidance](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-creating-snapshot.html).

Restore into a new protected store, verify domain/store integrity, then issue
fresh grants and compile fresh contexts. Recovery restores admitted evidence;
it does not revive previous session authority, tickets, proposals or workflow
dispatch permission. Use checked mutation receipts for uncertain source deltas;
unknown proofs remain unknown.

Before treating this as an infrastructure pilot qualification, retain the Linux
installed-artifact journeys, worker-owner uniqueness, supervisor/process resource
limits, private ingress/egress checks, abrupt owner death, verified restore and
old-grant refusal. For an employee-accessible pilot also test Okta session/group
changes and unauthorized app/source/effect paths. The source-level teaching
journeys alone do not establish AWS deployment readiness.

See the [paired local app guide](context-sdk-0.15.0-reference-apps.md),
[storage maintenance guide](context-sdk-0.15.0-storage-maintenance.md),
[checked source deltas](context-sdk-0.15.0-source-deltas.md) and the
[execution tracker](context-sdk-0.15.0-execution.md) for current evidence and
remaining release gates.
