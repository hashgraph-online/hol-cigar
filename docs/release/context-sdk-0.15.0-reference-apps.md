# CIGAR 0.15.0 paired reference applications

## Status and prerequisites

The Python module `cigar_sdk.examples.reference_apps` and Node module
`@hol-org/cigar/examples/reference-apps` implement the same three deterministic
applications. They exercise real scoped broker ports, not mock graph clients.
The fixture is `sdk/fixtures/reference-apps-v1.json`. All data is synthetic.

Use Python 3.14 and Node 24 (at least 24.10, below 25). Each environment needs a
reviewed candidate wheel/tarball containing its matching native worker for the
machine's architecture. Pin the exact archive version and SHA-256 in the local
installation record. The archive's locked dependencies must be available through
your reviewed installation process. Python's runtime dependency is protobuf;
Node's is `@bufbuild/protobuf`, currently pinned to 2.12.1. No PROV parser or
OpenTelemetry runtime is required by these applications.

The release branch still has development metadata and is not a published 0.15.0
artifact. Do not substitute the published 0.14.0 package: engineering and department
updates require the advertised `source_delta.v1` capability. The optional PROV
module must also be included in the candidate. Unsupported features fail explicitly.

Install the reviewed wheel into a fresh virtual environment and the reviewed
tarball into a separate Node project. Copy the public fixture to `fixture.json`,
and copy `examples/context-reference-apps/node-demo.mjs` into that project.
Keep both installations outside the CIGAR source checkout. Unset development
worker/source overrides. Ordinary use resolves the installed package's worker;
the explicit worker override accepted by the library is for development checks.
The distribution qualification job must record installed origins, archive hashes,
worker hashes and dependency lockfiles before treating these journeys as evidence.

## One-command local start

After these prerequisites, run one application in the selected environment:

```sh
python -m cigar_sdk.examples.reference_apps department --fixture fixture.json
```

```sh
node node-demo.mjs department fixture.json
```

Replace `department` with `engineering` or `launch`. Each command prints one JSON
journal, closes all brokers and exits. Its result schema is
`cigar.reference-app-result.v1`; it includes the canonical input fixture digest.
It emits selected synthetic text and citations deliberately, so treat output as
application evidence, not content-free operational telemetry. Grants, tickets,
port numbers and credential exports are excluded from the journal.

## Department knowledge assistant

An employee receives only the handbook scope; an HR employee also receives payroll.
The employee's question returns the leave policy and its contractor counterevidence
within a 1,024-token request. HR separately receives the synthetic payroll citation.
The deterministic host fixture reviewer accepts the exact expected claim, while
missing review and an unsupported claim abstain. CIGAR does not infer truth from
a citation or authenticate the fixture reviewer as a company employee.

Expected journeys:

| Journey | Expected observation |
| --- | --- |
| Cited leave answer | `leave` and `exception` selected; reviewed decision `release` |
| Missing review / unsupported claim | `abstain` |
| Employee requires payroll | `RequiredUnavailable`; no payroll text in employee evidence |
| Expired handbook version offered for admission | `Stale`; expired source never admitted |
| Leave policy changes to 22 days | Old ticket is `Stale`; new context cites updated text |
| Employee grant revoked | Host revocation succeeds; next authentication closes before dispatch (`Transport`, `dispatched=false`) |

`RequiredUnavailable` deliberately does not confirm that an out-of-scope document
exists. A transport error by itself is not proof of revocation: this fixture
records the successful host revocation and undispatched refusal together.
The expired-input case tests admission refusal, not a long-running wall-clock
expiry study.

## Engineering change review

The corpus contains `src/retry.ts` at line 40, `docs/retry.md` at line 9 and a
contradictory proposed change at line 14. The code requires the retry documentation.
Compiling the required code must preserve both dependency and counterevidence.
The host reviewer checks the independent expected fixture claim, rather than
declaring a claim true because CIGAR selected a document.

The journal includes PROV-JSON and PROV-O/Turtle through the optional adapter.
These exports describe checked evidence identity and current provenance; they
are not employee authority or signatures. Independent PROV/RDF parsing is covered
by the adapter tests and remains part of final installed qualification.

A one-token request refuses with `BudgetUnsatisfiable`. A document delta changes
only the code record to four attempts, makes the old ticket stale and preserves
the documentation/counterevidence closure. Reusing the previous expected source
revision refuses with `Conflict`. Reported delta counts are one replacement and
zero insertion/removal/unchanged records.

## Three-department launch workflow

Engineering, Product and Marketing each own one broker with an author and reviewer
client: three workers and six agents. The application host owns the grants, source
admission, fixture reviewer, workflow state and scheduling. The two roles are
scripted agents; no language model or external agent service runs in this example.

Each author retrieves its departmental fact plus a required review policy. Each
reviewer submits the expected fixture claim; the host performs the independent
fixture review. Missing review abstains. A reviewer attempting to reuse its author's
ticket is denied with `AccessDenied` because tickets remain client scoped.

The coordinator freshly rechecks the accepted origins, then explicitly admits
Engineering and Product's reviewed text into Marketing's broker. An upstream
digest binds the complete synthetic packet. This is an application-declared
transfer identity, not a cryptographic signature or a cross-broker CIGAR grant.
No ticket, credential or host handle crosses brokers. Marketing's reviewer has
the explicit received-source scope; its author retains the narrower origin scope.

The final context contains both received facts, the Marketing fact and its
required review policy. The coordinator checks all origin tickets and retained
source revision witnesses before recording initial `ready` state. A subsequent
Engineering update leaves the copied Marketing context locally current, but
the origin witness makes the coordinator record `blocked`. This prevents copied
evidence from silently becoming fresh authority.

The demonstration is a local deterministic state transition, not an atomic
distributed launch transaction. It sends no external effects. An actual workflow
needs durable state, current authorization, concurrency/fencing controls and
effect reconciliation in its own coordinator. These responsibilities remain
outside the CIGAR context library; see the AWS recipe.

## Independent fixture checking

Save an output journal and evaluate it with the standalone stdlib oracle, which
imports no CIGAR SDK:

```sh
python reference_app_evidence.py --fixture fixture.json --journal department.json
```

Copy `benchmarks/reference_app_evidence.py` beside the journal. The evaluator
checks the exact target document text, required/counterevidence membership, file
identity, line ranges, independently computed document digests, source scopes,
fixed reported budgets and negative journey results. Extra fields, omitted
counterevidence, invented text and substituted citation identity are rejected.

Reported token usage is not independently retokenized by this teaching-fixture
oracle. It always reports `release_qualification=false`,
`held_out_benefit_evidence=false` and `independent_tokenizer_check=false`.
The evaluator is separate from workflow execution, but its author is not an
independent evaluation team. These public fixtures cannot be used as held-out
0.15.0 retrieval benefit evidence or reduced-model-hallucination claims.

## Comparing independent structured tasks

The separate [task-outcome evaluator](../../benchmarks/task_outcome_evidence.py)
compares retained structured outputs with an independently supplied target
inventory. It does not execute these applications or infer task correctness from
their reported success flags. Use the
[task comparison protocol](../proposals/context-sdk-0.15.0-retrieval-protocol.md#separate-structured-task-outcome-comparison)
to freeze exact packages, producer bytes, runtime identities, authorized inputs,
tool access, all primary attempts and target conditions before a study.

The matrix includes published 0.14.0 default/hook, the opt-in 0.15.0 selector and
a strong flat control at 512, 2,048 and 4,096 tokens. Python and Node are reported
separately. Error/unknown outcomes remain failures; expected refusal/abstention
must contain no state, claims or effects. Nonempty reported effect IDs violate
this no-effect study, without proving that an external action occurred.

An exact structured-state match establishes correspondence with the supplied
target. Independent authorship, executed-artifact origin, citations/token budgets,
answer truth, action success and usability still require separate checks. Include
helpful, neutral and failing selector cases, and keep target labels away from
tuning and workflow execution. These public teaching fixtures cannot supply the
held-out comparison. Live-model evaluation and external actions need their own
authorization, frozen contracts and evidence.

For a deterministic evidence-extraction study, the
[structured-task bridge](../../benchmarks/structured_task_producer.py) can assemble
those outputs from original retrieval histories. Follow the
[producer protocol](../proposals/context-sdk-0.15.0-retrieval-protocol.md#producing-structured-tasks-from-original-retrieval)
to freeze label-free JSON-pointer recipes before the run, keep target answers
separate, replay original compile/counter/process records, and bind generated
attempt/output files into the evaluator manifest. Missing evidence abstains;
invalid histories stop publication. This is a Python assembler over separately
identified Python/Node retrieval results, not paired model workflows or proof of
held-out task benefit. The source fixtures remain synthetic.

## Resource limits, cleanup and recovery

Each broker limits the graph to 32 documents, 4 KiB per document, 64 KiB text,
64 edges and eight edges per document. Retention is 16 tickets, eight proposals,
256 KiB retained data, 64 KiB provenance and 64 KiB relation data; each client
has four tickets, two proposals and 64 KiB retained data. Native transport allows
32 connections and eight per agent to accommodate briefly overlapping socket
cleanup; the SDK allows two pending calls per client. Queue requests are bounded
to five seconds within a ten-second total deadline. These are logical library
quotas, not OS process-RSS or CPU ceilings.

Scoped context helpers release tickets on successful and failed application paths.
Python retains owners in `ExitStack`; Node awaits the complete scoped body before
leaving `await using` owner lifetimes. Do not return an unawaited workflow promise
from a function owning disposable brokers. Normal completion closes every worker.
If the launcher is killed, verify its owned child processes have exited before
starting a fresh run; never terminate unrelated workers by process-name matching.

The basic examples are intentionally in-memory. Restarting begins a new synthetic
run, with fresh grants and tickets; it does not restore workflow progress. For a
durable deployment, follow the [storage maintenance guide](context-sdk-0.15.0-storage-maintenance.md)
and [source reconciliation guide](context-sdk-0.15.0-source-deltas.md). Restore
evidence, issue fresh grants and recompile contexts. Lost mutation acknowledgements
require explicit checked-receipt lookup; an unknown result never authorizes replay
or inference from a later source revision.

## Remaining release gates

The source-level paired positive/negative journeys and fixture evaluator checks
do not qualify the final wheel/tarball. Run all six journeys from clean installs
outside the checkout in CI for the required platforms, with immutable native
artifact receipts. Retain every attempt. The maintainer waived the five-person unfamiliar-developer
trial and its four-of-five/15-minute gate for 0.15.0 only; see the
[release-plan exception](../proposals/context-sdk-0.15.0-release-plan.md#maintainer-exception-for-0150--october-7-2026).
This is a waiver, not an observed usability pass. Automated clean-install
positive/negative journeys and independent task-evaluation gates remain required.

The preregistered held-out package comparison remains separate: exact published
0.14.0 versus final 0.15.0, strong retrieval controls, frozen budgets/tools and
independent target acceptance, including helpful, neutral and failing selector
cases. Live-model task benefit, cost and hallucination measurements still require
their own authorization and evidence.
