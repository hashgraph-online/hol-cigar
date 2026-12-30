# Broker capability declarations and compatibility

The trusted host reads the worker's bounded stdio Hello before issuing grants.
New SDK grants retain whether that Hello advertises `agent_capabilities.v1`.
This declaration concerns availability of the capability command. It does not
validate a grant, authorize a source, or authenticate a remote feature claim.
The network authentication proof binds grant and nonces, without a feature or
worker-version witness. Neither the native authentication frame nor the grant
acknowledgement changes.

Python exposes `connection.agent_capabilities_supported` and Node exposes
`connection.agentCapabilitiesSupported`: `true`, `false`, or unknown
(`None`/`null`). A known false declaration yields `IncompatibleWorker` with
`dispatched:false` through normal admission, after option validation, overload,
cancellation, bounded encoding and deadline checks, before creating a socket.
True and unknown declarations use the real authorized capability RPC. They do
not replace native grant validation. A successful response may be cached as
before; subsequent operations still authenticate and enforce native authority.
An authenticated, correlated acknowledgement whose capability result has the
wrong schema or exceeds the bounded list is `IncompatibleWorker` with
`dispatched:true`: the capability query was acknowledged. This does not mean
a later feature command was dispatched. Uncorrelated or missing replies retain
their transport uncertainty.

Default `export()` retains the exact five-field `cigar.broker-client.v1`
profile. Importing it intentionally loses declaration knowledge. Manual
connections also begin unknown. On signed 0.14, an unknown connection's one
capability probe closes without a reply: the result remains `Transport` with
`dispatched:null`. No retry, downgrade or inference of unsupported features
follows that close. Previously retained published-control tests that expected
`IncompatibleWorker` remain failed evidence.

For explicitly trusted, protected IPC, use Python `export_negotiated()` or Node
`exportNegotiated()`. The `cigar.broker-client.v2` profile has the same five
credential fields plus `agent_capabilities_supported`, a required boolean or
null. `from_config()`/`fromConfig()` accept exact v1/v2 profiles, rejecting mixed
versions, unknown fields and malformed declarations. Older SDKs reject v2;
continue using default v1 when handing credentials to older consumers. These
exports contain secrets: keep them outside logs, argv and environment variables.
A modified true declaration cannot bypass the actual capability RPC or revive
a revoked grant. A modified false declaration can only cause a local refusal.

Hello declarations are bounded to 64 feature strings of at most 128 characters.
The v2 profile has exactly six fields. Node strict property inspection can use
V8 enumeration storage proportional to caller-owned object width; these schema
and frame bounds do not establish arbitrary-input heap or RSS limits.

Development matrix `capability-negotiation-tests-02` binds current fbaa and
signed 0.14 6b58 native workers with nine passing tests per SDK per worker,
eight new negotiation tests plus one existing ranked-broker test per SDK,
including default-v1 equality, tri-state IPC round trips, known refusal,
unknown transport uncertainty and revocation after a forged positive declaration.
This matrix precedes the final Hello upper-bound and hostile-profile
refinements; it does not qualify the final source. Initial sandboxed study01 retains native init `Unavailable` failures and seven
passing pure tests per runtime. The outside-sandbox matrix uses the same source
hashes; neither receipt is final artifact/platform/release qualification.

Final source-bound `capability-negotiation-regressions-03` passes 73 Python and
42 Node tests against each exact native worker, with no skips. Its receipt
SHA256 is `4fcd1bfd8f37c02cfecf483f36fa278506c937c5d7075bf6bbd15d20731139ea`;
all 273 production, test and emitted-code bindings remain stable, and lint,
types and diff checks pass. Earlier full matrices01/02 retain stale known-host
test expectations, lint failure and a comment-only source drift. The final
matrix is a new run. The separate [independent admission checks](context-sdk-0.15.0-capability-admission.md)
prove hook refusal and dispatch semantics with authenticated synthetic peers.
Existing development archives bind older SDK source; new installed archives,
all-platform coverage and every final release gate remain required.
