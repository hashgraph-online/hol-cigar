# Original POSIX peer transport component

The new `provider_launch_transport.RootPeerTransport` authenticates one bounded
Unix-socket frame against an identity supplied independently by the ROOT caller.
It is a building block for nested launcher admission; it does not issue a role
proof, deliver operational input or enable full release acceptance.

Actual Darwin HOST checks01 passed all 12 ordinary cases, lint and strict typing
of the complete seven-source runtime import closure. Original
`8b9a09/session12968` ended `1647d4`, exit0; no skips, failures, errors or
unraisables. Plan SHA256:
`1ce862e437658fbc89901b1821ef5aa4bb1682812f9368bc3acbe708fb3b2f1c`.
ROOT audit `aaee0c`, SHA256
`c85841900d5524c18237862b36a83041abafdf81ecacb21f383f97fccde6391c`, verifies
1,618 frozen inputs, four original command terminals/logs, 12 original peer
terminals, 24 bounded raw streams, nine original synthetic control bodies and
16 witnessed PIDs absent. These tests are separate from the prior shared
186-case regression; there is no new combined 198-case run.

The listener binds an exclusive short path inside a canonical directory owned
by the current user with mode0700. Its socket has mode0600. ROOT retains the
socket and parent device/inode/owner/mode identities and refuses replacement or
permission drift. The implementation does not replace or unlink an existing
socket. Closing closes its original listener; the owner disposes its directory.
These filesystem permissions protect against other users; they do not establish
isolation between arbitrary processes running as the same user.

Darwin obtains the actual kernel peer PID through `LOCAL_PEERPID` and UID/GID
through `getpeereid`. Linux uses `SO_PEERCRED`; that branch is implemented but has
not run in this qualification. Unsupported platforms fail before binding.
Kernel peer PID must match the ROOT-supplied expected original; fresh observations
before and after the frame must match its PID, OS birth, full argv, executable
body hash and boot identity. A PID in the frame cannot select the expected
identity or confer authority. Test expected identities are observations of the
fixtures' original Popen handles, not previously admitted production actors.

One caller-owned absolute deadline governs accept, reads, EOF and both fresh
observations. The transport accepts one canonical closed ASCII JSON line, at
most64KiB, with exact schema, caller-supplied nonce and bounded string payload.
The peer must half-close its sending direction; extra bytes, malformed encoding
or missing EOF are refused. A nonce is consumed before socket checks and IO,
after initial deadline/identity validation. A consumed nonce cannot retry after
refusal or timeout. An already-expired call fails before consuming a nonce;
the future role ledger must still consume its attempted case/role tuple earlier.

The real-process cases cover the original peer, wrong peer, changed birth, changed
argv, oversize, noncanonical encoding, nonce replay, already-expired deadline,
trailing bytes, actual socket replacement, directory permission drift and an
original five-second missing-half-close timeout. Original peer readiness,
stdout/stderr, exact synthetic controls and terminal/stream disposal are retained
in private files. The timeout cannot authorize work or become a successful
retry. ROOT applied guarded proposal02 (`d8e901`) and narrowed a validated dict
return for strict typing; proposal01 remains unexecuted.

Remaining integration must keep the original ROOT-admitted actor handle and
identity, authenticate the connection, derive the exact nested role/ordinal/
command from registration, and independently observe the candidate child's birth,
runtime, argv and actual actor parent before signing. Actor-owned original child
reservation and terminal receipts must join the ROOT proof without supplying
authority. ROOT keeps signing keys, enrollment and prerequisite ledger. The
current receive-only API closes the accepted connection; a bounded authenticated
response path is still required before actor release. Protocol, native brokers,
compactors and actor-internal monitors remain unconnected. No publisher or
physical admission, Linux/Windows, performance, endurance or final release gate
is qualified by this component.
