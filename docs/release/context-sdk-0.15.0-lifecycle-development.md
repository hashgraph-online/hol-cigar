# Lifecycle diagnostic candidate

This development interface is implemented in both SDKs. It has local correctness
evidence against the exact published 0.14.0 worker; it is not final artifact,
performance, platform or endurance qualification.

Python restricted-client operations accept keyword-only `timeout` (seconds) and
`cancel_event` (`threading.Event`). Node operations accept a trailing
`{timeoutMs, signal}` object. Existing arguments and constructor defaults remain
compatible. Per-call timeouts must be positive and at most five minutes. They
include encoding, connecting, mutual authentication, server queueing and reply
decoding. A caller cancellation stops waiting and closes its own connection;
it does not instruct the server to undo an admitted operation.

`LocalBrokerError.dispatched` retains three meanings: false proves no command
dispatch, true accompanies a known server refusal, and null/None means unknown
completion after transfer could have begun. Never automatically retry an unknown
mutation. Reconcile it through the existing proposal status or application state.
Abort reasons, exception text, queries, documents and credentials are not included
in the diagnostics. Python checks optional cancellation at bounded ten-millisecond
socket waits without spawning monitor threads. Node removes abort listeners and
timeouts in its transport cleanup.

Python scopes context with `with client.scoped_context(request) as context:`.
Node uses `await client.withContext(request, async context => { ... })`. Both
helpers forward optional compile deadlines/cancellation and release the ticket
after normal or exceptional exit. Cleanup uses a separate uncancelled deadline,
the smaller of thirty seconds and the client's configured timeout. If cleanup
fails after a successful body, it raises; if the body already failed, its original
exception wins and cleanup failure is recorded separately. Broker retention
bounds a ticket that cannot be released after authority loss or worker shutdown.
Explicit `compile` and ticket ownership remain available.

`client.diagnostics()` returns a fixed-size snapshot: current/max pending calls,
a saturating cleanup-failure count, the last content-free cleanup error class,
and one last-call record with operation/outcome classes, total milliseconds and
validated broker queue/service microseconds. Missing broker timing is null.
There is no unbounded call history. Local Busy and pre-cancelled admission are
recorded with zero local duration and no server timing. These values do not
replace worker/store resource telemetry. Doctor output, exporters and their
overhead/cardinality qualification remain subsequent work.

`bounded_map(items, task, concurrency=1)` in Python and
`boundedMap(items, task, concurrency=1)` in Node yield ordered results while
admitting at most the requested number of tasks, between one and 128. Input and
results are streamed rather than accumulated. Started tasks own their deadlines
and cancellation; exiting the mapper waits for them and never retries them.
Python may cancel work that has not started. This helper does not prove external
work was undone and cannot make an arbitrary application callback terminate.

Development evidence lives outside source under
`CIGAR/releases/cigar-0.15.0-development/`:

- `baseline-inventory-01`: preserved failed comparison between original soak
  installs and the published archives; native binding metadata differed.
- `published-baseline-01` and `baseline-inventory-02`: fresh published extraction
  and successful exact-file verification (55 Python and 172 Node files).
- `node-memory-cycle-smoke-01`: five-second actor/harness smoke, not a retention
  diagnosis, original-runtime reproduction or memory plateau result.
- `lifecycle-tests-01`: exact commands, output logs/hashes and worker hash for
  51 Python broker tests, 26 Node broker tests, TypeScript build, Python lint/type
  checks and the resource sampler test.

The baseline worker hash is
`6b58a6470d45cd5c1389b612923c23d6170d9f117300359f5e5bbdff04366279`.
Local tools are Python 3.14.7 and Node 24.19.0. `/usr/local/bin/node` matches the
original soak executable SHA-256
`1f08f0e5b8d9a0136c6219f4cea4d3b4fb8ffa4d96e0ff64869ce0dda6dd6a35`.
The prior RSS trend remains unexplained; a five-second harness check cannot
establish reproduction or a plateau.
