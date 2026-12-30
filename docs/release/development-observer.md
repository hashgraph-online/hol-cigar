# Independent development observer

The compact workflow has an optional persistent, SDK-free observer for POSIX development on Darwin and Linux. Set `"observer_profile": "cigar.development-independent-observer.v1"` in the ordinary workflow plan. The controller validates the profile and forwards it into the case configuration before writing its digest. An absent profile preserves the existing one-shot protocol. Unknown profiles and unsupported platforms fail before an observer is spawned.

Each opted actor owns one original observer child for the lifetime of that case. Python and Node use the same canonical, bounded request and response protocol. The startup gate binds the original PID and birth identity, parent, role, profile, canonical case path and case digest. Responses bind the request digest, nonce, serial and original identity. A failed startup or request is sticky: there is no respawn, retry or one-shot fallback. Concurrent Node requests and already observable unsolicited output are refused before the next request is written.

Every request rereads and validates the case configuration and its declared executable, source, archive and SDK membership/body bindings. SQLite reads and the independent immutable recipe projection remain fresh. The complete runtime/source admission inventories still run before and after the outer workflow. Keeping imports and the sampled observer lifetime alive does not cache any initial body hash as evidence of later integrity. This changes process launch frequency, not the numerical gates or authority checks.

Successful observer cleanup records one actual start, an actual closing transition and the original terminal with stream cleanup. Failed paths retain their observed incomplete cleanup and original-handle disposition. Existing actor300-second, control/readiness/gap5-second, compaction60-second and decode30-second bounds remain. Normal closing shares one five-second deadline across the response, original exit and cleanup. If closing fails, the actor records the prior incomplete cleanup and makes one separate final disposal attempt bounded by five seconds against the same original handle. Disposal neither retries a protocol operation nor erases the primary workflow failure; cleanup receipts distinguish actual completion from unresolved cleanup.

This profile supplies no acceptance authority. The default acceptance provider remains unavailable. Host synthetic source checks do not qualify native behavior, the Linux emulated cohort, Windows, performance, endurance or the final release. A later installed cohort must retain the full closed-state and original-process evidence under its unchanged gates.

The enduring source regressions are ordinary POSIX unittest cases:

```sh
python -m unittest discover -s benchmarks -p 'test_*.py'
node --test --test-reporter=tap benchmarks/observer_tests/observer.test.mjs
```

The Node tests accept `CIGAR_OBSERVER_TEST_PYTHON` to select the intended Python executable; otherwise they resolve a bounded `python3` command. Fixtures bind the actual OS-observed interpreter path. They derive repository source paths by default and retain exclusive temporary records. The frozen review window instead pins explicit source, interpreter and record settings. Fixtures extract the actual actor and resource methods, recording source hashes and the single explicit observer import-URL adaptation; they do not invoke SDK/native actor top-level code.
