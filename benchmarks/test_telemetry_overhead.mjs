/** Structural actor contracts; no SDK/provider/native worker or study launched. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Actor, encodedFrame, causalOverlap } from './telemetry_overhead_actor.mjs';
import { latchProviderFailure } from './telemetry_overhead_meter.mjs';
test('deadline binds once to original ready anchor without Number roundtrip', () => {
    const actor = new Actor();
    actor.readyAnchor = 18000000000000001n;
    actor.workEnd = null;
    actor.trace = {};
    assert.equal(actor.bindDeadline({ remaining_ns: '123456789' }).status, 'deadline-bound');
    assert.equal(actor.workEnd, 18000000123456790n);
    assert.equal(actor.trace.deadline_binding.original_local_end_ns, '18000000123456790');
    assert.throws(() => actor.bindDeadline({ remaining_ns: '1' }));
});
test('deadline rejects bool zero malformed noncanonical and widened remaining', () => {
    for (const remaining_ns of [true, 0, '0', '01', '-1', '1e9', '60000000001']) {
        const actor = new Actor();
        actor.readyAnchor = 1n;
        actor.workEnd = null;
        actor.trace = {};
        assert.throws(() => actor.bindDeadline({ remaining_ns }));
    }
});
test('unbound or expired monotonic deadline refuses', () => {
    const actor = new Actor();
    actor.workEnd = null;
    assert.throws(() => actor.check());
    actor.workEnd = 1n;
    assert.throws(() => actor.check());
});
test('raw observed output separates complete monotonic sidecar and leaves timing unavailable', async () => {
    const actor = new Actor();
    actor.sdk = { LocalBrokerError: class extends Error {
        } };
    actor.consumer = null;
    actor.intervals = [];
    const [value, raw] = await actor.observed(async () => 42, 0, 'compile');
    assert.equal(value, 42);
    assert.deepEqual(Object.keys(raw).sort(), ['elapsed_ms', 'status', 'timing']);
    assert.equal(raw.status, 'ok');
    assert.equal(raw.timing, null);
    assert.equal(actor.intervals.length, 1);
    const interval = actor.intervals[0];
    assert.equal(typeof interval.begin_ns, 'string');
    assert.equal(typeof interval.end_ns, 'string');
    assert.ok(BigInt(interval.end_ns) >= BigInt(interval.begin_ns));
    assert.ok(raw.elapsed_ms >= 0);
});
test('unexpected operation error is retained with no raw exception message', async () => {
    const directory = mkdtempSync(join(tmpdir(), 'cigar-overhead-structural-'));
    try {
        class LocalBrokerError extends Error {
        }
        const actor = new Actor();
        actor.sdk = { LocalBrokerError };
        actor.consumer = null;
        actor.intervals = [];
        actor.directory = directory;
        const [value, raw] = await actor.observed(async () => { throw Error('private-never-retained'); }, 3, 'forget');
        assert.equal(value, null);
        assert.equal(raw.status, 'harness_error');
        const record = JSON.parse(readFileSync(join(directory, 'unexpected.json')));
        assert.equal(record.sequence, 3);
        assert.equal(record.operation, 'forget');
        assert.equal(record.status, 'harness_error');
        assert.ok(!JSON.stringify(record).includes('private-never-retained'));
    }
    finally {
        rmSync(directory, { recursive: true });
    }
});
test('private frame cap refuses without silently truncating', () => {
    assert.equal(encodedFrame({ status: 'ok' }), '{"status":"ok"}\n');
    assert.throws(() => encodedFrame({ value: 'x'.repeat(1024 * 1024) }));
});
test('causal overlap requires entire successful operation after actual receipt observation', () => {
    const intervals = [{ begin_ns: '18000000000000002', end_ns: '18000000000000003', status: 'ok' }];
    assert.equal(causalOverlap('18000000000000001', intervals, '18000000000000004'), true);
    assert.equal(causalOverlap('18000000000000003', intervals, '18000000000000004'), false);
    assert.equal(causalOverlap('18000000000000001', intervals, '18000000000000002'), false);
    assert.throws(() => causalOverlap(true, intervals, '18000000000000004'));
    assert.throws(() => causalOverlap('18446744073709551616', intervals, '18446744073709551617'));
    assert.throws(() => causalOverlap('99999999999999999999', intervals, '99999999999999999999'));
});
test('provider failure latches once even when retaining its evidence throws', () => {
    const state = { failed: false };
    let attempts = 0;
    latchProviderFailure(state, () => { attempts++; throw Error('synthetic'); });
    assert.equal(state.failed, true);
    latchProviderFailure(state, () => { attempts++; });
    assert.equal(attempts, 1);
});
