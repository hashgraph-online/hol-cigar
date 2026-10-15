import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { projectHostDiagnostics, HostOperationalTelemetry, projectCollectedValues, MAX } from '../host-operational-telemetry.js';
import type { Meter as MeterContract, ObservableGauge, ObservableResult } from "../host-operational-telemetry.js";
type Callback = (result: ObservableResult) => void;
type Reading = {
    value: number;
    attributes: Record<string, string> | undefined;
};
type Gauge = ObservableGauge & {
    options: {
        unit: string;
    };
    callbacks: Set<Callback>;
};
type PressureFixture = {
    retained: Record<string, unknown>;
    transport: {
        connections: Record<string, number>;
    };
    [key: string]: unknown;
};
type StorageFixture = {
    mode: string;
    last_commit: Record<string, unknown> | null;
    [key: string]: unknown;
};
type GoldenCase = {
    pressure: unknown;
    storage: unknown;
    expected: ReturnType<typeof projectHostDiagnostics>;
};
type GoldenCases = [
    GoldenCase & {
        pressure: PressureFixture;
        storage: StorageFixture;
    },
    GoldenCase & {
        storage: StorageFixture;
    },
    GoldenCase,
    GoldenCase
];
const golden: GoldenCases = JSON.parse(readFileSync(new URL('../../../fixtures/host-operational-telemetry-v1.json', import.meta.url), 'utf8'));
const copy = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
class Meter implements MeterContract {
    gauges = new Map<string, Gauge>();
    createObservableGauge(name: string, options: {
        unit: string;
    }): Gauge { const g: Gauge = { options, callbacks: new Set<Callback>(), addCallback(c) { this.callbacks.add(c); }, removeCallback(c) { this.callbacks.delete(c); } }; this.gauges.set(name, g); return g; }
    read(name: string, action?: () => void): Reading[] { const values: Reading[] = []; for (const cb of this.gauges.get('cigar.host.' + name)!.callbacks)
        cb({ observe(value, attributes) { if (action)
                action(); values.push({ value, attributes }); } }); return values; }
}
test('golden parity', () => { for (const c of golden)
    assert.deepEqual(projectHostDiagnostics(c.pressure, c.storage), c.expected); });
test('safe integer bounds', () => { for (const v of [true, -1, 1.1, Infinity, MAX + 1, '1']) {
    const p = copy(golden[0].pressure);
    p.retained.tickets = v;
    assert.throws(() => projectHostDiagnostics(p));
} });
test('independent peaks', () => { const p = copy(golden[0].pressure); projectHostDiagnostics(p); p.transport.connections.peak = 11; assert.throws(() => projectHostDiagnostics(p)); });
test('closed redaction', () => { const p = copy(golden[0].pressure); p.retained.sourceURL = 'private'; assert.throws(() => projectHostDiagnostics(p), /^Error: InvalidHostOperationalReply$/); });
test('getter never invoked', () => { let hits = 0; const p = copy(golden[0].pressure); Object.defineProperty(p, 'schema', { get() { hits++; throw Error(); }, enumerable: true }); assert.throws(() => projectHostDiagnostics(p)); assert.equal(hits, 0); });
test('proxy never invoked', () => { let hits = 0; const p = new Proxy({}, { getOwnPropertyDescriptor() { hits++; throw Error(); }, ownKeys() { hits++; throw Error(); }, getPrototypeOf() { hits++; throw Error(); } }); assert.throws(() => projectHostDiagnostics(p)); assert.equal(hits, 0); });
test('nested hostile proxy', () => { let hits = 0; const p = copy(golden[0].pressure); p.retained = new Proxy({}, { ownKeys() { hits++; throw Error(); } }); assert.throws(() => projectHostDiagnostics(p)); assert.equal(hits, 0); });
test('memory nonnull', () => { const s = copy(golden[0].storage); s.mode = 'memory'; assert.throws(() => projectHostDiagnostics(null, s)); });
test('missing not zero', () => assert.deepEqual(projectHostDiagnostics(), golden[3].expected));
test('mode replacement clears old phases', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure, golden[0].storage); assert.equal(meter.read('storage.last_commit.checkpoint_bytes').length, 1); b.offer(null, golden[1].storage); assert.deepEqual(meter.read('storage.last_commit.checkpoint_bytes'), []); });
test('expiry and drop', () => { let now = 0; const meter = new Meter(), b = new HostOperationalTelemetry(meter, 1, () => now); b.offer(golden[0].pressure); now = 1; assert.deepEqual(meter.read('pressure.retained.tickets'), []); assert.equal(b.diagnostics().dropped, 1); });
test('invalid clears', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure); b.offer({ private: 'data' }); assert.deepEqual(meter.read('pressure.retained.tickets'), []); assert.equal(b.diagnostics().invalid, 1); });
test('observer failure permanent circuit', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure); meter.read('pressure.retained.tickets', () => { throw Error('private'); }); b.offer(golden[0].pressure); assert.deepEqual(meter.read('pressure.retained.tickets'), []); assert.equal(b.diagnostics().callback_failures, 1); });
test('reentrant callback refuses', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure); let inner: Reading[] | undefined; meter.read('pressure.retained.tickets', () => { inner = meter.read('pressure.retained.tickets'); }); assert.deepEqual(inner, []); });
test('close removes callbacks', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure); b.close(); for (const [name, g] of meter.gauges)
    assert.equal(g.callbacks.size, Number(name.includes('.available.'))); b.offer(golden[0].pressure); assert.equal(b.diagnostics().queued, 0); });
test('fixed units and empty attributes', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(golden[0].pressure, golden[0].storage); assert.ok(meter.gauges.size <= 53); for (const [name, g] of meter.gauges) {
    assert.ok(['By', 'us', '{item}', '{event}', '{connection}', '1'].includes(g.options.unit));
    for (const row of meter.read(name.slice('cigar.host.'.length)))
        assert.deepEqual(row.attributes, {});
} });
test('poll not commit event', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter); b.offer(null, golden[0].storage); assert.deepEqual(meter.read('storage.last_commit.durable_commit_us'), meter.read('storage.last_commit.durable_commit_us')); assert.equal(b.diagnostics().offered, 1); });
test('oversized nested object refused before descriptor scan', () => { let hits = 0; const p = copy(golden[0].pressure); p.retained = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [String(i), i])); Object.defineProperty(p.retained, '0', { enumerable: true, get() { hits++; throw Error('probed'); } }); assert.throws(() => projectHostDiagnostics(p)); assert.equal(hits, 0); const s = copy(golden[1].storage); s.last_commit = Object.fromEntries(Array.from({ length: 13 }, (_, i) => [String(i), i])); assert.throws(() => projectHostDiagnostics(null, s)); });
function cumulative(meter: Meter, raw: Record<string, number>) { for (const [name] of meter.gauges)
    for (const row of meter.read(name.slice('cigar.host.'.length)))
        raw[name] = row.value; return projectCollectedValues(raw); }
test('cumulative reader gates missing expiry close', () => { let now = 0; const meter = new Meter(), b = new HostOperationalTelemetry(meter, 1, () => now), raw: Record<string, number> = {}; b.offer(golden[0].pressure, golden[0].storage); assert.equal(cumulative(meter, raw).measures.length, 43); b.offer(); assert.deepEqual(cumulative(meter, raw).measures, []); assert.ok(Object.hasOwn(raw, 'cigar.host.pressure.retained.tickets')); b.offer(golden[0].pressure, golden[0].storage); cumulative(meter, raw); now = 1; assert.deepEqual(cumulative(meter, raw).measures, []); b.offer(golden[0].pressure, golden[0].storage); cumulative(meter, raw); b.close(); assert.deepEqual(cumulative(meter, raw).measures, []); });
test('reader modes optional omission null', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter), raw: Record<string, number> = {}; b.offer(null, golden[0].storage); cumulative(meter, raw); const rows = copy(golden[1].storage); rows.last_commit!.unattributed_us = 99; b.offer(null, rows); assert.ok(cumulative(meter, raw).measures.some(x => x.name.endsWith('unattributed_us'))); b.offer(null, golden[1].storage); assert.ok(!cumulative(meter, raw).measures.some(x => x.name.endsWith('unattributed_us') || x.name.endsWith('checkpoint_bytes'))); rows.last_commit = null; b.offer(null, rows); assert.equal(cumulative(meter, raw).available.commit, false); });
test('reader missing zero flags fail closed', () => { const key = 'cigar.host.pressure.retained.tickets'; assert.deepEqual(projectCollectedValues({ [key]: 9 }).measures, []); assert.deepEqual(projectCollectedValues({ [key]: 9, 'cigar.host.available.pressure': 0 }).measures, []); assert.throws(() => projectCollectedValues({ [key]: 9, private: 1 })); });
test('separate group availability', () => { const meter = new Meter(), b = new HostOperationalTelemetry(meter), raw: Record<string, number> = {}; b.offer(golden[0].pressure, golden[0].storage); cumulative(meter, raw); b.offer(null, golden[0].storage); assert.ok(cumulative(meter, raw).measures.every(x => x.name.startsWith('storage.'))); b.offer(golden[0].pressure, null); assert.ok(cumulative(meter, raw).measures.every(x => x.name.startsWith('pressure.'))); });
