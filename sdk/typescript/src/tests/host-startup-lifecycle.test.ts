import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { StartupLifecycleObserver, projectStartupValues } from '../host-startup-lifecycle.js';
import type { Meter as MeterContract, ObservableGauge, ObservableResult } from "../host-startup-lifecycle.js";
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
type CapabilitiesFixture = {
    epoch: string;
    core_version: string;
    capabilities: unknown[];
    storage?: {
        restored: boolean;
    };
    [key: string]: unknown;
};
type GoldenCase = {
    capabilities: CapabilitiesFixture;
    expected: Record<string, number>;
};
type GoldenCases = [
    GoldenCase,
    GoldenCase,
    GoldenCase
];
const gold: GoldenCases = JSON.parse(readFileSync(new URL('../../../fixtures/host-startup-lifecycle-v1.json', import.meta.url), 'utf8'));
const copy = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
class Meter implements MeterContract {
    gauges = new Map<string, Gauge>();
    createObservableGauge(name: string, options: {
        unit: string;
    }): Gauge { const g: Gauge = { options, callbacks: new Set<Callback>(), addCallback(c) { this.callbacks.add(c); }, removeCallback(c) { this.callbacks.delete(c); } }; this.gauges.set(name, g); return g; }
    read(name: string, action?: () => void): Reading[] { const rows: Reading[] = []; for (const callback of this.gauges.get('cigar.host.startup.' + name)!.callbacks)
        callback({ observe(value, attributes) { if (action)
                action(); rows.push({ value, attributes }); } }); return rows; }
    collect(raw: Record<string, number>) { for (const [name] of this.gauges)
        for (const row of this.read(name.slice('cigar.host.startup.'.length)))
            raw[name] = row.value; return projectStartupValues(raw); }
}
test('cross language golden', () => { for (const row of gold) {
    const o = new StartupLifecycleObserver('0.15.0');
    o.offer(row.capabilities);
    assert.deepEqual(o.snapshot().measures, row.expected);
} });
test('repeated cached poll not transition', () => { const o = new StartupLifecycleObserver('0.15.0'); for (let i = 0; i < 3; i++)
    o.offer(gold[0].capabilities); assert.equal(o.diagnostics().observed_epoch_transitions, 0); });
test('adjacent transition', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); o.offer(h); h.epoch = 'b'.repeat(64); o.offer(h); assert.equal(o.diagnostics().observed_epoch_transitions, 1); });
test('gap breaks adjacency', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); o.offer(h); o.offer(); h.epoch = 'b'.repeat(64); o.offer(h); assert.equal(o.diagnostics().observed_epoch_transitions, 0); });
test('invalid breaks adjacency', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); o.offer(h); o.offer({ secret: 'private' }); h.epoch = 'b'.repeat(64); o.offer(h); assert.equal(o.diagnostics().observed_epoch_transitions, 0); });
test('expiry without collection breaks adjacency', () => { let now = 0; const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0', { ttlSeconds: 1, clock: () => now }); o.offer(h); now = 1; h.epoch = 'b'.repeat(64); o.offer(h); assert.equal(o.diagnostics().observed_epoch_transitions, 0); });
test('close permanent', () => { const o = new StartupLifecycleObserver('0.15.0'); o.offer(gold[0].capabilities); o.close(); o.offer(gold[0].capabilities); assert.equal(o.snapshot().state, 'closed'); assert.equal(o.snapshot().available, false); });
test('missing storage unknown not memory', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); delete h.storage; o.offer(h); assert.deepEqual(o.snapshot().measures, {}); assert.equal(o.diagnostics().state, 'invalid'); });
test('version mismatch not live readiness', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); h.core_version = '0.14.0'; o.offer(h); assert.equal(o.snapshot().measures.core_version_match, 0); assert.ok(!Object.hasOwn(o.snapshot().measures, 'readiness')); });
test('restored false not missing', () => { const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); h.storage!.restored = false; o.offer(h); assert.equal(o.snapshot().measures.startup_restored, 0); o.offer(); assert.ok(!Object.hasOwn(o.snapshot().measures, 'startup_restored')); });
test('schema numeric types', () => { for (const [key, value] of ([['port', true], ['port', 65536], ['max_frame_bytes', 1], ['requires_hol_services', 0]] as [
    string,
    unknown
][])) {
    const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0');
    h[key] = value;
    o.offer(h);
    assert.equal(o.diagnostics().state, 'invalid');
} });
test('hostile proxy and getter not probed', () => { let hits = 0; const o = new StartupLifecycleObserver('0.15.0'); o.offer(new Proxy({}, { ownKeys() { hits++; throw Error(); }, getPrototypeOf() { hits++; throw Error(); } })); const h = copy(gold[0].capabilities); Object.defineProperty(h, 'epoch', { enumerable: true, get() { hits++; throw Error(); } }); o.offer(h); assert.equal(hits, 0); assert.equal(o.diagnostics().state, 'invalid'); });
test('feature bounded getters proxies refused', () => { let hits = 0; const h = copy(gold[0].capabilities), o = new StartupLifecycleObserver('0.15.0'); for (const features of [Array(65).fill('x'), [true], ['x'.repeat(129)], new Proxy([], { ownKeys() { hits++; throw Error(); } })]) {
    h.capabilities = features;
    o.offer(h);
    assert.equal(o.diagnostics().state, 'invalid');
} h.capabilities = ['mutual_grant_proof.v1']; Object.defineProperty(h.capabilities, '0', { get() { hits++; throw Error(); } }); o.offer(h); assert.equal(hits, 0); });
test('private epoch serialization', () => { const o = new StartupLifecycleObserver('0.15.0'); o.offer(gold[0].capabilities); assert.equal(JSON.stringify(o), '{}'); assert.deepEqual(Object.getOwnPropertyNames(o), []); assert.ok(!JSON.stringify([o.snapshot(), o.diagnostics()]).includes('a'.repeat(64))); });
test('reader max safe transition bound', () => { const raw = Object.fromEntries(['snapshot', 'closed', 'expired', 'invalid', 'missing'].map(x => ['cigar.host.startup.available.' + x, Number(x === 'snapshot')])); raw['cigar.host.startup.observed_epoch_transitions'] = Number.MAX_SAFE_INTEGER; assert.equal(projectStartupValues(raw).measures.observed_epoch_transitions, Number.MAX_SAFE_INTEGER); raw['cigar.host.startup.observed_epoch_transitions']!++; assert.throws(() => projectStartupValues(raw)); });
test('cumulative gated close expiry missing', () => { let now = 0; const meter = new Meter(), o = new StartupLifecycleObserver('0.15.0', { ttlSeconds: 1, clock: () => now }), raw: Record<string, number> = {}; o.bindMeter(meter); o.offer(gold[0].capabilities); assert.equal(Object.keys(meter.collect(raw).measures).length, 10); o.offer(); assert.equal(meter.collect(raw).available, false); o.offer(gold[0].capabilities); meter.collect(raw); now = 1; assert.equal(meter.collect(raw).available, false); o.offer(gold[0].capabilities); meter.collect(raw); o.close(); assert.equal(meter.collect(raw).available, false); assert.equal(raw['cigar.host.startup.startup_restored'], 1); });
test('closed weak callbacks keep fixed tombstones', () => { const meter = new Meter(), o = new StartupLifecycleObserver('0.15.0'); o.bindMeter(meter); o.offer(gold[0].capabilities); o.close(); for (const [name, g] of meter.gauges)
    assert.equal(g.callbacks.size, Number(name.includes('.available.'))); assert.equal(meter.read('available.closed')[0]!.value, 1); });
test('reentry and callback failure', () => { const meter = new Meter(), o = new StartupLifecycleObserver('0.15.0'); o.bindMeter(meter); o.offer(gold[0].capabilities); let nested: Reading[] | undefined; meter.read('cached_handshake', () => { nested = meter.read('cached_handshake'); }); assert.deepEqual(nested, []); meter.read('cached_handshake', () => { throw Error('private'); }); assert.equal(o.diagnostics().state, 'closed'); assert.ok(!JSON.stringify(o.diagnostics()).includes('private')); });
test('reader all five validity flags required', () => { const key = 'cigar.host.startup.cached_handshake'; assert.equal(projectStartupValues({ [key]: 1 }).available, false); assert.equal(projectStartupValues({ [key]: 1, 'cigar.host.startup.available.snapshot': 1 }).available, false); });
test('fixed empty attributes and one binding', () => { const meter = new Meter(), o = new StartupLifecycleObserver('0.15.0'); o.bindMeter(meter); o.offer(gold[0].capabilities); assert.equal(meter.gauges.size, 15); for (const [name, g] of meter.gauges) {
    assert.ok(['1', '{transition}'].includes(g.options.unit));
    for (const row of meter.read(name.slice('cigar.host.startup.'.length)))
        assert.deepEqual(row.attributes, {});
} assert.throws(() => o.bindMeter(meter)); });
test('partial binding failure closes and cannot retry', () => { const meter = new Meter(), original = meter.createObservableGauge.bind(meter); let calls = 0; meter.createObservableGauge = (...args: Parameters<Meter["createObservableGauge"]>) => { if (++calls === 3)
    throw Error('private'); return original(...args); }; const o = new StartupLifecycleObserver('0.15.0'); o.offer(gold[0].capabilities); assert.throws(() => o.bindMeter(meter), /^Error: HostStartupObserverUnavailable$/); assert.equal(o.snapshot().available, false); assert.equal(o.diagnostics().state, 'closed'); assert.throws(() => o.bindMeter(meter)); for (const g of meter.gauges.values())
    assert.equal(g.callbacks.size, 0); });
test('close before bind refuses', () => { const meter = new Meter(), o = new StartupLifecycleObserver('0.15.0'); o.close(); assert.throws(() => o.bindMeter(meter)); assert.equal(meter.gauges.size, 0); });
