/** Trusted application factory: real MeterProvider, bounded latest aggregate. */
import { createRequire } from 'node:module';
import { isAbsolute, relative, resolve } from 'node:path';
import { existsSync, openSync, writeSync, fsyncSync, closeSync, renameSync } from 'node:fs';
import { threadId } from 'node:worker_threads';
function requireCondition(ok) { if (!ok)
    throw Error('OverheadProviderContract'); }
function publish(path, value, replace = false) { const body = Buffer.from(JSON.stringify(value) + '\n'); requireCondition(body.length <= 256 * 1024); const target = replace ? path + '.pending' : path; const fd = openSync(target, 'wx', 0o600); try {
    let offset = 0;
    while (offset < body.length)
        offset += writeSync(fd, body, offset);
    fsyncSync(fd);
}
finally {
    closeSync(fd);
} if (replace)
    renameSync(target, path); const parent = openSync(resolve(path, '..'), 'r'); try {
    fsyncSync(parent);
}
finally {
    closeSync(parent);
} }
const clock = () => String(process.hrtime.bigint());
const allowed = {
    'cigar.operation': new Set(['compile', 'compile_selection', 'capabilities', 'revalidate', 'explain', 'citations', 'source_revision', 'propose_source', 'proposal_status', 'forget_proposal', 'forget_ticket', 'submit_answer', 'other']),
    'cigar.outcome': new Set(['success', 'overloaded', 'cancelled', 'deadline', 'stale', 'expired', 'denied', 'conflict', 'invalid', 'quota', 'unavailable', 'integrity', 'closed', 'transport', 'incompatible', 'selection', 'other']),
    'cigar.dispatch': new Set(['not_sent', 'unknown', 'completed'])
};
export function latchProviderFailure(state, retain) {
    requireCondition(typeof state.failed === 'boolean');
    if (state.failed)
        return;
    state.failed = true;
    try {
        retain();
    }
    catch { } // Failure remains latched even if bounded evidence cannot be written.
}
export async function createMeter(config, descriptor) {
    requireCondition(JSON.stringify(Object.keys(descriptor).sort()) === JSON.stringify(['runtime_version', 'sdk_language', 'sdk_version']));
    requireCondition(Object.values(descriptor).every(v => typeof v === 'string' && v.length <= 64));
    const root = resolve(config.provider_root), req = createRequire(root + '/_overhead_binding.cjs');
    const packages = ['@opentelemetry/sdk-metrics', '@opentelemetry/resources'];
    const origins = packages.map(name => { const path = req.resolve(name); requireCondition(isAbsolute(path) && !relative(root, path).startsWith('..')); return { name, path }; });
    const { MeterProvider, PeriodicExportingMetricReader } = req('@opentelemetry/sdk-metrics');
    const { resourceFromAttributes } = req('@opentelemetry/resources');
    for (const name of packages) {
        const pkg = req(root + '/node_modules/' + name + '/package.json');
        requireCondition(pkg.version === '2.11.0');
    }
    const directory = config.directory;
    requireCondition(['healthy', 'outage'].includes(config.mode));
    const providerState = { failed: false };
    let requestAck = null;
    const exporter = {
        export(data, done) {
            if (providerState.failed) {
                done({ code: 1 });
                return;
            }
            try {
                const resource = Object.fromEntries(Object.entries(data.resource.attributes));
                requireCondition(JSON.stringify(Object.entries(resource).sort()) === JSON.stringify(Object.entries(descriptor).sort()));
                const metrics = [];
                for (const scope of data.scopeMetrics)
                    for (const metric of scope.metrics) {
                        requireCondition(metric.descriptor.name.startsWith('cigar.client.'));
                        for (const point of metric.dataPoints) {
                            const attributes = point.attributes ?? {};
                            for (const [key, value] of Object.entries(attributes))
                                requireCondition(allowed[key]?.has(value));
                            metrics.push({ name: metric.descriptor.name, unit: metric.descriptor.unit, attributes, value: point.value });
                            requireCondition(metrics.length <= 1024);
                        }
                    }
                const acknowledged = requestAck;
                requestAck = existsSync(directory + '/snapshot-final.request') ? 'final' : existsSync(directory + '/snapshot-warmup.request') ? 'warmup' : null;
                publish(directory + '/aggregate.json', { schema: 'cigar.telemetry-overhead.aggregate.v1', observed_ns: clock(), clock: 'node-process.hrtime.bigint', resources: [resource], metrics, request_ack: acknowledged }, true);
                done({ code: 0 });
            }
            catch {
                latchProviderFailure(providerState, () => publish(directory + '/provider-failed.json', { schema: 'cigar.telemetry-overhead.provider-failure.v1', observed_ns: clock(), reason: 'provider-export-privacy-or-publication' }));
                done({ code: 1 });
            }
        }, forceFlush() { return Promise.resolve(); }, shutdown() { return Promise.resolve(); }
    };
    const reader = new PeriodicExportingMetricReader({ exporter, exportIntervalMillis: 250, exportTimeoutMillis: 250 });
    const provider = new MeterProvider({ resource: resourceFromAttributes(descriptor), readers: [reader] });
    const meter = provider.getMeter('cigar-overhead-fixture', '1');
    const loaded = Object.keys(req.cache).filter(path => path.includes('opentelemetry'));
    requireCondition(loaded.every(path => !relative(root, path).startsWith('..')));
    publish(directory + '/provider-ready.json', { schema: 'cigar.telemetry-overhead.provider.v1', actor: { pid: process.pid, thread_id: threadId, birth: null }, resource: descriptor, provider_version: '2.11.0', origins: loaded, network_exporter: false, aggregate_history: 'latest-only' });
    let blocked = false;
    function gate() { requireCondition(!providerState.failed); const armed = existsSync(directory + '/armed.json'); if (armed && config.mode === 'outage' && !blocked) {
        blocked = true;
        publish(directory + '/blocked.json', { schema: 'cigar.telemetry-overhead.blocked.v1', callback_entered_ns: clock(), clock: 'node-process.hrtime.bigint', actor: { pid: process.pid, thread_id: threadId, birth: null }, semantics: 'before real instrument delegate; SDK watchdog owns termination' });
        // Exclusive creation of blocked.json precedes its write. Announce it only once closed.
        closeSync(openSync(directory + '/blocked.ready', 'wx', 0o600));
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
    } }
    // Delegate every unblocked call to real instruments. No fake observation arrays.
    return { createCounter(name, options) { const instrument = meter.createCounter(name, options); return { add(value, attributes) { gate(); instrument.add(value, attributes); } }; }, createHistogram(name, options) { const instrument = meter.createHistogram(name, options); return { record(value, attributes) { gate(); instrument.record(value, attributes); } }; } };
}
