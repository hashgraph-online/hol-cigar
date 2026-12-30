/** Real-provider functional contracts only. No native calls or throughput study. */
import { openSync, readSync, fstatSync, closeSync, writeSync, fsyncSync, mkdirSync, existsSync, constants, lstatSync, linkSync, unlinkSync } from 'node:fs';
import { resolve, dirname, isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
const started = process.hrtime.bigint(), end = started + 20000000000n;
const first = null;
function require(ok) {
    if (!ok)
        throw Error('ProviderFunctionalContract');
}
function abortUnexpected() {
    try {
        write(resolve(output, 'failure-marker.json'), { schema: 'cigar.telemetry-overhead.provider-functional-failure.v1', reason: 'unexpected-functional-contract', observed_ns: String(process.hrtime.bigint()), clock: 'node-process.hrtime.bigint', inner_cleanup_allowance: false });
    }
    catch { }
    try {
        writeSync(2, 'ProviderFunctionalContractFailed\n');
    }
    finally {
        process.exit(1);
    }
}
function check() { require(process.hrtime.bigint() < end); }
function timeout() { check(); return Math.max(1, Math.min(5000, Number((end - process.hrtime.bigint()) / 1000000n))); }
function write(path, value) {
    check();
    const b = Buffer.from(JSON.stringify(value) + '\n');
    require(b.length <= 1024 * 1024);
    const fd = openSync(path, 'wx', 0o600);
    try {
        let n = 0;
        while (n < b.length) {
            check();
            n += writeSync(fd, b, n);
        }
        fsyncSync(fd);
    }
    finally {
        closeSync(fd);
    }
    const parent = openSync(dirname(path), 'r');
    try {
        fsyncSync(parent);
    }
    finally {
        closeSync(parent);
    }
}
function read(path) {
    check();
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
        const before = fstatSync(fd);
        require(before.isFile() && before.size <= 256 * 1024);
        const b = Buffer.alloc(before.size + 1);
        let n = 0;
        while (n < b.length) {
            const k = readSync(fd, b, n, b.length - n, null);
            if (!k)
                break;
            n += k;
            check();
        }
        const after = fstatSync(fd);
        require(n === before.size && before.ino === after.ino && before.size === after.size && before.mtimeMs === after.mtimeMs);
        return JSON.parse(b.subarray(0, n));
    }
    finally {
        closeSync(fd);
    }
}
async function wait(predicate) {
    for (;;) {
        check();
        const value = predicate();
        if (value)
            return value;
        await new Promise(r => setTimeout(r, 10));
    }
}
require(process.argv.length === 6 && process.argv.slice(2).every(value => isAbsolute(value) && value.length <= 4096));
const [source, sdkRoot, providerRoot, output] = process.argv.slice(2).map(value => resolve(value));
const { LocalTelemetryBuffer } = await import(pathToFileURL(resolve(sdkRoot, 'dist/telemetry.js')).href);
const { IsolatedTelemetryExporter } = await import(pathToFileURL(resolve(sdkRoot, 'dist/telemetry-isolation.js')).href);
mkdirSync(output, { mode: 0o700 });
const rows = [];
function aggregateValues(aggregate, count) {
    const metrics = new Map(aggregate.metrics.map(row => [row.name, row]));
    require(metrics.size === aggregate.metrics.length && [...metrics.keys()].sort().join(',') === ['cigar.client.operations', 'cigar.client.duration', 'cigar.client.pending'].sort().join(','));
    require(metrics.get('cigar.client.operations').value === count);
    for (const [name, amount] of [['duration', 1], ['pending', 0]]) {
        const value = metrics.get('cigar.client.' + name).value;
        require(value.count === count && value.sum === count * amount);
    }
}
function event(buffer) { buffer.record({ operation: 'compile', outcome: 'ok', dispatch: 'completed', total_ms: 1, queue_us: null, service_us: null, pending: 0 }); }
try {
    for (const name of ['healthy', 'outage', 'provider-failure']) {
        const directory = resolve(output, name);
        mkdirSync(directory, { mode: 0o700 });
        const config = { directory, mode: name === 'outage' ? 'outage' : 'healthy', provider_root: providerRoot, work_end_ns: String(end) };
        const application = resolve(directory, 'application-meter.mjs');
        const body = `import {createMeter} from ${JSON.stringify(pathToFileURL(resolve(source, 'telemetry_overhead_meter.mjs')).href)};\nconst CONFIG=${JSON.stringify(config)};\nexport const createTelemetryMeter=resource=>createMeter(CONFIG,resource);\n`;
        // Exact bounded trusted application module; no SDK wire additions.
        const fd = openSync(application, 'wx', 0o600);
        try {
            const b = Buffer.from(body);
            require(b.length <= 4096);
            let n = 0;
            while (n < b.length)
                n += writeSync(fd, b, n);
            fsyncSync(fd);
        }
        finally {
            closeSync(fd);
        }
        const parentFd = openSync(directory, 'r');
        try {
            fsyncSync(parentFd);
        }
        finally {
            closeSync(parentFd);
        }
        const buffer = new LocalTelemetryBuffer(256), consumer = new IsolatedTelemetryExporter(buffer, { meterModule: pathToFileURL(application), batchSize: 64, intervalMs: 250, timeoutMs: 5000 });
        const row = { case: name, synthetic_events: true, native_observation: null, worker_scope: 'SDK Worker shares actor PID; provider thread_id is actual worker observation; public cleanup is not an observed worker exit code' };
        try {
            await wait(() => consumer.diagnostics().state === 'ready');
            event(buffer);
            require(await consumer.flush(timeout()));
            write(resolve(directory, 'snapshot-warmup.request'), { functional: true });
            const aggregate = await wait(() => {
                if (!existsSync(resolve(directory, 'aggregate.json')))
                    return null;
                const a = read(resolve(directory, 'aggregate.json'));
                return a.request_ack === 'warmup' && a.metrics.length ? a : null;
            });
            aggregateValues(aggregate, 1);
            const ready = read(resolve(directory, 'provider-ready.json')), before = consumer.diagnostics();
            require(ready.provider_version === '2.11.0' && ready.network_exporter === false && ready.actor.pid === process.pid && Number.isInteger(ready.actor.thread_id) && ready.actor.thread_id > 0);
            require(ready.origins.length > 0 && ready.origins.every(p => p.startsWith(providerRoot + '/')));
            require(aggregate.resources.length > 0 && aggregate.resources.every(r => JSON.stringify(Object.entries(r).sort()) === JSON.stringify(Object.entries(before.resource).sort())));
            require(aggregate.metrics.every(m => Object.keys(m.attributes).every(k => ['cigar.operation', 'cigar.outcome', 'cigar.dispatch'].includes(k))));
            require(before.in_flight === 0 && before.buffer.queued === 0);
            require(aggregate.metrics.some(m => m.attributes['cigar.operation'] === 'compile' && m.attributes['cigar.outcome'] === 'success' && m.attributes['cigar.dispatch'] === 'completed'));
            require(aggregate.metrics.every(m => m.name.startsWith('cigar.client.')));
            Object.assign(row, { provider: ready, warmup_aggregate: aggregate, before });
            if (name === 'outage') {
                write(resolve(directory, 'armed.json'), { functional: true });
                event(buffer);
                await wait(() => existsSync(resolve(directory, 'blocked.json')));
                row.blocked = read(resolve(directory, 'blocked.json'));
                row.observed_block_ns = String(process.hrtime.bigint());
                await wait(() => consumer.diagnostics().state === 'failed');
                row.after = consumer.diagnostics();
                require(row.after.reason === 'timeout' && row.after.unknown >= 1);
            }
            else if (name === 'provider-failure') {
                const fault = resolve(directory, 'aggregate.json.pending');
                write(fault, { occupied_fixture: true });
                const faultBefore = lstatSync(fault);
                require(faultBefore.isFile() && faultBefore.nlink === 1);
                await wait(() => existsSync(resolve(directory, 'provider-failed.json')));
                const failed = read(resolve(directory, 'provider-failed.json'));
                const stableAggregate = read(resolve(directory, 'aggregate.json'));
                const beforeRename = lstatSync(fault);
                require(['dev', 'ino', 'size', 'mtimeMs', 'ctimeMs', 'mode', 'uid', 'nlink'].every(k => beforeRename[k] === faultBefore[k]));
                require(JSON.stringify(read(fault)) === JSON.stringify({ occupied_fixture: true }));
                const retained = resolve(directory, 'retained-publication-fault.json');
                require(!existsSync(retained));
                check();
                linkSync(fault, retained);
                const linkParent = openSync(directory, 'r');
                try {
                    fsyncSync(linkParent);
                }
                finally {
                    closeSync(linkParent);
                }
                const linkedSource = lstatSync(fault), linkedRetained = lstatSync(retained);
                require(['dev', 'ino', 'size', 'mtimeMs', 'mode', 'uid', 'nlink'].every(k => linkedSource[k] === linkedRetained[k]) && linkedSource.nlink === 2);
                require(['dev', 'ino', 'size', 'mtimeMs', 'mode', 'uid'].every(k => linkedSource[k] === faultBefore[k]));
                require(JSON.stringify(read(fault)) === JSON.stringify({ occupied_fixture: true }));
                check();
                unlinkSync(fault);
                const directoryFd = openSync(directory, 'r');
                try {
                    fsyncSync(directoryFd);
                }
                finally {
                    closeSync(directoryFd);
                }
                const afterRename = lstatSync(retained);
                require(['dev', 'ino', 'size', 'mtimeMs', 'mode', 'uid', 'nlink'].every(k => afterRename[k] === faultBefore[k]));
                require(JSON.stringify(read(retained)) === JSON.stringify({ occupied_fixture: true }) && !existsSync(fault));
                row.retained_fault = { path: retained, identity: { dev: afterRename.dev, ino: afterRename.ino, size: afterRename.size, mtime_ms: afterRename.mtimeMs, ctime_ms: afterRename.ctimeMs, uid: afterRename.uid, mode: afterRename.mode, nlink: afterRename.nlink }, body: { occupied_fixture: true } };
                row.fault_clear_scope = 'exclusive retained hardlink then exact injected source unlink; closed private sole-writer role';
                event(buffer);
                await wait(() => consumer.diagnostics().state === 'failed');
                row.after = consumer.diagnostics();
                require(row.after.reason === 'meter');
                require(JSON.stringify(read(resolve(directory, 'provider-failed.json'))) === JSON.stringify(failed));
                row.provider_failure = failed;
                row.postfault_aggregate = read(resolve(directory, 'aggregate.json'));
                require(JSON.stringify(row.postfault_aggregate) === JSON.stringify(stableAggregate));
            }
            else {
                event(buffer);
                require(await consumer.flush(timeout()));
                write(resolve(directory, 'snapshot-final.request'), { functional: true });
                row.final_aggregate = await wait(() => { const a = read(resolve(directory, 'aggregate.json')); return a.request_ack === 'final' ? a : null; });
                aggregateValues(row.final_aggregate, 2);
                row.after = consumer.diagnostics();
                require(row.after.state === 'ready' && row.after.recorded > before.recorded);
            }
        }
        catch (error) {
            abortUnexpected();
        }
        finally {
            try {
                check();
                row.close_returned = await consumer.close(timeout());
                row.closed = consumer.diagnostics();
                require(row.close_returned && row.closed.cleanup_complete);
            }
            catch (error) {
                abortUnexpected();
            }
            if (process.hrtime.bigint() < end) {
                row.first_failure = first;
                write(resolve(directory, 'functional-receipt.json'), row);
            }
        }
        rows.push(row);
    }
    write(resolve(output, 'result.json'), { schema: 'cigar.telemetry-overhead.provider-contracts.v1', runtime: 'node', runtime_version: process.versions.node, passed: true, cases: rows, sdk_origins: [pathToFileURL(resolve(sdkRoot, 'dist/telemetry.js')).href, pathToFileURL(resolve(sdkRoot, 'dist/telemetry-isolation.js')).href], cooperative_start_ns: String(started), cooperative_end_ns: String(end), hard_deadline_authority: 'CALLER MUST supply canonical original30s owner; local20s is supplementary; this receipt does not prove external ownership', native_workload: false, overhead_qualified: false, release_qualified: false });
}
catch (error) {
    abortUnexpected();
}
