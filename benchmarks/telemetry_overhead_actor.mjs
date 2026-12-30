/** Versioned installed Node actor. Numerical raw schema is never extended. */
import { createHash } from 'node:crypto';
import { existsSync, openSync, writeSync, closeSync, fsyncSync, lstatSync, fstatSync, readSync, constants } from 'node:fs';
import { dirname, resolve, isAbsolute } from 'node:path';
import { pathToFileURL } from 'node:url';
const ns = () => process.hrtime.bigint();
const sleep = ms => new Promise(r => setTimeout(r, ms));
function requireCondition(value) { if (!value)
    throw Error('OverheadActorContract'); }
function fileIdentity(info) { return [info.dev, info.ino, info.size, info.mtimeNs, info.ctimeNs, info.uid, info.mode, info.nlink].map(String).join(':'); }
const ACTOR_FILE_IO = Object.freeze({lstatSync, openSync, fstatSync, readSync, closeSync});
export class ActorSnapshotRace extends Error {}
function snapshotJoin(left, right, mutableSnapshot) {
    if (fileIdentity(left) !== fileIdentity(right)) {
        if (mutableSnapshot) throw new ActorSnapshotRace('OverheadActorSnapshotReplaced');
        throw Error('OverheadActorInputChanged');
    }
}
function finiteJson(value, depth = 0) {
    requireCondition(depth <= 16);
    if (typeof value === 'number') requireCondition(Number.isFinite(value));
    else if (Array.isArray(value)) { requireCondition(value.length <= 20000); for (const child of value) finiteJson(child, depth + 1); }
    else if (value !== null && typeof value === 'object') { const keys = Object.keys(value); requireCondition(keys.length <= 20000); for (const key of keys) finiteJson(value[key], depth + 1); }
}
export function readActorJson(path, mutableSnapshot = false, io = ACTOR_FILE_IO) {
    // io substitution is for deterministic structural contracts only. Actor
    // configuration never supplies it: production always uses frozen real FS.
    requireCondition(typeof mutableSnapshot === 'boolean');
    for (let attempt = 0; attempt < (mutableSnapshot ? 3 : 1); attempt++) {
        try {
            const before = io.lstatSync(path, {bigint: true});
            requireCondition(before.isFile() && before.size >= 0n && before.size <= 4194304n);
            const fd = io.openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
            let value;
            try {
                const opened = io.fstatSync(fd, {bigint: true});
                requireCondition(opened.isFile() && opened.size >= 0n && opened.size <= 4194304n);
                snapshotJoin(before, opened, mutableSnapshot);
                const body = Buffer.alloc(Number(opened.size) + 1);
                let count = 0, n;
                while (count < body.length && (n = io.readSync(fd, body, count, body.length - count)) > 0) count += n;
                requireCondition(count <= 4194304);
                const after = io.fstatSync(fd, {bigint: true});
                requireCondition(after.isFile() && after.size >= 0n && after.size <= 4194304n);
                snapshotJoin(opened, after, mutableSnapshot);
                requireCondition(count === Number(opened.size));
                const lexical = io.lstatSync(path, {bigint: true});
                requireCondition(lexical.isFile() && lexical.size >= 0n && lexical.size <= 4194304n);
                snapshotJoin(opened, lexical, mutableSnapshot);
                value = JSON.parse(body.subarray(0, count));
                finiteJson(value);
            } finally { io.closeSync(fd); }
            return value;
        } catch (error) {
            if (!(mutableSnapshot && error instanceof ActorSnapshotRace && attempt < 2)) throw error;
        }
    }
    throw Error('OverheadActorSnapshotUnavailable');
}

function publish(path, value, limit = 4 * 1024 * 1024) { const body = Buffer.from(JSON.stringify(value) + '\n'); requireCondition(body.length <= limit); const fd = openSync(path, 'wx', 0o600); try {
    let offset = 0;
    while (offset < body.length)
        offset += writeSync(fd, body, offset);
    fsyncSync(fd);
}
finally {
    closeSync(fd);
} const dir = openSync(dirname(path), 'r'); try {
    fsyncSync(dir);
}
finally {
    closeSync(dir);
} return { path, bytes: body.length, sha256: createHash("sha256").update(body).digest("hex") }; }
export function encodedFrame(value) { const body = JSON.stringify(value) + '\n'; requireCondition(Buffer.byteLength(body) <= 1024 * 1024); return body; }
async function emit(value) { const body = encodedFrame(value); await new Promise((resolve, reject) => process.stdout.write(body, error => error ? reject(error) : resolve())); }
async function* input() { let pending = ''; process.stdin.setEncoding('utf8'); for await (const part of process.stdin) {
    pending += part;
    requireCondition(Buffer.byteLength(pending) <= 4 * 1024 * 1024);
    let end;
    while ((end = pending.indexOf('\n')) !== -1) {
        const value = JSON.parse(pending.slice(0, end));
        pending = pending.slice(end + 1);
        yield value;
    }
} requireCondition(!pending); }
const hash = text => createHash('sha256').update(text).digest('hex');
function checkContext(result, expected, count, budget) {
    const snapshot = result.context.snapshot, selected = new Set();
    for (const block of snapshot.blocks)
        for (const citation of block.citations) {
            const document = expected.get(citation.node_id);
            if (!document || selected.has(citation.node_id) || block.text !== document.text || citation.source !== document.source)
                throw new Error("unexpected selected evidence");
            selected.add(citation.node_id);
        }
    if (selected.size !== expected.size || snapshot.stats.documents !== count || snapshot.stats.rendered_tokens > budget)
        throw new Error("scope or budget mismatch");
    return hash(result.rendered);
}
export function causalOverlap(blocked, intervals, upper) {
    const tick = value => { requireCondition(typeof value === 'string' && /^[0-9]{1,20}$/.test(value) && String(BigInt(value)) === value && BigInt(value) < (1n << 64n)); return BigInt(value); };
    const lower = tick(blocked), end = tick(upper);
    requireCondition(Array.isArray(intervals) && intervals.length <= 20000);
    return intervals.some(row => { requireCondition(['ok', 'error', 'harness_error'].includes(row.status)); const begin = tick(row.begin_ns), finish = tick(row.end_ns); requireCondition(begin <= finish); return row.status === 'ok' && lower <= begin && begin < finish && finish <= end; });
}
export class Actor {
    async initialize(config, sdkFile) {
        this.config = config;
        this.directory = config.directory;
        this.mode = config.mode;
        this.slot = config.slot;
        requireCondition(['disabled', 'healthy', 'outage'].includes(this.mode) && Number.isInteger(this.slot) && this.slot % 2 === 1 && isAbsolute(sdkFile));
        this.sdk = await import(pathToFileURL(sdkFile).href);
        this.consumer = null;
        this.buffer = null;
        this.intervals = [];
        this.trace = { schema: 'cigar.telemetry-overhead.actor.v1', version: 1, slot: this.slot, mode: this.mode, clock: 'node-process.hrtime.bigint', ns_encoding: 'decimal-string', actor: { pid: process.pid, birth: null, birth_status: 'coordinator-native-join-required' }, startup_begin_ns: String(ns()), snapshots: {}, last_no_flight_ns: null, blocked: null, overlap: false, still_in_flight_ns: null, sdk_origins: [pathToFileURL(sdkFile).href], cleanup_complete: false };
        if (this.mode !== 'disabled') {
            const { LocalTelemetryBuffer } = await import(pathToFileURL(resolve(dirname(sdkFile), 'telemetry.js')).href);
            const { IsolatedTelemetryExporter } = await import(pathToFileURL(resolve(dirname(sdkFile), 'telemetry-isolation.js')).href);
            this.buffer = new LocalTelemetryBuffer(256);
            this.consumer = new IsolatedTelemetryExporter(this.buffer, { meterModule: pathToFileURL(config.meter_module), batchSize: 64, intervalMs: 250, timeoutMs: 5000 });
        }
        this.client = new this.sdk.LocalContextClient(this.sdk.LocalBrokerConnection.fromConfig(config.connection), { timeoutMs: 5000, maxPending: 4, ...(this.buffer ? { telemetry: this.buffer } : {}) });
        this.request = config.request;
        this.expected = new Map(config.required_documents.map(d => [d.id, d]));
        this.count = config.scope_documents;
        this.trace.startup_end_ns = String(ns());
        this.readyAnchor = ns();
        this.workEnd = null;
    }
    bindDeadline(command) { requireCondition(this.workEnd === null && typeof command.remaining_ns === 'string' && /^[0-9]{1,20}$/.test(command.remaining_ns)); const remaining = BigInt(command.remaining_ns); requireCondition(String(remaining) === command.remaining_ns); requireCondition(remaining > 0n && remaining <= 60000000000n); this.workEnd = this.readyAnchor + remaining; this.trace.deadline_binding = { ready_anchor_ns: String(this.readyAnchor), remaining_ns: command.remaining_ns, original_local_end_ns: String(this.workEnd), semantics: 'conservative ready-anchor; external canonical owner bounds startup' }; return { status: 'deadline-bound' }; }
    check() { requireCondition(this.workEnd !== null && ns() < this.workEnd); }
    timeout() { this.check(); return Math.max(1, Math.min(5000, Number((this.workEnd - ns()) / 1000000n))); }
    diagnostics() { return this.consumer?.diagnostics() ?? null; }
    snapshot(name) { const value = { observed_ns: String(ns()), consumer: this.diagnostics(), client_hook: this.client.telemetryDiagnostics(), client_lifecycle: this.client.diagnostics() }; this.trace.snapshots[name] = value; return value; }
    async compile() {
        const context = await this.client.compile(this.request);
        try {
            return [context, checkContext(context, this.expected, this.count, this.request.max_tokens)];
        }
        catch (error) {
            await this.client.forgetTicket(context.ticket);
            throw error;
        }
    }
    async warmup() { for (let i = 0; i < 2; i++) {
        this.check();
        const [context] = await this.compile();
        await this.client.forgetTicket(context.ticket);
    } return { status: 'ok' }; }
    async barrier() { if (this.consumer) {
        requireCondition(await this.consumer.flush(this.timeout()));
        publish(this.directory + '/snapshot-warmup.request', { requested_ns: String(ns()) });
        let aggregate;
        while (true) {
            this.check();
            if (existsSync(this.directory + '/aggregate.json')) {
                aggregate = readActorJson(this.directory + '/aggregate.json', true);
                if (aggregate.request_ack === 'warmup')
                    break;
            }
            await sleep(10);
        }
        requireCondition(aggregate.metrics.length > 0);
        this.trace.warmup_aggregate = aggregate;
        this.trace.provider = readActorJson(this.directory + '/provider-ready.json');
        const diagnosticBegin = ns(), d = this.diagnostics();
        requireCondition(d.state === 'ready' && d.in_flight === 0 && d.buffer.queued === 0);
        this.trace.last_no_flight_ns = String(diagnosticBegin);
    } this.snapshot('pre_timed'); return { status: 'barrier', receipt: this.trace }; }
    arm() { requireCondition(this.trace.snapshots.pre_timed); if (this.consumer) {
        const diagnosticBegin = ns(), d = this.diagnostics();
        requireCondition(d.in_flight === 0 && d.buffer.queued === 0);
        this.trace.last_no_flight_ns = String(diagnosticBegin);
        publish(this.directory + '/armed.json', { armed_ns: String(ns()) });
    } this.trace.gate_arm_ns = String(ns()); return { status: 'armed' }; }
    async observed(operation, sequence, name) {
        const begin = ns(), start = performance.now();
        let value = null, status;
        try {
            value = await operation();
            status = { status: 'ok' };
        }
        catch (error) {
            status = error instanceof this.sdk.LocalBrokerError ? { status: 'error', code: error.code, dispatched: error.dispatched } : { status: 'harness_error', kind: error?.constructor?.name ?? 'Unknown' };
        }
        const elapsed_ms = performance.now() - start, end = ns();
        this.intervals.push({ sequence, operation: name, begin_ns: String(begin), end_ns: String(end), status: status.status });
        const diagnosticBegin = ns(), d = this.diagnostics();
        if (d) {
            const now = ns();
            if (!d.in_flight && !this.trace.blocked)
                this.trace.last_no_flight_ns = String(diagnosticBegin);
            if (existsSync(this.directory + '/blocked.ready') && !this.trace.blocked) {
                this.trace.blocked = readActorJson(this.directory + '/blocked.json');
                this.trace.observed_block_receipt_ns = String(ns());
            }
            if (this.trace.blocked && d.state === 'ready' && d.in_flight)
                this.trace.still_in_flight_ns = String(now);
        }
        if (status.status !== 'ok' && !existsSync(this.directory + '/unexpected.json'))
            publish(this.directory + '/unexpected.json', { observed_ns: String(ns()), operation: name, sequence, status: status.status });
        return [value, { ...status, elapsed_ms, timing: null }];
    }
    async measure(command) {
        requireCondition(command.duration_ms === 3000 && command.parallelism === 1 && command.max_cycles === 10000 && this.trace.gate_arm_ns);
        const delay = command.start_at_ms - Date.now();
        requireCondition(delay > 0 && delay <= 5000);
        const start = performance.now() + delay, deadline = start + 3000;
        await sleep(Math.max(0, start - performance.now()));
        const actual_start_ms = Date.now(), samples = [];
        while (performance.now() < deadline && samples.length < 10000) {
            this.check();
            const sequence = samples.length;
            const [value, compile] = await this.observed(() => this.compile(), sequence, 'compile');
            let forget = null, rendered_sha256 = null;
            if (value !== null) {
                const [context, digest] = value;
                rendered_sha256 = digest;
                [, forget] = await this.observed(() => this.client.forgetTicket(context.ticket), sequence, 'forget');
            }
            samples.push({ sequence, lane: 0, compile, forget, rendered_sha256 });
            if (existsSync(this.directory + '/unexpected.json'))
                break;
        }
        const raw = { slot: this.slot, runtime: 'node', status: 'ok', kind: 'measure', samples, actual_start_ms, finish_ms: Date.now(), monotonic_window_ms: performance.now() - start, capped: samples.length >= 10000, duration_ms: 3000, native_timing: 'unavailable', attempted: samples.length };
        this.trace.intervals = this.intervals;
        if (this.trace.blocked) {
            const blocked = BigInt(this.trace.observed_block_receipt_ns), upper = this.trace.still_in_flight_ns;
            this.trace.overlap = upper !== null && causalOverlap(String(blocked), this.intervals, upper);
            this.trace.watchdog_deadline_bounds_ns = [String(BigInt(this.trace.last_no_flight_ns) + 5000000000n), String(blocked + 5000000000n)];
        }
        this.snapshot('post_timed');
        const raw_pin = publish(this.config.raw_output, raw, 16 * 1024 * 1024);
        this.measurementPin = publish(this.directory + '/measurement-receipt.json', this.trace);
        return { status: 'measured', raw_pin, measurement_pin: this.measurementPin };
    }
    async settle() {
        if (this.consumer) {
            if (this.mode === 'healthy') {
                requireCondition(await this.consumer.flush(this.timeout()));
                publish(this.directory + '/snapshot-final.request', { requested_ns: String(ns()) });
                while (true) {
                    this.check();
                    const aggregate = readActorJson(this.directory + '/aggregate.json', true);
                    if (aggregate.request_ack === 'final') {
                        this.trace.final_aggregate = aggregate;
                        break;
                    }
                    await sleep(10);
                }
            }
            else {
                while (!['failed', 'closed'].includes(this.diagnostics().state)) {
                    this.check();
                    await sleep(10);
                }
            }
            this.snapshot('settled');
            requireCondition(await this.consumer.close(this.timeout()));
        }
        else
            this.snapshot('settled');
        this.snapshot('closed');
        const before = this.trace.snapshots.pre_timed.consumer, after = this.trace.snapshots.settled.consumer, closed = this.trace.snapshots.closed.consumer;
        this.trace.treatment_contract_satisfied = this.mode === 'disabled' ? before === null && after === null && closed === null : before.state === 'ready' && before.in_flight === 0 && before.buffer.queued === 0 && closed.cleanup_complete && closed.in_flight === 0 && (this.mode === 'healthy' ? after.state === 'ready' && after.submitted > before.submitted : after.state === 'failed' && after.reason === 'timeout' && this.trace.overlap);
        this.trace.cleanup_complete = this.mode === 'disabled' || closed.cleanup_complete;
        const { intervals, ...final } = this.trace;
        final.measurement_pin = this.measurementPin;
        const receipt_pin = publish(this.directory + '/actor-receipt.json', final);
        requireCondition(this.trace.treatment_contract_satisfied);
        return { status: 'settled', receipt_pin };
    }
}
const FAILURE_PHASES = new Set(['startup','bind-deadline','warmup','barrier','arm','measure','settle','close','unknown']);
const FAILURE_ROLES = Object.freeze({'telemetry_overhead_actor.mjs':'node-actor','telemetry_overhead_meter.mjs':'node-factory','telemetry-isolation.js':'sdk-isolation','telemetry.js':'sdk-telemetry','context-api.js':'sdk-context','broker-client.js':'sdk-broker'});
export function actorFailureFrame(error, phase) {
    const kind = error instanceof ActorSnapshotRace ? 'SnapshotRace' : error instanceof TypeError ? 'TypeError' : error instanceof RangeError ? 'RangeError' : error instanceof SyntaxError ? 'SyntaxError' : error instanceof Error ? 'Error' : 'Other';
    const frames = [];
    let capped = false;
    const stack = error instanceof Error ? error.stack : null;
    if (typeof stack === 'string' && stack.length <= 16384 && Buffer.byteLength(stack) <= 16384) {
        for (const line of stack.split('\n',65).slice(1)) {
            const match = /\/(telemetry_overhead_actor\.mjs|telemetry_overhead_meter\.mjs|telemetry-isolation\.js|telemetry\.js|context-api\.js|broker-client\.js):([0-9]{1,8}):[0-9]{1,8}\)?$/.exec(line);
            if (!match || Number(match[2]) === 0) continue;
            if (frames.length === 8) { capped = true; break; }
            frames.push({role: FAILURE_ROLES[match[1]], line: Number(match[2])});
        }
    } else if (typeof stack === 'string') capped = true;
    return {status:'actor-failed',witness:{schema:'cigar.telemetry-overhead.actor-failure.v1',phase:FAILURE_PHASES.has(phase)?phase:'unknown',type:kind,frames,frames_capped:capped,source_scope:'sanitized-rendered-stack-claim'}};
}
export async function main() {
    let phase = 'startup';
    try {
        const source = process.argv[2];
        const commands = input(), first = await commands.next();
        requireCondition(!first.done);
        const actor = new Actor();
        await actor.initialize(first.value, source);
        await emit({ status: 'ready', pid: process.pid, receipt: actor.trace });
        for await (const command of commands) {
            phase = FAILURE_PHASES.has(command.op) ? command.op : 'unknown';
            if (command.op === 'close') {
                await emit({ status: 'closed', actor: { pid: process.pid, birth: null } });
                break;
            }
            let value;
            switch (command.op) {
                case 'bind-deadline':
                    value = actor.bindDeadline(command);
                    break;
                case 'warmup':
                    value = await actor.warmup();
                    break;
                case 'barrier':
                    value = await actor.barrier();
                    break;
                case 'arm':
                    value = actor.arm();
                    break;
                case 'measure':
                    value = await actor.measure(command);
                    break;
                case 'settle':
                    value = await actor.settle();
                    break;
                default: throw Error('OverheadUnknownOperation');
            }
            await emit(value);
        }
    }
    catch (error) {
        await emit(actorFailureFrame(error, phase));
        process.exitCode = 1;
    }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
    await main();
