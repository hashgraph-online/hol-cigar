/** Structural actor contracts; no SDK/provider/native worker or study launched. */
import test from 'node:test';
import * as fs from 'node:fs';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Actor, encodedFrame, causalOverlap, readActorJson, ActorSnapshotRace, actorFailureFrame } from './telemetry_overhead_actor.mjs';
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

function raceFixture(run) {
    const directory=mkdtempSync(join(tmpdir(),'cigar-overhead-snapshot-'));
    try { run(directory); } finally { rmSync(directory,{recursive:true}); }
}
function realIO() {
    const fds=[];
    return {fds, lstatSync:fs.lstatSync, fstatSync:fs.fstatSync, readSync:fs.readSync,
        closeSync:fs.closeSync, openSync(...args){const fd=fs.openSync(...args);fds.push(fd);return fd;}};
}
function closed(io) {for(const fd of io.fds)assert.throws(()=>fs.fstatSync(fd));}
test('mutable aggregate retries real replacement between lstat and open; immutable refuses',()=>{
    for(const mutable of [true,false])raceFixture(directory=>{
        const path=join(directory,'aggregate.json'),next=join(directory,'next.json');
        fs.writeFileSync(path,'{"value":1}');fs.writeFileSync(next,'{"value":2}');
        const io=realIO(),open=io.openSync;let calls=0;
        io.openSync=(...args)=>{if(calls++===0)fs.renameSync(next,path);return open(...args);};
        if(mutable)assert.deepEqual(readActorJson(path,true,io),{value:2});
        else assert.throws(()=>readActorJson(path,false,io),/OverheadActorInputChanged/);
        assert.equal(calls,mutable?2:1);closed(io);
    });
});
test('mutable aggregate retries real unlinked FD and final lexical replacement',()=>{
    for(const boundary of ['read','lexical'])raceFixture(directory=>{
        const path=join(directory,'aggregate.json'),next=join(directory,'next.json');
        fs.writeFileSync(path,'{"value":1}');fs.writeFileSync(next,'{"value":2}');
        const io=realIO(),read=io.readSync,stat=io.fstatSync;let swapped=false,stats=0;
        io.readSync=(...args)=>{const n=read(...args);if(boundary==='read'&&!swapped){fs.renameSync(next,path);swapped=true;assert.equal(fs.fstatSync(args[0]).nlink,0);}return n;};
        io.fstatSync=(...args)=>{const value=stat(...args);if(boundary==='lexical'&&++stats===2){fs.renameSync(next,path);swapped=true;}return value;};
        assert.deepEqual(readActorJson(path,true,io),{value:2});assert.equal(io.fds.length,2);closed(io);
    });
});
test('mutable snapshot exhausts exactly three whole attempts and closes every FD',()=>raceFixture(directory=>{
    const path=join(directory,'aggregate.json');fs.writeFileSync(path,'{}');
    const io=realIO(),open=io.openSync;let attempts=0;
    io.openSync=(...args)=>{const next=join(directory,'next'+attempts++);fs.writeFileSync(next,'{}');fs.renameSync(next,path);return open(...args);};
    assert.throws(()=>readActorJson(path,true,io),ActorSnapshotRace);assert.equal(attempts,3);closed(io);
}));
test('invalid opened type size symlink and nonfinite JSON never become snapshot retries',()=>{
    for(const kind of ['directory','oversize','symlink','nonfinite'])raceFixture(directory=>{
        const path=join(directory,'aggregate.json');fs.writeFileSync(path,kind==='nonfinite'?'1e1000000':'{}');
        const io=realIO(),open=io.openSync;let attempts=0,reads=0;
        io.openSync=(...args)=>{attempts++;assert.ok(args[1]&fs.constants.O_NOFOLLOW);assert.ok(args[1]&fs.constants.O_NONBLOCK);
            if(kind==='directory'){fs.unlinkSync(path);fs.mkdirSync(path);}
            if(kind==='oversize')fs.writeFileSync(path,Buffer.alloc(4194305));
            if(kind==='symlink'){fs.unlinkSync(path);fs.symlinkSync('target',path);}
            return open(...args);};
        io.readSync=(...args)=>{reads++;return fs.readSync(...args);};
        assert.throws(()=>readActorJson(path,true,io));assert.equal(attempts,1);if(kind!=='nonfinite')assert.equal(reads,0);closed(io);
    });
});
test('actor failure frame retains only bounded enum and rendered source claims',()=>{
    const error=Error('private-message');error.stack='private-message\n'+Array(12).fill(' at f (file:///private/telemetry_overhead_actor.mjs:123:4)').join('\n');
    const frame=actorFailureFrame(error,'barrier');assert.equal(frame.status,'actor-failed');assert.equal(frame.witness.frames.length,8);assert.equal(frame.witness.frames_capped,true);
    assert.equal(frame.witness.source_scope,'sanitized-rendered-stack-claim');assert.ok(!encodedFrame(frame).includes('private'));
    error.stack='x'.repeat(16385);assert.equal(actorFailureFrame(error,'bogus').witness.phase,'unknown');assert.deepEqual(actorFailureFrame(error,'barrier').witness.frames,[]);
    assert.equal(actorFailureFrame('private-message','startup').witness.type,'Other');
});
