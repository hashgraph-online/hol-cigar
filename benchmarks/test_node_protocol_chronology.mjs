import test from 'node:test';
import assert from 'node:assert/strict';
import {ProtocolChronology,protocolDiagnostics} from './provider_study_protocol_client.mjs';
const ns=()=>process.hrtime.bigint();
const frame=row=>Buffer.from('@pc '+JSON.stringify(row,Object.keys(row).sort())+'\n');
test('actual async order and immutable tightened ends',async()=>{
 const trace=new ProtocolChronology(),outer=ns()+1000000000n,tight=outer-1000n,calls=[];
 await trace.run('open',outer,async()=>calls.push('open'));
 await trace.run('admit',tight,async()=>calls.push('admit'));
 assert.deepEqual(calls,['open','admit']);assert.deepEqual(trace.events.map(x=>x.e),[String(outer),String(outer),String(tight),String(tight)]);
});
test('deadline primary identity and last-started diagnostic',async()=>{
 const trace=new ProtocolChronology(),end=ns()-1n,primary=new Error('private');
 await assert.rejects(trace.run('admit',end,async()=>{throw primary;}),error=>error===primary);
 assert.deepEqual(trace.events.map(x=>x.b),['start','error']);assert.ok(trace.events.every(x=>x.e===String(end)));assert.ok(!JSON.stringify(trace.receipt()).includes('private'));
});
test('closed parser retains valid prefix before malformed tail',()=>{
 const row={p:'admit',q:0,s:'exchange',b:'start',t:'1',e:'2'};
 const result=protocolDiagnostics(Buffer.concat([frame(row),Buffer.from('@pc {"private":"offer"}\n')]));
 assert.deepEqual(result.events,[row]);assert.deepEqual(result.secondary_error_classes,['ProtocolDiagnosticInvalidTail']);assert.ok(!JSON.stringify(result).includes('offer'));
});
test('duplicate keys noncanonical and oversize never become diagnostics',()=>{
 for(const raw of [Buffer.from('@pc {"p":"open","p":"admit"}\n'),Buffer.from('@pc { "p":"open"}\n')])assert.equal(protocolDiagnostics(raw).events.length,0);
 assert.deepEqual(protocolDiagnostics(Buffer.alloc(4097)).secondary_error_classes,['ProtocolDiagnosticBound']);
 const row={p:'admit',q:0,s:'exchange',b:'start',t:'1',e:'2'},high=frame(row);high[0]|=128;assert.deepEqual(protocolDiagnostics(high).secondary_error_classes,['ProtocolDiagnosticInvalidPrefix']);
 for(const value of [1,['1']])for(const field of ['t','e']){const bad={...row,[field]:value};assert.equal(protocolDiagnostics(frame(bad)).events.length,0);assert.deepEqual(protocolDiagnostics(frame(bad)).secondary_error_classes,['ProtocolDiagnosticInvalidTail']);}
});
test('bounded chronology does not alter callback failure',async()=>{
 const trace=new ProtocolChronology();for(let n=0;n<80;n++)trace.event('open','start',ns()+1n);
 assert.ok(trace.events.length<=32&&trace.bytes<=4096);const primary=new Error('original');
 await assert.rejects(trace.run('admit',ns(),async()=>{throw primary;}),error=>error===primary);
});
