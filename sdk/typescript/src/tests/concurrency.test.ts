import assert from "node:assert/strict";
import test from "node:test";
import {boundedMap} from "../concurrency.js";

test("bounded mapper preserves order and lazy admission",async()=>{
  let pulled=0,active=0,peak=0;
  function* source() {for(let i=0;i<100;i++) {pulled++;yield i;}}
  const stream=boundedMap(source(),async value=>{
    active++;peak=Math.max(peak,active);
    await new Promise(resolve=>setTimeout(resolve,1));active--;return value*2;
  },4);
  assert.equal((await stream.next()).value,0);
  assert.equal(pulled,4);
  const results=[0];for await(const value of stream) results.push(value);
  assert.deepEqual(results,Array.from({length:100},(_,i)=>i*2));
  assert.equal(peak,4);assert.equal(active,0);
});

test("failure stops admission and drains started work without retry",async()=>{
  let pulled=0,completed=0;
  const primary=new Error("task failure");
  function* source() {for(let i=0;i<100;i++) {pulled++;yield i;}}
  const stream=boundedMap(source(),async value=>{
    await new Promise(resolve=>setTimeout(resolve,1));completed++;
    if(value===0) throw primary;return value;
  },4);
  await assert.rejects(stream.next(),error=>error===primary);
  assert.equal(pulled,4);assert.equal(completed,4);
});
