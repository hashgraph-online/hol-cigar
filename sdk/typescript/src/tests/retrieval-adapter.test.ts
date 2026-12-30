import assert from "node:assert/strict";
import test from "node:test";
import { LocalContextError } from "../context.js";
import type { LocalDocument } from "../context-types.js";
import { lexicalCandidates } from "../retrieval.js";
const docs = ():LocalDocument[]=>[
  {id:"a",source:"shared",text:"alpha alpha alpha"},
  {id:"b",source:"shared",text:"alpha beta"},
  {id:"c",source:"shared",text:"beta unrelated alpha"},
];
test("BM25 length/frequency ordering and limit",()=>{
  const report = lexicalCandidates("alpha",docs(),{allowedSources:["shared"]});
  assert.deepEqual(report.candidates,["a","b","c"]); assert.equal(report.indexed_documents,3);
  assert.equal(report.indexed_bytes,docs().reduce((sum,value)=>sum+Buffer.byteLength(value.text),0));
  assert.deepEqual(lexicalCandidates("alpha",docs(),{allowedSources:["shared"],maxCandidates:2}).candidates,["a","b"]);
});
test("denied content cannot affect corpus statistics or be parsed",()=>{
  const baseline = lexicalCandidates("alpha",docs(),{allowedSources:["shared"]});
  const denied = [{id:"a",source:"private",text:"alpha ".repeat(100)}, {source:"private",text:null}] as unknown as LocalDocument[];
  assert.deepEqual(lexicalCandidates("alpha",[...docs(),...denied],{allowedSources:["shared"]}),baseline);
  assert.deepEqual(lexicalCandidates("alpha",docs(),{allowedSources:[]}).candidates,[]);
});
test("deterministic ties, empty corpus and documented ASCII profile",()=>{
  const tied = [{id:"z",source:"s",text:"same evidence"},{id:"a",source:"s",text:"same evidence"}];
  assert.deepEqual(lexicalCandidates("same",tied,{allowedSources:["s"]}).candidates,["a","z"]);
  assert.deepEqual(lexicalCandidates("same",tied.toReversed(),{allowedSources:["s"]}).candidates,["a","z"]);
  assert.equal(lexicalCandidates("same",[],{allowedSources:["s"]}).indexed_documents,0);
  assert.deepEqual(lexicalCandidates("λ",tied,{allowedSources:["s"]}).candidates,[]);
});
test("invalid/bounded inputs fail without source echo",()=>{
  const cases:[string,LocalDocument[],string[],number][] = [
    ["x".repeat(8193),docs(),["shared"],256],
    ["alpha",[{id:"private",source:"s",text:"x".repeat(1048577)}],["s"],256],
    ["alpha",[...docs(),docs()[0]!],["shared"],256],
    ["alpha",docs(),["shared"],true as unknown as number],
    ["alpha",[{id:"private",source:"s",text:"\ud800"}],["s"],256],
  ];
  for (const [query,documents,allowedSources,maxCandidates] of cases)
    assert.throws(()=>lexicalCandidates(query,documents,{allowedSources,maxCandidates}),
      (error:unknown)=>error instanceof LocalContextError && !error.message.includes("private"));
});
