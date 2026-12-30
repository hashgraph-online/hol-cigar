import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { LocalContextBroker, LocalContextClient, LocalContextError } from "../context-api.js";
import type { LocalBrokerSourceProvenance } from "../broker-types.js";
import { freshness, markdownBoundaries, prepareJsonl, prepareText } from "../ingestion.js";
const provenance: LocalBrokerSourceProvenance = { authority: "explicit-host", upstream_revision: "commit-1",
  observed_at_ms: 10, valid_until_ms: 30, origin: "host", derived_from: [] };
const options = () => process.env.CIGAR_TEST_WORKER ? {workerPath:process.env.CIGAR_TEST_WORKER} : {};

test("Markdown partition preserves exact CRLF citations and explicit scope", async () => {
  const text = "preamble\r\n# First\r\n```python\r\n# fake\r\n```\r\n## Second\r\nfact\r\n";
  assert.deepEqual(markdownBoundaries(text, 20), [25]);
  await using broker = await LocalContextBroker.create("ingestion-recipe", options());
  const prepared = await prepareText(broker, { id: "manual", source: "docs", start_line: 20, text }, provenance,
    { parser: "markdown-headings.v1" });
  assert.equal(prepared.documents.map((value) => value.text).join(""), text);
  assert.deepEqual(prepared.documents.map((value) => value.start_line), [20, 25]);
  assert.equal(prepared.content_sha256, createHash("sha256").update(text).digest("hex"));
  assert.equal((await broker.sourceRevision("docs")).version, "0");
  await broker.replaceSource("docs", await broker.sourceRevision("docs"), prepared.documents, {...provenance, valid_until_ms:null});
  const client = new LocalContextClient(await broker.grant({ id:"reader", allowed_sources:["docs"], policy_revision:"one" }));
  const result = await client.compile({ required:prepared.documents.map((value)=>value.id), max_tokens:1024 });
  const citations = result.context.snapshot.blocks.flatMap((block)=>block.citations);
  assert.deepEqual(citations.map((value)=>value.start_line), [20,25]);
  assert.ok(citations.every((value)=>value.source === "docs"));
  await client.forgetTicket(result.ticket);
});
test("explicit code boundaries preserve Unicode and citation ranges", async()=>{
  await using broker = await LocalContextBroker.create("code-recipe", options());
  const text = "# λ\ndef first():\n    pass\n\ndef second():\n    pass\n";
  const prepared = await prepareText(broker,{id:"code",source:"code",start_line:7,text},provenance,
    {parser:"explicit-lines.v1",starts:[11]});
  assert.deepEqual(prepared.documents.map((value)=>value.start_line),[7,11]);
  assert.equal(prepared.documents.map((value)=>value.text).join(""),text);
});
test("normalized JSONL digest binds bytes and host mapping",()=>{
  const text = '{"id":"item","text":"λ\\nvalue","start_line":40}\n';
  const prepared = prepareJsonl(text,{source:"authorized://fixture",provenance});
  assert.deepEqual(prepared.documents,[{id:"item",text:"λ\nvalue",start_line:40,source:"authorized://fixture"}]);
  assert.equal(prepared.content_sha256,createHash("sha256").update(text).digest("hex"));
  assert.equal(prepared.parser,"normalized-jsonl.v1");
});
for (const [index,text] of [
  '{"id":"a","id":"b","text":"private","start_line":1}',
  '{"id":"a","text":"private","start_line":1,"authority":"admin"}',
  '{"id":"a","text":"private","start_line":true}',
  '{"id":"a","text":"private","start_line":9007199254740992}',
  '{"id":"a","text":"private","start_line":1}\n{"id":"a","text":"new","start_line":2}',
  '{"id":"a","text":"\\ud800","start_line":1}',
].entries()) test(`ambiguous/authority-bearing JSONL rejection ${index}`,()=>{
  assert.throws(()=>prepareJsonl(text,{source:"docs",provenance}),
    (error:unknown)=>error instanceof LocalContextError && !error.message.includes("private") && !error.message.includes("admin"));
});
test("JSONL accepts long whitespace, escaped delimiters and reordered fields", () => {
  const text = 'quoted "value" \\ and λ\n'.repeat(4096);
  const raw = "\t".repeat(32768) + '{"te\\u0078t":' + JSON.stringify(text) +
    ',\t"start_line":7,"id":"ok"}\t\r\n';
  assert.deepEqual(prepareJsonl(raw, {source:"docs",provenance}).documents,
    [{text, start_line:7, id:"ok", source:"docs"}]);
});
test("JSONL rejects incomplete escapes, ambiguous keys and noncanonical numbers safely", () => {
  const prefix = '{"id":"row","text":"private';
  for (const raw of [
    "\t".repeat(65536) + "?",
    prefix + '\\"'.repeat(65536),
    prefix + "\\",
    prefix + '\\u00xz","start_line":1}',
    prefix + '\\q","start_line":1}',
    prefix + '\t","start_line":1}',
    prefix + '","\\u0069d":"duplicate"}',
    ...["01","0","-1","1.0","1e1","+1",'"3"',""].map(n => prefix + '","start_line":' + n + '}'),
    prefix + '","start_line":1} extra',
  ]) {
    assert.throws(() => prepareJsonl(raw,{source:"docs",provenance}),
      (err:unknown) => err instanceof LocalContextError && err.code === "InvalidInput" &&
        !err.message.includes("private"));
  }
});
test("host freshness boundaries and rollback remain explicit",()=>{
  assert.deepEqual([9,10,29,30].map((now)=>freshness(provenance,now)),["unknown","fresh","fresh","expired"]);
  assert.equal(freshness({...provenance,valid_until_ms:null},20),"unknown");
  assert.equal(freshness({...provenance,valid_until_ms:9},20),"unknown");
  assert.throws(()=>prepareJsonl("",{source:"docs",provenance:{...provenance,origin:"reviewed_proposal"}}));
});
test("bounded UTF-8 bytes, record count and line conventions",()=>{
  for (const text of ["λ".repeat(524289),"x".repeat(1048577),"# heading\rprivate"])
    assert.throws(()=>markdownBoundaries(text));
  const records = Array.from({length:4097},(_,index)=>JSON.stringify({id:`item-${index}`,text:"",start_line:1})).join("\n");
  assert.throws(()=>prepareJsonl(records,{source:"docs",provenance}),
    (error:unknown)=>error instanceof LocalContextError && error.code === "LimitExceeded");
  assert.deepEqual(prepareJsonl(" \n",{source:"docs",provenance}).documents,[]);
});
