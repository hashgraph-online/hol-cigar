import assert from "node:assert/strict";
import test from "node:test";
import {readFileSync, writeFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import type {LocalBrokerContext, LocalBrokerSourceProvenance, LocalBrokerSourceRevision, LocalSelectionExplanation, LocalCitation} from "../context-api.js";
import {LocalBrokerError, LocalContextBroker, LocalContextClient} from "../context-api.js";
import {exportContext, exportSources, parseProvJson, toProvJson, toTurtle, ProvError} from "../prov.js";

type Fixture = {domain: string; context: LocalBrokerContext; trace: LocalSelectionExplanation;
  citations: Record<string, LocalCitation[]>; revisions: Record<string, LocalBrokerSourceRevision>;
  provenance: Record<string, LocalBrokerSourceProvenance>};
const directory = process.env.CIGAR_PROV_FIXTURES;
// An explicit path lets isolated compiled artifacts use the same committed corpus.
const fixtures = directory ?? fileURLToPath(new URL("../../../fixtures/", import.meta.url));
const fresh = (): Fixture => JSON.parse(readFileSync(fixtures + "/prov-v1.json", "utf8")) as Fixture;
const domain = "prov-fixture";

class FixtureClient {
  calls: Array<readonly [string, string]> = [];
  constructor(readonly fixture: Fixture) {}
  async explain(ticket: string) {
    assert.equal(ticket, this.fixture.context.ticket); this.calls.push(["explain", ticket]);
    return structuredClone(this.fixture.trace);
  }
  async citations(ticket: string, node: string) {
    assert.equal(ticket, this.fixture.context.ticket); this.calls.push(["citations", node]);
    return structuredClone(this.fixture.citations[node]!);
  }
  async sourceRevision(source: string) {
    this.calls.push(["sourceRevision", source]); return structuredClone(this.fixture.revisions[source]!);
  }
}
class FixtureHost extends FixtureClient {
  async provenance(source: string) {
    this.calls.push(["provenance", source]); return structuredClone(this.fixture.provenance[source]!);
  }
}
async function documents(fixture: Fixture) {
  return {
    context: await exportContext(new FixtureClient(fixture), fixture.context, {expectedDomain: domain}),
    host_subset: await exportSources(new FixtureHost(fixture), ["public"], {declaredDomain: domain}),
    host_full: await exportSources(new FixtureHost(fixture), ["HIDDEN_SOURCE", "public"], {declaredDomain: domain}),
  };
}
test("paired golden JSON and Turtle preserve exact IDs, declarations and u64 revision", async () => {
  const expected = JSON.parse(readFileSync(fixtures + "/prov-v1-expected.json", "utf8")) as Record<string, {json: string; turtle: string}>;
  const actual: Record<string, {json: string; turtle: string}> = {};
  for (const [name, document] of Object.entries(await documents(fresh()))) {
    const json = toProvJson(document, domain);
    actual[name] = {json, turtle: toTurtle(document, domain)};
    assert.deepEqual(parseProvJson(new TextEncoder().encode(json), domain), document);
  }
  assert.deepEqual(actual, expected);
  if (process.env.CIGAR_TEST_PROV_OUTPUT) {
    writeFileSync(process.env.CIGAR_TEST_PROV_OUTPUT, JSON.stringify(actual), {flag: "wx"});
  }
});
test("restricted export never reads host provenance or hidden sources", async () => {
  const fixture = fresh(), client = new FixtureClient(fixture), host = new FixtureHost(fixture);
  const context = await exportContext(client, fixture.context, {expectedDomain: domain, declaredActor: "PRIVATE_EMPLOYEE"});
  const subset = await exportSources(host, ["public"], {declaredDomain: domain});
  assert.deepEqual(client.calls.filter(([call]) => call === "sourceRevision"), [["sourceRevision", "public"]]);
  assert.ok(host.calls.every(([, source]) => source === "public"));
  for (const value of [context, subset]) assert.ok(!/PRIVATE_|HIDDEN_SOURCE/u.test(toProvJson(value, domain)));
  assert.equal(Object.keys(subset.wasDerivedFrom).length, 0);
  assert.ok(Object.values(subset.entity).every(value => value["cigar:lineageIncomplete"] === true));
  const full = await exportSources(new FixtureHost(fixture), ["public", "HIDDEN_SOURCE"], {declaredDomain: domain});
  assert.equal(Object.keys(full.wasDerivedFrom).length, 1);
  assert.ok(Object.values(full.entity).every(value => value["cigar:lineageIncomplete"] === false));
});
test("historical dependency is omitted rather than rebound to a current revision", async () => {
  const fixture = fresh(); fixture.revisions.HIDDEN_SOURCE = {...fixture.revisions.HIDDEN_SOURCE!, version: "9"};
  const value = await exportSources(new FixtureHost(fixture), ["public", "HIDDEN_SOURCE"], {declaredDomain: domain});
  assert.equal(Object.keys(value.wasDerivedFrom).length, 0);
  assert.ok(Object.values(value.entity).every(attrs => attrs["cigar:lineageIncomplete"] === true));
});
test("labels require explicit opt-in and escape Unicode and quotes in Turtle", async () => {
  const fixture = fresh(), actor = 'employee "quoted"\nÅ👩';
  const value = await exportContext(new FixtureClient(fixture), fixture.context, {expectedDomain: domain, declaredActor: actor});
  assert.ok(Object.values(value.agent).every(attrs => !Object.hasOwn(attrs, "prov:label")));
  const labeled = await exportContext(new FixtureClient(fixture), fixture.context, {expectedDomain: domain, declaredActor: actor, includeLabels: true});
  assert.ok(Object.values(labeled.agent).some(attrs => attrs["prov:label"] === actor));
  assert.ok(toTurtle(labeled, domain).includes(JSON.stringify(actor)));
});
test("context final native recheck rejects selection changes", async () => {
  class ChangedClient extends FixtureClient {
    override async explain(ticket: string) {
      const trace = await super.explain(ticket);
      return this.calls.filter(([call]) => call === "explain").length > 1 ? {...trace, steps: []} : trace;
    }
  }
  const fixture = fresh();
  await assert.rejects(exportContext(new ChangedClient(fixture), fixture.context, {expectedDomain: domain}), /InconsistentProvView/u);
});
test("host final compare-and-swap rejects concurrent source changes", async () => {
  class ChangedHost extends FixtureHost {
    override async sourceRevision(source: string) {
      const revision = await super.sourceRevision(source);
      return this.calls.filter(([call]) => call === "sourceRevision").length > 1 ? {...revision, version: "2"} : revision;
    }
  }
  await assert.rejects(exportSources(new ChangedHost(fresh()), ["public"], {declaredDomain: domain}), /InconsistentProvView/u);
});
for (const mutation of ["secret", "domain", "namespace", "dangling", "wrong_target", "version", "line", "surrogate", "empty", "missing_field", "inconsistent_lines"]) {
  test(`untrusted profile rejects ${mutation}`, async () => {
    const document = (await documents(fresh())).context;
    const source = Object.values(document.entity).find(attrs => (attrs["prov:type"] as {$: string}).$ === "cigar:SourceRevision")!;
    const evidence = Object.values(document.entity).find(attrs => (attrs["prov:type"] as {$: string}).$ === "cigar:EvidenceRange")!;
    if (mutation === "secret") source["cigar:bearer"] = "PRIVATE_BEARER";
    else if (mutation === "domain") source["cigar:domainDigest"] = "0".repeat(64);
    else if (mutation === "namespace") document.prefix.record = "https://untrusted.invalid/";
    else if (mutation === "dangling") Object.values(document.used)[0]!["prov:entity"] = "record:source_" + "0".repeat(64);
    else if (mutation === "wrong_target") Object.values(document.used)[0]!["prov:entity"] = Object.keys(document.agent)[0];
    else if (mutation === "version") source["cigar:version"] = "18446744073709551616";
    else if (mutation === "line") evidence["cigar:startLine"] = 2 ** 53;
    else if (mutation === "missing_field") delete source["cigar:version"];
    else if (mutation === "inconsistent_lines") evidence["cigar:startLine"] = 5;
    else if (mutation === "surrogate") source["prov:label"] = "\ud800";
    else for (const section of Object.keys(document)) if (section !== "prefix") (document as unknown as Record<string, unknown>)[section] = {};
    assert.throws(() => parseProvJson(JSON.stringify(document), domain), ProvError);
  });
}
test("invalid admitted timestamp is refused on import", async () => {
  const document = (await documents(fresh())).host_subset;
  (Object.values(document.activity)[0]!["cigar:observedAtTime"] as {$: string}).$ = "1970-13-01T00:00:00.001Z";
  assert.throws(() => parseProvJson(JSON.stringify(document), domain), ProvError);
});
for (const payload of [new Uint8Array([255]), '{"prefix":{},"prefix":{}}', '{"a":NaN}', "{".repeat(10000), " ".repeat(4 * 1024 ** 2 + 1)]) {
  test("invalid UTF-8, duplicate, nonfinite, deep or oversized payload is refused", () => {
    assert.throws(() => parseProvJson(payload, domain), ProvError);
  });
}
for (const sources of [[], ["public", "public"], "public", Array.from({length: 257}, (_, index) => "x" + index)]) {
  test("host scope must be explicit unique and bounded", async () => {
    await assert.rejects(exportSources(new FixtureHost(fresh()), sources, {declaredDomain: domain}), ProvError);
  });
}
for (const change of ["revocation", "forgotten", "metadata", "foreign_ticket", "domain", "final_revocation"]) {
  test(`actual native authority is rechecked after ${change}`, async () => {
    const options = process.env.CIGAR_TEST_WORKER ? {workerPath: process.env.CIGAR_TEST_WORKER} : {};
    await using broker = await LocalContextBroker.create("prov-native", options);
    const hidden: LocalBrokerSourceProvenance = {authority: "PRIVATE_AUTHORITY", upstream_revision: "1", observed_at_ms: 1, valid_until_ms: null, origin: "host", derived_from: []};
    await broker.replaceSource("HIDDEN_SOURCE", await broker.sourceRevision("HIDDEN_SOURCE"), [{id: "secret", source: "HIDDEN_SOURCE", text: "PRIVATE_DOCUMENT_TEXT"}], hidden);
    const provenance: LocalBrokerSourceProvenance = {...hidden, derived_from: [{source: "HIDDEN_SOURCE", revision: await broker.sourceRevision("HIDDEN_SOURCE")}]};
    const docs = [{id: "note", source: "public", text: "selected evidence"}];
    await broker.replaceSource("public", await broker.sourceRevision("public"), docs, provenance);
    let client = new LocalContextClient(await broker.grant({id: "employee", allowed_sources: ["public"], policy_revision: "1"}));
    const other = new LocalContextClient(await broker.grant({id: "other", allowed_sources: ["public"], policy_revision: "1"}));
    let context = await client.compile({required: ["note"]});
    const exported = await exportContext(client, context, {expectedDomain: "prov-native"});
    assert.ok(!/PRIVATE_|HIDDEN_SOURCE/u.test(toProvJson(exported, "prov-native")));
    if (change === "revocation") await broker.revoke("employee");
    else if (change === "forgotten") await client.forgetTicket(context.ticket);
    else if (change === "metadata") await broker.replaceSource("public", await broker.sourceRevision("public"), docs, {...provenance, upstream_revision: "2"});
    else if (change === "foreign_ticket") client = other;
    else if (change === "domain") context = {...context, context: {...context.context, snapshot: {...context.context.snapshot, domain: "forged"}}};
    else {
      const original = client.sourceRevision.bind(client);
      client.sourceRevision = async source => { const value = await original(source); await broker.revoke("employee"); return value; };
    }
    await assert.rejects(exportContext(client, context, {expectedDomain: "prov-native"}), error => error instanceof LocalBrokerError || error instanceof ProvError);
  });
}
