/** Optional PROV mapping; no remote client, parser dependency or authority import. */
import {createHash} from "node:crypto";
import type {LocalContextBroker, LocalContextClient} from "./broker.js";
import type {LocalBrokerContext, LocalBrokerSourceProvenance, LocalBrokerSourceRevision} from "./broker-types.js";
import {assertUniqueJsonKeys} from "./strict-json.js";

export const PROV_PROFILE = "cigar.prov.v1";
export const PROV_PREFIXES = Object.freeze({prov: "http://www.w3.org/ns/prov#", xsd: "http://www.w3.org/2001/XMLSchema#",
  cigar: "https://hashgraph-online.github.io/hol-cigar/ns/prov/v1#", record: "urn:cigar:prov:v1:"});
const SECTIONS = ["entity", "activity", "agent", "used", "wasGeneratedBy", "wasDerivedFrom", "wasAssociatedWith"] as const;
type Section = typeof SECTIONS[number];
type Attributes = Record<string, unknown>;
export type ProvDocument = {prefix: Record<string, string>} & Record<Section, Record<string, Attributes>>;
const RELATIONS: Record<string, Record<string, Section>> = {
  used: {"prov:activity": "activity", "prov:entity": "entity"},
  wasGeneratedBy: {"prov:entity": "entity", "prov:activity": "activity"},
  wasDerivedFrom: {"prov:generatedEntity": "entity", "prov:usedEntity": "entity"},
  wasAssociatedWith: {"prov:activity": "activity", "prov:agent": "agent"},
};
const KINDS: Record<string, readonly string[]> = {
  entity: ["cigar:SourceRevision", "cigar:EvidenceRange", "cigar:CompiledContext"],
  activity: ["cigar:SourceAdmission", "cigar:ContextCompilation"],
  agent: ["cigar:DeclaredAuthority", "cigar:DeclaredActor", "prov:SoftwareAgent"],
};
const DIGEST_FIELDS = ["domainDigest", "sourceDigest", "epochDigest", "nodeDigest", "documentDigest", "snapshotDigest", "upstreamRevisionDigest"];
const ASSERTIONS = ["native-checked-selection", "host-admitted-metadata", "application-declared", "software-identity-declared"];
const FIELDS: Record<string, readonly string[]> = {
  "cigar:SourceRevision": ["sourceDigest", "epochDigest", "version", "lineageIncomplete"],
  "cigar:EvidenceRange": ["nodeDigest", "sourceDigest", "documentDigest", "startLine", "endLine"],
  "cigar:CompiledContext": ["snapshotDigest", "lineageIncomplete"],
  "cigar:SourceAdmission": ["observedAtTime"], "cigar:ContextCompilation": [],
  "cigar:DeclaredAuthority": [], "cigar:DeclaredActor": [], "prov:SoftwareAgent": [],
};
const OPTIONAL_FIELDS: Record<string, readonly string[]> = {
  "cigar:SourceRevision": ["upstreamRevisionDigest", "origin"], "cigar:SourceAdmission": ["validUntilTime"],
};
const MAX_BYTES = 4 * 1024 ** 2, MAX_RECORDS = 4096, MAX_SOURCES = 256, MAX_CITATIONS = 512;
const HEX = /^[0-9a-f]{64}$/u, ID = /^record:[a-z]+_[0-9a-f]{64}$/u, RELATION_ID = /^_:r_[0-9a-f]{64}$/u;

export class ProvError extends Error {
  constructor(readonly code: string = "InvalidProvInput") { super(code); this.name = "ProvError"; }
}
function require(condition: unknown, code = "InvalidProvInput"): asserts condition {
  if (!condition) throw new ProvError(code);
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function exact(value: Record<string, unknown>, keys: readonly string[]): boolean {
  return Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}
function text(value: unknown): string {
  require(typeof value === "string" && value.length > 0 && Buffer.byteLength(value) <= 1024);
  for (const character of value) {
    const point = character.codePointAt(0) ?? 0;
    require(!(point >= 0xd800 && point <= 0xdfff) && (point >= 32 || "\n\r\t".includes(character)));
  }
  return value;
}
function integer(value: unknown, minimum = 0): number {
  require(typeof value === "number" && Number.isSafeInteger(value) && value >= minimum);
  return value;
}
function canonical(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (record(value)) return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonical(value[key])).join(",") + "}";
  return JSON.stringify(value);
}
function digest(value: unknown): string { return createHash("sha256").update(canonical(value)).digest("hex"); }
function id(domain: string, kind: string, ...parts: unknown[]): string {
  return `record:${kind}_${digest([PROV_PROFILE, domain, kind, ...parts])}`;
}
function empty(): ProvDocument {
  return {prefix: {...PROV_PREFIXES}, entity: {}, activity: {}, agent: {}, used: {}, wasGeneratedBy: {}, wasDerivedFrom: {}, wasAssociatedWith: {}};
}
function attrs(domain: string, kind: string, assertion: string, values: Attributes = {}): Attributes {
  return {"prov:type": {$: kind, type: "xsd:QName"}, "cigar:profile": PROV_PROFILE, "cigar:domainDigest": digest(domain),
    "cigar:assertion": assertion, ...Object.fromEntries(Object.entries(values).map(([key, value]) => ["cigar:" + key, value]))};
}
function put(document: ProvDocument, section: Section, identity: string, values: Attributes): void {
  require(!Object.hasOwn(document[section], identity) || canonical(document[section][identity]) === canonical(values), "InconsistentProvView");
  document[section][identity] = values;
  require(SECTIONS.reduce((sum, key) => sum + Object.keys(document[key]).length, 0) <= MAX_RECORDS, "ProvLimitExceeded");
}
function link(document: ProvDocument, section: Section, targets: Record<string, string>): void {
  const values = Object.fromEntries(Object.entries(targets).map(([key, value]) => ["prov:" + key, value]));
  put(document, section, "_:r_" + digest([section, values]), values);
}
function revision(value: unknown): LocalBrokerSourceRevision {
  require(record(value) && exact(value, ["epoch", "version"]));
  const epoch = text(value.epoch), version = value.version;
  require(typeof version === "string" && /^(?:0|[1-9][0-9]{0,19})$/u.test(version) && BigInt(version) <= 2n ** 64n - 1n);
  return {epoch, version};
}
function source(document: ProvDocument, domain: string, name: string, version: LocalBrokerSourceRevision,
  assertion: string, includeLabels: boolean): string {
  const identity = id(domain, "source", name, version);
  const values = attrs(domain, "cigar:SourceRevision", assertion, {sourceDigest: digest(name), epochDigest: digest(version.epoch),
    version: version.version, lineageIncomplete: assertion === "native-checked-selection"});
  if (includeLabels) values["prov:label"] = name;
  put(document, "entity", identity, values);
  return identity;
}
function agent(document: ProvDocument, domain: string, actor: string, kind: string, assertion: string, includeLabels: boolean): string {
  const identity = id(domain, "agent", kind, actor), values = attrs(domain, kind, assertion);
  if (includeLabels) values["prov:label"] = actor;
  put(document, "agent", identity, values);
  return identity;
}

/** Current-ticket citations only. Final recheck cannot erase copies after a later revocation. */
export async function exportContext(client: Pick<LocalContextClient, "explain" | "citations" | "sourceRevision">,
  context: LocalBrokerContext, options: Readonly<{expectedDomain: string; declaredActor?: string; includeLabels?: boolean}>): Promise<ProvDocument> {
  const domain = text(options.expectedDomain), includeLabels = options.includeLabels ?? false;
  require(typeof includeLabels === "boolean");
  if (options.declaredActor !== undefined) text(options.declaredActor);
  const snapshot = context.context.snapshot;
  require(snapshot.domain === domain, "ProvDomainMismatch");
  const ticket = text(context.ticket), snapshotId = text(snapshot.id), trace = await client.explain(ticket);
  require(trace.snapshot_id === snapshotId && trace.tokenizer === snapshot.tokenizer, "InconsistentProvView");
  const selected = new Set<string>();
  for (const step of trace.steps) for (const node of step.added_ids) {
    selected.add(text(node)); require(selected.size <= MAX_CITATIONS, "ProvLimitExceeded");
  }
  const document = empty(), compilation = id(domain, "compile", snapshotId), result = id(domain, "context", snapshotId);
  put(document, "activity", compilation, attrs(domain, "cigar:ContextCompilation", "native-checked-selection"));
  put(document, "entity", result, attrs(domain, "cigar:CompiledContext", "native-checked-selection", {snapshotDigest: digest(snapshotId), lineageIncomplete: true}));
  link(document, "wasGeneratedBy", {entity: result, activity: compilation});
  const compiler = agent(document, domain, "cigar.context-compiler", "prov:SoftwareAgent", "software-identity-declared", includeLabels);
  link(document, "wasAssociatedWith", {activity: compilation, agent: compiler});
  if (options.declaredActor !== undefined) {
    const declared = agent(document, domain, options.declaredActor, "cigar:DeclaredActor", "application-declared", includeLabels);
    link(document, "wasAssociatedWith", {activity: compilation, agent: declared});
  }
  const sources = new Map<string, string>();
  let count = 0;
  for (const node of [...selected].sort()) {
    const citations = await client.citations(ticket, node);
    require(Array.isArray(citations) && citations.length > 0, "InconsistentProvView");
    for (const citation of citations) {
      count++; require(count <= MAX_CITATIONS, "ProvLimitExceeded");
      require(record(citation) && exact(citation, ["node_id", "source", "document_digest", "start_line", "end_line"]));
      const name = text(citation.source);
      require(citation.node_id === node && typeof citation.document_digest === "string" && HEX.test(citation.document_digest));
      const start = integer(citation.start_line, 1), end = integer(citation.end_line, 1); require(end >= start);
      let parent = sources.get(name);
      if (parent === undefined) {
        require(sources.size < MAX_SOURCES, "ProvLimitExceeded");
        parent = source(document, domain, name, revision(await client.sourceRevision(name)), "native-checked-selection", includeLabels);
        sources.set(name, parent);
      }
      const identity = id(domain, "document", node, citation.document_digest, start, end, parent);
      const values = attrs(domain, "cigar:EvidenceRange", "native-checked-selection", {nodeDigest: digest(node), sourceDigest: digest(name),
        documentDigest: citation.document_digest, startLine: start, endLine: end});
      if (includeLabels) values["prov:label"] = node;
      put(document, "entity", identity, values);
      link(document, "wasDerivedFrom", {generatedEntity: identity, usedEntity: parent});
      link(document, "used", {activity: compilation, entity: identity});
      link(document, "wasDerivedFrom", {generatedEntity: result, usedEntity: identity});
    }
  }
  const final = await client.explain(ticket);
  require(final.snapshot_id === trace.snapshot_id && canonical(final.steps) === canonical(trace.steps)
    && final.tokenizer === trace.tokenizer, "InconsistentProvView");
  toProvJson(document, domain);
  return document;
}

function time(milliseconds: unknown): {$: string; type: string} {
  const value = integer(milliseconds); require(value <= 253402300799999);
  return {$: new Date(value).toISOString(), type: "xsd:dateTime"};
}
/** Explicit privileged host scope; unselected/historical lineage targets are omitted. */
export async function exportSources(broker: Pick<LocalContextBroker, "sourceRevision" | "provenance">, inputs: Iterable<string>,
  options: Readonly<{declaredDomain: string; includeLabels?: boolean}>): Promise<ProvDocument> {
  const domain = text(options.declaredDomain), includeLabels = options.includeLabels ?? false;
  require(typeof includeLabels === "boolean" && typeof inputs !== "string");
  const selected = new Set<string>();
  for (const input of inputs) {
    const name = text(input); require(!selected.has(name)); selected.add(name);
    require(selected.size <= MAX_SOURCES, "ProvLimitExceeded");
  }
  require(selected.size > 0);
  const document = empty(), versions = new Map<string, LocalBrokerSourceRevision>(), records = new Map<string, LocalBrokerSourceProvenance>(), entities = new Map<string, string>();
  for (const name of [...selected].sort()) {
    const version = revision(await broker.sourceRevision(name)), provenance = await broker.provenance(name);
    require(provenance !== null, "ProvUnavailable");
    versions.set(name, version); records.set(name, provenance);
    const entity = source(document, domain, name, version, "host-admitted-metadata", includeLabels);
    entities.set(name, entity);
    const values = document.entity[entity]; require(values !== undefined);
    values["cigar:upstreamRevisionDigest"] = digest(text(provenance.upstream_revision));
    values["cigar:origin"] = provenance.origin;
    const admission = id(domain, "admit", name, version), admissionAttrs = attrs(domain, "cigar:SourceAdmission", "host-admitted-metadata", {observedAtTime: time(provenance.observed_at_ms)});
    if (provenance.valid_until_ms !== null) admissionAttrs["cigar:validUntilTime"] = time(provenance.valid_until_ms);
    put(document, "activity", admission, admissionAttrs);
    const authority = agent(document, domain, text(provenance.authority), "cigar:DeclaredAuthority", "host-admitted-metadata", includeLabels);
    link(document, "wasGeneratedBy", {entity, activity: admission});
    link(document, "wasAssociatedWith", {activity: admission, agent: authority});
  }
  let incomplete = false;
  for (const [name, provenance] of records) {
    require(Array.isArray(provenance.derived_from) && provenance.derived_from.length <= 32);
    const entity = entities.get(name), version = versions.get(name); require(entity !== undefined && version !== undefined);
    for (const dependency of provenance.derived_from) {
      const target = text(dependency.source), expected = revision(dependency.revision), targetEntity = entities.get(target);
      if (targetEntity === undefined || canonical(versions.get(target)) !== canonical(expected)) { incomplete = true; continue; }
      link(document, "wasDerivedFrom", {generatedEntity: entity, usedEntity: targetEntity});
      link(document, "used", {activity: id(domain, "admit", name, version), entity: targetEntity});
    }
  }
  if (incomplete) for (const values of Object.values(document.entity)) values["cigar:lineageIncomplete"] = true;
  for (const [name, version] of versions) require(canonical(revision(await broker.sourceRevision(name))) === canonical(version), "InconsistentProvView");
  toProvJson(document, domain);
  return document;
}

function validate(document: unknown, expectedDomain: string): asserts document is ProvDocument {
  require(record(document) && exact(document, ["prefix", ...SECTIONS]));
  require(canonical(document.prefix) === canonical(PROV_PREFIXES));
  const domainDigest = digest(text(expectedDomain));
  let total = 0;
  for (const section of SECTIONS) {
    const values = document[section]; require(record(values)); total += Object.keys(values).length;
    require(total <= MAX_RECORDS, "ProvLimitExceeded");
    for (const [identity, attributes] of Object.entries(values)) {
      const relations = RELATIONS[section];
      require((relations === undefined ? ID : RELATION_ID).test(identity) && record(attributes));
      if (relations !== undefined) {
        require(exact(attributes, Object.keys(relations)));
        for (const [predicate, targetSection] of Object.entries(relations)) {
          const target = attributes[predicate], targets = document[targetSection];
          require(typeof target === "string" && record(targets) && Object.hasOwn(targets, target), "DanglingProvRelation");
        }
        continue;
      }
      const common = ["prov:type", "cigar:profile", "cigar:domainDigest", "cigar:assertion"];
      const allowed = [...common, "prov:label", "cigar:lineageIncomplete", "cigar:version", "cigar:startLine", "cigar:endLine",
        "cigar:observedAtTime", "cigar:validUntilTime", "cigar:origin", ...DIGEST_FIELDS.map(field => "cigar:" + field)];
      require(common.every(key => Object.hasOwn(attributes, key)) && Object.keys(attributes).every(key => allowed.includes(key)));
      const kind = attributes["prov:type"];
      require(record(kind) && exact(kind, ["$", "type"]) && kind.type === "xsd:QName" && typeof kind.$ === "string" && KINDS[section]?.includes(kind.$));
      const required = FIELDS[kind.$]!.map(field => "cigar:" + field);
      const specificAllowed = [...common, ...required, ...(OPTIONAL_FIELDS[kind.$] ?? []).map(field => "cigar:" + field), "prov:label"];
      require(required.every(key => Object.hasOwn(attributes, key)) && Object.keys(attributes).every(key => specificAllowed.includes(key)));
      require(attributes["cigar:profile"] === PROV_PROFILE && attributes["cigar:domainDigest"] === domainDigest, "ProvDomainMismatch");
      require(typeof attributes["cigar:assertion"] === "string" && ASSERTIONS.includes(attributes["cigar:assertion"]));
      for (const [key, value] of Object.entries(attributes)) {
        if (key === "prov:type") continue;
        if (DIGEST_FIELDS.map(field => "cigar:" + field).includes(key)) require(typeof value === "string" && HEX.test(value));
        else if (key === "cigar:lineageIncomplete") require(typeof value === "boolean");
        else if (key === "cigar:startLine" || key === "cigar:endLine") integer(value, 1);
        else if (key === "cigar:version") revision({epoch: "validation", version: value});
        else if (key === "cigar:observedAtTime" || key === "cigar:validUntilTime") {
          require(record(value) && exact(value, ["$", "type"]) && value.type === "xsd:dateTime" && typeof value.$ === "string"
            && /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u.test(value.$));
          const date = new Date(value.$); require(Number(value.$.slice(0, 4)) >= 1 && Number.isFinite(date.valueOf()) && date.toISOString() === value.$);
        } else text(value);
      }
      if (Object.hasOwn(attributes, "cigar:startLine") || Object.hasOwn(attributes, "cigar:endLine"))
        require(integer(attributes["cigar:startLine"], 1) <= integer(attributes["cigar:endLine"], 1));
      if (Object.hasOwn(attributes, "cigar:origin")) require(attributes["cigar:origin"] === "host" || attributes["cigar:origin"] === "reviewed_proposal");
    }
  }
  require(total > 0);
}

/** Canonical JSON for the supported submission profile; metadata carries no authority. */
export function toProvJson(document: ProvDocument, expectedDomain: string): string {
  validate(document, expectedDomain); const result = canonical(document) + "\n";
  require(Buffer.byteLength(result) <= MAX_BYTES, "ProvLimitExceeded"); return result;
}
/** Parse supported constructs as untrusted data. Foreign trusted labels never become grants. */
export function parseProvJson(payload: string | Uint8Array, expectedDomain: string): ProvDocument {
  try {
    require(typeof payload === "string" || payload instanceof Uint8Array);
    require((typeof payload === "string" ? Buffer.byteLength(payload) : payload.byteLength) <= MAX_BYTES, "ProvLimitExceeded");
    const source = typeof payload === "string" ? payload : new TextDecoder("utf-8", {fatal: true}).decode(payload);
    assertUniqueJsonKeys(source);
    const document: unknown = JSON.parse(source); validate(document, expectedDomain); return document;
  } catch (error) { if (error instanceof ProvError) throw error; throw new ProvError(); }
}

/** PROV-O RDF/Turtle, preserving entity/activity/agent IDs and unqualified edges. */
export function toTurtle(document: ProvDocument, expectedDomain: string): string {
  validate(document, expectedDomain); toProvJson(document, expectedDomain);
  const lines = Object.entries(PROV_PREFIXES).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([prefix, namespace]) => `@prefix ${prefix}: <${namespace}> .`);
  lines.push("");
  for (const section of ["entity", "activity", "agent"] as const) {
    for (const [identity, attributes] of Object.entries(document[section]).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
      lines.push(`${identity} a prov:${section[0]?.toUpperCase()}${section.slice(1)} .`);
      for (let [predicate, value] of Object.entries(attributes).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
        let rendered: string;
        if (predicate === "prov:type") { require(record(value)); predicate = "a"; rendered = String(value.$); }
        else if (record(value)) rendered = JSON.stringify(value.$) + "^^" + String(value.type);
        else rendered = JSON.stringify(value);
        lines.push(`${identity} ${predicate} ${rendered} .`);
      }
    }
  }
  const mappings: ReadonlyArray<readonly [Section, string, string, string]> = [
    ["used", "prov:activity", "prov:used", "prov:entity"], ["wasGeneratedBy", "prov:entity", "prov:wasGeneratedBy", "prov:activity"],
    ["wasDerivedFrom", "prov:generatedEntity", "prov:wasDerivedFrom", "prov:usedEntity"], ["wasAssociatedWith", "prov:activity", "prov:wasAssociatedWith", "prov:agent"],
  ];
  for (const [section, left, predicate, right] of mappings)
    for (const [, targets] of Object.entries(document[section]).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) lines.push(`${targets[left]} ${predicate} ${targets[right]} .`);
  const result = lines.join("\n") + "\n"; require(Buffer.byteLength(result) <= MAX_BYTES, "ProvLimitExceeded"); return result;
}

function interchangeDocument(document: unknown): unknown {
  require(record(document) && Object.keys(document).every(k => k === "prefix" || (SECTIONS as readonly string[]).includes(k))
    && Object.hasOwn(document,"prefix") && record(document.prefix));
  const prefixes = document.prefix;
  require(Object.hasOwn(prefixes,"cigar") && Object.hasOwn(prefixes,"record") &&
    Object.keys(prefixes).every(k => Object.hasOwn(PROV_PREFIXES,k) && prefixes[k] === PROV_PREFIXES[k as keyof typeof PROV_PREFIXES]));
  const result: Record<string, unknown> = {prefix:{...PROV_PREFIXES}};
  let total = 0;
  for (const section of SECTIONS) {
    const values = Object.hasOwn(document,section) ? document[section] : {}; require(record(values));
    total += Object.keys(values).length; require(total <= MAX_RECORDS,"ProvLimitExceeded");
    const output: Record<string, Attributes> = {}; result[section] = output;
    for (let [identity, original] of Object.entries(values)) {
      require(record(original)); const attributes = {...original};
      if (RELATIONS[section] !== undefined) {
        require(identity.length <= 130 && /^_:[A-Za-z][A-Za-z0-9_]{0,127}$/u.test(identity) && exact(attributes,Object.keys(RELATIONS[section]!)));
        identity = "_:r_" + digest([section,attributes]);
        require(!Object.hasOwn(output,identity),"DuplicateProvRelation");
      } else {
        require(ID.test(identity));
        for (const key of ["cigar:startLine","cigar:endLine"]) {
          const value = attributes[key];
          if (record(value)) {
            require(exact(value,["$","type"]) && typeof value.type === "string" && ["xsd:int","xsd:integer","xsd:long","xsd:positiveInteger","xsd:nonNegativeInteger"].includes(value.type)
              && typeof value.$ === "string" && value.$.length <= 33 && /^[+-]?[0-9]{1,32}$/u.test(value.$));
            const number = BigInt(value.$);
            require(number >= -BigInt(Number.MAX_SAFE_INTEGER) && number <= BigInt(Number.MAX_SAFE_INTEGER));
            if (value.type === "xsd:int") require(number >= -(2n**31n) && number < 2n**31n);
            if (value.type === "xsd:positiveInteger") require(number > 0n);
            if (value.type === "xsd:nonNegativeInteger") require(number >= 0n);
            attributes[key] = Number(number);
          }
        }
        const incomplete = attributes["cigar:lineageIncomplete"];
        if (record(incomplete)) {
          require(exact(incomplete,["$","type"]) && incomplete.type === "xsd:boolean" &&
            typeof incomplete.$ === "string" && ["true","false","1","0"].includes(incomplete.$));
          attributes["cigar:lineageIncomplete"] = incomplete.$ === "true" || incomplete.$ === "1";
        }
        for (const key of ["cigar:observedAtTime","cigar:validUntilTime"]) {
          const value = attributes[key]; if (value === undefined) continue;
          require(record(value) && exact(value,["$","type"]) && value.type === "xsd:dateTime" && typeof value.$ === "string" && value.$.length <= 40);
          const match = /^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})$/u.exec(value.$);
          require(match !== null); const fraction = match[2] ?? "";
          require(!/[1-9]/u.test(fraction.slice(3)));
          const local = match[1] + "." + fraction.slice(0,3).padEnd(3,"0") + "Z";
          const date = new Date(local);
          require(Number(local.slice(0,4)) >= 1 && Number.isFinite(date.valueOf()) && date.toISOString() === local);
          const offset = match[3]!;
          let minutes = 0;
          if (offset !== "Z") {
            const hours = Number(offset.slice(1,3)), remainder = Number(offset.slice(4));
            require(hours <= 14 && remainder <= 59 && (hours !== 14 || remainder === 0));
            minutes = (hours * 60 + remainder) * (offset[0] === "+" ? 1 : -1);
          }
          const normalized = new Date(date.valueOf() - minutes*60_000).toISOString();
          require(/^[0-9]{4}-/u.test(normalized) && Number(normalized.slice(0,4)) >= 1);
          attributes[key] = {$:normalized,type:"xsd:dateTime"};
        }
      }
      output[identity] = attributes;
    }
  }
  return result;
}

/** Untrusted supported semantic v1 import; never RDF/authority admission.
 * Named IDs survive; blank relation IDs rebuild deterministically. */
export function parseProvInterchangeJson(payload: string | Uint8Array, expectedDomain: string): ProvDocument {
  try {
    require(typeof payload === "string" || payload instanceof Uint8Array);
    require((typeof payload === "string" ? Buffer.byteLength(payload) : payload.byteLength) <= MAX_BYTES,"ProvLimitExceeded");
    const source = typeof payload === "string" ? payload : new TextDecoder("utf-8",{fatal:true}).decode(payload);
    assertUniqueJsonKeys(source);
    const document = interchangeDocument(JSON.parse(source)); validate(document,expectedDomain); return document;
  } catch (error) {if (error instanceof ProvError) throw error; throw new ProvError();}
}
