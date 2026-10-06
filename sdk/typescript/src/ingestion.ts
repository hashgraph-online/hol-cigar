/** Bounded explicit-input preparation. Host admission and authorization remain explicit. */
import { createHash } from "node:crypto";
import type { LocalContextBroker } from "./broker.js";
import type { LocalBrokerSourceProvenance } from "./broker-types.js";
import { LocalContextError } from "./context.js";
import type { LocalDocument } from "./context-types.js";

const MAX_BYTES = 1024 * 1024;
const MAX_DOCUMENTS = 4096;
export interface PreparedSource {
  readonly schema: "cigar.prepared-source.v1";
  readonly source: string;
  readonly content_sha256: string;
  readonly parser: string;
  readonly documents: readonly LocalDocument[];
  readonly provenance: LocalBrokerSourceProvenance;
}
function invalid(): never { throw new LocalContextError("InvalidInput"); }
function textBytes(value: string): Buffer {
  if (typeof value !== "string" || !value.isWellFormed()) invalid();
  if (value.length > MAX_BYTES) throw new LocalContextError("LimitExceeded");
  const data = Buffer.from(value, "utf8");
  if (data.length > MAX_BYTES) throw new LocalContextError("LimitExceeded");
  if (value.replaceAll("\r\n", "").includes("\r")) invalid();
  return data;
}
function sourceInput(source: string, provenance: LocalBrokerSourceProvenance): void {
  if (typeof source !== "string" || !source || !source.isWellFormed() || Buffer.byteLength(source) > 4096 || provenance.origin !== "host") invalid();
}
function line(value: number): boolean { return Number.isSafeInteger(value) && value >= 1; }
export function markdownBoundaries(text: string, startLine = 1): number[] {
  textBytes(text);
  if (!line(startLine)) invalid();
  let fence: { marker: string; length: number } | undefined;
  const headings: number[] = [];
  for (const [offset, raw] of text.split("\n").entries()) {
    const current = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    const match = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(current);
    if (match) {
      const marker = match[1]!; const tail = match[2]!;
      if (!fence) {
        if (marker[0] !== "`" || !tail.includes("`")) fence = { marker: marker[0]!, length: marker.length };
      } else if (marker[0] === fence.marker && marker.length >= fence.length && !tail.trim()) fence = undefined;
      continue;
    }
    if (!fence && /^ {0,3}#{1,6}(?:[ \t]+|$)/.test(current)) headings.push(startLine + offset);
  }
  const starts = headings.slice(1);
  if (starts.length >= MAX_DOCUMENTS || starts.some((value) => !line(value))) throw new LocalContextError("LimitExceeded");
  return starts;
}
export async function prepareText(broker: LocalContextBroker, document: LocalDocument,
  provenance: LocalBrokerSourceProvenance,
  options: { parser: "markdown-headings.v1"; starts?: never } | { parser: "explicit-lines.v1"; starts: readonly number[] },
): Promise<PreparedSource> {
  const data = textBytes(document.text); sourceInput(document.source, provenance);
  const start = document.start_line ?? 1;
  if (!line(start) || !line(start + document.text.split("\n").length - 1)) invalid();
  let starts: readonly number[];
  if (options.parser === "markdown-headings.v1") {
    if (options.starts !== undefined) invalid();
    starts = markdownBoundaries(document.text, document.start_line ?? 1);
  } else if (options.parser === "explicit-lines.v1" && Array.isArray(options.starts)) starts = options.starts;
  else invalid();
  if (starts.length >= MAX_DOCUMENTS) throw new LocalContextError("LimitExceeded");
  const documents = await broker.chunksAtLines(document, starts);
  return { schema: "cigar.prepared-source.v1", source: document.source,
    content_sha256: createHash("sha256").update(data).digest("hex"), parser: options.parser, documents, provenance };
}

/** Strict flat record parser rejects duplicate keys rather than JSON.parse last-key-wins. */
function record(raw: string): { id: string; text: string; start_line: number } {
  // JSONL profile permits only a flat object with string/string/number fields.
  const token = /[ \t\r]*(?:([{}:,])|("(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*")|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?))/gy;
  let offset = 0;
  const next = (): string => {
    token.lastIndex = offset; const match = token.exec(raw);
    if (!match) invalid(); offset = token.lastIndex;
    return match[1] ?? match[2] ?? match[3]!;
  };
  if (next() !== "{") invalid();
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (let count = 0; count < 3; count++) {
    const keyToken = next(); if (!keyToken.startsWith('"')) invalid();
    const key = JSON.parse(keyToken) as string;
    if (Object.hasOwn(result, key) || !["id", "text", "start_line"].includes(key) || next() !== ":") invalid();
    const value = next();
    if (key === "start_line" ? value.startsWith('"') || !/^[0-9]+$/.test(value) : !value.startsWith('"')) invalid();
    result[key] = JSON.parse(value) as unknown;
    if (next() !== (count === 2 ? "}" : ",")) invalid();
  }
  if (!/^[ \t\r]*$/.test(raw.slice(offset))) invalid();
  if (typeof result.id !== "string" || typeof result.text !== "string" || typeof result.start_line !== "number") invalid();
  return { id: result.id, text: result.text, start_line: result.start_line };
}
export function prepareJsonl(text: string, options: { source: string; provenance: LocalBrokerSourceProvenance }): PreparedSource {
  const data = textBytes(text); sourceInput(options.source, options.provenance);
  const documents: LocalDocument[] = []; const seen = new Set<string>();
  for (const raw of text.split("\n")) {
    if (!raw.trim()) continue;
    if (documents.length >= MAX_DOCUMENTS) throw new LocalContextError("LimitExceeded");
    const value = record(raw);
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(value.id) || seen.has(value.id) || !line(value.start_line)) invalid();
    textBytes(value.text);
    if (!line(value.start_line + value.text.split("\n").length - 1)) invalid();
    seen.add(value.id); documents.push({ ...value, source: options.source });
  }
  return { schema: "cigar.prepared-source.v1", source: options.source,
    content_sha256: createHash("sha256").update(data).digest("hex"), parser: "normalized-jsonl.v1",
    documents, provenance: options.provenance };
}
export function freshness(provenance: LocalBrokerSourceProvenance, nowMs: number): "fresh" | "expired" | "unknown" {
  const observed = provenance.observed_at_ms; const until = provenance.valid_until_ms;
  if (!Number.isSafeInteger(nowMs) || nowMs < 0 || !Number.isSafeInteger(observed) || observed < 0 || nowMs < observed) return "unknown";
  if (until === null || !Number.isSafeInteger(until) || until <= observed) return "unknown";
  return nowMs >= until ? "expired" : "fresh";
}
