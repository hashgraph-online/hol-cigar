import {assertUniqueJsonKeys} from "./strict-json.js";
import {validateTelemetryBatch} from "./telemetry.js";
import type {LocalTelemetryBatch, TelemetryExportResult} from "./telemetry.js";

export const TELEMETRY_PROTOCOL = "cigar.telemetry-transport.v1";
export const MAX_TELEMETRY_BYTES = 512 * 1024;
export const integer = (value: unknown, max = Number.MAX_SAFE_INTEGER): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= max;
export const record = (value: unknown): value is Record<string,unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export const keys = (value: Record<string,unknown>, expected: readonly string[]) =>
  Object.keys(value).length === expected.length && expected.every(key=>Object.hasOwn(value,key));

export function decode(frame: unknown, limit = MAX_TELEMETRY_BYTES): unknown {
  if (!(frame instanceof Uint8Array) || frame.byteLength > limit) throw new Error("InvalidTelemetryFrame");
  try {
    const text = new TextDecoder("utf-8",{fatal:true}).decode(frame);
    assertUniqueJsonKeys(text); return JSON.parse(text) as unknown;
  } catch {throw new Error("InvalidTelemetryFrame");}
}
export function encodeBatch(id: number, batch: LocalTelemetryBatch): Uint8Array<ArrayBuffer> {
  if (!integer(id) || id === 0) throw new Error("InvalidTelemetryFrame");
  const data = validateTelemetryBatch(batch);
  const bytes = new TextEncoder().encode(JSON.stringify({protocol:TELEMETRY_PROTOCOL,kind:"batch",id,batch:data}));
  if (bytes.byteLength > MAX_TELEMETRY_BYTES) throw new Error("InvalidTelemetryFrame");
  return bytes;
}
export function validateResult(value: unknown, count: number): TelemetryExportResult {
  if (!record(value) || !keys(value,["schema","recorded","partial","discarded","circuit_open"]) ||
      value.schema !== "cigar.telemetry-export.v1" || !integer(value.recorded,count) ||
      !integer(value.partial,1) || !integer(value.discarded,count) || typeof value.circuit_open !== "boolean" ||
      value.recorded + value.partial + value.discarded !== count ||
      (!value.circuit_open && (value.partial !== 0 || value.discarded !== 0))) throw new Error("InvalidTelemetryResult");
  return value as unknown as TelemetryExportResult;
}
