import {types} from "node:util";

export class FrameEncodingError extends Error {
  constructor(readonly code: "InvalidInput" | "LimitExceeded") { super(code); }
}

/** Encode plain JSON with bounded chunks, without invoking input hooks. */
export function encodeFrame(value: unknown, limit: number, poll: () => void, omitPolicy?: object): Buffer {
  const chunks: Buffer[] = [];
  let length = 0;
  const ancestors = new Set<object>();
  let pending = Buffer.allocUnsafe(Math.min(256, limit));
  let used = 0;
  const invalid = (): never => { throw new FrameEncodingError("InvalidInput"); };
  function emit(text: string): void {
    poll();
    const bytes = Buffer.byteLength(text, "utf8");
    if (bytes > limit - length) throw new FrameEncodingError("LimitExceeded");
    // Each emitted fragment holds complete code points. Keep it in one chunk
    // so Buffer.write never truncates a multibyte character at a boundary.
    if (bytes > pending.length - used) {
      if (used) chunks.push(pending.subarray(0, used));
      pending = Buffer.allocUnsafe(Math.min(limit - length, Math.max(4096, bytes)));
      used = 0;
    }
    used += pending.write(text, used, bytes, "utf8");
    length += bytes;
  }
  function string(text: string): void {
    if (text.length > limit - length) throw new FrameEncodingError("LimitExceeded");
    emit('"');
    let run = "";
    for (let index = 0; index < text.length; index++) {
      const code = text.charCodeAt(index);
      let part = text[index]!;
      if (code === 34) part = '\\"';
      else if (code === 92) part = "\\\\";
      else if (code === 8) part = "\\b";
      else if (code === 12) part = "\\f";
      else if (code === 10) part = "\\n";
      else if (code === 13) part = "\\r";
      else if (code === 9) part = "\\t";
      else if (code < 32) part = `\\u${code.toString(16).padStart(4, "0")}`;
      else if (code >= 0xd800 && code <= 0xdbff) {
        const next = text.charCodeAt(index + 1);
        if (next >= 0xdc00 && next <= 0xdfff) part += text[++index]!;
        else part = `\\u${code.toString(16)}`;
      } else if (code >= 0xdc00 && code <= 0xdfff) part = `\\u${code.toString(16)}`;
      run += part;
      if (run.length >= 1024) { emit(run); run = ""; }
    }
    if (run) emit(run);
    emit('"');
  }
  function visit(item: unknown, depth: number): void {
    poll();
    if (depth > 128) invalid();
    if (item === null) { emit("null"); return; }
    if (typeof item === "string") { string(item); return; }
    if (typeof item === "boolean") { emit(item ? "true" : "false"); return; }
    if (typeof item === "number") {
      if (!Number.isSafeInteger(item)) invalid();
      emit(String(item)); return;
    }
    if (typeof item !== "object" || types.isProxy(item)) invalid();
    const object = item as object;
    const array = Array.isArray(object);
    const prototype: unknown = Object.getPrototypeOf(object);
    if (array ? prototype !== Array.prototype : prototype !== null && prototype !== Object.prototype) invalid();
    if (Object.getOwnPropertyDescriptor(object, "toJSON")) invalid();
    if (prototype && Object.getOwnPropertyDescriptor(prototype, "toJSON")) invalid();
    if (array && Object.getOwnPropertyDescriptor(Object.prototype, "toJSON")) invalid();
    if (ancestors.has(object)) invalid();
    ancestors.add(object);
    try {
      emit(array ? "[" : "{");
      let first = true;
      if (array) {
        const size = (object as unknown[]).length;
        if (size > limit - length) throw new FrameEncodingError("LimitExceeded");
        for (let index = 0; index < size; index++) {
          if (!first) emit(","); first = false;
          const descriptor = Object.getOwnPropertyDescriptor(object, String(index));
          if (descriptor && !("value" in descriptor)) invalid();
          if (!descriptor && (Object.getOwnPropertyDescriptor(Array.prototype, String(index)) ||
              Object.getOwnPropertyDescriptor(Object.prototype, String(index)))) invalid();
          visit(descriptor?.value ?? null, depth + 1);
        }
      } else {
        for (const key in object) {
          if (object === omitPolicy && key === "selection_policy") continue;
          const descriptor = Object.getOwnPropertyDescriptor(object, key);
          if (!descriptor?.enumerable) continue;
          if (!("value" in descriptor)) invalid();
          if (descriptor.value === undefined) continue;
          if (!first) emit(","); first = false;
          string(key); emit(":"); visit(descriptor.value, depth + 1);
        }
      }
      emit(array ? "]" : "}");
    } finally { ancestors.delete(object); }
  }
  visit(value, 0); poll();
  if (chunks.length === 0) return pending.subarray(0, used);
  if (used) chunks.push(pending.subarray(0, used));
  return Buffer.concat(chunks, length);
}
