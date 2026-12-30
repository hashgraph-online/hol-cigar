export function createTelemetryMeter():never {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,60_000);
  throw new Error("private");
}
