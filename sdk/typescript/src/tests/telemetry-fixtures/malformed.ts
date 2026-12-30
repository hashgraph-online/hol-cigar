import {parentPort} from "node:worker_threads";
export function createTelemetryMeter() {
  parentPort!.postMessage(new TextEncoder().encode('{"protocol":"cigar.telemetry-transport.v1","kind":"ready","kind":"ready"}'));
  return {createCounter:()=>({add:()=>undefined}),createHistogram:()=>({record:()=>undefined})};
}
