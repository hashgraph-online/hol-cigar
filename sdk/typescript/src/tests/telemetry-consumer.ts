/** Synthetic blocking Meter lives in a Worker and receives only a drained batch. */
import {parentPort, workerData} from "node:worker_threads";
import {OpenTelemetryBridge} from "../telemetry.js";

const signal = new Int32Array(workerData.signal as SharedArrayBuffer);
let first = true;
const instrument = {
  add:()=>{
    if (first) {
      first = false;
      parentPort!.postMessage("started");
      Atomics.wait(signal,0,0,5000);
    }
  },
  record:()=>undefined,
};
const bridge = new OpenTelemetryBridge({createCounter:()=>instrument,createHistogram:()=>instrument});
parentPort!.postMessage(bridge.recordBatch(workerData.batch as unknown));
