/** Explicit application Meter factory runs only inside this isolated Worker. */
import {parentPort, workerData} from "node:worker_threads";
import {OpenTelemetryBridge} from "./telemetry.js";
import type {TelemetryMeter} from "./telemetry.js";
import {decode,integer,keys,record,TELEMETRY_PROTOCOL} from "./telemetry-wire.js";

const send = (message:Record<string,unknown>) => {
  const bytes = new TextEncoder().encode(JSON.stringify({protocol:TELEMETRY_PROTOCOL,...message}));
  parentPort!.postMessage(bytes,[bytes.buffer]);
};
let lastId = 0;
try {
  const module = await import(workerData.meterModule as string) as {createTelemetryMeter:(resource:unknown)=>Promise<TelemetryMeter>|TelemetryMeter};
  const bridge = new OpenTelemetryBridge(await module.createTelemetryMeter(Object.freeze(workerData.resource as object)));
  parentPort!.on("message",(frame:unknown)=>{
    try {
      const data = decode(frame);
      if (!record(data) || !keys(data,["protocol","kind","id","batch"]) || data.protocol !== TELEMETRY_PROTOCOL ||
          data.kind !== "batch" || !integer(data.id) || data.id <= lastId) throw new Error("InvalidTelemetryFrame");
      lastId = data.id;
      const result = bridge.recordBatch(data.batch);
      send({kind:"result",id:lastId,result});
    } catch {send({kind:"failed",reason:"protocol"}); parentPort!.close();}
  });
  send({kind:"ready"});
} catch {send({kind:"failed",reason:"startup"}); parentPort!.close();}
