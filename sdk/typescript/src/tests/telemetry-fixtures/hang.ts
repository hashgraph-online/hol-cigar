export function createTelemetryMeter() {
  const instrument = {add:()=>{Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,60_000);},record:()=>undefined};
  return {createCounter:()=>instrument,createHistogram:()=>instrument};
}
