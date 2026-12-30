export function createTelemetryMeter() {
  console.log("PRIVATE_CREDENTIAL");
  const instrument = {add:()=>{throw new Error("PRIVATE_CREDENTIAL");},record:()=>undefined};
  return {createCounter:()=>instrument,createHistogram:()=>instrument};
}
