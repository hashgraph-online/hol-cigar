/** Qualification probe imported through public exports in a fresh npm consumer. */
import {createHash} from "node:crypto";
import {closeSync, openSync, readFileSync, readSync, writeFileSync, writeSync} from "node:fs";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath, pathToFileURL} from "node:url";
import {LocalContextGraph, getLocalContextCapabilities} from "@hol-org/cigar/context";
import {LocalTelemetryBuffer} from "@hol-org/cigar/telemetry";
import {IsolatedTelemetryExporter} from "@hol-org/cigar/telemetry/isolation";

for (const name of ["prov", "ingestion", "telemetry", "telemetry/isolation", "examples/reference-apps"])
  await import(`@hol-org/cigar/${name}`);
const root=resolve(dirname(fileURLToPath(import.meta.resolve("@hol-org/cigar"))), "..");
const pkg=JSON.parse(readFileSync(join(root,"package.json"),"utf8"));
const capabilities=getLocalContextCapabilities();
const native=join(root,"native",capabilities.platform);
const manifest=JSON.parse(readFileSync(join(native,"manifest.json"),"utf8"));
const binary=join(native,capabilities.platform.startsWith("win32")?"cigar-context-worker.exe":"cigar-context-worker");
function digest() {
  const handle=openSync(binary,"r"),hash=createHash("sha256"),buffer=Buffer.alloc(1024*1024);
  try { let size; while((size=readSync(handle,buffer,0,buffer.length,null))) hash.update(buffer.subarray(0,size)); }
  finally { closeSync(handle); }
  return hash.digest("hex");
}
const before=digest();
let handshake;
{ await using graph=await LocalContextGraph.create("installed-artifact-probe"); handshake=graph.capabilities(); }
let failure;
const handle=openSync(binary,"r+"),original=Buffer.alloc(1);
try {
  if(readSync(handle,original,0,1,0)!==1) throw new Error("empty bundled worker");
  try {
    writeSync(handle,Buffer.from([original[0]^1]),0,1,0);
    try { await using graph=await LocalContextGraph.create("tampered-artifact-probe"); }
    catch(error) { failure=error.code; }
  } finally { writeSync(handle,original,0,1,0); }
} finally { closeSync(handle); }
const after=digest();
if(failure!=="WorkerIntegrity" || before!==after) throw new Error("integrity refusal or byte restoration failed");
const factory=join(dirname(fileURLToPath(import.meta.url)),"installed-meter.mjs");
writeFileSync(factory,"export function createTelemetryMeter(resource) { return {createCounter(){return {add(){}}},createHistogram(){return {record(){}}}}; }\n",{flag:"wx"});
const buffer=new LocalTelemetryBuffer(2);
buffer.record({operation:"compile",outcome:"ok",dispatch:"completed",total_ms:1,queue_us:1,service_us:1,pending:0});
const consumer=new IsolatedTelemetryExporter(buffer,{meterModule:pathToFileURL(factory),intervalMs:10});
try { if(!await consumer.flush(5000)) throw new Error("installed telemetry consumer did not flush"); }
finally { if(!await consumer.close(5000)) throw new Error("installed telemetry consumer did not close"); }
const isolated=consumer.diagnostics();
if(isolated.recorded!==1 || !isolated.cleanup_complete) throw new Error("installed telemetry disposition mismatch");
let optionalDependenciesAbsent=true;
for(const name of ["@opentelemetry/api","@opentelemetry/sdk-metrics"]) {
  try { import.meta.resolve(name); optionalDependenciesAbsent=false; } catch {}
}
console.log(JSON.stringify({schema:"cigar.installed-sdk-probe.v1",runtime:"node",runtime_version:process.versions.node,
  package_version:pkg.version,package_root:root,worker_path:binary,worker_sha256:before,manifest,capabilities,handshake,
  tamper_refusal:failure,restored_sha256:after,optional_dependencies_absent:optionalDependenciesAbsent,isolated_telemetry:isolated}));
