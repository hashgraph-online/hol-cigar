import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { LocalContextError, resolveLocalWorker } from "./local-runtime.js";

const BOUND = 65_536;
const MODES = ["sqlite-checkpoint.v1", "sqlite-rows.v1"];
const OPERATIONS = ["verify", "backup", "restore", "migrate-to-rows", "compact-copy"];
const COMPACT_CAPABILITY = "storage.compact-copy.v1";
const CODES = new Set(["InvalidInput", "Unavailable", "Quota", "Integrity", "Stale", "Conflict", "AccessDenied"]);
const USAGE = "Usage: cigar-store <verify|backup|restore|migrate-to-rows|compact-copy> --domain DOMAIN --source /absolute/closed/store " +
  "[--destination /absolute/new/output] [--mode sqlite-checkpoint.v1|sqlite-rows.v1] [--worker /absolute/trusted/worker] " +
  "[--timeout SECONDS] [--max-database-bytes N] [--max-checkpoint-bytes N] [--max-journal-records N]\n" +
  "Compact-copy only: [--max-cells 1..4000000 (default 4000000)] [--max-proof-bytes 65536..4294967296 (default 2147483648)].\n" +
  "Stop the broker owner first. Output is JSON. Copies require explicit activation; uncertain outputs require reconciliation.";

class Failure extends Error {
  constructor(readonly code: string, readonly started: boolean, readonly stopped = true, readonly known = false) {
    super(code);
  }
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function keys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  return Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));
}

/** Native messages are tiny fixed schemas; reject duplicate members as well as substituted values. */
function reply(raw: Buffer, operation: string, mode: string): Record<string, unknown> {
  const text = new TextDecoder("utf-8", {fatal:true}).decode(raw);
  const value: unknown = JSON.parse(text);
  // These closed schemas have no arrays or nested strings containing JSON punctuation.
  // JSON.parse validates syntax; every member token is then checked after unescaping.
  const seen = new Set<string>();
  const members = text.matchAll(/("(?:[^"\\]|\\.)*")\s*:/g);
  for (const match of members) {
    const key = JSON.parse(match[1]!) as string;
    if (seen.has(key)) throw new Error();
    seen.add(key);
  }
  if (!object(value)) throw new Error();
  if (value.ok === false) {
    if (!keys(value,["ok","error","source_modified","output_state","retry"]) || typeof value.error !== "string" ||
        !CODES.has(value.error) || value.source_modified !== false || value.output_state !== "unverified_possible" ||
        value.retry !== "reconcile_output") throw new Error();
    throw new Failure(value.error,true,true,true);
  }
  if (value.ok !== true || !keys(value,["ok","result"]) || !object(value.result)) throw new Error();
  const result = value.result;
  if (operation === "compact-copy") return compactResult(result,mode);
  const fields = ["schema","mode","verified","evidence_sha256","source_modified"];
  if (operation !== "verify") fields.push("activation","failed_output_policy");
  if (!keys(result,fields) || result.schema !== "cigar.storage-maintenance.v1" ||
      result.mode !== (operation === "migrate-to-rows" ? MODES[1] : mode) || result.verified !== true ||
      result.source_modified !== false || typeof result.evidence_sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(result.evidence_sha256) ||
      (operation !== "verify" && (result.activation !== "explicit" || result.failed_output_policy !== "retain and reject until verified"))) {
    throw new Error();
  }
  return result;
}

function compactResult(result: Record<string,unknown>,mode: string,limits={max_cells:4_000_000,max_proof_bytes:4*1024**3,max_database_bytes:2*1024**3}): Record<string,unknown> {
  const numeric=["cell_count","cell_bytes","page_size","source_page_count","source_freelist_count","output_page_count","output_freelist_count","source_file_bytes","output_file_bytes"];
  const hashes=["source_database_sha256","output_database_sha256","full_cells_sha256","evidence_sha256"];
  if(!keys(result,[...numeric,...hashes,"schema","capability","mode","verified","source_modified","activation","failed_output_policy"])||result.schema!=="cigar.storage-compact-result.v1"||result.capability!==COMPACT_CAPABILITY||result.mode!==mode||result.verified!==true||result.source_modified!==false||result.activation!=="explicit"||result.failed_output_policy!=="retain and reject until verified")throw new Error();
  if(numeric.some(key=>typeof result[key]!=="number"||!Number.isSafeInteger(result[key])||(result[key] as number)<0)||hashes.some(key=>typeof result[key]!=="string"||!/^[0-9a-f]{64}$/.test(result[key] as string)))throw new Error();
  if(result.page_size!==4096||(result.cell_count as number)<1||(result.cell_count as number)>4_000_000||(result.output_page_count as number)>(result.source_page_count as number)||result.output_freelist_count!==0)throw new Error();
  if((result.cell_count as number)>limits.max_cells||(result.cell_bytes as number)<=0||(result.cell_bytes as number)>limits.max_proof_bytes)throw new Error();
  for(const prefix of ["source","output"])if((result[`${prefix}_page_count`] as number)<=0||(result[`${prefix}_page_count`] as number)>Math.floor(limits.max_database_bytes/4096)||(result[`${prefix}_file_bytes`] as number)<=0||(result[`${prefix}_file_bytes`] as number)>limits.max_database_bytes||(result[`${prefix}_freelist_count`] as number)>(result[`${prefix}_page_count`] as number)||result[`${prefix}_file_bytes`]!==(result[`${prefix}_page_count`] as number)*4096)throw new Error();
  return result;
}

function compactCapability(raw: Buffer): void {
  const value: unknown=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
  if(!object(value)||!(keys(value,["schema","capability","supported"])||keys(value,["schema","supported"]))||value.schema!=="cigar.storage-compact-capabilities.v1"||typeof value.supported!=="boolean"||(Object.hasOwn(value,"capability")&&typeof value.capability!=="string"))throw new Error();
  // No repeated members, including escaped spellings, in this separate flat schema.
  const seen=new Set<string>();
  for(const match of raw.toString("utf8").matchAll(/("(?:[^"\\]|\\.)*")\s*:/g)){const key=JSON.parse(match[1]!) as string;if(seen.has(key))throw new Error();seen.add(key);}
  if(value.capability!==COMPACT_CAPABILITY||value.supported===false)throw new Failure("UnsupportedCapability",false);
}

export function executeStoreWorker(binary: string, frame: Buffer, timeout: number, flag="--broker-maintenance"): Promise<Buffer> {
  return new Promise((resolve,reject) => {
    const env: NodeJS.ProcessEnv = {};
    for (const key of ["PATH","HOME","TMPDIR","LANG","SYSTEMROOT"]) if (process.env[key] !== undefined) env[key] = process.env[key];
    let child: ReturnType<typeof spawn>;
    try { child = spawn(binary,[flag],{env,stdio:["pipe","pipe","pipe"],shell:false}); }
    catch { reject(new Failure("WorkerUnavailable",false)); return; }
    let failure: string | undefined, settled = false, started = false;
    let stdoutSize = 0, stderrSize = 0;
    const chunks: Buffer[] = [];
    let grace: ReturnType<typeof setTimeout> | undefined;
    const finish = (error: Failure | undefined, raw?: Buffer) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (grace) clearTimeout(grace);
      child.stdin?.destroy(); child.stdout?.destroy(); child.stderr?.destroy();
      if (error) reject(error); else resolve(raw!);
    };
    const stop = (code: string) => {
      if (settled || failure) return;
      failure = code;
      try { child.kill("SIGKILL"); } catch { /* Report uncertain cleanup after the grace deadline. */ }
      grace = setTimeout(() => finish(new Failure(code,started,child.exitCode !== null || child.signalCode !== null)),1000);
    };
    const timer = setTimeout(() => stop("Timeout"),timeout * 1000);
    child.once("spawn",() => { started = true; child.stdin!.end(frame); });
    child.once("error",() => { if (!started) finish(new Failure("WorkerUnavailable",false)); else stop("Transport"); });
    child.stdin!.on("error",() => stop("Transport"));
    child.stdout!.on("error",() => stop("Transport"));
    child.stderr!.on("error",() => stop("Transport"));
    child.stdout!.on("data",(raw: Buffer) => {
      stdoutSize += raw.length;
      if (stdoutSize > BOUND) stop("Transport"); else if (!failure) chunks.push(raw);
    });
    child.stderr!.on("data",(raw: Buffer) => { stderrSize += raw.length; if (stderrSize > BOUND) stop("Transport"); });
    child.once("close",(code,signal) => {
      if (failure || code !== 0 || signal !== null) finish(new Failure(failure ?? "Transport",started));
      else finish(undefined,Buffer.concat(chunks,stdoutSize));
    });
  });
}

/** Optional private-module I/O seam supports offline contract tests; default CLI uses real worker I/O. */
export async function runStoreCommand(argv: readonly string[], io={resolve:resolveLocalWorker,execute:executeStoreWorker}): Promise<number> {
  if (!argv.length || (argv.length === 1 && ["-h","--help"].includes(argv[0]!))) { console.log(USAGE); return 0; }
  const operation = argv[0]!, rest = argv.slice(1);
  const options = new Map<string,string>();
  const allowed = new Set(["--domain","--source","--destination","--mode","--worker","--timeout",
    "--max-database-bytes","--max-checkpoint-bytes","--max-journal-records","--max-cells","--max-proof-bytes"]);
  if (!OPERATIONS.includes(operation) || rest.length % 2) { console.error(USAGE); return 2; }
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i]!, value = rest[i+1]!;
    if (!allowed.has(key) || options.has(key)) { console.error(USAGE); return 2; }
    options.set(key,value);
  }
  if (!options.has("--domain") || !options.has("--source")) { console.error(USAGE); return 2; }
  try {
    const domain = options.get("--domain")!, source = options.get("--source")!, destination = options.get("--destination");
    const mode = options.get("--mode") ?? MODES[0]!;
    const timeout = Number(options.get("--timeout") ?? "30");
    const textValid = [...options.values()].every(value => !value.includes("\0") && Buffer.from(value).toString("utf8") === value);
    if (!textValid || !domain || Buffer.byteLength(domain) > 4096 || !isAbsolute(source) || !MODES.includes(mode) ||
        !Number.isFinite(timeout) || timeout <= 0 || timeout > 300 ||
        (operation === "verify") !== (destination === undefined) || (destination !== undefined && !isAbsolute(destination)) ||
        (operation === "migrate-to-rows" && mode !== MODES[0])) throw new Failure("InvalidInput",false);
    const bounds: Record<string,number> = {};
    for (const key of ["max-database-bytes","max-checkpoint-bytes","max-journal-records"]) {
      const raw = options.get("--"+key);
      if (raw === undefined) continue;
      const value = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value <= 0 ||
          (key === "max-journal-records" && value > 4096)) throw new Failure("InvalidInput",false);
      bounds[key.replaceAll("-","_")] = value;
    }
    const checkpointBytes=bounds.max_checkpoint_bytes??64*1024**2;
    const databaseBytes=bounds.max_database_bytes??256*1024**2;
    if(checkpointBytes<1024||checkpointBytes>512*1024**2||databaseBytes>2*1024**3||databaseBytes<2*checkpointBytes+65536)
      throw new Failure("InvalidInput",false);
    const proof: Record<string,number> = {};
    for(const [name,min,max,fallback]of [["max-cells",1,4_000_000,4_000_000],["max-proof-bytes",65536,4*1024**3,2*1024**3]] as const){
      const raw=options.get("--"+name),value=Number(raw??fallback);
      if(raw!==undefined&&(operation!=="compact-copy"||!/^\d+$/.test(raw)||!Number.isSafeInteger(value)||value<min||value>max))throw new Failure("InvalidInput",false);
      proof[name.replaceAll("-","_")]=value;
    }
    const request = {...(operation==="compact-copy"?{schema:"cigar.storage-compact-request.v1",required_capability:COMPACT_CAPABILITY,timeout_seconds:Math.ceil(timeout),...proof}:{operation:operation.replaceAll("-","_")}),domain,mode,
      source:{directory:source,create_directory:false,...bounds},
      ...(destination === undefined ? {} : {destination:{directory:destination,create_directory:true,...bounds}})};
    const frame = Buffer.from(JSON.stringify(request)+"\n");
    if (frame.length > BOUND) throw new Failure("InvalidInput",false);
    let binary: string;
    try { binary = io.resolve(options.get("--worker")); }
    catch (error) { throw new Failure(error instanceof LocalContextError ? error.code : "WorkerUnavailable",false); }
    let raw: Buffer;
    if(operation==="compact-copy"){
      const deadline=performance.now()+timeout*1000;
      try{compactCapability(await io.execute(binary,Buffer.alloc(0),timeout,"--broker-compact-capabilities"));}
      catch(error){throw new Failure(error instanceof Failure?error.code:"Transport",false,error instanceof Failure?error.stopped:true);}
      const remaining=(deadline-performance.now())/1000;
      if(remaining<=0)throw new Failure("Timeout",false);
      raw=await io.execute(binary,frame,remaining,"--broker-compact-copy");
    }else raw=await io.execute(binary,frame,timeout);
    let result: Record<string,unknown>;
    try { result = reply(raw,operation,mode);if(operation==="compact-copy")compactResult(result,mode,{max_cells:proof.max_cells!,max_proof_bytes:proof.max_proof_bytes!,max_database_bytes:Math.min(bounds.max_database_bytes??256*1024**2,2*1024**3)}); }
    catch (error) { if (error instanceof Failure) throw error; throw new Failure("Transport",true); }
    console.log(JSON.stringify({schema:operation==="compact-copy"?"cigar.store-compact-cli.v1":"cigar.store-cli.v1",status:"verified",operation,result,worker_stopped:true,activated:false}));
    return 0;
  } catch (error) {
    const failure = error instanceof Failure ? error : new Failure("Transport",true);
    console.log(JSON.stringify({schema:operation==="compact-copy"?"cigar.store-compact-cli.v1":"cigar.store-cli.v1",status:"error",operation,error_code:failure.code,
      source_modified:!failure.started || failure.known ? false : null,
      output_state:failure.started ? "unverified_possible" : "not_started",
      retry:failure.started ? "reconcile_output" : "correct_input",worker_stopped:failure.stopped,activated:false}));
    return 1;
  }
}
