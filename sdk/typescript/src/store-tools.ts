import { spawn } from "node:child_process";
import { isAbsolute } from "node:path";
import { LocalContextError, resolveLocalWorker } from "./local-runtime.js";

const BOUND = 65_536;
const MODES = ["sqlite-checkpoint.v1", "sqlite-rows.v1"];
const OPERATIONS = ["verify", "backup", "restore", "migrate-to-rows"];
const CODES = new Set(["InvalidInput", "Unavailable", "Quota", "Integrity", "Stale", "Conflict", "AccessDenied"]);
const USAGE = "Usage: cigar-store <verify|backup|restore|migrate-to-rows> --domain DOMAIN --source /absolute/closed/store " +
  "[--destination /absolute/new/output] [--mode sqlite-checkpoint.v1|sqlite-rows.v1] [--worker /absolute/trusted/worker] " +
  "[--timeout SECONDS] [--max-database-bytes N] [--max-checkpoint-bytes N] [--max-journal-records N]\n" +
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

function execute(binary: string, frame: Buffer, timeout: number): Promise<Buffer> {
  return new Promise((resolve,reject) => {
    const env: NodeJS.ProcessEnv = {};
    for (const key of ["PATH","HOME","TMPDIR","LANG","SYSTEMROOT"]) if (process.env[key] !== undefined) env[key] = process.env[key];
    let child: ReturnType<typeof spawn>;
    try { child = spawn(binary,["--broker-maintenance"],{env,stdio:["pipe","pipe","pipe"],shell:false}); }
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

export async function runStoreCommand(argv: readonly string[]): Promise<number> {
  if (!argv.length || (argv.length === 1 && ["-h","--help"].includes(argv[0]!))) { console.log(USAGE); return 0; }
  const operation = argv[0]!, rest = argv.slice(1);
  const options = new Map<string,string>();
  const allowed = new Set(["--domain","--source","--destination","--mode","--worker","--timeout",
    "--max-database-bytes","--max-checkpoint-bytes","--max-journal-records"]);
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
    const request = {operation:operation.replaceAll("-","_"),domain,mode,
      source:{directory:source,create_directory:false,...bounds},
      ...(destination === undefined ? {} : {destination:{directory:destination,create_directory:true,...bounds}})};
    const frame = Buffer.from(JSON.stringify(request)+"\n");
    if (frame.length > BOUND) throw new Failure("InvalidInput",false);
    let binary: string;
    try { binary = resolveLocalWorker(options.get("--worker")); }
    catch (error) { throw new Failure(error instanceof LocalContextError ? error.code : "WorkerUnavailable",false); }
    const raw = await execute(binary,frame,timeout);
    let result: Record<string,unknown>;
    try { result = reply(raw,operation,mode); }
    catch (error) { if (error instanceof Failure) throw error; throw new Failure("Transport",true); }
    console.log(JSON.stringify({schema:"cigar.store-cli.v1",status:"verified",operation,result,worker_stopped:true,activated:false}));
    return 0;
  } catch (error) {
    const failure = error instanceof Failure ? error : new Failure("Transport",true);
    console.log(JSON.stringify({schema:"cigar.store-cli.v1",status:"error",operation,error_code:failure.code,
      source_modified:!failure.started || failure.known ? false : null,
      output_state:failure.started ? "unverified_possible" : "not_started",
      retry:failure.started ? "reconcile_output" : "correct_input",worker_stopped:failure.stopped,activated:false}));
    return 1;
  }
}
