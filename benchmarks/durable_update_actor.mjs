/** Private synthetic-only Node host actor; no credentials in output/argv. */
import {createHash} from "node:crypto";
import {readFileSync, realpathSync, writeFileSync} from "node:fs";
import {execFileSync} from "node:child_process";
import {pathToFileURL} from "node:url";
import {join} from "node:path";

function snapshotLabel(phase) {
  if (typeof phase !== "string" || !["steady", "maintenance", "pressure", "restored-closed"].includes(phase))
    throw Error("UnknownSnapshotPhase");
  return phase === "pressure" ? "storage-pressure" : phase;
}
if (process.argv[2] === "--snapshot-label-test") {
  if (process.argv.length !== 4) throw Error("SnapshotLabelTestArgumentRequired");
  const phases = JSON.parse(process.argv[3]);
  if (!Array.isArray(phases)) throw Error("SnapshotLabelTestArrayRequired");
  process.stdout.write(JSON.stringify(phases.map(snapshotLabel)) + "\n");
  process.exit(0);
}

const bytes = readFileSync(0);
if (bytes.length > 4 * 1024 * 1024 || bytes.at(-1) !== 10) throw Error("bounded actor configuration required");
const config = JSON.parse(bytes.toString("utf8"));
const entry = realpathSync(join(config.sdk, "context-api.js"));
const {LocalContextBroker, LocalContextClient, LocalBrokerConnection, LocalBrokerError} = await import(pathToFileURL(entry).href);
const birth = execFileSync("/bin/ps", ["-p", String(process.pid), "-o", "lstart="], {encoding:"utf8"}).trim();
if (!birth) throw Error("OS birth identity unavailable");
const raw = {process_identity:`${process.pid}:${createHash("sha256").update(birth).digest("hex")}`,
  updates:[], reads:[], restore:null, snapshots:[], peak_rss_bytes:null, sdk_loaded_from:entry,
  phase_actions:"bounded journal pruning/full edge-free state snapshots; pressure unexercised"};
const origin = process.hrtime.bigint();
const now = () => Number(process.hrtime.bigint() - origin);
const candidate = config.variant === "candidate";
const options = {workerPath:config.worker, timeoutMs:120000,
  graph:{max_documents:config.documents.length + 1},
  storage:{directory:config.directory, create_directory:true, max_journal_records:config.max_journal_records}, ...(candidate ? {storageMode:"sqlite-rows.v1"} : {})};
const domain = "durable-fixture";
const provenance = {authority:"durable-fixture", upstream_revision:"initial", observed_at_ms:1,
  valid_until_ms:null, origin:"host", derived_from:[]};
const documents = new Map(config.documents.map(document => [document.id, document]));
let broker;
const grant = (owner, id) => owner.grant({id, allowed_sources:["corpus", "small"], policy_revision:"fixture"},
  {limits:{max_proposal_documents:Math.min(256, config.documents.length + 1)}});
const statusFor = error => error instanceof LocalBrokerError && error.dispatched !== false && ["Transport", "Timeout"].includes(error.code) ? "unknown" : "error";
function capture(label) {
  const snapshotConfig = {database:join(config.directory, "broker.sqlite3"),
    output:join(config.output, `snapshot-${label}`), label, expected:config.phase_expectations[label],
    quiescence:{primary_status:"ok", reads_drained:true, proofs_drained:true, next_mutation_blocked:true}};
  const prefix = join(config.output, `snapshot-helper-${label}`);
  writeFileSync(`${prefix}.config.json`, JSON.stringify(snapshotConfig)+"\n", {flag:"wx"});
  let bytes;
  try {
    bytes = execFileSync(config.snapshot_python, ["-I", "-B", config.snapshot_helper], {
      input:JSON.stringify(snapshotConfig), timeout:120000, maxBuffer:128*1024,
      encoding:"utf8", env:{...process.env, PYTHONDONTWRITEBYTECODE:"1"}});
    writeFileSync(`${prefix}.stdout`, bytes, {flag:"wx"});
  } catch (error) {
    writeFileSync(`${prefix}.stdout`, error.stdout ?? "", {flag:"wx"});
    writeFileSync(`${prefix}.stderr`, error.stderr ?? "", {flag:"wx"});
    writeFileSync(`${prefix}.failure.json`, JSON.stringify({error:error.constructor.name, primary_mutation_retry:false})+"\n", {flag:"wx"});
    throw error;
  }
  const record = JSON.parse(bytes); raw.snapshots.push(record);
  if (record.status !== "verified-development-evidence") throw Error("independent snapshot refused");
}

async function evidence(owner, client) {
  const observed = [];
  const ids = [...documents.keys()].sort();
  for (let offset = 0; offset < ids.length; offset += 16) {
    const batch = ids.slice(offset, offset + 16);
    const context = await client.compile({query:"", required:batch, allowed:batch, max_tokens:16384, max_blocks:batch.length});
    try {
      const selected = new Set();
      for (const block of context.context.snapshot.blocks) for (const citation of block.citations) {
        const node = citation.node_id;
        if (!batch.includes(node) || selected.has(node) || block.text !== documents.get(node).text)
          throw Error("observed evidence differs from admitted intent");
        selected.add(node);
        observed.push({text:block.text, citation});
      }
      if (selected.size !== batch.length) throw Error("missing observed evidence");
    } finally { await client.forgetTicket(context.ticket); }
  }
  const sources = {};
  for (const source of ["corpus", "small"])
    sources[source] = {revision:await owner.sourceRevision(source), provenance:await owner.provenance(source)};
  return {documents:observed, sources};
}

async function read(client, phase) {
  const started = now();
  let context, status = "ok";
  try { context = await client.compile({query:"", required:[config.documents.at(-1).id], max_tokens:512, max_blocks:1}); }
  catch (error) { status = statusFor(error); }
  const finished = now();
  if (context) try { await client.forgetTicket(context.ticket); } catch { status = "error"; }
  return {phase, status, duration_ms:(finished - started)/1e6, started_ns:started, finished_ns:finished};
}

try {
  broker = await LocalContextBroker.create(domain, options);
  await broker.replaceSource("corpus", await broker.sourceRevision("corpus"), [...documents.values()], provenance);
  const connections = [];
  for (let index = 0; index < 4; index++) connections.push(await grant(broker, `reader-${index}`));
  const readers = connections.map(connection => new LocalContextClient(connection, {timeoutMs:120000}));
  const verifier = new LocalContextClient(await grant(broker, "verifier"), {timeoutMs:120000});
  for (const intent of config.intents) {
    const source = intent.source;
    const expected = await broker.sourceRevision(source);
    const normalized = {source, expected_version:expected.version, upserts:intent.upserts, removed:intent.removed, provenance:intent.provenance};
    const pending = intent.phase === "warmup" ? [] : readers.map(client => read(client, intent.phase));
    const started = now();
    let status = "ok";
    try {
      if (candidate) await broker.patchSource(source, expected, intent.upserts, intent.removed, intent.provenance);
      else {
        const replacement = new Map([...documents].filter(([, document]) => document.source === source));
        for (const document of intent.upserts) replacement.set(document.id, document);
        await broker.replaceSource(source, expected, [...replacement.values()], intent.provenance);
      }
    } catch (error) { status = statusFor(error); }
    const finished = now();
    raw.reads.push(...await Promise.all(pending));
    const observation = {index:intent.index, phase:intent.phase, intent:normalized, status,
      ack_ms:(finished - started)/1e6, started_ns:started, finished_ns:finished, application_bytes:null,
      physical_write_bytes:null, logical_byte_method:"unavailable", evidence:null,
      phase_us:{mutation_and_index:null, encode_and_hash:null, sqlite_statements:null, durable_commit:null, unattributed:null}};
    raw.updates.push(observation);
    if (status !== "ok") { raw.error_code = `PrimaryMutation${status[0].toUpperCase()}${status.slice(1)}`; break; }
    if (raw.reads.some(read => read.status !== "ok")) throw Error("read or ticket cleanup failed; snapshot forbidden");
    for (const document of intent.upserts) documents.set(document.id, document);
    if (candidate) {
      const diagnostics = await broker.storageDiagnostics();
      const commit = diagnostics.last_commit;
      if (!commit) throw Error("missing committed phase observation");
      observation.application_bytes = commit.application_bytes;
      observation.logical_byte_method = "native-logical";
      observation.phase_us = {mutation_and_index:diagnostics.mutation_and_index_us,
        encode_and_hash:commit.row_encode_and_hash_us, sqlite_statements:commit.sqlite_statements_us,
        durable_commit:commit.durable_commit_us, unattributed:commit.unattributed_us ?? null};
    }
    observation.evidence = await evidence(broker, verifier);
    if ([13, 25, 37].includes(intent.index)) capture(snapshotLabel(intent.phase));
  }
  if (raw.updates.length === config.intents.length && raw.updates.at(-1).status === "ok") {
    const oldContext = await verifier.compile({query:"", required:[config.documents.at(-1).id], max_tokens:512});
    const oldEpoch = broker.capabilities().epoch;
    const oldConfig = connections[0].export();
    await broker.close();
    const started = now();
    broker = await LocalContextBroker.create(domain, options);
    const finished = now();
    const fresh = new LocalContextClient(await grant(broker, "restored-verifier"), {timeoutMs:120000});
    const restored = {status:"ok", duration_ms:(finished - started)/1e6, evidence:await evidence(broker, fresh),
      fresh_authority:broker.capabilities().epoch !== oldEpoch, old_grant_refused:false, old_ticket_refused:false};
    raw.restore = restored;
    const oldClient = new LocalContextClient(LocalBrokerConnection.fromConfig({...oldConfig, port:broker.capabilities().port}), {timeoutMs:5000});
    try { await oldClient.compile({query:"", max_tokens:512}); }
    catch (error) { restored.old_grant_refused = error instanceof LocalBrokerError && error.code === "Transport" && error.dispatched === false; }
    try { await fresh.explain(oldContext.ticket); }
    catch (error) { restored.old_ticket_refused = error instanceof LocalBrokerError && error.code === "AccessDenied"; }
  }
} catch (error) { raw.error_code = `Actor${error instanceof LocalBrokerError ? error.code : error.constructor.name}`; }
finally {
  if (broker) {
    try {
      // Both selected SDKs await their actual native child's close event.
      await broker.close();
      if (!raw.error_code && raw.restore) capture("restored-closed");
    } catch (error) { raw.cleanup_error = error.constructor.name; }
  }
}
process.stdout.write(JSON.stringify(raw) + "\n");
