/** Private graph fixture actor using one explicit SDK and worker; no credentials emitted. */
import {readFileSync, realpathSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

const body = readFileSync(0);
if (body.length > 1024 * 1024 || body.at(-1) !== 10) throw Error("BoundedConfigurationRequired");
const config = JSON.parse(body.toString("utf8"));
const {LocalContextBroker} = await import(pathToFileURL(realpathSync(join(config.sdk, "context-api.js"))).href);
const result = {status:"error", error_code:null, operations:[], sources:{}, owner_closed:false};
let broker;
let attemptedIndex = null, mutationEntered = false;
try {
  const options = {workerPath:config.worker, timeoutMs:15000,
    graph:{max_documents:config.max_documents},
    storage:{...config.storage_options, directory:config.directory, create_directory:config.mode === "populate"},
    ...(config.storage_mode === "sqlite-rows.v1" ? {storageMode:"sqlite-rows.v1"} : {})};
  broker = await LocalContextBroker.create(config.domain, options);
  for (const [index, operation] of (config.mode === "populate" ? config.operations : []).entries()) {
    attemptedIndex = index; mutationEntered = false;
    const before = {};
    for (const name of Object.keys(operation.before)) before[name] = await broker.sourceRevision(name);
    const versions = Object.fromEntries(Object.entries(before).map(([name, revision]) => [name, revision.version]));
    if (JSON.stringify(versions) !== JSON.stringify(operation.before)) throw Error("RegisteredPreconditionMismatch");
    let revisions;
    if (operation.op === "replace") {
      const provenance = {...operation.provenance, derived_from:[]};
      for (const dep of operation.provenance.derived_from) provenance.derived_from.push({source:dep.source,
        revision:{epoch:(await broker.sourceRevision(dep.source)).epoch, version:String(dep.version)}});
      mutationEntered = true;
      const reply = await broker.replaceSource(operation.source, before[operation.source], operation.documents, provenance);
      revisions = {[operation.source]:reply.revision};
    } else {
      mutationEntered = true;
      revisions = await broker.setEdge(operation.from, operation.to, operation.kind, operation.present, before);
    }
    result.operations.push({index, revisions});
    if (JSON.stringify(Object.fromEntries(Object.entries(revisions).map(([name, revision]) => [name, revision.version]))) !== JSON.stringify(operation.after))
      throw Error("RegisteredResultMismatch");
  }
  for (const name of config.sources) result.sources[name] = {revision:await broker.sourceRevision(name), provenance:await broker.provenance(name)};
  result.status = "ok";
} catch (error) {
  result.error_code = typeof error.code === "string" ? error.code : error.constructor.name;
  if (config.capture_mutation_failure === true && mutationEntered) result.operations.push({index:attemptedIndex,
    error_code:result.error_code, error_class:error.constructor.name,
    dispatched:error.dispatched === undefined ? "missing" : error.dispatched});
} finally {
  if (broker) {
    try { await broker.close(); result.owner_closed = true; }
    catch (error) { result.status = "error"; result.error_code = error.constructor.name; }
  } else result.owner_closed = true;
}
process.stdout.write(JSON.stringify(result) + "\n");
process.exitCode = result.status === "ok" ? 0 : 1;
