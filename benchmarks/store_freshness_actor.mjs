/** Synthetic finite-cap actor; explicit SDK/worker, no credentials emitted. */
import {readFileSync, realpathSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";

const body = readFileSync(0);
if (body.length > 1024 * 1024 || body.at(-1) !== 10) throw Error("BoundedConfigurationRequired");
const config = JSON.parse(body.toString("utf8"));
const {LocalContextBroker, LocalContextClient} = await import(pathToFileURL(realpathSync(join(config.sdk, "context-api.js"))).href);
const result = {status:"error", error_code:null, operations:[], sources:{}, owner_closed:false};
const codeFor = error => typeof error.code === "string" ? error.code : error.constructor.name;
let broker;
try {
  broker = await LocalContextBroker.create(config.domain, {
    workerPath:config.worker, timeoutMs:15000, graph:{max_documents:4},
    storage:{directory:config.directory, create_directory:config.mode === "populate"},
    ...(config.storage_mode === "sqlite-rows.v1" ? {storageMode:"sqlite-rows.v1"} : {})});
  if (config.mode === "populate") {
    let code = null;
    try { await broker.replaceSource("finite", await broker.sourceRevision("finite"), [config.document],
      {...config.provenance, observed_at_ms:1, valid_until_ms:2}); }
    catch (error) { code = codeFor(error); }
    result.operations.push({stage:"expired_admission", code});
    if (code !== "Stale" || (await broker.sourceRevision("finite")).version !== "0") throw Error("ExpiredAdmissionControl");
    await broker.replaceSource("finite", await broker.sourceRevision("finite"), [config.document], config.provenance);
  }
  result.sources.finite = {revision:await broker.sourceRevision("finite"), provenance:await broker.provenance("finite")};
  const client = new LocalContextClient(await broker.grant({id:"freshness-reader", allowed_sources:["finite"], policy_revision:"synthetic"},
    {limits:{max_proposal_documents:1}}), {timeoutMs:15000});
  let context, code = null;
  const started = Date.now();
  try { context = await client.compile({query:"", required:["finite-doc"], allowed:["finite-doc"], max_tokens:1024, max_blocks:1}); }
  catch (error) { code = codeFor(error); }
  const finished = Date.now();
  const documents = [];
  if (context) {
    try { for (const block of context.context.snapshot.blocks) for (const citation of block.citations) documents.push({text:block.text, citation}); }
    finally { await client.forgetTicket(context.ticket); }
  }
  result.operations.push({stage:"compile", code, started_at_ms:started, finished_at_ms:finished, documents});
  result.status = "ok";
} catch (error) { result.error_code = codeFor(error); }
finally {
  if (broker) {
    try { await broker.close(); result.owner_closed = true; }
    catch (error) { result.status = "error"; result.error_code = codeFor(error); }
  } else result.owner_closed = true;
}
process.stdout.write(JSON.stringify(result) + "\n");
process.exitCode = result.status === "ok" ? 0 : 1;
