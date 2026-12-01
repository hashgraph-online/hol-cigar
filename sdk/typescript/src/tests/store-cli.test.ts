import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { watch } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { createHash } from "node:crypto";
import { LocalContextBroker, LocalBrokerError } from "../context-api.js";
import { runStoreCommand } from "../store-tools.js";

const cli = fileURLToPath(new URL("../store-cli.js",import.meta.url));
const success = {ok:true,result:{schema:"cigar.storage-maintenance.v1",mode:"sqlite-checkpoint.v1",
  verified:true,source_modified:false,evidence_sha256:"a".repeat(64)}};

function fixture(body: string): {worker: string; root: string} {
  const root = mkdtempSync(join(tmpdir(),"cigar-store-cli-"));
  const worker = join(root,"PRIVATE_WORKER");
  writeFileSync(worker,`#!${process.execPath}\nlet input="";for await(const chunk of process.stdin)input+=chunk;const request=JSON.parse(input);${body}\n`,{mode:0o700});
  chmodSync(worker,0o700);
  return {worker,root};
}
function invoke(worker: string, root: string, args: readonly string[] = []) {
  return spawnSync(process.execPath,[cli,"verify","--domain","synthetic","--source",join(root,"closed"),"--worker",worker,...args],
    {encoding:"utf8",timeout:5000,maxBuffer:65536});
}

test("malformed command prints usage without spawning",() => {
  for (const args of [["backup"],["verify","--domain","one","--domain","two","--source","/closed"],
    ["verify","--domain","one","--source"]]) {
    const child=spawnSync(process.execPath,[cli,...args],{encoding:"utf8",timeout:5000});
    assert.equal(child.status,2);assert.equal(child.stdout,"");assert.match(child.stderr,/Usage: cigar-store/);
  }
});
test("invalid path/deadline/limits fail before worker resolution",() => {
  for (const args of [["--source","relative"],["--destination","/new"],["--timeout","nan"],["--timeout","0"],
    ["--timeout","301"],["--max-journal-records","4097"],["--max-database-bytes","-1"]]) {
    // Build distinct options: duplicates are a syntax error, just as the installed CLI documents.
    const base=[cli,"verify","--domain","synthetic","--source",args[0]==="--source" ? args[1]! : "/closed"];
    if(args[0]!=="--source")base.push(...args);
    const child=spawnSync(process.execPath,base,{encoding:"utf8",timeout:5000});
    assert.equal(child.status,1);const report=JSON.parse(child.stdout);assert.equal(report.error_code,"InvalidInput");
    assert.equal(report.output_state,"not_started");assert.equal(report.source_modified,false);
  }
});
test("valid closed native result and filtered synthetic environment",{skip:process.platform==="win32"},() => {
  const {worker,root}=fixture(`if(process.env.CIGAR_SYNTHETIC_SECRET)process.exit(3);if(request.source.create_directory!==false)process.exit(4);console.log(JSON.stringify(${JSON.stringify(success)}));`);
  const child=spawnSync(process.execPath,[cli,"verify","--domain","synthetic","--source",join(root,"closed"),"--worker",worker],
    {encoding:"utf8",timeout:5000,env:{...process.env,CIGAR_SYNTHETIC_SECRET:"PRIVATE_SYNTHETIC_ONLY"}});
  assert.equal(child.status,0);const report=JSON.parse(child.stdout);assert.equal(report.status,"verified");
  assert.equal(report.activated,false);assert.equal(report.worker_stopped,true);assert.deepEqual(report.result,success.result);
});
for (const [name,body,code] of [
  ["duplicate keys",'console.log(\'{"ok":true,"ok":false}\');',"Transport"],
  ["escaped duplicate",'console.log(\'{"ok":true,"\\\\u006fk":false}\');',"Transport"],
  ["extra output",`console.log(JSON.stringify(${JSON.stringify(success)}));console.log("PRIVATE_DATA");`,"Transport"],
  ["oversized stdout",'process.stdout.write("x".repeat(65537));',"Transport"],
  ["oversized stderr",'process.stderr.write("PRIVATE_DATA".repeat(65537));',"Transport"],
  ["nonzero exit",`console.log(JSON.stringify(${JSON.stringify(success)}));process.exitCode=2;`,"Transport"],
  ["fake success",`console.log(JSON.stringify(${JSON.stringify({...success,result:{...success.result,verified:1}})}));`,"Transport"],
  ["wrong mode",`console.log(JSON.stringify(${JSON.stringify({...success,result:{...success.result,mode:"sqlite-rows.v1"}})}));`,"Transport"],
] as const) test(`unknown ${name} stops worker and preserves output uncertainty`,{skip:process.platform==="win32"},() => {
  const markerRoot=mkdtempSync(join(tmpdir(),"cigar-store-fault-entered-")), marker=join(markerRoot,"entered");
  const {worker,root}=fixture(`const fs=await import("node:fs");fs.writeFileSync(${JSON.stringify(marker)},"entered");${body}`);
  const child=invoke(worker,root,["--timeout","3"]);
  assert.equal(child.status,1);assert.equal(child.stderr,"");
  assertUnknownOutcome(child.stdout, code);
  assert.equal(readFileSync(marker,"utf8"),"entered");
});

function assertUnknownOutcome(stdout: string, code: string) {
  assert.ok(!stdout.includes("PRIVATE"));
  const report = JSON.parse(stdout);
  assert.equal(report.error_code, code);
  assert.equal(report.source_modified, null);
  assert.equal(report.output_state, "unverified_possible");
  assert.equal(report.retry, "reconcile_output");
  assert.equal(report.worker_stopped, true);
  assert.equal(report.activated, false);
}

test("unknown timeout stops worker and preserves output uncertainty", {skip: process.platform === "win32", timeout: 20_000}, async t => {
  const {worker, root} = fixture(`
    const fs = await import("node:fs");
    const pending = new URL("./entering", import.meta.url);
    fs.writeFileSync(pending, String(process.pid));
    fs.renameSync(pending, new URL("./entered", import.meta.url));
    setTimeout(() => {}, 15_000);
  `);
  t.after(() => rmSync(root, {recursive: true, force: true}));
  const stdout = t.mock.method(console, "log", () => {});
  const stderr = t.mock.method(console, "error", () => {});
  // Keep the real spawn, request, kill and reap. Advance only the command's clock after the worker reads stdin.
  const events = watch(root, {signal: AbortSignal.timeout(10_000)});
  t.mock.timers.enable({apis: ["setTimeout"]});
  const command = runStoreCommand(["verify", "--domain", "synthetic", "--source", join(root, "closed"),
    "--worker", worker, "--timeout", "1"]);
  let status: number;
  try {
    for await (const event of events) {
      if (event.filename === "entered") break;
    }
  } finally {
    t.mock.timers.tick(1_000);
    status = await command;
  }
  const pid = Number(readFileSync(join(root, "entered"), "utf8"));
  assert.ok(Number.isSafeInteger(pid) && pid > 0);
  assert.throws(() => process.kill(pid, 0), {code: "ESRCH"});
  assert.equal(status, 1);
  assert.equal(stderr.mock.callCount(), 0);
  assert.equal(stdout.mock.callCount(), 1);
  assertUnknownOutcome(stdout.mock.calls[0]!.arguments[0], "Timeout");
});

for (const mode of ["sqlite-checkpoint.v1","sqlite-rows.v1"] as const) {
  test(`actual ${mode} offline copies preserve evidence and historical receipt`,{skip:!process.env.CIGAR_TEST_WORKER},async () => {
    const worker=process.env.CIGAR_TEST_WORKER!;
    const root=mkdtempSync(join(tmpdir(),"cigar-store-native-"));
    const source=join(root,"source"),backup=join(root,"backup"),restored=join(root,"restored");
    const provenance={authority:"synthetic",upstream_revision:"one",observed_at_ms:1,valid_until_ms:null,
      origin:"host" as const,derived_from:[]};
    const doc={id:"fact",source:"docs",text:"Initial control.",start_line:11};
    const updated={...doc,text:"Updated control.\r\nCafé evidence.\n"};
    const broker=await LocalContextBroker.create("store-cli-fixture",{workerPath:worker,storageMode:mode,
      storage:{directory:source,create_directory:true,max_journal_records:3}});
    let identity: Awaited<ReturnType<typeof broker.prepareSourceDelta>>;
    let old: Awaited<ReturnType<typeof broker.sourceRevision>>;
    let proof: Awaited<ReturnType<typeof broker.sourceDeltaReceipt>>;
    try {
      assert.ok(broker.capabilities().capabilities.includes("source_delta_receipts.v1"));
      await broker.replaceSource("docs",await broker.sourceRevision("docs"),[doc],provenance);
      old=await broker.sourceRevision("docs");identity=await broker.prepareSourceDelta("docs",old,[updated],[],provenance);
      await broker.patchSourceChecked(identity,"docs",old,[updated],[],provenance);proof=await broker.sourceDeltaReceipt(identity);
      assert.equal(proof.status,"admitted");
      await broker.replaceSource("docs",await broker.sourceRevision("docs"),[updated],provenance);
      assert.equal((await broker.sourceRevision("docs")).version,"2");
      assert.deepEqual(await broker.sourceDeltaReceipt(identity),proof);
    } finally {await broker.close();}
    const hash=(directory: string)=>createHash("sha256").update(readFileSync(join(directory,"broker.sqlite3"))).digest("hex");
    const original=hash(source);
    const operate=(operation: string,input: string,output?: string)=>{
      const args=[cli,operation,"--domain","store-cli-fixture","--source",input,"--mode",mode,"--worker",worker];
      if(output)args.push("--destination",output);
      const child=spawnSync(process.execPath,args,{encoding:"utf8",timeout:10000,maxBuffer:65536});
      assert.equal(child.status,0,child.stdout);const report=JSON.parse(child.stdout);
      assert.equal(report.status,"verified");assert.equal(report.activated,false);assert.equal(report.worker_stopped,true);
      return report.result.evidence_sha256;
    };
    const digest=operate("verify",source);assert.equal(operate("backup",source,backup),digest);
    assert.equal(operate("restore",backup,restored),digest);assert.equal(hash(backup),original);
    const recovered=await LocalContextBroker.create("store-cli-fixture",{workerPath:worker,storageMode:mode,storage:{directory:restored}});
    try {
      assert.deepEqual(await recovered.sourceDeltaReceipt(identity),proof);
      const fresh=await recovered.sourceRevision("docs");assert.notEqual(fresh.epoch,old.epoch);assert.equal(fresh.version,"2");
      assert.deepEqual(await recovered.provenance("docs"),provenance);
      await assert.rejects(recovered.patchSourceChecked(identity,"docs",old,[updated],[],provenance),
        (error: unknown)=>error instanceof LocalBrokerError && error.code==="Conflict");
    } finally {await recovered.close();}
    if(mode==="sqlite-checkpoint.v1") {
      const migrated=join(root,"migrated");assert.equal(operate("migrate-to-rows",backup,migrated),digest);
      const rows=await LocalContextBroker.create("store-cli-fixture",{workerPath:worker,storageMode:"sqlite-rows.v1",storage:{directory:migrated}});
      try {
        assert.equal((await rows.sourceDeltaReceipt(identity)).status,"unknown");
        assert.equal((await rows.sourceRevision("docs")).version,"2");
        await assert.rejects(rows.patchSourceChecked(identity,"docs",old,[updated],[],provenance),
          (error: unknown)=>error instanceof LocalBrokerError && error.code==="Conflict");
      } finally {await rows.close();}
    }
    assert.equal(hash(source),original);assert.equal(hash(backup),original);
    // Preserve exact store paths for a separately invoked closed-state audit.
    if(process.env.CIGAR_STORE_AUDIT_JOURNAL) {
      const {appendFileSync}=await import("node:fs");
      appendFileSync(process.env.CIGAR_STORE_AUDIT_JOURNAL,JSON.stringify({mode,source,backup,restored,
        ...(mode==="sqlite-checkpoint.v1" ? {migrated:join(root,"migrated")} : {})})+"\n",{mode:0o600});
    }
  });
}
test("known native refusal still requires reconciliation and never retries",{skip:process.platform==="win32"},() => {
  const root=mkdtempSync(join(tmpdir(),"cigar-store-dispatch-")), marker=join(root,"count");
  const reply={ok:false,error:"Integrity",source_modified:false,output_state:"unverified_possible",retry:"reconcile_output"};
  const {worker,root:source}=fixture(`const fs=await import("node:fs");fs.appendFileSync(${JSON.stringify(marker)},"one\\n");console.log(JSON.stringify(${JSON.stringify(reply)}));`);
  const child=invoke(worker,source);assert.equal(child.status,1);const report=JSON.parse(child.stdout);
  assert.equal(report.error_code,"Integrity");assert.equal(report.source_modified,false);assert.equal(report.retry,"reconcile_output");
  assert.equal(readFileSync(marker,"utf8"),"one\n");
});
