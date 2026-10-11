// Standard installed-package regression; no runtime permission repair or worker override.
import assert from "node:assert/strict";
import {assertMinimumNode,assertWorkerMode} from "./native-install-guards.mjs";
import {execFileSync} from "node:child_process";
import {mkdtempSync,readFileSync,writeFileSync,lstatSync,readdirSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,isAbsolute} from "node:path";
import {createHash} from "node:crypto";
import {gunzipSync} from "node:zlib";
const temporary=mkdtempSync(join(tmpdir(),"cigar-native-install-"));
try {
 assertMinimumNode(process.versions.node);
 assert.equal(process.env.CIGAR_TEST_WORKER,undefined,"bundled-worker qualification forbids an override");
 const packageJson=JSON.parse(readFileSync("package.json","utf8"));
 const platforms=JSON.parse(readFileSync(new URL("../../native-platforms.v1.json",import.meta.url),"utf8")).platforms;
 const expected=platforms.map(p=>`native/${p.id}/${p.executable}`);
 assert.deepEqual(packageJson.publishConfig.executableFiles,expected);
 assert.equal(packageJson.scripts.postinstall,undefined);
 const args=process.argv.slice(2);assert.ok(args.length===0||(args.length===2&&args[0]==="--archive"&&isAbsolute(args[1])));
 const output=args.length===0?execFileSync("pnpm",["pack","--pack-destination",temporary],{encoding:"utf8"}):args[1];
 const archive=output.trim().split("\n").at(-1);assert.ok(archive);
 const archivePath=isAbsolute(archive)?archive:join(temporary,archive);
 const archiveStat=lstatSync(archivePath);assert.ok(archiveStat.isFile()&&!archiveStat.isSymbolicLink()&&archiveStat.size<=64*1024**2);
 const compressed=readFileSync(archivePath);assert.equal(compressed.length,archiveStat.size);
 const tar=gunzipSync(compressed,{maxOutputLength:512*1024**2});
 const archived=new Map();
 for(let offset=0;offset+512<=tar.length;) {
  const header=tar.subarray(offset,offset+512);if(header.every(v=>v===0))break;
  const text=(start,len)=>header.subarray(start,start+len).toString("utf8").replace(/\0.*$/s,"");
  const prefix=text(345,155),name=(prefix?prefix+"/":"")+text(0,100);
  const octal=(start,len)=>{const value=text(start,len).trim();assert.match(value,/^[0-7]+$/);return Number.parseInt(value,8);};
  const checksum=octal(148,8);let computed=0;for(let i=0;i<512;i++)computed+=i>=148&&i<156?32:header[i];assert.equal(checksum,computed);
  assert.ok(!name.startsWith("/")&&!name.split("/").includes(".."));
  const length=octal(124,12),mode=octal(100,8);assert.ok(Number.isSafeInteger(length)&&length>=0&&offset+512+length<=tar.length);
  if(expected.some(p=>name==='package/'+p)) {assert.ok(!archived.has(name));const declared=platforms.find(p=>name===`package/native/${p.id}/${p.executable}`);assert.ok(declared);assertWorkerMode(declared.id,mode);assert.ok(header[156]===48||header[156]===0);archived.set(name,{mode,sha256:createHash('sha256').update(tar.subarray(offset+512,offset+512+length)).digest('hex')});}
  offset+=512+Math.ceil(length/512)*512;
 }
 assert.ok(archived.size>0);
 execFileSync("npm",["init","-y"],{cwd:temporary,stdio:"ignore"});
 execFileSync("npm",["install",archivePath],{cwd:temporary,stdio:"inherit"});
 const installed=join(temporary,"node_modules","@hol-org","cigar");
 for(const platform of readdirSync(join(installed,"native"))) {
  const metadata=platforms.find(p=>p.id===platform);assert.ok(metadata);
  const relative=`native/${platform}/${metadata.executable}`,path=join(installed,relative),stat=lstatSync(path);
  assert.ok(stat.isFile()&&!stat.isSymbolicLink());
  assertWorkerMode(metadata.id,stat.mode&0o7777);
  const digest=createHash('sha256').update(readFileSync(path)).digest('hex');
  assert.equal(digest,archived.get('package/'+relative)?.sha256);
  const manifest=JSON.parse(readFileSync(join(installed,'native',platform,'manifest.json'),'utf8'));
  assert.equal(manifest.sha256,digest);assert.equal(manifest.core_version,'0.15.0');assert.equal(manifest.protocol,'cigar.context-worker.v1');assert.equal(manifest.target,metadata.target);
 }
 const runner=join(temporary,"native-reference-check.mjs");
 const fixtureURL=new URL("../../fixtures/reference-apps-v1.json",import.meta.url).href;
 writeFileSync(runner,"import assert from \"node:assert/strict\";\nimport test from \"node:test\";\nimport {runReferenceApp} from \"@hol-org/cigar/examples/reference-apps\";\nimport {readFileSync} from \"node:fs\";\nconst fixture=JSON.parse(readFileSync(new URL(FIXTURE_URL),\"utf8\"));\nfunction selected(value) {\n  const evidence=value;\n  return new Set(evidence.blocks.flatMap(block=>block.citations.map(citation=>citation.node_id)));\n}\nfor(const application of [\"department\",\"engineering\",\"launch\"]) test(`reference ${application}`,async()=>{\n  const value=await runReferenceApp(application,fixture,undefined);\n  const again=await runReferenceApp(application,fixture,undefined);\n  const stable=(result)=>Object.fromEntries(Object.entries(result).filter(([key])=>!key.startsWith(\"prov_\")));\n  assert.deepEqual(stable(value.result),stable(again.result));\n  const result=value.result;\n  if(application===\"department\") {\n    assert.deepEqual(selected(result.evidence),new Set([\"leave\",\"exception\"]));\n    assert.deepEqual(selected(result.hr_evidence),new Set([\"payroll\"]));\n    assert.equal(result.reviewed,\"release\");assert.equal(result.unreviewed,\"abstain\");assert.equal(result.unsupported,\"abstain\");\n    assert.equal(result.private_denial,\"RequiredUnavailable\");assert.equal(result.revoked_denial,\"Transport\");\n    assert.equal(result.revoke_applied,true);assert.equal(result.revoked_dispatched,false);\n    assert.equal(result.stale_denial,\"Stale\");assert.equal(result.expired_denial,\"Stale\");\n    assert.ok(!JSON.stringify(result.evidence).includes(\"SYNTHETIC_PRIVATE\"));\n  } else if(application===\"engineering\") {\n    assert.deepEqual(selected(result.evidence),new Set(fixture.engineering.documents.map(doc=>doc.id)));\n    assert.equal(result.reviewed,\"release\");assert.equal(result.unsupported,\"abstain\");\n    assert.equal(result.stale_denial,\"Stale\");assert.equal(result.cas_denial,\"Conflict\");\n    assert.equal(result.budget_denial,\"BudgetUnsatisfiable\");\n    assert.deepEqual(result.delta,{inserted:0,replaced:1,removed:0,unchanged:0});\n  } else {\n    assert.equal(result.workers,3);assert.equal(result.agents,6);assert.equal(result.external_effects,0);\n    assert.equal(result.initial_state,\"ready\");assert.equal(result.after_origin_change,\"blocked\");\n    assert.deepEqual(selected(result.assembled),new Set([\"marketing-ready\",\"review-policy\",\"received-engineering\",\"received-product\"]));\n    for(const packet of result.packets) {\n      assert.equal(packet.review,\"release\");assert.equal(packet.unreviewed,\"abstain\");assert.equal(packet.foreign_ticket_denial,\"AccessDenied\");\n    }\n  }\n});\n".replace("FIXTURE_URL",JSON.stringify(fixtureURL)),{flag:"wx"});
 execFileSync("node",["--test",runner],{cwd:temporary,stdio:"inherit"});
} finally {rmSync(temporary,{recursive:true,force:true});}
