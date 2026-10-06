/** Paired synthetic applications. Host owns review and workflow; no external effects. */
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {LocalBrokerError, LocalContextBroker, LocalContextClient} from "../context-api.js";
import type {LocalBrokerContext, LocalBrokerSourceProvenance, LocalDocument, LocalEdgeKind} from "../context-api.js";
import {exportContext, toProvJson, toTurtle} from "../prov.js";

const BUDGET=1024;
type Fixture = {documents:LocalDocument[];replacement:LocalDocument;accepted_claim:string};
type LaunchFixture = {departments:string[];documents:LocalDocument[];policy:LocalDocument};
export type ReferenceFixtures = {schema:string;department:Fixture;engineering:Fixture;launch:LaunchFixture};
function canonical(value:unknown):string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value!==null && typeof value==="object") return `{${Object.keys(value).sort().map(key=>
    `${JSON.stringify(key)}:${canonical((value as Record<string,unknown>)[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
const hash=(value:unknown)=>createHash("sha256").update(canonical(value)).digest("hex");
const provenance=(revision="fixture-1",expired=false):LocalBrokerSourceProvenance=>({authority:"synthetic-fixture-host",
  upstream_revision:revision,observed_at_ms:0,valid_until_ms:expired?1:null,origin:"host",derived_from:[]});
function broker(domain:string,workerPath?:string) {
  return LocalContextBroker.create(domain,{...(workerPath?{workerPath}:{}),timeoutMs:10_000,
    graph:{max_documents:32,max_document_bytes:4096,max_total_bytes:65536,max_edges:64,max_edges_per_document:8,
      cache_entries:32,cache_text_bytes:65536},
    retention:{max_agents:4,max_sources:8,max_tickets:16,max_proposals:8,max_retained_bytes:262144,
      max_provenance_bytes:65536,max_relation_bytes:65536},
    queues:{max_agents:4,max_agent_jobs:4,max_host_jobs:8,max_wait_ms:5000},
    transport:{max_connections:32,max_connections_per_agent:8}});
}
async function admit(owner:LocalContextBroker,documents:readonly LocalDocument[]) {
  for(const source of [...new Set(documents.map(doc=>doc.source))].sort())
    await owner.replaceSource(source,await owner.sourceRevision(source),documents.filter(doc=>doc.source===source),
      provenance("fixture-1",source==="obsolete"));
}
async function client(owner:LocalContextBroker,name:string,sources:string[]) {
  return new LocalContextClient(await owner.grant({id:name,allowed_sources:sources,policy_revision:"synthetic-host-policy.v1"},
    {limits:{max_tokens:BUDGET,max_tickets:4,max_retained_bytes:65536,max_proposals:2,max_proposal_bytes:32768,
      max_proposal_documents:16},queue:{max_jobs:2,max_bytes:65536}}),{timeoutMs:10_000,queueTimeoutMs:5000,maxPending:2});
}
async function edge(owner:LocalContextBroker,left:LocalDocument,right:LocalDocument,kind:LocalEdgeKind) {
  const affected=kind==="contradicts"?[left.source,right.source]:[left.source];
  const expected=Object.fromEntries(await Promise.all([...new Set(affected)].map(async source=>
    [source,await owner.sourceRevision(source)] as const)));
  await owner.setEdge(left.id,right.id,kind,true,expected);
}
function evidence(context:LocalBrokerContext) {
  const snapshot=context.context.snapshot;
  return {blocks:snapshot.blocks,rendered:context.rendered,rendered_tokens:snapshot.stats.rendered_tokens,budget:BUDGET};
}
async function failure(action:()=>Promise<unknown>):Promise<{code:string;dispatched:boolean|null}> {
  try {await action();} catch(error) {if(error instanceof LocalBrokerError) return {code:error.code,dispatched:error.dispatched};throw error;}
  throw new Error("expected denial was not enforced");
}
async function denial(action:()=>Promise<unknown>):Promise<string> {return (await failure(action)).code;}
async function review(owner:LocalContextBroker,agent:LocalContextClient,context:LocalBrokerContext,
  claim:string,citations:string[],target:string,counters:string[]=[],reviewed=true) {
  // Independent host fixture, never infer truth from selected context or model assertions.
  const submission=await agent.submitAnswer(context.ticket,{snapshot_id:context.context.snapshot.id,
    claims:[{text:claim,citations,confidence_bps:9900}]});
  const reviews=reviewed?(await owner.submission(context.ticket)).review_keys.map(claim_key=>({claim_key,
    verdict:claim===target?"supported" as const:"unsupported" as const,reviewed_counterevidence:counters})):[];
  return (await owner.checkAnswer(context.ticket,submission,reviews)).assessment.decision;
}
async function department(fixture:Fixture,workerPath?:string) {
  await using owner=await broker("reference-department",workerPath);
  const docs=fixture.documents;await admit(owner,docs.filter(doc=>doc.source!=="obsolete"));
  await edge(owner,docs[0]!,docs[1]!,"contradicts");
  const employee=await client(owner,"employee",["handbook"]);
  const hr=await client(owner,"hr",["handbook","payroll"]);
  const result=await employee.withContext({required:["leave"],max_tokens:BUDGET},async context=>{
    const result={evidence:evidence(context),
      reviewed:await review(owner,employee,context,fixture.accepted_claim,["leave"],fixture.accepted_claim,["exception"]),
      unreviewed:await review(owner,employee,context,fixture.accepted_claim,["leave"],fixture.accepted_claim,[],false),
      unsupported:await review(owner,employee,context,"All contractors get paid leave.",["leave"],fixture.accepted_claim),
      private_denial:await denial(()=>employee.compile({required:["payroll"],max_tokens:BUDGET})),
      expired_denial:await denial(async()=>owner.replaceSource("obsolete",await owner.sourceRevision("obsolete"),
        [docs[3]!],provenance("fixture-1",true))),
      hr_evidence:await hr.withContext({required:["payroll"],max_tokens:BUDGET},async context=>evidence(context)),
      stale_denial:""};
    await owner.patchSource("handbook",await owner.sourceRevision("handbook"),[fixture.replacement],[],provenance("fixture-2"));
    result.stale_denial=await denial(()=>employee.revalidate(context.ticket));return result;
  });
  const updated_evidence=await employee.withContext({required:["leave"],max_tokens:BUDGET},async context=>evidence(context));
  const revoke_applied=await owner.revoke("employee");
  const refused=await failure(()=>employee.compile({required:["leave"],max_tokens:BUDGET}));
  return {...result,updated_evidence,revoke_applied,revoked_denial:refused.code,revoked_dispatched:refused.dispatched};
}
async function engineering(fixture:Fixture,workerPath?:string) {
  const domain="reference-engineering";
  await using owner=await broker(domain,workerPath);
  const docs=fixture.documents;await admit(owner,docs);
  await edge(owner,docs[0]!,docs[1]!,"requires");await edge(owner,docs[0]!,docs[2]!,"contradicts");
  const agent=await client(owner,"change-reviewer",["code","docs"]);
  const result=await agent.withContext({required:["src/retry.ts"],max_tokens:BUDGET},async context=>{
    const prov=await exportContext(agent,context,{expectedDomain:domain});
    const result={evidence:evidence(context),prov_json:toProvJson(prov,domain),prov_turtle:toTurtle(prov,domain),
      reviewed:await review(owner,agent,context,fixture.accepted_claim,["src/retry.ts"],fixture.accepted_claim,["docs/change.md"]),
      unsupported:await review(owner,agent,context,"The current limit is nine attempts.",["src/retry.ts"],fixture.accepted_claim),
      budget_denial:await denial(()=>agent.compile({required:["src/retry.ts"],max_tokens:1})),
      stale_denial:"",cas_denial:"",delta:{inserted:0,replaced:0,removed:0,unchanged:0}};
    const expected=await owner.sourceRevision("code");
    const receipt=await owner.patchSource("code",expected,[fixture.replacement],[],provenance("fixture-2"));
    const {inserted,replaced,removed,unchanged}=receipt;result.delta={inserted,replaced,removed,unchanged};
    result.stale_denial=await denial(()=>agent.revalidate(context.ticket));
    result.cas_denial=await denial(()=>owner.patchSource("code",expected,[],[],provenance()));return result;
  });
  return {...result,updated_evidence:await agent.withContext({required:["src/retry.ts"],max_tokens:BUDGET},async context=>evidence(context))};
}
async function withOrigins<T>(agents:LocalContextClient[],documents:LocalDocument[],body:(contexts:LocalBrokerContext[])=>Promise<T>,
  contexts:LocalBrokerContext[]=[]):Promise<T> {
  const index=contexts.length;
  if(index===agents.length) return body(contexts);
  return agents[index]!.withContext({required:[documents[index]!.id],max_tokens:BUDGET},context=>
    withOrigins(agents,documents,body,[...contexts,context]));
}
async function launch(fixture:LaunchFixture,workerPath?:string) {
  await using engineering=await broker("reference-launch-engineering",workerPath);
  await using product=await broker("reference-launch-product",workerPath);
  await using marketing=await broker("reference-launch-marketing",workerPath);
  const owners=[engineering,product,marketing],agents:LocalContextClient[][]=[];
  for(let index=0;index<3;index++) {
    const team=fixture.departments[index]!,owner=owners[index]!,doc=fixture.documents[index]!;
    await admit(owner,[doc,fixture.policy]);await edge(owner,doc,fixture.policy,"requires");
    if(team==="marketing") for(const source of ["reviewed-engineering","reviewed-product"])
      await owner.replaceSource(source,await owner.sourceRevision(source),[],provenance());
    const scope=[team,"policy",...(team==="marketing"?["reviewed-engineering","reviewed-product"]:[])];
    agents.push([await client(owner,team+"-author",[team,"policy"]),await client(owner,team+"-reviewer",scope)]);
  }
  return await withOrigins(agents.map(pair=>pair[0]!),fixture.documents,async contexts=>{
    const revisions=await Promise.all(owners.map((owner,index)=>owner.sourceRevision(fixture.departments[index]!)));
    const packets:{department:string;claim:string;evidence:ReturnType<typeof evidence>;review:string;
      unreviewed:string;foreign_ticket_denial:string}[]=[];
    for(let index=0;index<3;index++) {
      const owner=owners[index]!,author=agents[index]![0]!,reviewer=agents[index]![1]!,doc=fixture.documents[index]!;
      const packet=await reviewer.withContext({required:[doc.id],max_tokens:BUDGET},async context=>({
        department:fixture.departments[index]!,claim:doc.text,evidence:evidence(contexts[index]!),
        review:await review(owner,reviewer,context,doc.text,[doc.id],doc.text),
        unreviewed:await review(owner,reviewer,context,doc.text,[doc.id],doc.text,[],false),
        foreign_ticket_denial:await denial(()=>reviewer.revalidate(contexts[index]!.ticket))}));
      if(packet.review!=="release") throw new Error("coordinator cannot accept unreviewed packet");
      await author.revalidate(contexts[index]!.ticket);packets.push(packet);
    }
    const transferred=[];
    for(const packet of packets.slice(0,2)) {
      const source="reviewed-"+packet.department;
      const doc={id:"received-"+packet.department,source,text:packet.claim};
      await marketing.replaceSource(source,await marketing.sourceRevision(source),[doc],provenance(hash(packet)));
      transferred.push(doc);
    }
    const consumer=agents[2]![1]!;
    return consumer.withContext({required:["marketing-ready",...transferred.map(doc=>doc.id)],max_tokens:BUDGET},async final=>{
      const assembled=evidence(final);await consumer.revalidate(final.ticket);
      for(let index=0;index<3;index++) {
        await agents[index]![0]!.revalidate(contexts[index]!.ticket);
        if(canonical(await owners[index]!.sourceRevision(fixture.departments[index]!))!==canonical(revisions[index]))
          throw new Error("coordinator source witness is stale");
      }
      await engineering.patchSource("engineering",revisions[0]!,[{...fixture.documents[0]!,
        text:"Synthetic build 7 failed a new check."}],[],provenance("fixture-2"));
      // Recipient ticket stays current: coordinator owns cross-broker invalidation.
      await consumer.revalidate(final.ticket);
      const current=await Promise.all(owners.map((owner,index)=>owner.sourceRevision(fixture.departments[index]!)));
      return {workers:3,agents:6,packets,assembled,initial_state:"ready",
        after_origin_change:current.some((value,index)=>canonical(value)!==canonical(revisions[index]))?"blocked":"ready",
        external_effects:0};
    });
  });
}
export async function runReferenceApp(name:"department"|"engineering"|"launch",fixture:ReferenceFixtures,workerPath?:string) {
  if(fixture.schema!=="cigar.reference-app-fixtures.v1") throw new Error("invalid reference fixture");
  const result=name==="launch"?await launch(fixture.launch,workerPath):
    name==="department"?await department(fixture.department,workerPath):await engineering(fixture.engineering,workerPath);
  return {schema:"cigar.reference-app-result.v1",application:name,runtime:"node",fixture_sha256:hash(fixture),result};
}
if(process.argv[1] && fileURLToPath(import.meta.url)===resolve(process.argv[1])) {
  const name=process.argv[2],fixturePath=process.argv[3];
  if(!["department","engineering","launch"].includes(name??"") || !fixturePath)
    throw new Error("Usage: reference-apps.js department|engineering|launch <fixture.json>");
  const payload=await readFile(fixturePath);if(payload.length>65536) throw new Error("fixture exceeds limit");
  console.log(JSON.stringify(await runReferenceApp(name as "department"|"engineering"|"launch",JSON.parse(payload.toString("utf8")))));
}
