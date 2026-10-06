// Pure private-module I/O contracts. No workers, sockets, SQLite or filesystem pressure.
import assert from "node:assert/strict";
import { test } from "node:test";
import { runStoreCommand } from "../store-tools.js";

const capability=Buffer.from(JSON.stringify({schema:"cigar.storage-compact-capabilities.v1",capability:"storage.compact-copy.v1",supported:true}));
const result=(mode="sqlite-checkpoint.v1")=>({schema:"cigar.storage-compact-result.v1",capability:"storage.compact-copy.v1",mode,
  verified:true,source_modified:false,source_database_sha256:"a".repeat(64),output_database_sha256:"b".repeat(64),full_cells_sha256:"c".repeat(64),evidence_sha256:"d".repeat(64),
  cell_count:40,cell_bytes:1000,page_size:4096,source_page_count:12,source_freelist_count:4,output_page_count:8,output_freelist_count:0,source_file_bytes:12*4096,output_file_bytes:8*4096,activation:"explicit",failed_output_policy:"retain and reject until verified"});

async function invoke(execute:(binary:string,frame:Buffer,timeout:number,flag?:string)=>Promise<Buffer>,extra:readonly string[]=[],operation="compact-copy"){
  const lines:string[]=[],original=console.log;
  console.log=(line:unknown)=>lines.push(String(line));
  try{
    const status=await runStoreCommand([operation,"--domain","synthetic","--source","/closed","--destination","/new",...extra],{resolve:()=>"/never-executed",execute});
    return {status,report:JSON.parse(lines[0]!)};
  }finally{console.log=original;}
}

test("compact capability precedes closed versioned copy request",async()=>{
  const calls:string[]=[];
  const observed=await invoke(async(_binary,frame,timeout,flag)=>{
    calls.push(flag!);assert.ok(timeout>0);
    if(flag==="--broker-compact-capabilities"){assert.equal(frame.length,0);return capability;}
    const request=JSON.parse(frame.toString());
    assert.deepEqual(Object.keys(request).sort(),["schema","required_capability","domain","mode","source","destination","timeout_seconds","max_cells","max_proof_bytes"].sort());
    assert.equal(request.source.create_directory,false);assert.equal(request.destination.create_directory,true);assert.equal(request.max_cells,100);
    return Buffer.from(JSON.stringify({ok:true,result:result()}));
  },["--max-cells","100"]);
  assert.equal(observed.status,0);assert.equal(observed.report.schema,"cigar.store-compact-cli.v1");assert.equal(observed.report.activated,false);
  assert.deepEqual(calls,["--broker-compact-capabilities","--broker-compact-copy"]);
});

test("old or malformed capability refuses before copy effects",async()=>{
  for(const [raw,code]of [[Buffer.from("old worker usage"),"Transport"],[Buffer.from('{"schema":"cigar.storage-compact-capabilities.v1","capability":"storage.compact-copy.v1","supported":1}'),"Transport"],[Buffer.from('{"schema":"cigar.storage-compact-capabilities.v1","capability":"storage.compact-copy.v1","supported":true,"supported":true}'),"Transport"],[Buffer.from('{"schema":"cigar.storage-compact-capabilities.v1","capability":"storage.compact-copy.v1","supported":false}'),"UnsupportedCapability"]] as const){
    const calls:string[]=[];const observed=await invoke(async(_binary,_frame,_timeout,flag)=>{calls.push(flag!);return raw;});
    assert.equal(observed.status,1);assert.equal(observed.report.error_code,code);assert.equal(observed.report.output_state,"not_started");assert.equal(observed.report.source_modified,false);assert.deepEqual(calls,["--broker-compact-capabilities"]);
  }
});

test("both modes require full typed proof and real page statistics",async()=>{
  for(const mode of ["sqlite-checkpoint.v1","sqlite-rows.v1"]){
    const body=result(mode);
    for(const change of [{},{cell_count:true},{cell_bytes:1.5},{cell_bytes:4*1024**3+1},{output_freelist_count:1},{source_file_bytes:1},{source_page_count:0},{output_page_count:13},{full_cells_sha256:"A".repeat(64)},{extra:"untrusted"}]){
      const observed=await invoke(async(_binary,_frame,_timeout,flag)=>flag==="--broker-compact-capabilities"?capability:Buffer.from(JSON.stringify({ok:true,result:{...body,...change}})),["--mode",mode]);
      assert.equal(observed.status,Object.keys(change).length?1:0);
      if(Object.keys(change).length)assert.equal(observed.report.output_state,"unverified_possible");
    }
  }
});

test("submitted copy limits reject an otherwise closed self-reported proof",async()=>{
  for(const [extra,body]of [[["--max-cells","10"],result()],[["--max-proof-bytes","65536"],{...result(),cell_bytes:65537}],[[],{...result(),source_page_count:65792,source_file_bytes:65792*4096}]] as const){
    const observed=await invoke(async(_binary,_frame,_timeout,flag)=>flag==="--broker-compact-capabilities"?capability:Buffer.from(JSON.stringify({ok:true,result:body})),extra);
    assert.equal(observed.status,1);assert.equal(observed.report.error_code,"Transport");assert.equal(observed.report.output_state,"unverified_possible");
  }
});

test("zero savings is valid without a universal reduction claim",async()=>{
  const observed=await invoke(async(_binary,_frame,_timeout,flag)=>flag==="--broker-compact-capabilities"?capability:Buffer.from(JSON.stringify({ok:true,result:{...result(),source_page_count:8,source_freelist_count:0,source_file_bytes:8*4096}})));
  assert.equal(observed.status,0);assert.equal(observed.report.result.source_file_bytes,observed.report.result.output_file_bytes);
});

test("known compact refusal retains output uncertainty and never retries",async()=>{
  const calls:string[]=[];const observed=await invoke(async(_binary,_frame,_timeout,flag)=>{
    calls.push(flag!);return flag==="--broker-compact-capabilities"?capability:Buffer.from(JSON.stringify({ok:false,error:"Integrity",source_modified:false,output_state:"unverified_possible",retry:"reconcile_output"}));
  });
  assert.equal(observed.status,1);assert.equal(observed.report.error_code,"Integrity");assert.equal(observed.report.source_modified,false);assert.equal(observed.report.retry,"reconcile_output");assert.equal(calls.length,2);
});

test("compact-only bounds refuse before resolver and old reply contracts remain closed",async()=>{
  const original=console.log;console.log=()=>{};let resolved=0;
  try{
    for(const args of [["compact-copy","--max-cells","0"],["compact-copy","--max-proof-bytes","65535"],["backup","--max-cells","100"]]){
      assert.equal(await runStoreCommand([args[0]!,"--domain","synthetic","--source","/closed","--destination","/new",...args.slice(1)],{resolve:()=>{resolved++;return "/never";},execute:async()=>{throw new Error("must not execute");}}),1);
    }
  }finally{console.log=original;}
  assert.equal(resolved,0);
  const observed=await invoke(async()=>Buffer.from(JSON.stringify({ok:true,result:result()})),[],"backup");
  assert.equal(observed.status,1);assert.equal(observed.report.error_code,"Transport");
});
