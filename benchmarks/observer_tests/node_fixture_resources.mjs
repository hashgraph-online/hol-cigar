import childProcess from "node:child_process";
import {closeSync,mkdirSync,openSync,readFileSync,statSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
const sourceRoot=process.env.CIGAR_OBSERVER_SOURCE_ROOT??join(import.meta.dirname,"../../tools");
const harnessRoot=process.env.CIGAR_OBSERVER_HARNESS_ROOT??join(import.meta.dirname,"..");
const {ResourceBridge}=await import(pathToFileURL(join(harnessRoot,"durable_acceptance_actor.mjs")));
export function resources(value,helpers){
 const path=join(sourceRoot,"compact_workflow_node.mjs");if(statSync(path).size>65536)throw new Error("FixtureSourceBound");const source=readFileSync(path,"utf8"),body=source.slice(source.indexOf("class DevelopmentResources{"),source.indexOf("\nclass Actor{"));
 if(!body.startsWith("class DevelopmentResources{")||!body.endsWith("}\n"))throw new Error("ActualResourceClassProjection");
 writeFileSync(join(value.output,"test-resource-class-projection.json"),JSON.stringify({source_path:path,source_sha256:createHash("sha256").update(source).digest("hex"),class_sha256:createHash("sha256").update(body).digest("hex"),substitutions:0}),{flag:"wx",mode:0o600});
 function publish(path,value){writeFileSync(path,JSON.stringify(value)+"\n",{flag:"wx",mode:0o600});}
 const factory=new Function("value","helpers","originalSpawn","publish","ResourceBridge","join","mkdirSync","openSync","closeSync",body+"\nreturn new DevelopmentResources();");
 return factory(value,helpers,childProcess.spawn,publish,ResourceBridge,join,mkdirSync,openSync,closeSync);
}
