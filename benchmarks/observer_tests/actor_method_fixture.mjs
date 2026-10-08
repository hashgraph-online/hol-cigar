import {readFileSync,statSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {pathToFileURL} from "node:url";
import {createHash} from "node:crypto";
export async function createMethodFixture(sourceRoot,output){
 const path=join(sourceRoot,"compact_workflow_node.mjs");if(statSync(path).size>65536)throw new Error("FixtureSourceBound");const source=readFileSync(path,"utf8"),method=source.slice(source.indexOf("  async disposeObserver(){"),source.indexOf("\n  mutation(index)"));
 if(!source.includes("await actor.disposeObserver();"))throw new Error("ActualActorFinallyDisposalRequired");
 const needle='import("./compact_workflow_observer.mjs")';if(method.split(needle).length!==2)throw new Error("ActualActorMethodProjection");
 const adapted=method.replace(needle,"import(SOURCE_MODULE_URL)");const header="let value,configPath,digest,originalSpawn,publish;\nconst SOURCE_MODULE_URL="+JSON.stringify(pathToFileURL(join(sourceRoot,"compact_workflow_observer.mjs")).href)+";\nexport function setContext(...values){[value,configPath,digest,originalSpawn,publish]=values;}\nexport class MethodFixture{\n";
 const projection=join(output,"test-actor-method-projection.mjs");writeFileSync(projection,header+adapted+"\n}\n",{flag:"wx",mode:0o600});
 writeFileSync(join(output,"test-actor-method-projection.json"),JSON.stringify({source_path:path,source_sha256:createHash("sha256").update(source).digest("hex"),method_sha256:createHash("sha256").update(method).digest("hex"),substitutions:["relative peer import -> exact source URL binding"],adapted_sha256:createHash("sha256").update(adapted).digest("hex")}),{flag:"wx",mode:0o600});
 return import(pathToFileURL(projection));
}
