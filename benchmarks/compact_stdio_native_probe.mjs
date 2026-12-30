// Native correctness probe only; helper processes are explicitly separate observations.
import {spawn,spawnSync} from "node:child_process";
import {readFileSync,writeFileSync} from "node:fs";
import {join} from "node:path";
import {invokeNativeCompactor} from "./durable_acceptance_actor.mjs";

const value=JSON.parse(readFileSync(process.argv[2],"utf8"));
const events=[],helpers=[],identities=new Map();
let original=null;
const stamp=()=>process.hrtime.bigint().toString();
function observe(pid){
  const command=[value.python,"-I","-B",value.observer];
  const out=spawnSync(command[0],command.slice(1),{input:JSON.stringify({pid,worker:value.worker}),
    env:{PATH:"/usr/bin:/bin",PYTHONDONTWRITEBYTECODE:"1"},timeout:5000,maxBuffer:65536});
  helpers.push({argv:command,pid:out.pid,status:out.status,signal:out.signal,
    error_class:out.error?.constructor.name??null,stdout:out.stdout.toString("utf8"),stderr:out.stderr.toString("utf8")});
  if(out.status!==0||out.signal!==null||out.error)throw new Error("ProbeObserverFailure");
  const observation=JSON.parse(out.stdout.toString("utf8"));
  if(observation.pid!==pid||!(observation.rss_bytes>0))throw new Error("ProbePositiveRssRequired");
  return observation;
}
const resources={identities,
  register(role,child){if(original!==child)throw new Error("ProbeOriginalHandleRequired");
    const observation=observe(child.pid);identities.set(role,observation);
    events.push({kind:"register",role,at:stamp(),observation});return observation;},
  request(request){const observation=observe(request.pid),before=identities.get(request.role);
    if(observation.birth_id!==before.birth_id)throw new Error("ProbeBirthChanged");
    events.push({kind:"sample",role:request.role,at:stamp(),observation});
    if(value.fail_sample)throw new Error("SyntheticCompletionSampleFault");
    return {status:"ok",observation:{[request.role]:observation}};},
  beginTerminal(role,child){if(child!==original||child.exitCode!==null)throw new Error("ProbeClosingOriginalLiveRequired");
    events.push({kind:"closing",role,pid:child.pid,at:stamp()});},
  terminal(role,child,terminal){if(child!==original||(terminal.code===null&&terminal.signal===null)||child.exitCode!==terminal.code||child.signalCode!==terminal.signal)throw new Error("ProbeOriginalTerminalRequired");
    events.push({kind:"terminal",role,pid:child.pid,at:stamp(),terminal});identities.delete(role);}
};
let receipt=null,error=null;
try{receipt=await invokeNativeCompactor(value.worker,value.flag,Buffer.from(value.frame,"base64"),
  value.directory,resources,(...args)=>{original=spawn(...args);return original;},value.timeout_ms);}
catch(failure){error={class:failure.constructor.name,message:failure.message};receipt=failure.compactor_witness??null;}
const result={schema:"cigar.compact-stdio-native-probe.v1",events,observer_helpers:helpers,receipt,error,
  native_qualification:false,release_qualification:false};
writeFileSync(join(value.evidence,"node-observation.json"),JSON.stringify(result)+"\n",{flag:"wx",mode:0o600});
console.log(JSON.stringify(result));
if(error&&!value.fail_sample)process.exitCode=1;
