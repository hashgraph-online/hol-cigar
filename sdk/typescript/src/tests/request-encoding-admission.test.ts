/** Independent public-admission probes. Synthetic peer validates authentication/wire,
 * not native acceptance, memory RSS, or historical soak cause. */
import assert from "node:assert/strict";
import {createHash,createHmac} from "node:crypto";
import {once} from "node:events";
import {createServer,Socket} from "node:net";
import test from "node:test";
import {LocalBrokerConnection,LocalBrokerError,LocalContextClient} from "../context-api.js";
import type {LocalAnswerDraft,LocalContextRequest,LocalModelBudget} from "../context-api.js";

const PROTOCOL="cigar.context-broker.v1", MAX_FRAME=2*1024*1024;
function legacyFrame(command:Record<string,unknown>):Buffer {
  return Buffer.from(JSON.stringify({protocol:PROTOCOL,id:1,wait_ms:30_000,command}),"utf8");
}
async function wireProbe(action:(client:LocalContextClient)=>Promise<void>,expected:Buffer):Promise<void> {
  const captured:Buffer[]=[], failures:unknown[]=[], peers=new Set<Socket>();
  let connections=0;
  const server=createServer(socket=>{
    connections++;peers.add(socket);socket.on("close",()=>peers.delete(socket));socket.on("error",()=>undefined);
    let incoming=Buffer.alloc(0),stage=0,transcript="";
    const send=(value:unknown)=>{
      const body=Buffer.from(JSON.stringify(value)), prefix=Buffer.alloc(4);prefix.writeUInt32BE(body.length);
      socket.write(Buffer.concat([prefix,body]));
    };
    socket.on("data",(data:Buffer)=>{
      try {
        incoming=Buffer.concat([incoming,data]);
        while(incoming.length>=4) {
          const length=incoming.readUInt32BE();assert.ok(length<=MAX_FRAME);
          if(incoming.length<4+length) break;
          const body=Buffer.from(incoming.subarray(4,4+length));incoming=incoming.subarray(4+length);
          const value=JSON.parse(body.toString("utf8")) as Record<string,unknown>;
          if(stage===0) {
            const grant=createHash("sha256").update("cigar.broker-grant-id.v1\0"+"e".repeat(64)+"a".repeat(64)).digest("hex");
            assert.deepEqual(value,{protocol:PROTOCOL,epoch:"e".repeat(64),grant_id:grant,nonce:value.nonce});
            transcript="e".repeat(64)+grant+String(value.nonce)+"b".repeat(64);
            send({protocol:PROTOCOL,epoch:"e".repeat(64),grant_id:grant,client_nonce:value.nonce,
              server_nonce:"b".repeat(64),proof:createHmac("sha256",Buffer.from("a".repeat(64),"hex"))
                .update("cigar.broker-server-proof.v1\0"+transcript).digest("hex")});
          } else if(stage===1) {
            assert.deepEqual(value,{protocol:PROTOCOL,proof:createHmac("sha256",Buffer.from("a".repeat(64),"hex"))
              .update("cigar.broker-client-proof.v1\0"+transcript).digest("hex")});
          } else {
            assert.equal(stage,2);captured.push(body);
            send({protocol:PROTOCOL,id:1,outcome:{status:"ok",result:{submission_id:"synthetic-ok"}},
              timing:{queue_us:0,service_us:0}});
          }
          stage++;
        }
      } catch(error) {failures.push(error);socket.destroy();}
    });
  });
  server.listen(0,"127.0.0.1");await once(server,"listening");
  const address=server.address();assert.ok(address && typeof address!=="string");
  const client=new LocalContextClient(new LocalBrokerConnection(address.port,"e".repeat(64),"a".repeat(64)),
    {timeoutMs:10_000,maxPending:1});
  try {await action(client);assert.equal(client.diagnostics().pending,0);}
  finally {
    for(const socket of peers) socket.destroy();
    const closed=once(server,"close");server.close();await closed;
  }
  assert.deepEqual(failures,[]);assert.equal(connections,1);assert.deepEqual(captured,[expected]);
}

for(const ticket of ["","Café\r\n🦉","\0\b\f\n\r\t\"\\","\u2028\u2029","\ud800","\udfff"]) {
  test(`public ticket exact legacy UTF8 ${JSON.stringify(ticket)}`,{timeout:15_000},async()=>{
    await wireProbe(client=>client.revalidate(ticket),legacyFrame({op:"revalidate",ticket}));
  });
}
test("public nested draft retains JS key order, shared DAG, null and safe integers",{timeout:15_000},async()=>{
  const shared={value:"Café"};
  const draft={snapshot_id:"synthetic",claims:[],probe:{"10":1,"2":-0,
    "unicode-key-🦉":[null,true,false,Number.MAX_SAFE_INTEGER,shared,shared],"escaped\nkey":"\ud800"}};
  await wireProbe(async client=>{
    assert.equal(await client.submitAnswer("synthetic-ticket",draft as LocalAnswerDraft),"synthetic-ok");
  },legacyFrame({op:"submit_answer",ticket:"synthetic-ticket",draft}));
});
test("plain null-prototype records preserve undefined omission and sparse-array nulls",{timeout:15_000},async()=>{
  const record=Object.create(null) as Record<string,unknown>;
  record.__proto__="ordinary JSON";record.omitted=undefined;record.value="Café";
  const sparse:unknown[]=Array(4);sparse[1]=undefined;sparse[3]="present";
  const draft={snapshot_id:"synthetic",claims:[],probe:{record,sparse}};
  await wireProbe(async client=>{
    assert.equal(await client.submitAnswer("synthetic-ticket",draft as LocalAnswerDraft),"synthetic-ok");
  },legacyFrame({op:"submit_answer",ticket:"synthetic-ticket",draft}));
});
test("legacy selection policy preserves default compile wire without mutating caller",{timeout:15_000},async()=>{
  const request:LocalContextRequest={query:"Café evidence",required:["fact"],selection_policy:"legacy"};
  await wireProbe(async client=>{await client.compile(request);assert.equal(request.selection_policy,"legacy");},
    legacyFrame({op:"compile",request:{query:"Café evidence",required:["fact"]}}));
});
test("compile ignores inherited selection-policy accessor without invoking it",{timeout:15_000},async()=>{
  const request:LocalContextRequest={query:"Café evidence",required:["fact"]};
  const expected=legacyFrame({op:"compile",request});let hooks=0;
  assert.equal(Object.getOwnPropertyDescriptor(Object.prototype,"selection_policy"),undefined);
  await wireProbe(async client=>{
    Object.defineProperty(Object.prototype,"selection_policy",{configurable:true,get(){
      hooks++;throw new Error("PRIVATE_INHERITED_POLICY_HOOK");
    }});
    try {await client.compile(request);}
    finally {Reflect.deleteProperty(Object.prototype,"selection_policy");}
    assert.equal(hooks,0);
  },expected);
});
for(const char of ["x","é","🦉","\n"]) {
  test(`exact frame boundary ${JSON.stringify(char)}`,{timeout:15_000},async t=>{
    const overhead=legacyFrame({op:"revalidate",ticket:""}).length;
    const unit=Buffer.byteLength(JSON.stringify(char).slice(1,-1));
    const available=MAX_FRAME-overhead, ticket=char.repeat(Math.floor(available/unit))+"x".repeat(available%unit);
    const expected=legacyFrame({op:"revalidate",ticket});assert.equal(expected.length,MAX_FRAME);
    await wireProbe(async client=>{
      let sockets=0;
      const noDelay=t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
      try {
        await assert.rejects(client.revalidate(ticket+"x"),error=>error instanceof LocalBrokerError &&
          error.code==="LimitExceeded" && error.dispatched===false);
        assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
      } finally {noDelay.mock.restore();}
      await client.revalidate(ticket);
    },expected);
  });
}

for(const shape of ["value","key","many-items"]) {
  test(`oversized ${shape} refuses before socket and whole-value stringify`,async t=>{
    const text="PRIVATE_INPUT_"+"x".repeat(16*1024*1024);
    const payload=shape==="value" ? text : shape==="key" ? {[text]:0} : Array(MAX_FRAME/5+1|0).fill(null);
    const client=new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)),{maxPending:1});
    let sockets=0;
    t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
    const stringify=JSON.stringify;
    t.mock.method(JSON,"stringify",(value:unknown)=>{
      // Reject full caller input/envelope serialization; small slices/primitives remain legal.
      assert.ok(!(typeof value==="string" && value.length>MAX_FRAME));
      assert.ok(!(value && typeof value==="object" && "command" in value));
      return stringify(value);
    });
    await assert.rejects(client.revalidate(payload as string),error=>error instanceof LocalBrokerError &&
      error.code==="LimitExceeded" && error.dispatched===false && !error.message.includes("PRIVATE"));
    assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
    assert.equal(client.diagnostics().last_call?.outcome,"LimitExceeded");
  });
}

for(const kind of ["cycle","nonfinite","unsafe-integer","bigint","object","getter","toJSON","proxy"]) {
  test(`unsupported ${kind} refuses without executing hooks and releases slot`,{timeout:15_000},async t=>{
    let hooks=0;
    const cyclic:unknown[]=[];cyclic.push(cyclic);
    const getter=Object.defineProperty({},"private",{enumerable:true,get(){hooks++;throw new Error("PRIVATE_HOOK");}});
    const toJSON={toJSON(){hooks++;throw new Error("PRIVATE_HOOK");}};
    const proxy=new Proxy({}, {ownKeys(){hooks++;throw new Error("PRIVATE_HOOK");},
      getPrototypeOf(){hooks++;throw new Error("PRIVATE_HOOK");}});
    const cases:Record<string,unknown>={cycle:cyclic,nonfinite:NaN,"unsafe-integer":Number.MAX_SAFE_INTEGER+1,
      bigint:1n,object:new Date(),getter,toJSON,proxy};
    const payload=cases[kind];
    await wireProbe(async client=>{
      let sockets=0;
      const noDelay=t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
      try {
        await assert.rejects(client.revalidate(payload as string),error=>error instanceof LocalBrokerError &&
          error.code==="InvalidInput" && error.dispatched===false && !error.message.includes("PRIVATE"));
        assert.equal(hooks,0);assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
        assert.ok(!JSON.stringify(client.diagnostics()).includes("PRIVATE"));
      } finally {noDelay.mock.restore();}
      await client.revalidate("following-valid-call");
    },legacyFrame({op:"revalidate",ticket:"following-valid-call"}));
  });
}

test("expired encoding deadline refuses before socket",async t=>{
  const client=new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)),{maxPending:1});
  let calls=0,sockets=0;
  t.mock.method(performance,"now",()=>++calls<=2 ? 0 : 2000);
  t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
  await assert.rejects(client.revalidate("x".repeat(100_000),{timeoutMs:1000}),error=>
    error instanceof LocalBrokerError && error.code==="Timeout" && error.dispatched===false);
  assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
});

for(const kind of ["getter","proxy"]) {
  test(`compile policy detection rejects ${kind} before invoking hooks`,async t=>{
    let hooks=0,sockets=0;
    const request=kind==="getter" ? Object.defineProperty({query:"synthetic"},"selection_policy",{
      enumerable:true,get(){hooks++;throw new Error("PRIVATE_POLICY_HOOK");},
    }) : new Proxy({query:"synthetic"},{get(){hooks++;throw new Error("PRIVATE_POLICY_HOOK");}});
    const client=new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)),{maxPending:1});
    t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
    await assert.rejects(client.compile(request as LocalContextRequest),error=>error instanceof LocalBrokerError &&
      error.code==="InvalidInput" && error.dispatched===false && !error.message.includes("PRIVATE"));
    assert.equal(hooks,0);assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
  });
}

for(const operation of ["compile","compileRankedChecked","preflightBudget"]) {
  test(`oversized ranked ${operation} refuses before capability negotiation`,async t=>{
    const client=new LocalContextClient(new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64)),{maxPending:1});
    const request:LocalContextRequest={selection_policy:"ranked",query:"x".repeat(16*1024*1024)};
    let sockets=0;
    const capabilities=t.mock.method(client,"capabilities",async()=>{throw new Error("PRIVATE_NEGOTIATION");});
    t.mock.method(Socket.prototype,"setNoDelay",function(this:Socket){sockets++;return this;});
    const action=operation==="compile" ? client.compile(request) : operation==="compileRankedChecked" ?
      client.compileRankedChecked(request,{}) : client.preflightBudget(request,{} as LocalModelBudget);
    await assert.rejects(action,error=>error instanceof LocalBrokerError && error.code==="LimitExceeded" &&
      error.dispatched===false);
    assert.equal(capabilities.mock.callCount(),0);assert.equal(sockets,0);assert.equal(client.diagnostics().pending,0);
  });
}
