/** Independent public connection checks. Peer proves authenticated wire/admission,
 * not native authority, publisher identity or release qualification. */
import assert from "node:assert/strict";
import {createHash,createHmac} from "node:crypto";
import {once} from "node:events";
import {createServer,Socket} from "node:net";
import test from "node:test";
import {LocalBrokerConnection,LocalBrokerError,LocalContextClient} from "../context-api.js";

const PROTOCOL="cigar.context-broker.v1";
type Envelope={protocol:string;id:number;wait_ms:number;command:{op:string;[key:string]:unknown}};
async function peer(declaration:boolean|null,replies:Array<readonly [string,unknown]>,
  action:(client:LocalContextClient,captured:Envelope[],connection:LocalBrokerConnection)=>Promise<void>):Promise<void> {
  const captured:Envelope[]=[],failures:unknown[]=[],peers=new Set<Socket>();let connections=0;
  const server=createServer(socket=>{
    const replyIndex=connections++;peers.add(socket);socket.on("close",()=>peers.delete(socket));
    socket.on("error",()=>undefined);let incoming=Buffer.alloc(0),stage=0,transcript="";
    const send=(value:unknown)=>{const body=Buffer.from(JSON.stringify(value)),prefix=Buffer.alloc(4);
      prefix.writeUInt32BE(body.length);socket.write(Buffer.concat([prefix,body]));};
    socket.on("data",(data:Buffer)=>{
      try {
        incoming=Buffer.concat([incoming,data]);
        while(incoming.length>=4) {
          const length=incoming.readUInt32BE();assert.ok(length<=2*1024*1024);
          if(incoming.length<length+4) break;
          const value=JSON.parse(incoming.subarray(4,4+length).toString("utf8")) as Record<string,unknown>;
          incoming=incoming.subarray(4+length);
          const key=Buffer.from("a".repeat(64),"hex");
          if(stage===0) {
            const grant=createHash("sha256").update("cigar.broker-grant-id.v1\0"+"e".repeat(64)+"a".repeat(64)).digest("hex");
            assert.deepEqual(value,{protocol:PROTOCOL,epoch:"e".repeat(64),grant_id:grant,nonce:value.nonce});
            transcript="e".repeat(64)+grant+String(value.nonce)+"b".repeat(64);
            send({protocol:PROTOCOL,epoch:"e".repeat(64),grant_id:grant,client_nonce:value.nonce,server_nonce:"b".repeat(64),
              proof:createHmac("sha256",key).update("cigar.broker-server-proof.v1\0"+transcript).digest("hex")});
          } else if(stage===1) {
            assert.deepEqual(value,{protocol:PROTOCOL,
              proof:createHmac("sha256",key).update("cigar.broker-client-proof.v1\0"+transcript).digest("hex")});
          } else {
            assert.equal(stage,2);const envelope=value as unknown as Envelope;captured.push(envelope);
            const reply=replies[replyIndex];assert.ok(reply);assert.equal(envelope.command.op,reply[0]);
            if(reply[1] instanceof Error) {socket.destroy();return;}
            send({protocol:PROTOCOL,id:envelope.id,timing:{queue_us:0,service_us:0},outcome:{status:"ok",result:reply[1]}});
          }
          stage++;
        }
      } catch(error) {failures.push(error);socket.destroy();}
    });
  });
  server.listen(0,"127.0.0.1");await once(server,"listening");
  const address=server.address();assert.ok(address && typeof address!=="string");
  const connection=LocalBrokerConnection.fromConfig({schema:"cigar.broker-client.v2",host:"127.0.0.1",port:address.port,
    epoch:"e".repeat(64),secret:"a".repeat(64),agent_capabilities_supported:declaration});
  const client=new LocalContextClient(connection,{maxPending:1,timeoutMs:5_000});
  try {await action(client,captured,connection);}
  finally {for(const socket of peers) socket.destroy();const closed=once(server,"close");server.close();await closed;}
  assert.deepEqual(failures,[]);assert.equal(connections,replies.length);assert.equal(captured.length,replies.length);
}
async function refusal(action:()=>Promise<unknown>,code:string):Promise<void> {
  await assert.rejects(action,error=>error instanceof LocalBrokerError && error.code===code && error.dispatched===false);
}

test("known absence refuses new features without sockets and retains following exact legacy call",{timeout:15_000},async t=>{
  await peer(false,[["revalidate",null]],async(client,captured,connection)=>{
    const opening=t.mock.method(Socket.prototype,"connect",()=>{throw new Error("unexpected socket");});
    try {
      for(const action of [()=>client.capabilities(),()=>client.compile({selection_policy:"ranked",query:"synthetic"}),
        ()=>client.compileRankedChecked({selection_policy:"ranked"},{}),
        ()=>client.preflightBudget({query:"synthetic"},{model_allowance:1024}),()=>client.explainRanked("synthetic-ticket")]) {
        await refusal(action,"IncompatibleWorker");assert.equal(client.diagnostics().pending,0);
      }
      assert.equal(opening.mock.callCount(),0);
    } finally {opening.mock.restore();}
    await client.revalidate("synthetic-ticket");
    assert.deepEqual(captured,[{protocol:PROTOCOL,id:1,wait_ms:30000,command:{op:"revalidate",ticket:"synthetic-ticket"}}]);
    assert.deepEqual(connection.export(),{schema:"cigar.broker-client.v1",host:"127.0.0.1",port:connection.port,
      epoch:"e".repeat(64),secret:"a".repeat(64)});
  });
});
test("known absence preserves option cancellation and frame-limit admission",{timeout:15_000},async t=>{
  await peer(false,[["revalidate",null]],async client=>{
    const opening=t.mock.method(Socket.prototype,"connect",()=>{throw new Error("unexpected socket");});
    const abort=new AbortController();abort.abort();
    try {
      await refusal(()=>client.capabilities({timeoutMs:0}),"InvalidInput");
      await refusal(()=>client.capabilities({signal:abort.signal}),"Cancelled");
      await refusal(()=>client.compile({selection_policy:"ranked",query:"x".repeat(3*1024*1024)}),"LimitExceeded");
      assert.equal(opening.mock.callCount(),0);
    } finally {opening.mock.restore();}
    await client.revalidate("still-usable");assert.equal(client.diagnostics().pending,0);
  });
});
test("known absence still respects one in-flight slot rather than bypassing Busy admission",{timeout:15_000},async()=>{
  await peer(false,[["revalidate",null]],async client=>{
    const pending=client.revalidate("in-flight");
    assert.equal(client.diagnostics().pending,1);
    try {await refusal(()=>client.capabilities(),"Busy");}
    finally {await pending;}
    assert.equal(client.diagnostics().pending,0);
  });
});
for(const declaration of [true,null]) {
  test(`declaration ${declaration} requires real capability RPC before dispatch`,{timeout:15_000},async()=>{
    const capabilities={schema:"cigar.agent-capabilities.v1",capabilities:["selection_policy.ranked.v1"]};
    await peer(declaration,[["capabilities",capabilities],["compile_selection",{synthetic:true}]],async(client,captured)=>{
      assert.deepEqual(await client.compile({selection_policy:"ranked",query:"synthetic"}),{synthetic:true});
      assert.deepEqual(captured.map(x=>x.command.op),["capabilities","compile_selection"]);
      assert.equal(client.diagnostics().pending,0);
    });
  });
  test(`declaration ${declaration} cannot invent missing required capability`,{timeout:15_000},async()=>{
    await peer(declaration,[["capabilities",{schema:"cigar.agent-capabilities.v1",capabilities:[]}],["revalidate",null]],
      async(client,captured)=>{
        await refusal(()=>client.compile({selection_policy:"ranked"}),"IncompatibleWorker");
        await client.revalidate("still-usable");
        assert.deepEqual(captured.map(x=>x.command.op),["capabilities","revalidate"]);
        assert.equal(client.diagnostics().pending,0);
      });
  });
  test(`declaration ${declaration} keeps socket-close uncertainty without retry`,{timeout:15_000},async()=>{
    await peer(declaration,[["capabilities",new Error("drop")],["revalidate",null]],async(client,captured)=>{
      await assert.rejects(client.compile({selection_policy:"ranked"}),error=>
        error instanceof LocalBrokerError && error.code==="Transport" && error.dispatched===null);
      await client.revalidate("following-valid");
      assert.deepEqual(captured.map(x=>x.command.op),["capabilities","revalidate"]);
      assert.equal(client.diagnostics().pending,0);
    });
  });
  for(const payload of [
    {schema:"wrong",capabilities:[]},
    {schema:"cigar.agent-capabilities.v1",capabilities:Array(65).fill("x")},
  ]) {
    test(`declaration ${declaration}, malformed ${payload.schema}/${payload.capabilities.length} acknowledged reply`,
      {timeout:15_000},async()=>{
        await peer(declaration,[["capabilities",payload],["revalidate",null]],async(client,captured)=>{
          let failure:unknown;
          try {await client.capabilities();} catch(error) {failure=error;}
          await client.revalidate("following-valid");
          assert.deepEqual(captured.map(x=>x.command.op),["capabilities","revalidate"]);
          assert.equal(client.diagnostics().pending,0);
          assert.ok(failure instanceof LocalBrokerError);
          assert.equal(failure.code,"IncompatibleWorker");
          // Query acknowledgement does not imply dispatch of any feature command.
          assert.equal(failure.dispatched,true);
        });
      });
  }
}
test("revoked config proxy rejects as InvalidInput without executing user traps",()=>{
  let traps=0;
  const value=Proxy.revocable({}, {getPrototypeOf(){traps++;throw new Error("unexpected trap");}});
  value.revoke();
  assert.throws(()=>LocalBrokerConnection.fromConfig(value.proxy as never),error=>
    error instanceof LocalBrokerError && error.code==="InvalidInput" && error.dispatched===false);
  assert.equal(traps,0);
});
for(const declaration of [true,false,null]) {
  test(`default v1 roundtrip loses ${declaration} declaration; explicit v2 preserves it`,()=>{
    const connection=new LocalBrokerConnection(1,"e".repeat(64),"a".repeat(64),declaration);
    const legacy=connection.export();
    assert.deepEqual(Object.keys(legacy),["schema","host","port","epoch","secret"]);
    assert.equal(LocalBrokerConnection.fromConfig(legacy).agentCapabilitiesSupported,null);
    const negotiated=connection.exportNegotiated();
    assert.equal(negotiated.schema,"cigar.broker-client.v2");assert.equal(negotiated.agent_capabilities_supported,declaration);
    assert.equal(LocalBrokerConnection.fromConfig(negotiated).agentCapabilitiesSupported,declaration);
  });
}
