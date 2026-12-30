import assert from "node:assert/strict";
import {createHash,createHmac} from "node:crypto";
import {createServer,Socket} from "node:net";
import test from "node:test";
import {LocalBrokerConnection,LocalContextClient,LocalBrokerError} from "../broker.js";
import {TransportOwnership} from "../transport-ownership.js";

const epoch="e".repeat(64),secret="a".repeat(64),protocol="cigar.context-broker.v1";
async function settled():Promise<void>{for(let i=0;i<4;i++)await new Promise<void>(resolve=>setImmediate(resolve));}
function send(socket:Socket,value:unknown):void{
  const bytes=Buffer.from(JSON.stringify(value)),prefix=Buffer.alloc(4);prefix.writeUInt32BE(bytes.length);
  socket.write(prefix.subarray(0,2));setImmediate(()=>socket.write(Buffer.concat([prefix.subarray(2),bytes])));
}
test("real split loopback authentication and response close all observed registrations",async()=>{
  const peers=new Set<Socket>();
  const server=createServer(socket=>{
    peers.add(socket);socket.on("error",()=>undefined);socket.once("close",()=>peers.delete(socket));
    let buffer=Buffer.alloc(0),phase=0,transcript="";
    socket.on("data",bytes=>{
      buffer=Buffer.concat([buffer,bytes]);
      while(buffer.length>=4&&buffer.length>=4+buffer.readUInt32BE()){
        const length=buffer.readUInt32BE(),frame=JSON.parse(buffer.subarray(4,4+length).toString()) as Record<string,unknown>;
        buffer=buffer.subarray(4+length);
        if(phase++===0){
          const grant=createHash("sha256").update("cigar.broker-grant-id.v1\0"+epoch+secret).digest("hex"),nonce="b".repeat(64);
          transcript=epoch+grant+String(frame.nonce)+nonce;
          send(socket,{protocol,epoch,grant_id:grant,client_nonce:frame.nonce,server_nonce:nonce,
            proof:createHmac("sha256",Buffer.from(secret,"hex")).update("cigar.broker-server-proof.v1\0"+transcript).digest("hex")});
        }else if(phase===2){
          assert.equal(frame.protocol,protocol);
          assert.equal(frame.proof,createHmac("sha256",Buffer.from(secret,"hex")).update("cigar.broker-client-proof.v1\0"+transcript).digest("hex"));
        }else if(phase===3)send(socket,{protocol,id:1,outcome:{status:"ok",result:{epoch,version:"1"}},timing:{queue_us:0,service_us:0}});
      }
    });
  });
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address=server.address();assert.ok(address&&typeof address!=="string");
  const client=new LocalContextClient(new LocalBrokerConnection(address.port,epoch,secret),{transportDiagnostics:true,timeoutMs:1000});
  try{
    for(let i=0;i<100;i++)await client.sourceRevision("docs");
    await Promise.all(Array.from({length:4},()=>client.sourceRevision("docs")));
    await settled();
    const d=client.transportDiagnostics();assert.equal(d.enabled,true);
    if(!d.enabled)throw new Error();assert.equal(d.coverage_complete,true);
    assert.deepEqual(d.active,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
    assert.ok(d.tracked_peak.sockets>0);assert.ok(d.tracked_peak.event_handlers>=4);
    assert.equal(client.diagnostics().schema,"cigar.client-lifecycle.v1");
  }finally{for(const peer of peers)peer.destroy();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});

for(const mode of ["cancel","timeout"] as const)test(`real ${mode} while authentication waits releases observed registrations`,async()=>{
  const peers=new Set<Socket>();const server=createServer(socket=>{peers.add(socket);socket.on("error",()=>undefined);socket.once("close",()=>peers.delete(socket));socket.resume();});
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address=server.address();assert.ok(address&&typeof address!=="string");
  const client=new LocalContextClient(new LocalBrokerConnection(address.port,epoch,secret),{transportDiagnostics:true,timeoutMs:40});
  const abort=new AbortController();
  try{
    const request=client.sourceRevision("docs",{signal:abort.signal});
    if(mode==="cancel")setTimeout(()=>abort.abort(),10);
    await assert.rejects(request,error=>error instanceof LocalBrokerError&&error.code===(mode==="cancel"?"Cancelled":"Timeout"));
    await settled();const d=client.transportDiagnostics();assert.ok(d.enabled);
    assert.deepEqual(d.active,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
  }finally{for(const peer of peers)peer.destroy();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});
test("bounded overflow stays sticky and destroy is not a close observation",async()=>{
  const ledger=new TransportOwnership(1),a=new Socket(),b=new Socket();
  assert.equal(ledger.observe(a),true);assert.equal(ledger.observe(b),false);
  assert.equal(ledger.snapshot().tracked_active.sockets,1);
  a.destroy();assert.equal(ledger.snapshot().tracked_active.sockets,1);
  b.destroy();await settled();const d=ledger.snapshot();
  assert.equal(d.tracked_active.sockets,0);assert.equal(d.coverage_complete,false);assert.equal(d.active,null);assert.equal(d.peak,null);
});
test("default diagnostics shape and disabled observer remain separate",()=>{
  const client=new LocalContextClient(new LocalBrokerConnection(12345,epoch,secret));
  assert.deepEqual(client.transportDiagnostics(),{schema:"cigar.client-transport-ownership.v1",enabled:false});
  assert.deepEqual(Object.keys(client.diagnostics()).sort(),["schema","pending","max_pending","cleanup_failures","last_cleanup_code","last_call"].sort());
});

test("synchronous connect failure drains opt-in waiters on actual close",async t=>{
  t.mock.method(Socket.prototype,"connect",()=>{throw new Error("synthetic connect failure");});
  const client=new LocalContextClient(new LocalBrokerConnection(12345,epoch,secret),{transportDiagnostics:true});
  await assert.rejects(client.sourceRevision("docs"),error=>error instanceof LocalBrokerError&&error.code==="Transport");
  await settled();const d=client.transportDiagnostics();assert.ok(d.enabled);
  assert.deepEqual(d.active,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
});

test("pre-aborted and encoder refusal create no observed transport",async()=>{
  const client=new LocalContextClient(new LocalBrokerConnection(12345,epoch,secret),{transportDiagnostics:true});
  const abort=new AbortController();abort.abort();
  await assert.rejects(client.sourceRevision("docs",{signal:abort.signal}),error=>error instanceof LocalBrokerError&&error.code==="Cancelled");
  await assert.rejects(client.sourceRevision("x".repeat(3*1024*1024)),error=>error instanceof LocalBrokerError&&error.code==="LimitExceeded");
  const d=client.transportDiagnostics();assert.ok(d.enabled);
  assert.deepEqual(d.tracked_peak,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
});

test("known unsupported capability creates no socket or deadline timer",async()=>{
  const client=new LocalContextClient(new LocalBrokerConnection(12345,epoch,secret,false),{transportDiagnostics:true});
  await assert.rejects(client.capabilities(),error=>error instanceof LocalBrokerError&&error.code==="IncompatibleWorker");
  const d=client.transportDiagnostics();assert.ok(d.enabled);
  assert.deepEqual(d.tracked_peak,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
});
