import assert from "node:assert/strict";
import {createHash,createHmac} from "node:crypto";
import {createServer,Socket} from "node:net";
import test from "node:test";
import {LocalBrokerConnection,LocalContextClient,LocalBrokerError} from "../broker.js";
const epoch="e".repeat(64),secret="a".repeat(64),protocol="cigar.context-broker.v1";
async function settled():Promise<void>{for(let i=0;i<4;i++)await new Promise<void>(resolve=>setImmediate(resolve));}
function send(socket:Socket,value:unknown):void{
  const bytes=Buffer.from(JSON.stringify(value)),prefix=Buffer.alloc(4);prefix.writeUInt32BE(bytes.length);
  socket.write(Buffer.concat([prefix,bytes]));
}
for(const mode of ["eof","overflow","cancel-after-dispatch","busy"] as const)
test(`owned authenticated loopback ${mode} retains exact outcome and releases registrations`,async()=>{
  const peers=new Set<Socket>();const abort=new AbortController();let commands=0;
  const server=createServer(socket=>{
    peers.add(socket);socket.on("error",()=>undefined);socket.once("close",()=>peers.delete(socket));
    let buffer=Buffer.alloc(0),phase=0,transcript="";
    socket.on("data",bytes=>{
      buffer=Buffer.concat([buffer,bytes]);
      while(buffer.length>=4&&buffer.length>=4+buffer.readUInt32BE()){
        const size=buffer.readUInt32BE(),frame=JSON.parse(buffer.subarray(4,size+4).toString()) as Record<string,unknown>;
        buffer=buffer.subarray(size+4);
        if(phase++===0){
          const grant=createHash("sha256").update("cigar.broker-grant-id.v1\0"+epoch+secret).digest("hex"),nonce="b".repeat(64);
          transcript=epoch+grant+String(frame.nonce)+nonce;
          send(socket,{protocol,epoch,grant_id:grant,client_nonce:frame.nonce,server_nonce:nonce,
            proof:createHmac("sha256",Buffer.from(secret,"hex")).update("cigar.broker-server-proof.v1\0"+transcript).digest("hex")});
        }else if(phase===2){
          assert.equal(frame.proof,createHmac("sha256",Buffer.from(secret,"hex")).update("cigar.broker-client-proof.v1\0"+transcript).digest("hex"));
        }else{
          commands++;
          if(mode==="eof")socket.end();
          else if(mode==="overflow") {const prefix=Buffer.alloc(4);prefix.writeUInt32BE(8*1024*1024+1);socket.write(prefix);}
          else abort.abort();
        }
      }
    });
  });
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address=server.address();assert.ok(address&&typeof address!=="string");
  const client=new LocalContextClient(new LocalBrokerConnection(address.port,epoch,secret),{transportDiagnostics:true,maxPending:1,timeoutMs:1000});
  try{
    const first=client.sourceRevision("docs",{signal:abort.signal});
    if(mode==="busy")await assert.rejects(client.sourceRevision("docs"),error=>error instanceof LocalBrokerError&&error.code==="Busy"&&error.dispatched===false);
    await assert.rejects(first,error=>error instanceof LocalBrokerError&&error.code===(mode==="cancel-after-dispatch"||mode==="busy"?"Cancelled":"Transport")&&error.dispatched===null);
    await settled();assert.equal(commands,1);const d=client.transportDiagnostics();assert.ok(d.enabled);
    assert.deepEqual(d.active,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
    assert.equal(d.tracked_peak.sockets,1);
  }finally{for(const peer of peers)peer.destroy();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});

test("100 failed loopback calls preserve default-versus-enabled outcome parity",async()=>{
  const peers=new Set<Socket>();
  const server=createServer(socket=>{peers.add(socket);socket.on("error",()=>undefined);socket.once("close",()=>peers.delete(socket));socket.end();});
  await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address=server.address();assert.ok(address&&typeof address!=="string");
  try{
    const plain=new LocalContextClient(new LocalBrokerConnection(address.port,epoch,secret),{timeoutMs:1000});
    const observed=new LocalContextClient(new LocalBrokerConnection(address.port,epoch,secret),{transportDiagnostics:true,timeoutMs:1000});
    for(let i=0;i<100;i++)for(const client of [plain,observed])
      await assert.rejects(client.sourceRevision("docs"),error=>error instanceof LocalBrokerError&&error.code==="Transport"&&error.dispatched===false);
    await settled();const d=observed.transportDiagnostics();assert.ok(d.enabled);
    assert.equal(d.coverage_complete,true);assert.deepEqual(d.active,{sockets:0,timers:0,abort_listeners:0,event_handlers:0,write_callbacks:0});
    assert.equal(plain.diagnostics().last_call?.outcome,observed.diagnostics().last_call?.outcome);
  }finally{for(const peer of peers)peer.destroy();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});
