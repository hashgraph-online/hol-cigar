import {runNodeProtocol} from './provider_node_protocol_client.mjs';
import {canonical,requireValue} from './provider_recorded_verify.mjs';
let body=Buffer.alloc(0);for await(const chunk of process.stdin){requireValue(body.length+chunk.length<=65536,'NodeActorInputBound');body=Buffer.concat([body,chunk]);}
const value=JSON.parse(body.toString('ascii'));requireValue(canonical(value).equals(body),'NodeActorCanonicalInput');
await runNodeProtocol(value);
