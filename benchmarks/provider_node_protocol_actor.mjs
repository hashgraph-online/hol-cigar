import {runNodeProtocol} from './provider_node_protocol_client.mjs';
import {canonical,requireValue} from './provider_recorded_verify.mjs';
let body=Buffer.alloc(0);for await(const chunk of process.stdin){requireValue(body.length+chunk.length<=65536,'NodeActorInputBound');body=Buffer.concat([body,chunk]);}
const value=JSON.parse(body.toString('ascii'));requireValue(canonical(value).equals(body),'NodeActorCanonicalInput');
try{await runNodeProtocol(value);}catch(error){
  process.stderr.write(canonical({schema:'cigar.node-actor-failure.v1',primary_error_class:error.constructor.name,
    primary_error:error.message,receipt:error.node_protocol_receipt??null,
    publication_error_class:error.node_protocol_publication_error_class??null,acceptance_authenticated:false}));
  process.exitCode=1;
}
