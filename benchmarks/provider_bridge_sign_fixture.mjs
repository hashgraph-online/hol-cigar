// Owned benign signer for correctness tests only; private key exists in memory.
import {generateKeyPairSync, sign} from 'node:crypto';
import {canonical, sha, validateRequest, requireValue, LIMIT} from './provider_verify.mjs';

const {privateKey, publicKey} = generateKeyPairSync('ed25519');
const publicBytes = publicKey.export({format: 'der', type: 'spki'});
const publicSpki = publicBytes.toString('base64'), keyPin = sha(publicBytes);
process.stdout.write(canonical({public_spki: publicSpki, key_sha256: keyPin}));
let buffered = Buffer.alloc(0), count = 0;
for await (const chunk of process.stdin) {
  requireValue(buffered.length + chunk.length <= LIMIT, 'FixtureInputBound');
  buffered = Buffer.concat([buffered, chunk]);
  while (buffered.includes(10)) {
    requireValue(++count <= 32, 'FixtureRequestBound');
    const index = buffered.indexOf(10), body = buffered.subarray(0, index + 1);
    buffered = buffered.subarray(index + 1);
    const value = JSON.parse(body.toString('utf8'));
    requireValue(canonical(value).equals(body), 'FixtureCanonicalInput');
    validateRequest(value.request);
    const verdict = {schema: 'cigar.root-signed-observation-verdict.v1', scope: 'signed-observation-only',
      acceptance_enabled: false, request: value.request, request_sha256: sha(canonical(value.request)),
      policy_sha256: value.policy_sha256, key_sha256: keyPin, issued_ns: value.issued_ns, expiry_ns: value.expiry_ns};
    process.stdout.write(canonical({schema: 'cigar.root-signed-observation-envelope.v1', public_spki: publicSpki,
      signature: sign(null, canonical(verdict), privateKey).toString('base64'), verdict}));
  }
}
requireValue(buffered.length === 0, 'FixtureTruncatedInput');
