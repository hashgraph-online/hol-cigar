// Original ROOT-owned issuer. Signatures cover observations, never physical authority.
import {generateKeyPairSync, sign} from 'node:crypto';
import {canonical, sha, validateRequest, requireValue, LIMIT} from './provider_verify.mjs';

const closed = (value, keys) => requireValue(value !== null && typeof value === 'object' && !Array.isArray(value)
  && Object.keys(value).sort().join(',') === keys.sort().join(','), 'IssuerClosedPacket');
const now = () => process.hrtime.bigint();
const digest = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const {privateKey, publicKey} = generateKeyPairSync('ed25519');
const spki = publicKey.export({format: 'der', type: 'spki'});
const publicSpki = spki.toString('base64'), keyPin = sha(spki);
process.stdout.write(canonical({schema: 'cigar.original-issuer-ready.v1', public_spki: publicSpki, key_sha256: keyPin}));
let policy = null, expiry = 0n, serial = 0, closedState = false;
const enrollments = new Map(), consumed = new Set();
let buffer = Buffer.alloc(0);
const binding = request => {
  const {schema, nonce, started_ns, expiry_ns, ...enrolled} = request;
  return sha(canonical(enrolled));
};
const timer = setTimeout(() => process.exit(1), 30000);
try {
  for await (const chunk of process.stdin) {
    requireValue(!closedState && buffer.length + chunk.length <= LIMIT, 'IssuerFrameBound');
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.includes(10)) {
      const index = buffer.indexOf(10), body = buffer.subarray(0, index + 1);
      buffer = buffer.subarray(index + 1);
      const packet = JSON.parse(body.toString('utf8'));
      requireValue(canonical(packet).equals(body), 'IssuerCanonicalFrame');
      if (packet.operation === 'enroll') {
        closed(packet, ['operation', 'policy_sha256', 'expiry_ns', 'requests']);
        requireValue(policy === null && digest(packet.policy_sha256) && typeof packet.expiry_ns === 'string'
          && /^[0-9]{1,20}$/.test(packet.expiry_ns), 'IssuerRootEnrollment');
        expiry = BigInt(packet.expiry_ns);
        requireValue(now() < expiry && expiry - now() <= 30000000000n && Array.isArray(packet.requests)
          && packet.requests.length > 0 && packet.requests.length <= 128, 'IssuerEnrollmentLease');
        for (const request of packet.requests) {
          validateRequest(request);
          const pin = binding(request);
          requireValue(!enrollments.has(pin), 'IssuerDuplicateEnrollment');
          enrollments.set(pin, request);
        }
        policy = packet.policy_sha256;
        process.stdout.write(canonical({schema: 'cigar.original-issuer-enrolled.v1', policy_sha256: policy,
          enrollments: enrollments.size}));
      } else if (packet.operation === 'issue') {
        closed(packet, ['operation', 'request']);
        validateRequest(packet.request);
        const request = packet.request, requestHash = sha(canonical(request));
        requireValue(policy !== null && now() < expiry && serial < 128 && !consumed.has(request.nonce), 'IssuerOriginalLeaseOrReplay');
        // Consumption precedes all remaining checks: an invalid attempt cannot be retried.
        consumed.add(request.nonce);
        serial++;
        requireValue(enrollments.has(binding(request)), 'IssuerUnenrolledOriginalRole');
        const issued = now();
        requireValue(BigInt(request.started_ns) <= issued && issued < BigInt(request.expiry_ns)
          && BigInt(request.expiry_ns) <= expiry, 'IssuerRequestChronology');
        const verdict = {schema: 'cigar.root-signed-observation-verdict.v1', scope: 'signed-observation-only',
          acceptance_enabled: false, request, request_sha256: requestHash, policy_sha256: policy,
          key_sha256: keyPin, issued_ns: String(issued), expiry_ns: request.expiry_ns};
        process.stdout.write(canonical({schema: 'cigar.root-signed-observation-envelope.v1', public_spki: publicSpki,
          signature: sign(null, canonical(verdict), privateKey).toString('base64'), verdict}));
      } else {
        closed(packet, ['operation']);
        requireValue(packet.operation === 'close' && policy !== null && buffer.length === 0, 'IssuerClosedOperation');
        closedState = true;
        process.stdout.write(canonical({schema: 'cigar.original-issuer-closed.v1', issued: serial}));
        process.stdin.destroy();
        break;
      }
    }
    if (closedState) break;
  }
  requireValue(closedState && buffer.length === 0, 'IssuerUnexpectedEOF');
} catch (error) {
  process.stderr.write(String(error.message).slice(0, 128) + '\n');
  process.exitCode = 1;
} finally {
  clearTimeout(timer);
}
