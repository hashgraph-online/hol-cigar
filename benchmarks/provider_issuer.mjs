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
      } else if (packet.operation === 'issue' || packet.operation === 'issue_native_initial') {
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
        const envelope = {schema: 'cigar.root-signed-observation-envelope.v1', public_spki: publicSpki,
          signature: sign(null, canonical(verdict), privateKey).toString('base64'), verdict};
        if (packet.operation === 'issue_native_initial') {
          const argv = request.child.argv;
          requireValue(request.role === 'native-initial' && request.ordinal === 0 && argv.length === 8
            && argv[0] === request.child.executable.path && argv[1] === '--native-initial-root-signed-v1'
            && spki.length === 44 && spki.subarray(0, 12).toString('hex') === '302a300506032b6570032100'
            && argv[2] === spki.subarray(12).toString('hex') && argv[3] === request.case
            && argv[4] === request.nonce && argv[5] === 'posix-clock-monotonic.v1'
            && /^[1-9][0-9]{0,19}$/.test(argv[6]) && ['--graph', '--broker'].includes(argv[7]),
            'IssuerNativeInitialRegisteredCommand');
          const argvHash = sha(canonical(argv).subarray(0, canonical(argv).length - 1));
          const message = ['cigar.native-initial-release.v1', String(request.child.pid), String(request.parent.pid),
            argvHash, request.case, request.nonce, 'native-initial', '0', argv[7], argv[5], argv[6], ''].join('\n');
          process.stdout.write(canonical({schema: 'cigar.original-issuer-native-initial.v1', envelope,
            native_signature: sign(null, Buffer.from(message, 'ascii'), privateKey).toString('hex'),
            native_message_sha256: sha(Buffer.from(message, 'ascii'))}));
        } else {
          process.stdout.write(canonical(envelope));
        }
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
