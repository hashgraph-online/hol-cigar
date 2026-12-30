// Built-in Ed25519 verification only. It cannot enable controller acceptance.
import {createHash, createPublicKey, verify} from 'node:crypto';
import {constants, openSync, closeSync, fstatSync, lstatSync, readSync, realpathSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';

export const LIMIT = 65536;
export function requireValue(value, code) { if (!value) throw new Error(code); }
export function sha(body) { return createHash('sha256').update(body).digest('hex'); }
function supported(value, depth = 0) {
  requireValue(depth <= 12, 'CanonicalDepth');
  if (value === null || typeof value === 'boolean') return;
  if (typeof value === 'number') { requireValue(Number.isSafeInteger(value), 'CanonicalInteger'); return; }
  if (typeof value === 'string') { requireValue(value.length <= 8192 && /^[\x20-\x7e]*$/.test(value), 'CanonicalAscii'); return; }
  if (Array.isArray(value)) {
    requireValue(value.length <= 8192, 'CanonicalArray');
    for (const item of value) supported(item, depth + 1);
    return;
  }
  requireValue(value && Object.getPrototypeOf(value) === Object.prototype, 'CanonicalObject');
  requireValue(Object.keys(value).length <= 64, 'CanonicalKeys');
  for (const [key, item] of Object.entries(value)) {
    requireValue(/^[a-z][a-z0-9_]*$/.test(key), 'CanonicalKey');
    supported(item, depth + 1);
  }
}
function ordered(value) {
  if (Array.isArray(value)) return value.map(ordered);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, ordered(value[key])]));
  return value;
}
export function canonical(value) {
  supported(value);
  const body = Buffer.from(JSON.stringify(ordered(value)) + '\n');
  requireValue(body.length <= LIMIT, 'CanonicalBound');
  return body;
}
function closed(value, keys) {
  requireValue(value && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).sort().join('|') === [...keys].sort().join('|'), 'ClosedSchema');
  return value;
}
function digest(value) { requireValue(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value), 'DigestRequired'); return value; }
function ns(value) {
  requireValue(typeof value === 'string' && /^[1-9][0-9]{0,18}$/.test(value) && BigInt(value) < 2n ** 63n, 'ClockRequired');
  return BigInt(value);
}
function equal(a, b) { return canonical(a).equals(canonical(b)); }
function descriptor(value) {
  closed(value, ['path', 'bytes', 'sha256']);
  requireValue(typeof value.path === 'string' && isAbsolute(value.path) && Number.isSafeInteger(value.bytes) &&
    value.bytes >= 0 && value.bytes <= 512 * 1024 ** 2, 'DescriptorRequired');
  digest(value.sha256);
}
function identity(value) {
  closed(value, ['pid', 'birth', 'executable', 'argv', 'boot']);
  requireValue(Number.isSafeInteger(value.pid) && value.pid > 0 && value.pid < 2 ** 31, 'OriginalPidRequired');
  digest(value.birth); descriptor(value.executable);
  requireValue(Array.isArray(value.argv) && value.argv.length > 0 && value.argv.length <= 32 &&
    value.argv.every(item => typeof item === 'string' && item.length > 0), 'OriginalArgvRequired');
  requireValue(typeof value.boot === 'string' && /^[a-fA-F0-9-]{36}$/.test(value.boot), 'OriginalBootRequired');
}
export function validateRequest(value) {
  closed(value, ['schema', 'registration', 'case', 'role', 'ordinal', 'child', 'parent', 'nonce', 'started_ns', 'expiry_ns', 'inventories']);
  requireValue(value.schema === 'cigar.child-authentication-request.v2', 'RequestVersionRequired');
  descriptor(value.registration); digest(value.case); digest(value.nonce);
  requireValue(['actor', 'resource-monitor', 'protocol', 'native-initial', 'native-maintenance', 'native-final', 'compactor-preflight', 'compactor-copy'].includes(value.role), 'OriginalRoleRequired');
  requireValue(Number.isSafeInteger(value.ordinal) && value.ordinal >= 0 && value.ordinal <= 100000, 'OriginalOrdinalRequired');
  identity(value.child); identity(value.parent);
  requireValue(value.child.pid !== value.parent.pid && value.child.boot === value.parent.boot, 'OriginalLineageRequired');
  requireValue(ns(value.expiry_ns) > ns(value.started_ns) && ns(value.expiry_ns) - ns(value.started_ns) <= 30000000000n, 'OriginalLeaseBound');
  requireValue(Array.isArray(value.inventories) && value.inventories.length > 0 && value.inventories.length <= 16, 'InventoryClosure');
  for (const pin of value.inventories) {
    closed(pin, ['path', 'bytes', 'sha256', 'profile']);
    descriptor({path: pin.path, bytes: pin.bytes, sha256: pin.sha256});
    requireValue(pin.bytes > 0 && pin.bytes <= 32 * 1024 ** 2 && pin.profile === 'cigar.provider-inventory-profile.v1', 'InventoryProfile');
  }
  requireValue(new Set(value.inventories.map(pin => pin.path)).size === value.inventories.length, 'DuplicateInventory');
  canonical(value);
  return value;
}
export function verifyEnvelope(envelope, request, publicSpki, policyPin, keyPin, now) {
  closed(envelope, ['schema', 'public_spki', 'signature', 'verdict']);
  requireValue(envelope.schema === 'cigar.root-signed-observation-envelope.v1', 'EnvelopeProfile');
  requireValue(typeof envelope.public_spki === 'string' && typeof envelope.signature === 'string' &&
    envelope.public_spki === publicSpki, 'PinnedPublicKeyRequired');
  const keyBytes = Buffer.from(envelope.public_spki, 'base64'), signature = Buffer.from(envelope.signature, 'base64');
  requireValue(keyBytes.toString('base64') === envelope.public_spki && signature.toString('base64') === envelope.signature &&
    signature.length === 64 && sha(keyBytes) === digest(keyPin), 'PinnedEd25519Key');
  const verdict = closed(envelope.verdict, ['schema', 'scope', 'acceptance_enabled', 'request', 'request_sha256',
    'policy_sha256', 'key_sha256', 'issued_ns', 'expiry_ns']);
  requireValue(verdict.schema === 'cigar.root-signed-observation-verdict.v1' && verdict.scope === 'signed-observation-only' &&
    verdict.acceptance_enabled === false, 'AcceptanceVerdictUnavailable');
  validateRequest(verdict.request); validateRequest(request);
  requireValue(equal(verdict.request, request) && verdict.request_sha256 === sha(canonical(request)) &&
    verdict.policy_sha256 === digest(policyPin) && verdict.key_sha256 === keyPin, 'ExactPinnedRequestPolicy');
  const key = createPublicKey({key: keyBytes, format: 'der', type: 'spki'});
  requireValue(key.asymmetricKeyType === 'ed25519' && verify(null, canonical(verdict), key, signature), 'InvalidOriginalSignature');
  requireValue(ns(request.started_ns) <= ns(verdict.issued_ns) && ns(verdict.issued_ns) <= now &&
    now < ns(verdict.expiry_ns) && ns(verdict.expiry_ns) <= ns(request.expiry_ns), 'OriginalSignedLeaseExpired');
  return verdict;
}
function statIdentity(info) { return [info.dev, info.ino, info.mode, info.size, info.mtimeNs, info.ctimeNs].join(':'); }
function binding(path, end) {
  requireValue(isAbsolute(path) && realpathSync(path) === path && !lstatSync(path).isSymbolicLink(), 'OriginalSourceCanonical');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(fd, {bigint: true});
    requireValue(before.isFile() && before.size <= 512n * 1024n ** 2n, 'OriginalSourceBound');
    const hash = createHash('sha256'), buffer = Buffer.alloc(1024 ** 2); let count = 0;
    while (true) {
      requireValue(process.hrtime.bigint() < end, 'OriginalVerifierDeadline');
      const read = readSync(fd, buffer, 0, buffer.length, null);
      if (!read) break;
      count += read; requireValue(count <= 512 * 1024 ** 2, 'OriginalSourceBound'); hash.update(buffer.subarray(0, read));
    }
    requireValue(BigInt(count) === before.size && statIdentity(before) === statIdentity(fstatSync(fd, {bigint: true})) &&
      statIdentity(before) === statIdentity(lstatSync(path, {bigint: true})), 'OriginalSourceReadDrift');
    return {path, bytes: count, sha256: hash.digest('hex')};
  } finally { closeSync(fd); }
}
const capsulePrefix = 'data:text/javascript;base64,';
const inMemoryCapsule = import.meta.url.startsWith(capsulePrefix);
if (inMemoryCapsule || (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1]))) {
  requireValue(['darwin', 'linux'].includes(process.platform), 'VerifierPlatformUnsupported');
  const end = process.hrtime.bigint() + 5000000000n;
  let input = Buffer.alloc(0);
  if (inMemoryCapsule) {
    requireValue(Buffer.isBuffer(globalThis.__cigar_root_packet), 'OriginalCapsulePacket');
    input = globalThis.__cigar_root_packet;
    delete globalThis.__cigar_root_packet;
    requireValue(input.length <= LIMIT, 'VerifierInputBound');
  } else {
    for await (const chunk of process.stdin) {
      requireValue(input.length + chunk.length <= LIMIT, 'VerifierInputBound'); input = Buffer.concat([input, chunk]);
    }
  }
  const value = JSON.parse(input.toString('utf8'));
  requireValue(canonical(value).equals(input), 'CanonicalVerifierInput');
  closed(value, ['envelope', 'request', 'public_spki', 'policy_sha256', 'key_sha256', 'now_ns', 'expected_node', 'expected_verifier']);
  descriptor(value.expected_node); descriptor(value.expected_verifier);
  const actualProgram = inMemoryCapsule
    ? Buffer.from(import.meta.url.slice(capsulePrefix.length), 'base64') : null;
  const actualProgramBinding = actualProgram
    ? {path: value.expected_verifier.path, bytes: actualProgram.length, sha256: sha(actualProgram)}
    : binding(fileURLToPath(import.meta.url), end);
  requireValue(equal(binding(realpathSync(process.execPath), end), value.expected_node) &&
    equal(actualProgramBinding, value.expected_verifier), 'ActualVerifierOriginMismatch');
  verifyEnvelope(value.envelope, value.request, value.public_spki, value.policy_sha256, value.key_sha256, ns(value.now_ns));
  const now = process.hrtime.bigint();
  requireValue(now < end && now < ns(value.envelope.verdict.expiry_ns), 'OriginalVerifierDeadline');
  process.stdout.write(canonical({schema: 'cigar.root-signed-observation-verified.v1', scope: 'signed-observation-only',
    acceptance_enabled: false, request_sha256: sha(canonical(value.request)), policy_sha256: value.policy_sha256, key_sha256: value.key_sha256}));
}
