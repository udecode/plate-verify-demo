import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { inflateSync } from 'node:zlib';

const root = join(import.meta.dirname, '..');
const artifactsDir = join(root, 'proof-artifacts');

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
    .join(',')}}`;
}

function extractFlateText(pdfBytes) {
  const latin1 = Buffer.from(pdfBytes).toString('latin1');
  const out = [];
  let cursor = 0;
  while (true) {
    const streamIdx = latin1.indexOf('stream\n', cursor);
    if (streamIdx === -1) break;
    const start = streamIdx + 'stream\n'.length;
    const end = latin1.indexOf('\nendstream', start);
    if (end === -1) break;
    const raw = pdfBytes.subarray(start, end);
    try {
      out.push(inflateSync(raw).toString('utf8'));
    } catch {
      // Skip non-FlateDecode streams if present.
    }
    cursor = end + '\nendstream'.length;
  }
  return out.join('\n');
}

async function verifyEd25519(jwk, messageUtf8, signatureB64Url) {
  const key = await crypto.subtle.importKey(
    'jwk',
    { crv: jwk.crv, kty: jwk.kty, x: jwk.x },
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  const sigBytes = Buffer.from(signatureB64Url, 'base64url');
  return crypto.subtle.verify(
    'Ed25519',
    key,
    sigBytes,
    new TextEncoder().encode(messageUtf8)
  );
}

async function verifyAuditEvidenceArtifact() {
  const bundle = JSON.parse(
    readFileSync(join(artifactsDir, 'audit-evidence.pae1.json'), 'utf8')
  );
  const { evidence, publicKeyJwk } = bundle;
  const receipt = evidence.receipt;
  assert.ok(
    typeof receipt === 'string' && receipt.startsWith('pr1.audit-evidence.'),
    'Expected pr1.audit-evidence. receipt'
  );

  const rest = receipt.slice('pr1.audit-evidence.'.length);
  const dotIdx = rest.indexOf('.');
  assert.ok(dotIdx > 0, 'Malformed receipt format');
  const payloadB64 = rest.slice(0, dotIdx);
  const sigB64 = rest.slice(dotIdx + 1);

  const signingInput = `pr1.audit-evidence.${payloadB64}`;
  const valid = await verifyEd25519(publicKeyJwk, signingInput, sigB64);
  assert.equal(valid, true, 'Ed25519 signature on audit evidence failed');

  const decodedPayload = JSON.parse(
    Buffer.from(payloadB64, 'base64url').toString('utf8')
  );
  const actualPayloadSha256 = createHash('sha256')
    .update(evidence.payload, 'utf8')
    .digest('hex');
  assert.equal(
    decodedPayload.payloadSha256,
    actualPayloadSha256,
    'Audit payload SHA-256 mismatch'
  );
  assert.equal(decodedPayload.allChainsValid, true, 'WORM hash chain invalid');
  assert.equal(decodedPayload.profileReady, true, 'Security profile not ready');

  // Negative check: mutating 1 byte must break verification
  const tamperedValid = await verifyEd25519(
    publicKeyJwk,
    `${signingInput}x`,
    sigB64
  );
  assert.equal(tamperedValid, false, 'Tampered audit evidence must fail');

  console.log(
    `[OK] WORM audit evidence verified (kid=${publicKeyJwk.kid}, entries=${decodedPayload.entryCount}, sha256=${actualPayloadSha256.slice(0, 12)}..., 1-byte tamper rejected)`
  );
}

async function verifyCompliancePdfArtifact() {
  const pdfDir = join(artifactsDir, 'compliance-pdf');
  const unredactedBytes = readFileSync(join(pdfDir, 'unredacted-source.pdf'));
  const redactedBytes = readFileSync(join(pdfDir, 'redacted-compliance.pdf'));
  const attestation = JSON.parse(
    readFileSync(join(pdfDir, 'attestation.json'), 'utf8')
  );
  const canary = attestation.payload.canaryToken;

  const unredactedText = extractFlateText(unredactedBytes);
  const redactedText = extractFlateText(redactedBytes);

  assert.ok(
    unredactedText.includes(canary),
    'Positive control failed: unredacted PDF should contain canary'
  );
  assert.equal(
    redactedText.includes(canary),
    false,
    'Canary leaked into decompressed /FlateDecode stream of redacted PDF'
  );
  assert.equal(
    Buffer.from(redactedBytes).toString('latin1').includes('Alice Counsel'),
    false,
    'Unscrubbed /Author metadata leaked into redacted PDF'
  );

  const actualSha256 = createHash('sha256').update(redactedBytes).digest('hex');
  assert.equal(
    actualSha256,
    attestation.payload.redactedPdfSha256,
    'Redacted PDF SHA-256 does not match signed attestation'
  );

  const signingInput = `${attestation.domain}${canonicalJson(attestation.payload)}`;
  const valid = await verifyEd25519(
    attestation.publicKeyJwk,
    signingInput,
    attestation.signature
  );
  assert.equal(valid, true, 'Ed25519 attestation signature invalid');

  // Negative check: 1-byte flip in PDF bytes fails SHA-256 binding
  const mutated = Buffer.from(redactedBytes);
  mutated[mutated.length - 1] ^= 0x01;
  const mutatedSha = createHash('sha256').update(mutated).digest('hex');
  assert.notEqual(
    mutatedSha,
    attestation.payload.redactedPdfSha256,
    '1-byte mutated PDF must not match attestation SHA-256'
  );

  console.log(
    `[OK] Compliance PDF verified (canary=${canary} present in source, 0 bytes in redacted /FlateDecode, /Info scrubbed, Ed25519 attestation valid, 1-byte tamper rejected)`
  );
}

async function verifyReleasePinArtifact() {
  const pin = JSON.parse(
    readFileSync(join(artifactsDir, 'release-pin.json'), 'utf8')
  );
  assert.equal(pin.pinnedReleaseKey.kid, 'plate-release-v1');
  assert.equal(
    pin.verificationContract,
    'Ed25519.verify(pinnedReleaseKey, base64url(signature), `plate-verify:${version}:${sha256}`)',
    'verificationContract must match plate-verify:${version}:${sha256}'
  );

  const imported = await crypto.subtle.importKey(
    'jwk',
    {
      crv: pin.pinnedReleaseKey.crv,
      kty: pin.pinnedReleaseKey.kty,
      x: pin.pinnedReleaseKey.x,
    },
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  assert.equal(imported.type, 'public');

  const manifest = pin.sampleReleaseManifest;
  assert.ok(manifest && typeof manifest === 'object', 'Missing sampleReleaseManifest');
  assert.equal(manifest.kid, pin.pinnedReleaseKey.kid);

  const signingInput = `plate-verify:${manifest.version}:${manifest.sha256}`;
  const valid = await verifyEd25519(
    pin.pinnedReleaseKey,
    signingInput,
    manifest.signature
  );
  assert.equal(
    valid,
    true,
    'Ed25519 signature on sampleReleaseManifest failed against plate-verify:${version}:${sha256}'
  );

  const tamperedValid = await verifyEd25519(
    pin.pinnedReleaseKey,
    `${signingInput}x`,
    manifest.signature
  );
  assert.equal(
    tamperedValid,
    false,
    'Tampered release manifest signing input must fail'
  );

  const legacyFormatValid = await verifyEd25519(
    pin.pinnedReleaseKey,
    `${manifest.kid}:${manifest.version}:${manifest.sha256}:${manifest.size}`,
    manifest.signature
  );
  assert.equal(
    legacyFormatValid,
    false,
    'Legacy kid:version:sha256:size signing input must fail'
  );

  console.log(
    `[OK] Release signing key pin & contract verified (kid=${pin.pinnedReleaseKey.kid}, version=${manifest.version}, sha256=${manifest.sha256.slice(0, 12)}..., 1-byte tamper rejected)`
  );
}

await verifyAuditEvidenceArtifact();
await verifyCompliancePdfArtifact();
await verifyReleasePinArtifact();
console.log('All zero-key proof artifacts verified cleanly with Node WebCrypto.');
