// SEC-04: validation and fingerprints for the two public keys every user publishes
// (RSA-OAEP-2048+ for key wrapping, ECDSA P-256 for message signatures), plus signature verification.
const crypto = require('crypto');
const { bad } = require('./util');

const B64URL = /^[A-Za-z0-9_-]+$/;
const MIN_RSA_BITS = 2048;

function cleanRsa(j) {
  if (!j || typeof j !== 'object' || j.kty !== 'RSA' || typeof j.n !== 'string' || typeof j.e !== 'string' || !B64URL.test(j.n) || !B64URL.test(j.e)) throw bad('Invalid encryption key');
  const bits = Buffer.from(j.n, 'base64url').length * 8;
  if (bits < MIN_RSA_BITS || bits > 8192) throw bad(`Encryption key must be at least ${MIN_RSA_BITS} bits`);
  const clean = { kty: 'RSA', n: j.n, e: j.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt', 'wrapKey'] };
  try { crypto.createPublicKey({ key: { kty: 'RSA', n: j.n, e: j.e }, format: 'jwk' }); } catch { throw bad('Invalid encryption key'); }
  return clean;
}
function cleanSign(j) {
  if (!j || typeof j !== 'object' || j.kty !== 'EC' || j.crv !== 'P-256' || typeof j.x !== 'string' || typeof j.y !== 'string' || !B64URL.test(j.x) || !B64URL.test(j.y)) throw bad('Invalid signing key');
  try { crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: j.x, y: j.y }, format: 'jwk' }); } catch { throw bad('Invalid signing key'); }
  return { kty: 'EC', crv: 'P-256', x: j.x, y: j.y, ext: true, key_ops: ['verify'] };
}

/** Canonical fingerprint input; identical in public/js/e2e.js. */
const fingerprintInput = (rsa, sign) => `${rsa.n}.${rsa.e}|${sign.x}.${sign.y}`;
const fingerprint = (rsa, sign) => crypto.createHash('sha256').update(fingerprintInput(rsa, sign)).digest('hex').toUpperCase().match(/.{1,4}/g).join(' ');

/**
 * Canonical signed bytes of an end-to-end message. Binds chat, sender, message ID (0 for new messages),
 * counter, timestamp, ciphertext (iv + ct) and every wrapped key (sorted by user ID).
 */
function canonical({ kind, chatId, senderId, msgId, counter, ts, payload }) {
  const keys = Object.keys(payload.keys).map(Number).sort((a, b) => a - b).map((id) => [id, payload.keys[id]]);
  return JSON.stringify(['messenger-e2e-v2', kind, chatId, senderId, msgId, counter, ts, payload.iv, payload.ct, keys]);
}
function verifySignature(signJwk, data, sigB64) {
  try {
    const key = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: signJwk.x, y: signJwk.y }, format: 'jwk' });
    return crypto.verify('sha256', Buffer.from(data), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(sigB64, 'base64'));
  } catch { return false; }
}
module.exports = { cleanRsa, cleanSign, fingerprint, canonical, verifySignature };
