// SEC-01: RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s) implemented on node:crypto.
const crypto = require('crypto');

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const PERIOD = 30, DIGITS = 6;

function base32encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const b of buf) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
function base32decode(str) {
  let bits = 0, value = 0; const out = [];
  for (const ch of String(str).toUpperCase().replace(/=+$/, '')) {
    const i = ALPHABET.indexOf(ch); if (i < 0) throw new Error('bad base32');
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

const generateSecret = () => base32encode(crypto.randomBytes(20)); // 160 bits
const stepAt = (ms = Date.now()) => Math.floor(ms / 1000 / PERIOD);

function hotp(secret, counter) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', base32decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** DIGITS).padStart(DIGITS, '0');
}
const code = (secret, step = stepAt()) => hotp(secret, step);

/**
 * Returns the matched time step (accepting +/-1 step of clock drift) or null.
 * The caller must persist the step and refuse any step <= the last accepted one (replay protection).
 */
function verify(secret, input, now = Date.now()) {
  const c = String(input || '').replace(/\s+/g, '');
  if (!/^\d{6}$/.test(c)) return null;
  const cur = stepAt(now);
  let hit = null;
  for (const step of [cur - 1, cur, cur + 1]) {
    const exp = Buffer.from(hotp(secret, step));
    if (crypto.timingSafeEqual(exp, Buffer.from(c))) hit = step;
  }
  return hit;
}
const uri = (secret, account, issuer = 'Messenger') =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=${DIGITS}&period=${PERIOD}`;

module.exports = { generateSecret, code, verify, uri, stepAt, base32encode, base32decode, PERIOD };
