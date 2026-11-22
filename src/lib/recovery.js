// SEC-01: single-use recovery codes. Shown once; only keyed hashes are stored.
const crypto = require('crypto');
const db = require('../db');
const sc = require('./crypto');

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32, 32 symbols
const COUNT = 10;

function randomCode() {
  const b = crypto.randomBytes(16);
  let s = ''; for (const x of b) s += ALPHABET[x & 31]; // 16 symbols = 80 bits
  return s.match(/.{4}/g).join('-');
}
const normalise = (c) => String(c || '').toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
const h = (code) => sc.hmac('recovery', normalise(code));

function regenerate(userId) {
  const codes = Array.from({ length: COUNT }, randomCode);
  db.transaction(() => {
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    const ins = db.prepare('INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?,?,?)');
    for (const c of codes) ins.run(userId, h(c), Date.now());
  })();
  return codes;
}
/** Atomically burns a matching unused code. */
function consume(userId, code) {
  if (normalise(code).length !== 16) return false;
  return db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL').run(Date.now(), userId, h(code)).changes === 1;
}
const remaining = (userId) => db.prepare('SELECT COUNT(*) c FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').get(userId).c;
const clear = (userId) => db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);

module.exports = { regenerate, consume, remaining, clear, COUNT };
