// SEC-01: password hashing (Argon2id), legacy bcrypt verification + rehash, and the password policy.
const fs = require('fs');
const path = require('path');
const argon2 = require('argon2');
const bcrypt = require('bcryptjs');
const { bad } = require('./util');

// OWASP-recommended floor is 19 MiB / t=2; we use 32 MiB / t=3.
const OPTS = { type: argon2.argon2id, memoryCost: 32768, timeCost: 3, parallelism: 1 };
const MIN_LENGTH = 12;
const MAX_LENGTH = 200; // bounds hashing cost

const hash = (password) => argon2.hash(password, OPTS);

/** Returns { ok, needsRehash }. Accepts Argon2 hashes and legacy bcrypt hashes. */
async function verify(stored, password) {
  if (!stored) return { ok: false, needsRehash: false };
  try {
    if (stored.startsWith('$argon2')) {
      const ok = await argon2.verify(stored, password);
      return { ok, needsRehash: ok && argon2.needsRehash(stored, OPTS) };
    }
    const ok = await bcrypt.compare(password, stored);
    return { ok, needsRehash: ok }; // bcrypt -> Argon2id on next successful login
  } catch { return { ok: false, needsRehash: false }; }
}

// Equalises timing when the account does not exist.
let dummy;
async function verifyDummy(password) {
  dummy = dummy || await hash('dummy-password-for-timing');
  await argon2.verify(dummy, password).catch(() => false);
}

// ---- policy ----
const COMMON = new Set(fs.readFileSync(path.join(__dirname, '..', 'data', 'common-passwords.txt'), 'utf8')
  .split('\n').filter((l) => l && !l.startsWith('#')));
const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i' };
const unleet = (s) => s.replace(/[0134578@$!]/g, (c) => LEET[c] || c);
const stem = (s) => s.replace(/[^a-z]+$/g, '').replace(/^[^a-z]+/g, '');

function isCommon(pw) {
  const l = pw.toLowerCase();
  const cands = [l, unleet(l), stem(l), stem(unleet(l)), l.replace(/[^a-z0-9]/g, '')];
  if (cands.some((c) => c && COMMON.has(c))) return true;
  // a short common word repeated ("passwordpassword") or only sequences of one char
  if (/^(.)\1+$/.test(l)) return true;
  const half = Math.floor(l.length / 2);
  if (l.length % 2 === 0 && l.slice(0, half) === l.slice(half) && COMMON.has(l.slice(0, half))) return true;
  return false;
}

/** Throws a 400 HttpError when the password is unacceptable. */
function validateNew(password, { username = '', email = '' } = {}) {
  if (typeof password !== 'string') throw bad('Password is required');
  const len = [...password].length;
  if (len < MIN_LENGTH) throw bad(`Password must be at least ${MIN_LENGTH} characters`);
  if (len > MAX_LENGTH) throw bad(`Password must be at most ${MAX_LENGTH} characters`);
  if (isCommon(password)) throw bad('That password is too common. Choose something less guessable.');
  const l = password.toLowerCase();
  if (username.length >= 4 && l.includes(username.toLowerCase())) throw bad('Password must not contain your username');
  const local = String(email).split('@')[0];
  if (local.length >= 4 && l.includes(local.toLowerCase())) throw bad('Password must not contain your email name');
}

module.exports = { hash, verify, verifyDummy, validateNew, isCommon, OPTS, MIN_LENGTH };
