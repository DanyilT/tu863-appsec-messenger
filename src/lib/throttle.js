// SEC-01: persistent (SQLite) failure counting with exponential lock-out, per account and per IP.
const db = require('../db');
const config = require('../config');

const MAX_LOCK_MIN = 60;
const FORGET_AFTER_MS = 24 * 3600 * 1000; // counters/levels decay after a day without failures

const get = db.prepare('SELECT * FROM auth_throttle WHERE scope = ? AND key = ?');
const upsert = db.prepare(`INSERT INTO auth_throttle (scope, key, failures, lock_level, locked_until, updated_at) VALUES (?,?,?,?,?,?)
  ON CONFLICT(scope, key) DO UPDATE SET failures = excluded.failures, lock_level = excluded.lock_level, locked_until = excluded.locked_until, updated_at = excluded.updated_at`);
const limitFor = (scope) => (scope === 'ip' ? config.authIpLimit : config.authAccountLimit);

/** Lock duration in minutes for the n-th lock: 1, 2, 4, 8 ... capped at 60. */
const lockMinutes = (level) => Math.min(2 ** level, MAX_LOCK_MIN);

/** -> { locked: false } or { locked: true, retryAfter: seconds } for the first scope that is locked. */
function check(pairs, now = Date.now()) {
  let worst = 0;
  for (const [scope, key] of pairs) {
    const r = get.get(scope, key);
    if (r && r.locked_until > now) worst = Math.max(worst, r.locked_until - now);
  }
  return worst ? { locked: true, retryAfter: Math.ceil(worst / 1000) } : { locked: false };
}

function fail(pairs, now = Date.now()) {
  db.transaction(() => {
    for (const [scope, key] of pairs) {
      let r = get.get(scope, key) || { failures: 0, lock_level: 0, locked_until: 0, updated_at: now };
      if (now - r.updated_at > FORGET_AFTER_MS && r.locked_until < now) r = { failures: 0, lock_level: 0, locked_until: 0 };
      let { failures, lock_level, locked_until } = r;
      failures += 1;
      if (failures >= limitFor(scope)) {
        locked_until = now + lockMinutes(lock_level) * 60000;
        lock_level += 1; failures = 0;
      }
      upsert.run(scope, key, failures, lock_level, locked_until, now);
    }
  })();
}

/**
 * F-16: fixed-window counter (registrations per IP). Counts this attempt and returns { allowed, retryAfter }.
 * Uses the same table (scope 'ip', key 'register:<ip>', which login never looks up): failures = attempts in the
 * window, locked_until = end of the window.
 */
function hit(scope, key, limit, windowMs, now = Date.now()) {
  return db.transaction(() => {
    const r = get.get(scope, key);
    let count = r && r.locked_until > now ? r.failures : 0;
    const end = r && r.locked_until > now ? r.locked_until : now + windowMs;
    if (count >= limit) return { allowed: false, retryAfter: Math.ceil((end - now) / 1000) };
    count += 1;
    upsert.run(scope, key, count, 0, end, now);
    return { allowed: true };
  })();
}

/** A fully successful authentication clears the account counters (IP counters only decay). */
function succeed(accountKey) { db.prepare("DELETE FROM auth_throttle WHERE scope = 'account' AND key = ?").run(accountKey); }

const accountKey = (user, identifier) => (user ? `u:${user.id}` : `n:${String(identifier || '').toLowerCase().slice(0, 120)}`);
const keysFor = (req, user, identifier) => [['account', accountKey(user, identifier)], ['ip', String(req.ip || 'unknown')]];

module.exports = { check, fail, succeed, hit, keysFor, accountKey, lockMinutes, MAX_LOCK_MIN };
