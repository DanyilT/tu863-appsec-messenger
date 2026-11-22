// SEC-01: shared verification of a TOTP code or recovery code, and password re-authentication.
const users = require('../models/users');
const totp = require('./totp');
const recovery = require('./recovery');
const password = require('./password');
const throttle = require('./throttle');
const { HttpError, bad } = require('./util');

/** True if `input` is a valid, not-yet-used TOTP code or recovery code for the user. */
function checkSecondFactor(user, input, { allowRecovery = true } = {}) {
  const secret = users.mfaSecret(user);
  if (secret) {
    const step = totp.verify(secret, input);
    if (step !== null && users.consumeTotpStep(user.id, step)) return true;
  }
  return allowRecovery && recovery.consume(user.id, input);
}

function lockedError(l) {
  const e = new HttpError(429, 'Too many failed attempts. Try again later.'); e.retryAfter = l.retryAfter; return e;
}

/**
 * Re-authenticate the signed-in user for a sensitive action: password, plus an MFA code when MFA is on
 * (needCode). Failures feed the same persistent lock-out as login.
 */
async function reauth(req, { password: pw, code } = {}, { needCode = false } = {}) {
  const u = users.byId.get(req.user.id);
  const keys = throttle.keysFor(req, u);
  const lock = throttle.check(keys);
  if (lock.locked) throw lockedError(lock);
  const ok = (await password.verify(u.password_hash, typeof pw === 'string' ? pw : '')).ok;
  if (!ok) { throttle.fail(keys); throw bad('Password is incorrect'); }
  if (needCode && u.mfa_enabled) {
    if (!checkSecondFactor(u, code)) { throttle.fail(keys); throw bad('Invalid authentication code'); }
  }
  return u;
}
module.exports = { checkSecondFactor, reauth, lockedError };
