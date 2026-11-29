const router = require('express').Router();
const users = require('../models/users');
const password = require('../lib/password');
const throttle = require('../lib/throttle');
const { checkSecondFactor, lockedError } = require('../lib/secondFactor');
const { wrap, bad, str, USERNAME_RE, EMAIL_RE, HttpError } = require('../lib/util');
const config = require('../config');
const bus = require('../sockets/bus');
const sessions = require('../lib/sessions');

const PENDING_MS = 5 * 60000;
const GENERIC = 'Invalid username or password';

// SEC-02: a fresh session ID (and CSRF token) on registration, login and MFA completion
const startSession = (req, res, userId) => sessions.start(req, res, userId);
const csrf = (req) => ({ csrf_token: req.session.csrf });

router.post('/register', wrap(async (req, res) => {
  // F-16: no account creation from a signed-in session (it used to switch the session to the new account)
  if (req.session.userId) throw bad('You are already signed in. Sign out before creating another account.');
  const username = str(req.body.username, 24), display = str(req.body.display_name, 50) || username;
  const email = str(req.body.email, 120).toLowerCase(), pw = typeof req.body.password === 'string' ? req.body.password : '';
  if (!USERNAME_RE.test(username)) throw bad('Username must be 3-24 characters: letters, digits or underscore');
  if (!EMAIL_RE.test(email)) throw bad('Enter a valid email address');
  password.validateNew(pw, { username, email });
  // F-16, F-03: new accounts per IP per hour, counted before the "taken" checks so they cannot be used to
  // enumerate usernames or emails at speed. The IP comes from the socket unless TRUST_PROXY is set (F-02).
  const quota = throttle.hit('ip', `register:${req.ip || 'unknown'}`, config.registerIpPerHour, 3600000);
  if (!quota.allowed) { res.set('Retry-After', String(quota.retryAfter)); throw new HttpError(429, 'Too many new accounts from this network. Try again later.'); }
  if (users.byUsername.get(username)) throw bad('That username is taken');
  if (users.byEmail.get(email)) throw bad('That email is already registered');
  const first = users.count.get().c === 0;
  const u = users.create({ username, display_name: display, email, password_hash: await password.hash(pw), role: first ? 'admin' : 'user' });
  await startSession(req, res, u.id);
  res.status(201).json({ user: users.publicView(u), ...csrf(req) });
}));

router.post('/login', wrap(async (req, res) => {
  const id = str(req.body.username, 120), pw = typeof req.body.password === 'string' ? req.body.password.slice(0, 1000) : '';
  const u = (id && (users.byUsername.get(id) || users.byEmail.get(id))) || null;
  const keys = throttle.keysFor(req, u, id);
  const lock = throttle.check(keys);
  if (lock.locked) { res.set('Retry-After', String(lock.retryAfter)); throw lockedError(lock); }

  let ok = false, needsRehash = false;
  if (u) ({ ok, needsRehash } = await password.verify(u.password_hash, pw));
  else await password.verifyDummy(pw); // same work whether or not the username exists
  if (!ok) { throttle.fail(keys); return res.status(401).json({ error: GENERIC }); }

  if (users.isSuspended(u)) {
    return res.status(403).json({ error: `Account suspended until ${new Date(u.suspended_until).toLocaleString()}${u.suspend_reason ? ': ' + u.suspend_reason : ''}` });
  }
  if (needsRehash) users.setPassword(u.id, await password.hash(pw)); // bcrypt -> Argon2id

  if (u.mfa_enabled) {
    // Step 1 done. The session is "pending MFA": it carries no userId, so no API (except /api/auth/mfa) accepts it.
    // Account failure counters are NOT cleared here, otherwise a password-holder could reset the MFA brute-force limit.
    await sessions.regenerate(req);
    sessions.init(req, res);
    req.session.pendingMfa = { userId: u.id, at: Date.now() };
    return res.json({ mfa_required: true, ...csrf(req) });
  }
  throttle.succeed(keys[0][1]);
  await startSession(req, res, u.id);
  res.json({ user: users.publicView(u), ...csrf(req) });
}));

router.post('/mfa', wrap(async (req, res) => {
  const p = req.session.pendingMfa;
  if (!p || Date.now() - p.at > PENDING_MS) { if (p) delete req.session.pendingMfa; return res.status(401).json({ error: 'Sign in again' }); }
  const u = users.byId.get(p.userId);
  if (!u || !u.mfa_enabled) return res.status(401).json({ error: 'Sign in again' });
  const keys = throttle.keysFor(req, u);
  const lock = throttle.check(keys);
  if (lock.locked) { res.set('Retry-After', String(lock.retryAfter)); throw lockedError(lock); }
  const code = typeof req.body.code === 'string' ? req.body.code : '';
  if (!checkSecondFactor(u, code)) { throttle.fail(keys); return res.status(401).json({ error: 'Invalid authentication code' }); }
  if (users.isSuspended(u)) return res.status(403).json({ error: 'Account suspended' });
  throttle.succeed(keys[0][1]);
  await startSession(req, res, u.id);
  res.json({ user: users.publicView(u), ...csrf(req) });
}));

function logout(req, res) {
  const sid = req.sessionID;
  req.session.destroy(() => {
    bus.disconnectSession(sid); // only this device's sockets
    const secure = require('../lib/http').isHttps(req);
    res.clearCookie(secure ? '__Host-sid' : 'sid', { path: '/', httpOnly: true, sameSite: 'strict', secure });
    if (req.accepts(['json', 'html']) === 'json') return res.json({ ok: true });
    res.redirect('/login');
  });
}
router.post('/logout', logout);

module.exports = router;
module.exports.logout = logout;
