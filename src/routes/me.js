const router = require('express').Router();
const QRCode = require('qrcode');
const pwlib = require('../lib/password');
const totp = require('../lib/totp');
const recovery = require('../lib/recovery');
const throttle = require('../lib/throttle');
const { reauth, lockedError } = require('../lib/secondFactor');
const users = require('../models/users');
const chatsModel = require('../models/chats');
const { requireAuth } = require('../middleware/auth');
const allowBody = require('../middleware/allowBody');
const policy = require('../policy');
const { wrap, cb, bad, str } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');
const sessions = require('../lib/sessions');

router.use(requireAuth);

const mine = (u) => ({ ...users.publicView(u), email: u.email, public_key: u.public_key ? JSON.parse(u.public_key) : null, mfa_enabled: !!u.mfa_enabled, recovery_codes_remaining: u.mfa_enabled ? recovery.remaining(u.id) : 0 });

router.get('/', (req, res) => res.json({ user: mine(req.user) }));

router.patch('/', allowBody('display_name', 'bio', 'status_text'), wrap((req, res) => {
  const f = {};
  if ('display_name' in req.body) { f.display_name = str(req.body.display_name, 50); if (!f.display_name) throw bad('Display name is required'); }
  if ('bio' in req.body) f.bio = str(req.body.bio, 300);
  if ('status_text' in req.body) f.status_text = str(req.body.status_text, 80);
  const u = users.update(req.user.id, f);
  bus.toUsers(chatsModel.peerIds(u.id), 'user:updated', users.publicView(u));
  res.json({ user: mine(u) });
}));

router.post('/avatar', (req, res, next) => uploads.avatar.single('avatar')(req, res, cb(next, async (err) => {
  if (err) return res.status(400).json({ error: err.message });
  if (!req.file) return res.status(400).json({ error: 'No image uploaded' });
  allowBody.check(req.body, []);
  const name = await uploads.saveAvatar(req.user.id, req.file);
  uploads.removeFile('avatars', req.user.avatar);
  const u = users.update(req.user.id, { avatar: name });
  bus.toUsers(chatsModel.peerIds(u.id), 'user:updated', users.publicView(u));
  res.json({ user: mine(u) });
})));

router.delete('/avatar', allowBody(), (req, res) => {
  uploads.removeFile('avatars', req.user.avatar);
  res.json({ user: mine(users.update(req.user.id, { avatar: null })) });
});

router.post('/password', allowBody('current', 'password'), wrap(async (req, res) => {
  const u = await reauth(req, { password: req.body.current });
  pwlib.validateNew(req.body.password, { username: u.username, email: u.email });
  users.setPassword(u.id, await pwlib.hash(req.body.password));
  // SEC-02: every other session is revoked and its sockets cut; this one gets a new ID
  const revoked = sessions.revokeUser(u.id, req.sessionID);
  await sessions.rotate(req, res);
  res.json({ ok: true, revoked_sessions: revoked, csrf_token: req.session.csrf });
}));

// ---- SEC-02: devices (active sessions) ----
router.get('/sessions', (req, res) => res.json({ sessions: sessions.list(req.user.id, req.sessionID) }));
router.post('/sessions/revoke-others', allowBody(), (req, res) => res.json({ revoked: sessions.revokeUser(req.user.id, req.sessionID) }));
router.delete('/sessions/:id', allowBody(), (req, res) => {
  if (!sessions.revokeOne(req.user.id, String(req.params.id), req.sessionID)) return res.status(404).json({ error: 'Session not found (use sign out for this device)' });
  res.json({ ok: true });
});

// ---- SEC-01: TOTP multi-factor authentication ----
router.post('/mfa/setup', allowBody('password'), wrap(async (req, res) => {
  const u = await reauth(req, { password: req.body.password });
  if (u.mfa_enabled) throw bad('Two-factor authentication is already enabled');
  const secret = totp.generateSecret();
  users.setMfaPending(u.id, secret);
  const uri = totp.uri(secret, u.username);
  res.json({ secret, uri, qr: await QRCode.toDataURL(uri, { margin: 1, width: 220 }) });
}));

router.post('/mfa/enable', allowBody('code'), wrap(async (req, res) => {
  const u = users.byId.get(req.user.id);
  const secret = users.mfaSecret(u);
  if (u.mfa_enabled || !secret) throw bad('Start the setup first');
  const keys = throttle.keysFor(req, u);
  const lock = throttle.check(keys); if (lock.locked) throw lockedError(lock);
  const step = totp.verify(secret, req.body.code);
  if (step === null || !users.consumeTotpStep(u.id, step)) { throttle.fail(keys); throw bad('That code is not valid. Check the time on your phone and try again.'); }
  users.enableMfa(u.id);
  const codes = recovery.regenerate(u.id); // shown once; only hashes are stored
  sessions.revokeUser(u.id, req.sessionID); // MFA change: sign out every other device
  await sessions.rotate(req, res);
  res.json({ ok: true, recovery_codes: codes, csrf_token: req.session.csrf });
}));

router.post('/mfa/disable', allowBody('password', 'code'), wrap(async (req, res) => {
  const u = await reauth(req, { password: req.body.password, code: req.body.code }, { needCode: true });
  if (!u.mfa_enabled) throw bad('Two-factor authentication is not enabled');
  users.clearMfa(u.id); recovery.clear(u.id);
  sessions.revokeUser(u.id, req.sessionID);
  await sessions.rotate(req, res);
  res.json({ ok: true, csrf_token: req.session.csrf });
}));

router.post('/mfa/recovery-codes', allowBody('password', 'code'), wrap(async (req, res) => {
  const u = await reauth(req, { password: req.body.password, code: req.body.code }, { needCode: true });
  if (!u.mfa_enabled) throw bad('Two-factor authentication is not enabled');
  const codes = recovery.regenerate(u.id);
  sessions.revokeUser(u.id, req.sessionID);
  await sessions.rotate(req, res);
  res.json({ recovery_codes: codes, csrf_token: req.session.csrf });
}));

router.put('/key', allowBody('public_key'), wrap((req, res) => {
  const jwk = req.body.public_key;
  if (!jwk || jwk.kty !== 'RSA' || !jwk.n || !jwk.e) throw bad('Invalid public key');
  const clean = JSON.stringify({ kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt', 'wrapKey'] });
  users.setPublicKey(req.user.id, clean);
  bus.toUsers(chatsModel.peerIds(req.user.id), 'user:key', { user_id: req.user.id });
  res.json({ ok: true });
}));

router.delete('/', allowBody('password'), wrap(async (req, res) => {
  policy.enforce('account.delete', req.user);
  await reauth(req, { password: req.body.password });
  const owned = require('../db').prepare("SELECT 1 FROM chats WHERE owner_id = ? AND type = 'group' AND (SELECT COUNT(*) FROM chat_members WHERE chat_id = chats.id) > 1").get(req.user.id);
  if (owned) throw bad('Transfer ownership of your groups (or delete them) before deleting your account');
  const id = req.user.id;
  uploads.removeFile('avatars', req.user.avatar);
  require('../db').prepare("DELETE FROM chats WHERE type = 'group' AND owner_id = ?").run(id);
  const peers = chatsModel.peerIds(id);
  users.remove(id);
  sessions.revokeUser(id);
  bus.toUsers(peers, 'user:removed', { id });
  req.session.destroy(() => { res.clearCookie('sid'); res.json({ ok: true }); });
}));

module.exports = router;
