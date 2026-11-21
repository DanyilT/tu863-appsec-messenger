const router = require('express').Router();
const bcrypt = require('bcryptjs');
const users = require('../models/users');
const chatsModel = require('../models/chats');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, str } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');

router.use(requireAuth);

const mine = (u) => ({ ...users.publicView(u), email: u.email, public_key: u.public_key ? JSON.parse(u.public_key) : null });

router.get('/', (req, res) => res.json({ user: mine(req.user) }));

router.patch('/', wrap((req, res) => {
  const f = {};
  if ('display_name' in req.body) { f.display_name = str(req.body.display_name, 50); if (!f.display_name) throw bad('Display name is required'); }
  if ('bio' in req.body) f.bio = str(req.body.bio, 300);
  if ('status_text' in req.body) f.status_text = str(req.body.status_text, 80);
  const u = users.update(req.user.id, f);
  bus.toUsers(chatsModel.peerIds(u.id), 'user:updated', users.publicView(u));
  res.json({ user: mine(u) });
}));

router.post('/avatar', (req, res, next) => uploads.avatar.single('avatar')(req, res, (err) => {
  if (err) return res.status(400).json({ error: err.message });
  if (!req.file) return res.status(400).json({ error: 'No image uploaded' });
  uploads.removeFile('avatars', req.user.avatar);
  const u = users.update(req.user.id, { avatar: req.file.filename });
  bus.toUsers(chatsModel.peerIds(u.id), 'user:updated', users.publicView(u));
  res.json({ user: mine(u) });
}));

router.delete('/avatar', (req, res) => {
  uploads.removeFile('avatars', req.user.avatar);
  res.json({ user: mine(users.update(req.user.id, { avatar: null })) });
});

router.post('/password', wrap((req, res) => {
  const { current, password } = req.body;
  if (typeof password !== 'string' || password.length < 8) throw bad('New password must be at least 8 characters');
  if (!bcrypt.compareSync(String(current || ''), req.user.password_hash)) throw bad('Current password is incorrect');
  users.update(req.user.id, { password_hash: bcrypt.hashSync(password, 10) });
  res.json({ ok: true });
}));

router.put('/key', wrap((req, res) => {
  const jwk = req.body.public_key;
  if (!jwk || jwk.kty !== 'RSA' || !jwk.n || !jwk.e) throw bad('Invalid public key');
  const clean = JSON.stringify({ kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt', 'wrapKey'] });
  users.setPublicKey(req.user.id, clean);
  bus.toUsers(chatsModel.peerIds(req.user.id), 'user:key', { user_id: req.user.id });
  res.json({ ok: true });
}));

router.delete('/', wrap((req, res) => {
  if (!bcrypt.compareSync(String(req.body.password || ''), req.user.password_hash)) throw bad('Password is incorrect');
  const owned = require('../db').prepare("SELECT 1 FROM chats WHERE owner_id = ? AND type = 'group' AND (SELECT COUNT(*) FROM chat_members WHERE chat_id = chats.id) > 1").get(req.user.id);
  if (owned) throw bad('Transfer ownership of your groups (or delete them) before deleting your account');
  const id = req.user.id;
  uploads.removeFile('avatars', req.user.avatar);
  require('../db').prepare("DELETE FROM chats WHERE type = 'group' AND owner_id = ?").run(id);
  const peers = chatsModel.peerIds(id);
  users.remove(id);
  bus.disconnectUser(id);
  bus.toUsers(peers, 'user:removed', { id });
  req.session.destroy(() => { res.clearCookie('sid'); res.json({ ok: true }); });
}));

module.exports = router;
