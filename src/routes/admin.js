const router = require('express').Router();
const pwlib = require('../lib/password');
const db = require('../db');
const users = require('../models/users');
const chats = require('../models/chats');
const reports = require('../models/reports');
const { requireAuth, requireAction } = require('../middleware/auth');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { wrap, bad, str, int, HttpError, USERNAME_RE, EMAIL_RE } = require('../lib/util');
const { suspend } = require('./moderation');
const chatRoutes = require('./chats');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');
const sessions = require('../lib/sessions');

router.use(requireAuth, requireAction('admin.access'));

router.get('/stats', (req, res) => res.json({ stats: reports.stats(), audit: reports.auditList() }));

router.get('/users', (req, res) => {
  const q = `%${str(req.query.q, 50)}%`;
  const rows = db.prepare(`SELECT id, username, display_name, email, role, suspended_until, last_seen, created_at FROM users
    WHERE username LIKE ? OR display_name LIKE ? OR email LIKE ? ORDER BY id LIMIT 200`).all(q, q, q);
  res.json({ users: rows });
});

const ADMIN_FIELDS = ['id', 'username', 'display_name', 'email', 'bio', 'status_text', 'avatar', 'role', 'suspended_until', 'suspend_reason', 'last_seen', 'created_at', 'mfa_enabled'];
const adminView = (u) => Object.fromEntries(ADMIN_FIELDS.map((k) => [k, u[k]])); // never expose hashes, MFA secrets or keys
router.get('/users/:id', wrap((req, res) => {
  const u = users.byId.get(int(req.params.id));
  if (!u) throw new HttpError(404, 'User not found');
  const stats = {
    messages: db.prepare('SELECT COUNT(*) c FROM messages WHERE sender_id = ?').get(u.id).c,
    chats: db.prepare('SELECT COUNT(*) c FROM chat_members WHERE user_id = ?').get(u.id).c,
    reports_against: db.prepare('SELECT COUNT(*) c FROM reports WHERE reported_user_id = ?').get(u.id).c,
  };
  res.json({ user: adminView(u), stats });
}));

router.patch('/users/:id', allowBody('display_name', 'bio', 'status_text', 'username', 'email', 'password'), wrap(async (req, res) => {
  const u = users.byId.get(int(req.params.id));
  policy.enforce('user.edit', req.user, { target: u });
  if (!u) throw new HttpError(404, 'User not found');
  const f = {};
  if ('display_name' in req.body) { f.display_name = str(req.body.display_name, 50); if (!f.display_name) throw bad('Display name is required'); }
  if ('bio' in req.body) f.bio = str(req.body.bio, 300);
  if ('status_text' in req.body) f.status_text = str(req.body.status_text, 80);
  if ('username' in req.body) {
    f.username = str(req.body.username, 24); if (!USERNAME_RE.test(f.username)) throw bad('Invalid username');
    const o = users.byUsername.get(f.username); if (o && o.id !== u.id) throw bad('Username taken');
  }
  if ('email' in req.body) {
    f.email = str(req.body.email, 120).toLowerCase(); if (!EMAIL_RE.test(f.email)) throw bad('Invalid email');
    const o = users.byEmail.get(f.email); if (o && o.id !== u.id) throw bad('Email already used');
  }
  if (req.body.password) pwlib.validateNew(req.body.password, { username: f.username || u.username, email: f.email || u.email });
  const out = users.update(u.id, f);
  if (req.body.password) { users.setPassword(u.id, await pwlib.hash(req.body.password)); sessions.revokeUser(u.id); }
  reports.audit(req.user.id, 'user.edit', `user ${u.username}`);
  res.json({ user: adminView(out) });
}));

router.put('/users/:id/role', allowBody('role'), wrap((req, res) => {
  const u = users.byId.get(int(req.params.id)) || null;
  policy.enforce('user.setRole', req.user, { target: u, role: req.body.role });
  users.update(u.id, { role: req.body.role });
  sessions.revokeUser(u.id); // SEC-02: role change invalidates every session ID of that user (they sign in again)
  reports.audit(req.user.id, 'user.role', `${u.username} -> ${req.body.role}`);
  res.json({ ok: true });
}));

router.post('/users/:id/suspend', allowBody('days', 'reason'), wrap((req, res) => {
  suspend(req.user, int(req.params.id), Number(req.body.days), str(req.body.reason, 200));
  res.json({ ok: true });
}));
router.post('/users/:id/unsuspend', allowBody(), wrap((req, res) => {
  const u = users.byId.get(int(req.params.id)) || null;
  policy.enforce('user.unsuspend', req.user, { target: u });
  users.update(u.id, { suspended_until: null, suspend_reason: null });
  reports.audit(req.user.id, 'user.unsuspend', u.username);
  res.json({ ok: true });
}));

router.delete('/users/:id', allowBody(), wrap((req, res) => {
  const u = users.byId.get(int(req.params.id)) || null;
  policy.enforce('user.delete', req.user, { target: u });
  const peers = chats.peerIds(u.id);
  for (const c of db.prepare("SELECT * FROM chats WHERE type = 'group' AND owner_id = ?").all(u.id)) {
    const others = chats.memberIds(c.id).filter((id) => id !== u.id);
    if (others.length) { const next = db.prepare("SELECT user_id FROM chat_members WHERE chat_id = ? AND user_id != ? ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, joined_at LIMIT 1").get(c.id, u.id).user_id; chats.transferOwnership(c.id, u.id, next); }
    else chatRoutes.deleteChat(c);
  }
  uploads.removeFile('avatars', u.avatar);
  users.remove(u.id); sessions.revokeUser(u.id); bus.toUsers(peers, 'user:removed', { id: u.id });
  reports.audit(req.user.id, 'user.delete', u.username);
  res.json({ ok: true });
}));

router.get('/groups', (req, res) => res.json({ groups: chats.allGroups() }));
router.delete('/groups/:id', allowBody(), wrap((req, res) => {
  const c = chats.get(int(req.params.id));
  policy.enforce('group.adminDelete', req.user, { chat: c });
  chatRoutes.deleteChat(c);
  reports.audit(req.user.id, 'group.delete', `${c.name} (#${c.id})`);
  res.json({ ok: true });
}));

module.exports = router;
