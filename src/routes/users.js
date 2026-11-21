const router = require('express').Router();
const users = require('../models/users');
const contacts = require('../models/contacts');
const chatsModel = require('../models/chats');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, str, int } = require('../lib/util');
const bus = require('../sockets/bus');

router.use(requireAuth);

function view(u, me) {
  return users.publicView(u, { online: bus.isOnline(u.id), ...contacts.relation(me, u.id) });
}

router.get('/search', wrap((req, res) => {
  const q = str(req.query.q, 50);
  if (q.length < 2) return res.json({ users: [] });
  res.json({ users: users.search(q, req.user.id).map((u) => view(u, req.user.id)) });
}));

router.get('/:id', wrap((req, res) => {
  const u = users.byId.get(int(req.params.id));
  if (!u || contacts.isBlocked(u.id, req.user.id)) return res.status(404).json({ error: 'User not found' });
  res.json({ user: { ...view(u, req.user.id), public_key: u.public_key ? JSON.parse(u.public_key) : null, key_updated_at: u.key_updated_at } });
}));

router.post('/:id/block', wrap((req, res) => {
  const id = int(req.params.id);
  if (!users.byId.get(id) || id === req.user.id) throw bad('Cannot block this user');
  contacts.block(req.user.id, id);
  bus.toUsers([req.user.id, id], 'contacts:changed', {});
  res.json({ ok: true });
}));
router.delete('/:id/block', wrap((req, res) => {
  contacts.unblock(req.user.id, int(req.params.id));
  res.json({ ok: true });
}));

module.exports = router;
