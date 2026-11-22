const router = require('express').Router();
const users = require('../models/users');
const contacts = require('../models/contacts');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { requireAuth } = require('../middleware/auth');
const { wrap, str, int } = require('../lib/util');
const bus = require('../sockets/bus');

router.use(requireAuth);

function view(u, me) {
  return users.publicView(u, { online: bus.isOnline(u.id), ...contacts.relation(me, u.id) });
}
const find = (id) => users.byId.get(int(id)) || null;

router.get('/search', wrap((req, res) => {
  const q = str(req.query.q, 50);
  if (q.length < 2) return res.json({ users: [] });
  res.json({ users: users.search(q, req.user.id).map((u) => view(u, req.user.id)) });
}));

router.get('/:id', wrap((req, res) => {
  const u = find(req.params.id);
  policy.enforce('user.view', req.user, { target: u });
  res.json({ user: { ...view(u, req.user.id), public_key: u.public_key ? JSON.parse(u.public_key) : null, sign_key: u.sign_key ? JSON.parse(u.sign_key) : null, key_updated_at: u.key_updated_at } });
}));

router.post('/:id/block', allowBody(), wrap((req, res) => {
  const u = find(req.params.id);
  policy.enforce('user.block', req.user, { target: u });
  contacts.block(req.user.id, u.id);
  bus.toUsers([req.user.id, u.id], 'contacts:changed', {});
  res.json({ ok: true });
}));
router.delete('/:id/block', allowBody(), wrap((req, res) => {
  contacts.unblock(req.user.id, int(req.params.id));
  res.json({ ok: true });
}));

module.exports = router;
