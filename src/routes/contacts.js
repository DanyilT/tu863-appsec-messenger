const router = require('express').Router();
const db = require('../db');
const users = require('../models/users');
const contacts = require('../models/contacts');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, int } = require('../lib/util');
const bus = require('../sockets/bus');

router.use(requireAuth);
const changed = (...ids) => bus.toUsers(ids, 'contacts:changed', {});
const rowById = (id) => db.prepare('SELECT * FROM contacts WHERE id = ?').get(id);

router.get('/', (req, res) => {
  const me = req.user.id;
  res.json({
    contacts: contacts.list(me).map((u) => ({ ...u, online: bus.isOnline(u.id) })),
    incoming: contacts.incoming(me), outgoing: contacts.outgoing(me), blocked: contacts.blockedList(me),
  });
});

router.post('/request', allowBody('userId'), wrap((req, res) => {
  const me = req.user.id, target = users.byId.get(int(req.body.userId)) || null;
  policy.enforce('contact.request', req.user, { target });
  const to = target.id;
  const ex = contacts.between(me, to);
  if (ex) {
    if (ex.status === 'accepted') throw bad('Already contacts');
    if (ex.requester_id === me) throw bad('Request already sent');
    contacts.accept(ex.id); changed(me, to);
    return res.json({ status: 'accepted' });
  }
  contacts.request(me, to); changed(me, to);
  res.status(201).json({ status: 'pending' });
}));

router.post('/:id/accept', allowBody(), wrap((req, res) => {
  const r = rowById(int(req.params.id)); policy.enforce('contact.respond', req.user, { row: r });
  contacts.accept(r.id); changed(r.requester_id, r.addressee_id); res.json({ ok: true });
}));
router.post('/:id/decline', allowBody(), wrap((req, res) => {
  const r = rowById(int(req.params.id)); policy.enforce('contact.respond', req.user, { row: r });
  contacts.removeRow(r.id); changed(r.requester_id, r.addressee_id); res.json({ ok: true });
}));

// Cancel an outgoing request
router.delete('/requests/:id', allowBody(), wrap((req, res) => {
  const row = rowById(int(req.params.id)); policy.enforce('contact.cancel', req.user, { row });
  contacts.removeRow(row.id); changed(row.requester_id, row.addressee_id);
  res.json({ ok: true });
}));

// Remove an existing contact
router.delete('/:userId', allowBody(), wrap((req, res) => {
  const other = int(req.params.userId);
  const c = contacts.between(req.user.id, other);
  policy.enforce('contact.remove', req.user, { row: c });
  contacts.removeRow(c.id); changed(req.user.id, other);
  res.json({ ok: true });
}));

module.exports = router;
