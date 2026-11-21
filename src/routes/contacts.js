const router = require('express').Router();
const users = require('../models/users');
const contacts = require('../models/contacts');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, int, HttpError } = require('../lib/util');
const bus = require('../sockets/bus');

router.use(requireAuth);
const changed = (...ids) => bus.toUsers(ids, 'contacts:changed', {});

router.get('/', (req, res) => {
  const me = req.user.id;
  res.json({
    contacts: contacts.list(me).map((u) => ({ ...u, online: bus.isOnline(u.id) })),
    incoming: contacts.incoming(me), outgoing: contacts.outgoing(me), blocked: contacts.blockedList(me),
  });
});

router.post('/request', wrap((req, res) => {
  const me = req.user.id, to = int(req.body.userId);
  if (!to || to === me || !users.byId.get(to)) throw bad('Invalid user');
  if (contacts.eitherBlocked(me, to)) throw new HttpError(403, 'You cannot send a request to this user');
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

function ownedIncoming(req) {
  const row = require('../db').prepare('SELECT * FROM contacts WHERE id = ?').get(int(req.params.id));
  if (!row || row.addressee_id !== req.user.id || row.status !== 'pending') throw new HttpError(404, 'Request not found');
  return row;
}
router.post('/:id/accept', wrap((req, res) => { const r = ownedIncoming(req); contacts.accept(r.id); changed(r.requester_id, r.addressee_id); res.json({ ok: true }); }));
router.post('/:id/decline', wrap((req, res) => { const r = ownedIncoming(req); contacts.removeRow(r.id); changed(r.requester_id, r.addressee_id); res.json({ ok: true }); }));

// Cancel an outgoing request
router.delete('/requests/:id', wrap((req, res) => {
  const row = require('../db').prepare('SELECT * FROM contacts WHERE id = ?').get(int(req.params.id));
  if (!row || row.requester_id !== req.user.id || row.status !== 'pending') throw new HttpError(404, 'Request not found');
  contacts.removeRow(row.id); changed(row.requester_id, row.addressee_id);
  res.json({ ok: true });
}));

// Remove an existing contact
router.delete('/:userId', wrap((req, res) => {
  const other = int(req.params.userId);
  const c = contacts.between(req.user.id, other);
  if (!c || c.status !== 'accepted') throw new HttpError(404, 'Not a contact');
  contacts.removeRow(c.id); changed(req.user.id, other);
  res.json({ ok: true });
}));

module.exports = router;
