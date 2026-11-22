const router = require('express').Router();
const users = require('../models/users');
const chats = require('../models/chats');
const messages = require('../models/messages');
const reports = require('../models/reports');
const { requireAuth, requireStaff } = require('../middleware/auth');
const { wrap, bad, str, int, HttpError } = require('../lib/util');
const uploads = require('../lib/uploads');
const crypto = require('../lib/crypto');
const bus = require('../sockets/bus');
const sessions = require('../lib/sessions');

// Any signed-in user can file a report
const filing = require('express').Router();
filing.use(requireAuth);
filing.post('/', wrap((req, res) => {
  const reason = str(req.body.reason, 500);
  if (reason.length < 3) throw bad('Please give a reason');
  if (req.body.messageId) {
    const m = messages.getRaw(int(req.body.messageId));
    const chat = m && chats.get(m.chat_id);
    if (!m || !chats.getMember(chat.id, req.user.id)) throw new HttpError(404, 'Message not found');
    if (chat.mode === 'e2e') throw bad('Messages in end-to-end encrypted chats cannot be reported: the server cannot read them. Report the user instead.');
    if (m.sender_id === req.user.id) throw bad('You cannot report your own message');
    if (m.deleted_at || !m.sender_id) throw bad('Message was deleted');
    const id = reports.create({ reporterId: req.user.id, reportedUserId: m.sender_id, messageId: m.id, chatId: chat.id, snapshot: m.body, reason });
    return res.status(201).json({ id });
  }
  const uid = int(req.body.userId);
  if (!uid || uid === req.user.id || !users.byId.get(uid)) throw bad('Invalid user');
  res.status(201).json({ id: reports.create({ reporterId: req.user.id, reportedUserId: uid, reason }) });
}));

const mod = require('express').Router();
mod.use(requireStaff);

mod.get('/reports', (req, res) => {
  const status = ['open', 'dismissed', 'actioned'].includes(req.query.status) ? req.query.status : null;
  const rows = reports.list(status).map((r) => ({ ...r, snapshot: r.snapshot ? crypto.decrypt(r.snapshot) : null }));
  res.json({ reports: rows });
});

mod.get('/reports/:id', wrap((req, res) => {
  const r = reports.get(int(req.params.id));
  if (!r) throw new HttpError(404, 'Report not found');
  let context = [], message_deleted = true;
  if (r.message_id) {
    const m = messages.getRaw(r.message_id);
    const chat = m && chats.get(m.chat_id);
    if (m && chat) { context = messages.around(chat, m.id, 5); message_deleted = !!m.deleted_at; }
  }
  const reported = users.byId.get(r.reported_user_id);
  res.json({
    report: { ...r, snapshot: r.snapshot ? crypto.decrypt(r.snapshot) : null }, context, message_deleted,
    reported: reported && { ...users.publicView(reported), suspended_until: reported.suspended_until },
  });
}));

mod.post('/reports/:id/dismiss', wrap((req, res) => {
  const r = reports.get(int(req.params.id));
  if (!r || r.status !== 'open') throw new HttpError(404, 'Open report not found');
  reports.resolve(r.id, 'dismissed', req.user.id, str(req.body.note, 300));
  reports.audit(req.user.id, 'report.dismiss', `report ${r.id}`);
  res.json({ ok: true });
}));

mod.post('/reports/:id/delete-message', wrap((req, res) => {
  const r = reports.get(int(req.params.id));
  if (!r || !r.message_id) throw new HttpError(404, 'Report has no message');
  const m = messages.getRaw(r.message_id);
  if (m && !m.deleted_at) {
    messages.softDelete(m.id).forEach((p) => uploads.removeFile('files', p));
    bus.toChat(m.chat_id, 'message:deleted', { id: m.id, chat_id: m.chat_id, by_moderator: true });
  }
  if (r.status === 'open') reports.resolve(r.id, 'actioned', req.user.id, 'Message deleted');
  reports.audit(req.user.id, 'message.delete', `message ${r.message_id} (report ${r.id})`);
  res.json({ ok: true });
}));

function suspend(actor, targetId, days, reason) {
  const t = users.byId.get(targetId);
  if (!t) throw new HttpError(404, 'User not found');
  if (t.id === actor.id) throw bad('You cannot suspend yourself');
  const rank = { user: 0, moderator: 1, admin: 2 };
  if (rank[t.role] >= rank[actor.role]) throw new HttpError(403, 'You cannot suspend a user with an equal or higher role');
  if (!(days > 0 && days <= 3650)) throw bad('Duration must be 1-3650 days');
  users.update(t.id, { suspended_until: Date.now() + days * 86400000, suspend_reason: reason || null });
  sessions.revokeUser(t.id); // SEC-02: every session of a suspended user is revoked, sockets cut immediately
  reports.audit(actor.id, 'user.suspend', `user ${t.username} for ${days}d: ${reason || ''}`);
  return t;
}
mod.post('/reports/:id/suspend', wrap((req, res) => {
  const r = reports.get(int(req.params.id));
  if (!r || !r.reported_user_id) throw new HttpError(404, 'Report not found');
  suspend(req.user, r.reported_user_id, Number(req.body.days), str(req.body.reason, 200) || r.reason);
  if (r.status === 'open') reports.resolve(r.id, 'actioned', req.user.id, `Suspended for ${Number(req.body.days)} days`);
  res.json({ ok: true });
}));

module.exports = { filing, mod, suspend };
