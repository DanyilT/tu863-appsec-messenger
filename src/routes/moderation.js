const users = require('../models/users');
const chats = require('../models/chats');
const messages = require('../models/messages');
const reports = require('../models/reports');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { requireAuth, requireAction } = require('../middleware/auth');
const { wrap, bad, str, int, HttpError } = require('../lib/util');
const uploads = require('../lib/uploads');
const crypto = require('../lib/crypto');
const bus = require('../sockets/bus');
const sessions = require('../lib/sessions');

// Any signed-in user can file a report
const filing = require('express').Router();
filing.use(requireAuth);
filing.post('/', allowBody('reason', 'messageId', 'userId'), wrap((req, res) => {
  const reason = str(req.body.reason, 500);
  if (reason.length < 3) throw bad('Please give a reason');
  if (req.body.messageId) {
    const ctx = policy.messageFor(req.user, int(req.body.messageId));            // 404 for non-members
    policy.enforce('report.create.message', req.user, ctx);
    const m = ctx.raw;
    const id = reports.create({ reporterId: req.user.id, reportedUserId: m.sender_id, messageId: m.id, chatId: ctx.chat.id, snapshot: m.body, reason });
    return res.status(201).json({ id });
  }
  const target = users.byId.get(int(req.body.userId)) || null;
  policy.enforce('report.create.user', req.user, { target });
  res.status(201).json({ id: reports.create({ reporterId: req.user.id, reportedUserId: target.id, reason }) });
}));

const mod = require('express').Router();
mod.use(requireAuth, requireAction('moderation.access'));

// SEC-03.7: moderators never receive end-to-end ciphertext or key material. Reports on e2e content cannot be
// filed, but the views below also strip anything that came from an e2e chat as defence in depth.
const chatOf = (id) => (id ? chats.get(id) : null);
const redact = (r) => {
  const c = chatOf(r.chat_id);
  const e2e = !!c && c.mode === 'e2e';
  const { snapshot, ...rest } = r;
  return { ...rest, snapshot: !e2e && snapshot ? crypto.decrypt(snapshot) : null };
};

mod.get('/reports', (req, res) => {
  policy.enforce('report.view', req.user);
  const status = ['open', 'dismissed', 'actioned'].includes(req.query.status) ? req.query.status : null;
  res.json({ reports: reports.list(status).map(redact) });
});

mod.get('/reports/:id', wrap((req, res) => {
  policy.enforce('report.view', req.user);
  const r = reports.get(int(req.params.id));
  if (!r) throw new HttpError(404, 'Report not found');
  let context = [], message_deleted = true;
  if (r.message_id) {
    const m = messages.getRaw(r.message_id);
    const chat = m && chats.get(m.chat_id);
    if (m && chat) { message_deleted = !!m.deleted_at; if (chat.mode !== 'e2e') context = messages.around(chat, m.id, 5); }
  }
  const reported = users.byId.get(r.reported_user_id);
  res.json({
    report: redact(r), context, message_deleted,
    reported: reported && { ...users.publicView(reported), suspended_until: reported.suspended_until },
  });
}));

mod.post('/reports/:id/dismiss', allowBody('note'), wrap((req, res) => {
  policy.enforce('report.handle', req.user);
  const r = reports.get(int(req.params.id));
  if (!r || r.status !== 'open') throw new HttpError(404, 'Open report not found');
  reports.resolve(r.id, 'dismissed', req.user.id, str(req.body.note, 300));
  reports.audit(req.user.id, 'report.dismiss', `report ${r.id}`);
  res.json({ ok: true });
}));

mod.post('/reports/:id/delete-message', allowBody(), wrap((req, res) => {
  policy.enforce('report.handle', req.user);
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
  const t = users.byId.get(targetId) || null;
  policy.enforce('user.suspend', actor, { target: t });
  if (!(days > 0 && days <= 3650)) throw bad('Duration must be 1-3650 days');
  users.update(t.id, { suspended_until: Date.now() + days * 86400000, suspend_reason: reason || null });
  sessions.revokeUser(t.id); // SEC-02: every session of a suspended user is revoked, sockets cut immediately
  reports.audit(actor.id, 'user.suspend', `user ${t.username} for ${days}d: ${reason || ''}`);
  return t;
}
mod.post('/reports/:id/suspend', allowBody('days', 'reason'), wrap((req, res) => {
  policy.enforce('report.handle', req.user);
  const r = reports.get(int(req.params.id));
  if (!r || !r.reported_user_id) throw new HttpError(404, 'Report not found');
  suspend(req.user, r.reported_user_id, Number(req.body.days), str(req.body.reason, 200) || r.reason);
  if (r.status === 'open') reports.resolve(r.id, 'actioned', req.user.id, `Suspended for ${Number(req.body.days)} days`);
  res.json({ ok: true });
}));

module.exports = { filing, mod, suspend };
