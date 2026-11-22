const router = require('express').Router();
const db = require('../db');
const chats = require('../models/chats');
const messages = require('../models/messages');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, str, int } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');
const { checkSigned } = require('../lib/e2eMessage');
const path = require('path');

router.use(requireAuth);

function loadMsg(req, res, next) {
  try { Object.assign(req, policy.messageFor(req.user, int(req.params.id))); next(); } catch (e) { next(e); }
}
const guard = (action) => (req, res, next) => {
  try { policy.enforce(action, req.user, { raw: req.raw, chat: req.chat, member: req.member }); next(); } catch (e) { next(e); }
};
const emitUpdate = (req) => bus.toChat(req.chat.id, 'message:updated', messages.getOne(req.raw.id, req.chat, 0));

router.patch('/:id', loadMsg, guard('message.edit'), allowBody('body', 'counter', 'ts', 'sig'), wrap((req, res) => {
  let body = typeof req.body.body === 'string' ? req.body.body : '';
  const sign = {};
  if (req.chat.mode === 'standard') {
    if ('counter' in req.body || 'ts' in req.body || 'sig' in req.body) throw bad('Signatures are only used in end-to-end chats');
    body = body.trim().slice(0, 5000); if (!body) throw bad('Message is empty');
  } else {
    checkSigned({ sender: req.user, chat: req.chat, body, counter: req.body.counter, ts: req.body.ts, sig: req.body.sig, kind: 'edit', msgId: req.raw.id });
    Object.assign(sign, { counter: req.body.counter, signedAt: req.body.ts, sig: req.body.sig });
  }
  messages.edit(req.chat, req.raw.id, body, sign);
  emitUpdate(req);
  res.json({ message: messages.getOne(req.raw.id, req.chat, req.user.id) });
}));

router.delete('/:id', loadMsg, guard('message.delete'), allowBody(), wrap((req, res) => {
  const paths = messages.softDelete(req.raw.id);
  paths.forEach((p) => uploads.removeFile('files', p));
  bus.toChat(req.chat.id, 'message:deleted', { id: req.raw.id, chat_id: req.chat.id });
  res.json({ ok: true });
}));

router.post('/:id/reactions', loadMsg, guard('message.react'), allowBody('emoji'), wrap((req, res) => {
  const emoji = str(req.body.emoji, 16);
  if (!emoji || [...emoji].length > 6) throw bad('Invalid emoji');
  const added = messages.toggleReaction(req.raw.id, req.user.id, emoji);
  emitUpdate(req);
  res.json({ added });
}));

router.put('/:id/pin', loadMsg, guard('message.pin'), allowBody(), (req, res) => {
  messages.pin(req.chat.id, req.raw.id, req.user.id); emitUpdate(req); res.json({ ok: true });
});
router.delete('/:id/pin', loadMsg, guard('message.unpin'), allowBody(), (req, res) => { messages.unpin(req.chat.id, req.raw.id); emitUpdate(req); res.json({ ok: true }); });

module.exports = router;

// ---- attachments (mounted separately) ----
const attachments = require('express').Router();
attachments.use(requireAuth);
attachments.get('/:id', wrap((req, res) => {
  const { att: a, chat } = policy.attachmentFor(req.user, int(req.params.id));
  policy.enforce('attachment.read', req.user, { att: a, member: true });
  const inline = chat.mode === 'standard' && uploads.IMAGE_TYPES.includes(a.mime) && req.query.download !== '1';
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', chat.mode === 'standard' ? a.mime : 'application/octet-stream');
  res.setHeader('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(a.filename)}`);
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.sendFile(path.join(uploads.dirs.files, path.basename(a.path)));
}));
module.exports.attachments = attachments;
