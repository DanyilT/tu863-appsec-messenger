const router = require('express').Router();
const db = require('../db');
const chats = require('../models/chats');
const messages = require('../models/messages');
const reports = require('../models/reports');
const users = require('../models/users');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, str, int, HttpError } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');
const path = require('path');

router.use(requireAuth);

function loadMsg(req, res, next) {
  const raw = messages.getRaw(int(req.params.id));
  const chat = raw && chats.get(raw.chat_id);
  const member = chat && chats.getMember(chat.id, req.user.id);
  if (!raw || !member) return next(new HttpError(404, 'Message not found'));
  req.raw = raw; req.chat = chat; req.member = member; next();
}
const emitUpdate = (req) => bus.toChat(req.chat.id, 'message:updated', messages.getOne(req.raw.id, req.chat, 0));

router.patch('/:id', loadMsg, wrap((req, res) => {
  if (req.raw.sender_id !== req.user.id) throw new HttpError(403, 'You can only edit your own messages');
  if (req.raw.deleted_at) throw bad('Message was deleted');
  let body = typeof req.body.body === 'string' ? req.body.body : '';
  if (req.chat.mode === 'standard') { body = body.trim().slice(0, 5000); if (!body) throw bad('Message is empty'); }
  else {
    let p; try { p = JSON.parse(body); } catch { throw bad('Invalid encrypted payload'); }
    if (!p || !p.iv || !p.ct || typeof p.keys !== 'object') throw bad('Invalid encrypted payload');
    if (chats.memberIds(req.chat.id).some((id) => !p.keys[id])) return res.status(409).json({ error: 'Chat membership changed', code: 'members_changed' });
  }
  messages.edit(req.chat, req.raw.id, body);
  emitUpdate(req);
  res.json({ message: messages.getOne(req.raw.id, req.chat, req.user.id) });
}));

router.delete('/:id', loadMsg, wrap((req, res) => {
  if (req.raw.sender_id !== req.user.id) throw new HttpError(403, 'You can only delete your own messages');
  const paths = messages.softDelete(req.raw.id);
  paths.forEach((p) => uploads.removeFile('files', p));
  bus.toChat(req.chat.id, 'message:deleted', { id: req.raw.id, chat_id: req.chat.id });
  res.json({ ok: true });
}));

router.post('/:id/reactions', loadMsg, wrap((req, res) => {
  const emoji = str(req.body.emoji, 16);
  if (!emoji || [...emoji].length > 6) throw bad('Invalid emoji');
  if (req.raw.deleted_at) throw bad('Message was deleted');
  const added = messages.toggleReaction(req.raw.id, req.user.id, emoji);
  emitUpdate(req);
  res.json({ added });
}));

router.put('/:id/pin', loadMsg, (req, res) => {
  if (req.raw.deleted_at) throw bad('Message was deleted');
  messages.pin(req.chat.id, req.raw.id, req.user.id); emitUpdate(req); res.json({ ok: true });
});
router.delete('/:id/pin', loadMsg, (req, res) => { messages.unpin(req.chat.id, req.raw.id); emitUpdate(req); res.json({ ok: true }); });

module.exports = router;

// ---- attachments (mounted separately) ----
const attachments = require('express').Router();
attachments.use(requireAuth);
attachments.get('/:id', wrap((req, res) => {
  const a = db.prepare('SELECT * FROM attachments WHERE id = ?').get(int(req.params.id));
  const chat = a && chats.get(a.chat_id);
  if (!a || !chats.getMember(a.chat_id, req.user.id)) throw new HttpError(404, 'File not found');
  if (!a.message_id && a.uploader_id !== req.user.id) throw new HttpError(404, 'File not found');
  const inline = chat.mode === 'standard' && uploads.IMAGE_TYPES.includes(a.mime) && req.query.download !== '1';
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', chat.mode === 'standard' ? a.mime : 'application/octet-stream');
  res.setHeader('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename*=UTF-8''${encodeURIComponent(a.filename)}`);
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.sendFile(path.join(uploads.dirs.files, path.basename(a.path)));
}));
module.exports.attachments = attachments;
