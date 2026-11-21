const router = require('express').Router();
const db = require('../db');
const users = require('../models/users');
const contacts = require('../models/contacts');
const chats = require('../models/chats');
const messages = require('../models/messages');
const { requireAuth } = require('../middleware/auth');
const { wrap, bad, str, int, HttpError } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');

router.use(requireAuth);

function load(req, res, next) {
  const chat = chats.get(int(req.params.id));
  const member = chat && chats.getMember(chat.id, req.user.id);
  if (!chat || !member) return next(new HttpError(404, 'Chat not found'));
  req.chat = chat; req.member = member; next();
}
const isStaff = (m) => m.role === 'owner' || m.role === 'admin';
function needGroup(req) { if (req.chat.type !== 'group') throw bad('Only group chats support this'); }
function needStaff(req) { needGroup(req); if (!isStaff(req.member)) throw new HttpError(403, 'Only the group owner or admins can do that'); }

function withPresence(c) {
  if (c.other) c.other = { ...c.other, online: bus.isOnline(c.other.id) };
  return c;
}
function detail(chat, me) {
  const members = chats.members(chat.id).map((m) => ({
    id: m.id, username: m.username, display_name: m.display_name, avatar: m.avatar, status_text: m.status_text, last_seen: m.last_seen,
    role: m.role, online: bus.isOnline(m.id), public_key: m.public_key ? JSON.parse(m.public_key) : null, key_updated_at: m.key_updated_at,
  }));
  return { ...withPresence(chats.summary(chat, me)), members, receipts: messages.receipts(chat.id) };
}
function pushChat(chatId, ev = 'chat:updated') {
  const chat = chats.get(chatId); if (!chat) return;
  for (const id of chats.memberIds(chatId)) bus.toUser(id, ev, { chat_id: chatId });
}
const needKeys = (ids, mode) => {
  if (mode !== 'e2e') return;
  const missing = ids.map((id) => users.byId.get(id)).filter((u) => !u.public_key);
  if (missing.length) throw bad(`End-to-end encryption is not set up yet for: ${missing.map((u) => u.display_name).join(', ')}`);
};

router.get('/', (req, res) => res.json({ chats: chats.listForUser(req.user.id).map(withPresence) }));

router.post('/', wrap((req, res) => {
  const me = req.user.id;
  const mode = req.body.mode === 'e2e' ? 'e2e' : 'standard';
  if (req.body.type === 'direct') {
    const other = int(req.body.userId);
    if (!other || other === me || !users.byId.get(other)) throw bad('Invalid user');
    if (contacts.eitherBlocked(me, other)) throw new HttpError(403, 'You cannot message this user');
    needKeys([me, other], mode);
    const { chat, created } = chats.createDirect(me, other, mode);
    if (created) { bus.joinChat(me, chat.id); bus.joinChat(other, chat.id); pushChat(chat.id, 'chat:new'); }
    return res.status(created ? 201 : 200).json({ chat: detail(chat, me) });
  }
  if (req.body.type === 'group') {
    const name = str(req.body.name, 60);
    if (!name) throw bad('Group name is required');
    const ids = [...new Set((Array.isArray(req.body.memberIds) ? req.body.memberIds : []).map(int).filter((x) => x && x !== me))];
    for (const id of ids) {
      if (!users.byId.get(id)) throw bad('Unknown member');
      if (contacts.isBlocked(id, me)) throw new HttpError(403, 'One of the selected users cannot be added to groups by you');
    }
    needKeys([me, ...ids], mode);
    const chat = chats.createGroup({ name, description: str(req.body.description, 300), owner: me, mode, memberIds: ids });
    for (const id of [me, ...ids]) bus.joinChat(id, chat.id);
    pushChat(chat.id, 'chat:new');
    return res.status(201).json({ chat: detail(chat, me) });
  }
  throw bad('type must be "direct" or "group"');
}));

router.get('/:id', load, (req, res) => res.json({ chat: detail(req.chat, req.user.id) }));

router.patch('/:id', load, wrap((req, res) => {
  needStaff(req);
  const f = {};
  if ('name' in req.body) { f.name = str(req.body.name, 60); if (!f.name) throw bad('Group name is required'); }
  if ('description' in req.body) f.description = str(req.body.description, 300);
  chats.updateInfo(req.chat.id, f); pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.post('/:id/picture', load, (req, res, next) => {
  try { needStaff(req); } catch (e) { return next(e); }
  uploads.avatar.single('picture')(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: 'No image uploaded' });
    uploads.removeFile('avatars', req.chat.picture);
    chats.updateInfo(req.chat.id, { picture: req.file.filename }); pushChat(req.chat.id);
    res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
  });
});

router.post('/:id/members', load, wrap((req, res) => {
  needStaff(req);
  const ids = [...new Set((Array.isArray(req.body.userIds) ? req.body.userIds : []).map(int).filter(Boolean))];
  if (!ids.length) throw bad('No users selected');
  for (const id of ids) {
    if (!users.byId.get(id)) throw bad('Unknown user');
    if (contacts.isBlocked(id, req.user.id)) throw new HttpError(403, 'That user cannot be added by you');
  }
  const fresh = ids.filter((id) => !chats.getMember(req.chat.id, id));
  needKeys(fresh, req.chat.mode);
  for (const id of fresh) { chats.addMember(req.chat.id, id); bus.joinChat(id, req.chat.id); bus.toUser(id, 'chat:new', { chat_id: req.chat.id }); }
  pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.delete('/:id/members/:userId', load, wrap((req, res) => {
  needStaff(req);
  const target = chats.getMember(req.chat.id, int(req.params.userId));
  if (!target) throw new HttpError(404, 'Not a member');
  if (target.role === 'owner') throw new HttpError(403, 'The owner cannot be removed');
  if (target.role === 'admin' && req.member.role !== 'owner') throw new HttpError(403, 'Only the owner can remove an admin');
  chats.removeMember(req.chat.id, target.user_id);
  bus.toUser(target.user_id, 'chat:removed', { chat_id: req.chat.id });
  bus.leaveChat(target.user_id, req.chat.id);
  pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.put('/:id/members/:userId/role', load, wrap((req, res) => {
  needStaff(req);
  const target = chats.getMember(req.chat.id, int(req.params.userId));
  const role = req.body.role;
  if (!target) throw new HttpError(404, 'Not a member');
  if (!['admin', 'member'].includes(role)) throw bad('role must be admin or member');
  if (target.role === 'owner') throw new HttpError(403, 'The owner role cannot be changed; transfer ownership instead');
  chats.setRole(req.chat.id, target.user_id, role); pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.post('/:id/leave', load, wrap((req, res) => {
  needGroup(req);
  const count = chats.memberIds(req.chat.id).length;
  if (req.member.role === 'owner' && count > 1) throw bad('Transfer ownership before leaving, or delete the group');
  if (count === 1) { chats.remove(req.chat.id); return res.json({ ok: true, deleted: true }); }
  chats.removeMember(req.chat.id, req.user.id);
  bus.leaveChat(req.user.id, req.chat.id);
  bus.toUser(req.user.id, 'chat:removed', { chat_id: req.chat.id });
  pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.post('/:id/transfer', load, wrap((req, res) => {
  needGroup(req);
  if (req.member.role !== 'owner') throw new HttpError(403, 'Only the owner can transfer ownership');
  const to = int(req.body.userId);
  if (!to || to === req.user.id || !chats.getMember(req.chat.id, to)) throw bad('Choose another member');
  chats.transferOwnership(req.chat.id, req.user.id, to); pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.delete('/:id', load, wrap((req, res) => {
  needGroup(req);
  if (req.member.role !== 'owner') throw new HttpError(403, 'Only the owner can delete the group');
  deleteChat(req.chat);
  res.json({ ok: true });
}));

function deleteChat(chat) {
  const ids = chats.memberIds(chat.id);
  const files = db.prepare('SELECT path FROM attachments WHERE chat_id = ?').all(chat.id);
  chats.remove(chat.id);
  files.forEach((f) => uploads.removeFile('files', f.path));
  uploads.removeFile('avatars', chat.picture);
  for (const id of ids) { bus.toUser(id, 'chat:removed', { chat_id: chat.id }); bus.leaveChat(id, chat.id); }
}
router.deleteChat = deleteChat;

router.put('/:id/mute', load, (req, res) => {
  chats.setMuted(req.chat.id, req.user.id, !!req.body.muted);
  res.json({ muted: !!req.body.muted });
});

router.post('/:id/read', load, (req, res) => {
  const r = messages.markRead(req.chat.id, req.user.id, int(req.body.upTo));
  bus.toChat(req.chat.id, 'receipt', { chat_id: req.chat.id, user_id: req.user.id, ...r });
  res.json({ ok: true });
});

// ---- messages ----
router.get('/:id/messages', load, (req, res) => {
  const limit = Math.min(Math.max(int(req.query.limit) || 30, 1), 100);
  res.json(messages.list(req.chat, req.user.id, { before: int(req.query.before), limit }));
});

router.get('/:id/pins', load, (req, res) => res.json({ messages: messages.pinned(req.chat, req.user.id) }));

router.get('/:id/search', load, wrap((req, res) => {
  if (req.chat.mode === 'e2e') return res.status(409).json({ error: 'Server-side search is not available in end-to-end encrypted chats. The server only stores ciphertext.' });
  const q = str(req.query.q, 100);
  if (q.length < 2) return res.json({ messages: [] });
  res.json({ messages: messages.search(req.chat, req.user.id, q) });
}));

function sniff(buf) {
  if (buf.length < 12) return null;
  if (buf[0] === 0x89 && buf.toString('latin1', 1, 4) === 'PNG') return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8) return 'image/jpeg';
  if (buf.toString('latin1', 0, 3) === 'GIF') return 'image/gif';
  if (buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

router.post('/:id/uploads', load, (req, res, next) => uploads.files.array('files', 5)(req, res, (err) => {
  if (err) return res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File is too large (10 MB max)' : err.message });
  const fs = require('fs');
  const out = (req.files || []).map((f) => {
    let name = Buffer.from(f.originalname, 'latin1').toString('utf8').slice(0, 200);
    let mime = 'application/octet-stream';
    if (req.chat.mode === 'e2e') name = 'encrypted.bin';
    else {
      const fd = fs.openSync(f.path, 'r'); const b = Buffer.alloc(12); fs.readSync(fd, b, 0, 12, 0); fs.closeSync(fd);
      mime = sniff(b) || 'application/octet-stream';
    }
    const id = db.prepare('INSERT INTO attachments (chat_id, uploader_id, filename, mime, size, path, created_at) VALUES (?,?,?,?,?,?,?)')
      .run(req.chat.id, req.user.id, name, mime, f.size, f.filename, Date.now()).lastInsertRowid;
    return { id, filename: name, mime, size: f.size };
  });
  res.status(201).json({ attachments: out });
}));

router.post('/:id/messages', load, wrap((req, res) => {
  const chat = req.chat, me = req.user.id;
  if (chat.type === 'direct') {
    const other = chats.memberIds(chat.id).find((x) => x !== me);
    if (!other) throw new HttpError(403, 'The other participant is gone');
    if (contacts.eitherBlocked(me, other)) throw new HttpError(403, 'You cannot message this user');
  }
  const attachmentIds = (Array.isArray(req.body.attachmentIds) ? req.body.attachmentIds : []).map(int).filter(Boolean).slice(0, 5);
  let body = typeof req.body.body === 'string' ? req.body.body : '';
  if (chat.mode === 'standard') {
    body = body.trim().slice(0, 5000);
    if (!body && !attachmentIds.length) throw bad('Message is empty');
  } else {
    if (body.length > 400000 || !body) throw bad('Invalid encrypted payload');
    let p; try { p = JSON.parse(body); } catch { throw bad('Invalid encrypted payload'); }
    if (!p || !p.iv || !p.ct || typeof p.keys !== 'object') throw bad('Invalid encrypted payload');
    const missing = chats.memberIds(chat.id).filter((id) => !p.keys[id]);
    if (missing.length) return res.status(409).json({ error: 'Chat membership changed; re-encrypting is required', code: 'members_changed' });
  }
  let replyTo = int(req.body.replyTo);
  if (replyTo) { const r = messages.getRaw(replyTo); if (!r || r.chat_id !== chat.id) replyTo = null; }
  const msg = messages.create(chat, me, { body, replyTo, attachmentIds });
  // delivered receipts for members currently online
  for (const id of chats.memberIds(chat.id)) {
    if (id !== me && bus.isOnline(id)) { const r = messages.markDelivered(chat.id, id); bus.toChat(chat.id, 'receipt', { chat_id: chat.id, user_id: id, last_delivered_id: r }); }
  }
  bus.toChat(chat.id, 'message:new', msg);
  res.status(201).json({ message: msg });
}));

module.exports = router;
