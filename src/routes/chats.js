const router = require('express').Router();
const db = require('../db');
const users = require('../models/users');
const chats = require('../models/chats');
const messages = require('../models/messages');
const policy = require('../policy');
const allowBody = require('../middleware/allowBody');
const { requireAuth } = require('../middleware/auth');
const { wrap, cb, bad, str, int, HttpError } = require('../lib/util');
const uploads = require('../lib/uploads');
const bus = require('../sockets/bus');
const { checkSigned } = require('../lib/e2eMessage');

router.use(requireAuth);

// Object-level check for /:id routes: non-members get 404, so a chat's existence is not revealed.
function load(req, res, next) {
  try { Object.assign(req, policy.chatFor(req.user, int(req.params.id))); next(); } catch (e) { next(e); }
}
const guard = (action, extra) => (req, res, next) => {
  try { policy.enforce(action, req.user, { chat: req.chat, member: req.member, ...(extra ? extra(req) : {}) }); next(); } catch (e) { next(e); }
};
const userById = (id) => (Number.isInteger(id) ? users.byId.get(id) || null : null);

function withPresence(c) {
  if (c.other) c.other = { ...c.other, online: bus.isOnline(c.other.id) };
  return c;
}
function detail(chat, me) {
  const members = chats.members(chat.id).map((m) => ({
    id: m.id, username: m.username, display_name: m.display_name, avatar: m.avatar, status_text: m.status_text, last_seen: m.last_seen,
    role: m.role, online: bus.isOnline(m.id), public_key: m.public_key ? JSON.parse(m.public_key) : null, sign_key: m.sign_key ? JSON.parse(m.sign_key) : null, key_updated_at: m.key_updated_at,
  }));
  const out = { ...withPresence(chats.summary(chat, me)), members, receipts: messages.receipts(chat.id) };
  if (chat.mode === 'e2e') out.next_counter = messages.maxCounter(chat.id, me) + 1; // SEC-04
  return out;
}
function pushChat(chatId, ev = 'chat:updated') {
  const chat = chats.get(chatId); if (!chat) return;
  for (const id of chats.memberIds(chatId)) bus.toUser(id, ev, { chat_id: chatId });
}
const needKeys = (ids, mode) => {
  if (mode !== 'e2e') return;
  const missing = ids.map((id) => users.byId.get(id)).filter((u) => !u.public_key || !u.sign_key);
  if (missing.length) throw bad(`End-to-end encryption is not set up yet for: ${missing.map((u) => u.display_name).join(', ')}`);
};

router.get('/', (req, res) => res.json({ chats: chats.listForUser(req.user.id).map(withPresence) }));

router.post('/', allowBody('type', 'userId', 'mode', 'name', 'description', 'memberIds'), wrap((req, res) => {
  const me = req.user.id;
  const mode = req.body.mode === 'e2e' ? 'e2e' : 'standard';
  if (req.body.type === 'direct') {
    const other = userById(int(req.body.userId));
    policy.enforce('chat.create.direct', req.user, { target: other });
    needKeys([me, other.id], mode);
    const { chat, created } = chats.createDirect(me, other.id, mode);
    if (created) { bus.joinChat(me, chat.id); bus.joinChat(other.id, chat.id); pushChat(chat.id, 'chat:new'); }
    return res.status(created ? 201 : 200).json({ chat: detail(chat, me) });
  }
  if (req.body.type === 'group') {
    const name = str(req.body.name, 60);
    if (!name) throw bad('Group name is required');
    const ids = [...new Set((Array.isArray(req.body.memberIds) ? req.body.memberIds : []).map(int).filter((x) => x && x !== me))];
    const targets = ids.map((id) => userById(id));
    if (targets.some((t) => !t)) throw bad('Unknown member');
    policy.enforce('chat.create.group', req.user, { targets });
    needKeys([me, ...ids], mode);
    const chat = chats.createGroup({ name, description: str(req.body.description, 300), owner: me, mode, memberIds: ids });
    for (const id of [me, ...ids]) bus.joinChat(id, chat.id);
    pushChat(chat.id, 'chat:new');
    return res.status(201).json({ chat: detail(chat, me) });
  }
  throw bad('type must be "direct" or "group"');
}));

router.get('/:id', load, guard('chat.read'), (req, res) => res.json({ chat: detail(req.chat, req.user.id) }));

router.patch('/:id', load, guard('chat.update'), allowBody('name', 'description'), wrap((req, res) => {
  const f = {};
  if ('name' in req.body) { f.name = str(req.body.name, 60); if (!f.name) throw bad('Group name is required'); }
  if ('description' in req.body) f.description = str(req.body.description, 300);
  chats.updateInfo(req.chat.id, f); pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.post('/:id/picture', load, guard('chat.update'), (req, res, next) => {
  uploads.avatar.single('picture')(req, res, cb(next, async (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: 'No image uploaded' });
    require('../middleware/allowBody').check(req.body, []);
    const name = await uploads.saveAvatar(req.user.id, req.file);
    uploads.removeFile('avatars', req.chat.picture);
    chats.updateInfo(req.chat.id, { picture: name }); pushChat(req.chat.id);
    res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
  }));
});

router.post('/:id/members', load, allowBody('userIds'), wrap((req, res) => {
  const ids = [...new Set((Array.isArray(req.body.userIds) ? req.body.userIds : []).map(int).filter(Boolean))];
  if (!ids.length) throw bad('No users selected');
  const targets = ids.map((id) => userById(id));
  if (targets.some((t) => !t)) throw bad('Unknown user');
  policy.enforce('chat.member.add', req.user, { chat: req.chat, member: req.member, targets });
  const fresh = ids.filter((id) => !chats.getMember(req.chat.id, id));
  needKeys(fresh, req.chat.mode);
  for (const id of fresh) { chats.addMember(req.chat.id, id); bus.joinChat(id, req.chat.id); bus.toUser(id, 'chat:new', { chat_id: req.chat.id }); }
  pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.delete('/:id/members/:userId', load, allowBody(), wrap((req, res) => {
  const target = chats.getMember(req.chat.id, int(req.params.userId)) || null;
  policy.enforce('chat.member.remove', req.user, { chat: req.chat, member: req.member, target });
  chats.removeMember(req.chat.id, target.user_id);
  bus.toUser(target.user_id, 'chat:removed', { chat_id: req.chat.id });
  bus.leaveChat(target.user_id, req.chat.id);
  pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.put('/:id/members/:userId/role', load, allowBody('role'), wrap((req, res) => {
  const target = chats.getMember(req.chat.id, int(req.params.userId)) || null;
  policy.enforce('chat.member.setRole', req.user, { chat: req.chat, member: req.member, target, role: req.body.role });
  chats.setRole(req.chat.id, target.user_id, req.body.role); pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.post('/:id/leave', load, allowBody(), guard('chat.leave'), wrap((req, res) => {
  if (chats.memberIds(req.chat.id).length === 1) { chats.remove(req.chat.id); return res.json({ ok: true, deleted: true }); }
  chats.removeMember(req.chat.id, req.user.id);
  bus.leaveChat(req.user.id, req.chat.id);
  bus.toUser(req.user.id, 'chat:removed', { chat_id: req.chat.id });
  pushChat(req.chat.id);
  res.json({ ok: true });
}));

router.post('/:id/transfer', load, allowBody('userId'), wrap((req, res) => {
  const to = chats.getMember(req.chat.id, int(req.body.userId)) || null;
  policy.enforce('chat.transfer', req.user, { chat: req.chat, member: req.member, target: to });
  chats.transferOwnership(req.chat.id, req.user.id, to.user_id); pushChat(req.chat.id);
  res.json({ chat: detail(chats.get(req.chat.id), req.user.id) });
}));

router.delete('/:id', load, allowBody(), guard('chat.delete'), wrap((req, res) => {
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

router.put('/:id/mute', load, guard('chat.mute'), allowBody('muted'), (req, res) => {
  chats.setMuted(req.chat.id, req.user.id, !!req.body.muted);
  res.json({ muted: !!req.body.muted });
});

router.post('/:id/read', load, guard('chat.markRead'), allowBody('upTo'), (req, res) => {
  const r = messages.markRead(req.chat.id, req.user.id, int(req.body.upTo));
  bus.toChat(req.chat.id, 'receipt', { chat_id: req.chat.id, user_id: req.user.id, ...r });
  res.json({ ok: true });
});

// ---- messages ----
router.get('/:id/messages', load, guard('chat.read'), (req, res) => {
  const limit = Math.min(Math.max(int(req.query.limit) || 30, 1), 100);
  res.json(messages.list(req.chat, req.user.id, { before: int(req.query.before), limit }));
});

router.get('/:id/pins', load, guard('chat.read'), (req, res) => res.json({ messages: messages.pinned(req.chat, req.user.id) }));

router.get('/:id/search', load, guard('chat.search'), wrap((req, res) => {
  if (req.chat.mode === 'e2e') return res.status(409).json({ error: 'Server-side search is not available in end-to-end encrypted chats. The server only stores ciphertext.' });
  const q = str(req.query.q, 100);
  if (q.length < 2) return res.json({ messages: [] });
  res.json({ messages: messages.search(req.chat, req.user.id, q) });
}));

router.post('/:id/uploads', load, guard('chat.upload'), (req, res, next) => uploads.files.array('files', 5)(req, res, cb(next, async (err) => {
  if (err) return res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'File is too large (10 MB max)' : err.message });
  require('../middleware/allowBody').check(req.body, []);
  const out = await uploads.saveAttachments(req.user.id, req.chat, req.files || []);
  res.status(201).json({ attachments: out });
})));

router.post('/:id/messages', load, allowBody('body', 'replyTo', 'attachmentIds', 'counter', 'ts', 'sig'), guard('chat.send'), wrap((req, res) => {
  const chat = req.chat, me = req.user.id;
  const attachmentIds = (Array.isArray(req.body.attachmentIds) ? req.body.attachmentIds : []).map(int).filter(Boolean).slice(0, 5);
  let body = typeof req.body.body === 'string' ? req.body.body : '';
  const signed = {};
  if (chat.mode === 'standard') {
    if ('counter' in req.body || 'ts' in req.body || 'sig' in req.body) throw bad('Signatures are only used in end-to-end chats');
    body = body.trim().slice(0, 5000);
    if (!body && !attachmentIds.length) throw bad('Message is empty');
  } else {
    // SEC-04: unsigned, forged or replayed end-to-end messages are refused
    checkSigned({ sender: req.user, chat, body, counter: req.body.counter, ts: req.body.ts, sig: req.body.sig, kind: 'msg', msgId: 0 });
    Object.assign(signed, { counter: req.body.counter, signedAt: req.body.ts, sig: req.body.sig });
  }
  let replyTo = int(req.body.replyTo);
  if (replyTo) { const r = messages.getRaw(replyTo); if (!r || r.chat_id !== chat.id) replyTo = null; }
  let msg;
  try { msg = messages.create(chat, me, { body, replyTo, attachmentIds, ...signed }); }
  catch (e) { if (/UNIQUE/.test(e.message)) throw Object.assign(new HttpError(409, 'Replayed or out-of-order message'), { code: 'bad_counter', next_counter: messages.maxCounter(chat.id, me) + 1 }); throw e; }
  // delivered receipts for members currently online
  for (const id of chats.memberIds(chat.id)) {
    if (id !== me && bus.isOnline(id)) { const r = messages.markDelivered(chat.id, id); bus.toChat(chat.id, 'receipt', { chat_id: chat.id, user_id: id, last_delivered_id: r }); }
  }
  bus.toChat(chat.id, 'message:new', msg);
  res.status(201).json({ message: msg });
}));

module.exports = router;
