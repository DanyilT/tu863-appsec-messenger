const db = require('../db');
const crypto = require('../lib/crypto');

const get = (id) => db.prepare('SELECT * FROM chats WHERE id = ?').get(id);
const getMember = (chatId, userId) => db.prepare('SELECT * FROM chat_members WHERE chat_id = ? AND user_id = ?').get(chatId, userId);
const memberIds = (chatId) => db.prepare('SELECT user_id FROM chat_members WHERE chat_id = ?').all(chatId).map((r) => r.user_id);

function members(chatId) {
  return db.prepare(`SELECT u.id, u.username, u.display_name, u.avatar, u.status_text, u.last_seen, u.public_key, u.sign_key, u.key_updated_at, m.role, m.muted
    FROM chat_members m JOIN users u ON u.id = m.user_id WHERE m.chat_id = ?
    ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.display_name COLLATE NOCASE`).all(chatId);
}

function addMember(chatId, userId, role = 'member') {
  const lastId = db.prepare('SELECT COALESCE(MAX(id),0) m FROM messages WHERE chat_id = ?').get(chatId).m;
  // New members start "read" at the current end so old history does not count as unread.
  db.prepare('INSERT OR IGNORE INTO chat_members (chat_id, user_id, role, joined_at, last_read_id, last_delivered_id) VALUES (?,?,?,?,?,?)')
    .run(chatId, userId, role, Date.now(), lastId, lastId);
}

function createDirect(a, b, mode) {
  const key = `${Math.min(a, b)}:${Math.max(a, b)}:${mode}`;
  const existing = db.prepare('SELECT * FROM chats WHERE direct_key = ?').get(key);
  if (existing) return { chat: existing, created: false };
  const now = Date.now();
  const id = db.transaction(() => {
    const r = db.prepare("INSERT INTO chats (type, mode, direct_key, created_at, updated_at) VALUES ('direct', ?, ?, ?, ?)").run(mode, key, now, now);
    addMember(r.lastInsertRowid, a); addMember(r.lastInsertRowid, b);
    return r.lastInsertRowid;
  })();
  return { chat: get(id), created: true };
}

function createGroup({ name, description = '', owner, mode, memberIds: ids }) {
  const now = Date.now();
  return db.transaction(() => {
    const r = db.prepare("INSERT INTO chats (type, mode, name, description, owner_id, created_at, updated_at) VALUES ('group', ?, ?, ?, ?, ?, ?)")
      .run(mode, name, description, owner, now, now);
    addMember(r.lastInsertRowid, owner, 'owner');
    for (const id of ids) if (id !== owner) addMember(r.lastInsertRowid, id);
    return get(r.lastInsertRowid);
  })();
}

function preview(m, mode) {
  if (!m) return null;
  return {
    id: m.id, sender_id: m.sender_id, created_at: m.created_at, deleted: !!m.deleted_at, encrypted: mode === 'e2e',
    body: m.deleted_at ? null : (mode === 'e2e' ? m.body : crypto.decrypt(m.body)),
    has_attachments: !!db.prepare('SELECT 1 FROM attachments WHERE message_id = ?').get(m.id),
  };
}

function summary(chat, me) {
  const mem = getMember(chat.id, me);
  const last = db.prepare('SELECT * FROM messages WHERE chat_id = ? ORDER BY id DESC LIMIT 1').get(chat.id);
  const unread = db.prepare('SELECT COUNT(*) c FROM messages WHERE chat_id = ? AND id > ? AND deleted_at IS NULL AND sender_id IS NOT ?').get(chat.id, mem.last_read_id, me).c;
  const out = {
    id: chat.id, type: chat.type, mode: chat.mode, name: chat.name, description: chat.description, picture: chat.picture,
    owner_id: chat.owner_id, created_at: chat.created_at, updated_at: chat.updated_at,
    my_role: mem.role, muted: !!mem.muted, unread, last_message: preview(last, chat.mode),
  };
  if (chat.type === 'direct') {
    const other = db.prepare(`SELECT u.id, u.username, u.display_name, u.avatar, u.status_text, u.last_seen, (u.public_key IS NOT NULL AND u.sign_key IS NOT NULL) has_key
      FROM chat_members m JOIN users u ON u.id = m.user_id WHERE m.chat_id = ? AND m.user_id != ?`).get(chat.id, me);
    out.other = other || null;
  } else {
    out.member_count = db.prepare('SELECT COUNT(*) c FROM chat_members WHERE chat_id = ?').get(chat.id).c;
  }
  return out;
}

function listForUser(me) {
  const rows = db.prepare('SELECT c.* FROM chats c JOIN chat_members m ON m.chat_id = c.id WHERE m.user_id = ? ORDER BY c.updated_at DESC, c.id DESC').all(me);
  return rows.map((c) => summary(c, me));
}

const touch = (chatId) => db.prepare('UPDATE chats SET updated_at = ? WHERE id = ?').run(Date.now(), chatId);
const removeMember = (chatId, userId) => db.prepare('DELETE FROM chat_members WHERE chat_id = ? AND user_id = ?').run(chatId, userId);
const setRole = (chatId, userId, role) => db.prepare('UPDATE chat_members SET role = ? WHERE chat_id = ? AND user_id = ?').run(role, chatId, userId);
const setMuted = (chatId, userId, muted) => db.prepare('UPDATE chat_members SET muted = ? WHERE chat_id = ? AND user_id = ?').run(muted ? 1 : 0, chatId, userId);
function updateInfo(chatId, f) {
  const keys = ['name', 'description', 'picture', 'owner_id'].filter((k) => k in f);
  if (!keys.length) return;
  db.prepare(`UPDATE chats SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(...keys.map((k) => f[k]), chatId);
}
function transferOwnership(chatId, from, to) {
  db.transaction(() => {
    setRole(chatId, from, 'admin'); setRole(chatId, to, 'owner'); updateInfo(chatId, { owner_id: to });
  })();
}
const remove = (chatId) => db.prepare('DELETE FROM chats WHERE id = ?').run(chatId);
function allGroups() {
  return db.prepare(`SELECT c.id, c.name, c.mode, c.created_at, c.owner_id, u.username owner_username,
    (SELECT COUNT(*) FROM chat_members WHERE chat_id = c.id) member_count,
    (SELECT COUNT(*) FROM messages WHERE chat_id = c.id) message_count
    FROM chats c LEFT JOIN users u ON u.id = c.owner_id WHERE c.type = 'group' ORDER BY c.created_at DESC`).all();
}
// Users who share a chat with this user (used for presence fan-out)
const peerIds = (me) => db.prepare('SELECT DISTINCT m2.user_id id FROM chat_members m1 JOIN chat_members m2 ON m1.chat_id = m2.chat_id WHERE m1.user_id = ? AND m2.user_id != ?').all(me, me).map((r) => r.id);
const chatIdsFor = (me) => db.prepare('SELECT chat_id FROM chat_members WHERE user_id = ?').all(me).map((r) => r.chat_id);

module.exports = { get, getMember, memberIds, members, addMember, createDirect, createGroup, summary, listForUser, touch, removeMember, setRole, setMuted, updateInfo, transferOwnership, remove, allGroups, peerIds, chatIdsFor };
