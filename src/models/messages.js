const db = require('../db');
const crypto = require('../lib/crypto');
const chats = require('./chats');

function enc(chat, text) { return chat.mode === 'e2e' ? text : crypto.encrypt(text); }
function dec(chat, body) { return chat.mode === 'e2e' ? body : crypto.decrypt(body); }

function hydrate(rows, chat, me) {
  if (!rows.length) return [];
  const ids = rows.map((r) => r.id);
  const ph = ids.map(() => '?').join(',');
  const reacts = db.prepare(`SELECT r.message_id, r.emoji, r.user_id FROM reactions r WHERE r.message_id IN (${ph})`).all(...ids);
  const atts = db.prepare(`SELECT id, message_id, filename, mime, size FROM attachments WHERE message_id IN (${ph})`).all(...ids);
  const pins = new Set(db.prepare(`SELECT message_id FROM pins WHERE message_id IN (${ph})`).all(...ids).map((r) => r.message_id));
  const replyIds = rows.map((r) => r.reply_to).filter(Boolean);
  const replies = {};
  if (replyIds.length) {
    const rp = replyIds.map(() => '?').join(',');
    for (const r of db.prepare(`SELECT m.id, m.body, m.deleted_at, u.display_name FROM messages m LEFT JOIN users u ON u.id = m.sender_id WHERE m.id IN (${rp})`).all(...replyIds)) {
      replies[r.id] = { id: r.id, sender_name: r.display_name, deleted: !!r.deleted_at, snippet: r.deleted_at || chat.mode === 'e2e' ? null : dec(chat, r.body).slice(0, 120) };
    }
  }
  return rows.map((m) => {
    const rs = {};
    for (const r of reacts) if (r.message_id === m.id) {
      rs[r.emoji] = rs[r.emoji] || { emoji: r.emoji, count: 0, mine: false, users: [] };
      rs[r.emoji].count++; rs[r.emoji].users.push(r.user_id); if (r.user_id === me) rs[r.emoji].mine = true;
    }
    const deleted = !!m.deleted_at;
    return {
      id: m.id, chat_id: m.chat_id, encrypted: chat.mode === 'e2e',
      sender: m.sender_id ? { id: m.sender_id, username: m.username, display_name: m.display_name, avatar: m.avatar, sign_key: chat.mode === 'e2e' && m.sign_key ? JSON.parse(m.sign_key) : undefined } : { id: null, display_name: 'Deleted user', username: null, avatar: null },
      body: deleted ? null : dec(chat, m.body),
      reply_to: m.reply_to ? (replies[m.reply_to] || { id: m.reply_to, deleted: true }) : null,
      edited_at: m.edited_at, deleted, created_at: m.created_at,
      counter: chat.mode === 'e2e' ? m.counter : undefined, signed_at: chat.mode === 'e2e' ? m.signed_at : undefined, sig: chat.mode === 'e2e' && !deleted ? m.sig : undefined,
      reactions: deleted ? [] : Object.values(rs),
      attachments: deleted ? [] : atts.filter((a) => a.message_id === m.id).map(({ message_id, ...a }) => a),
      pinned: pins.has(m.id),
    };
  });
}

const BASE = `SELECT m.*, u.username, u.display_name, u.avatar, u.sign_key FROM messages m LEFT JOIN users u ON u.id = m.sender_id`;

function getRaw(id) { return db.prepare('SELECT * FROM messages WHERE id = ?').get(id); }
function getOne(id, chat, me) {
  const r = db.prepare(`${BASE} WHERE m.id = ?`).get(id);
  return r ? hydrate([r], chat, me)[0] : null;
}

function list(chat, me, { before, limit = 30 }) {
  const rows = before
    ? db.prepare(`${BASE} WHERE m.chat_id = ? AND m.id < ? ORDER BY m.id DESC LIMIT ?`).all(chat.id, before, limit + 1)
    : db.prepare(`${BASE} WHERE m.chat_id = ? ORDER BY m.id DESC LIMIT ?`).all(chat.id, limit + 1);
  const hasMore = rows.length > limit;
  const page = rows.slice(0, limit).reverse();
  return { messages: hydrate(page, chat, me), has_more: hasMore };
}

function create(chat, senderId, { body, replyTo, attachmentIds = [], counter = null, signedAt = null, sig = null }) {
  const now = Date.now();
  const id = db.transaction(() => {
    const r = db.prepare('INSERT INTO messages (chat_id, sender_id, body, reply_to, created_at, counter, signed_at, sig) VALUES (?,?,?,?,?,?,?,?)')
      .run(chat.id, senderId, enc(chat, body || ''), replyTo || null, now, counter, signedAt, sig);
    const upd = db.prepare('UPDATE attachments SET message_id = ? WHERE id = ? AND chat_id = ? AND uploader_id = ? AND message_id IS NULL');
    for (const a of attachmentIds) upd.run(r.lastInsertRowid, a, chat.id, senderId);
    // Sender has implicitly read & delivered their own message
    db.prepare('UPDATE chat_members SET last_read_id = ?, last_delivered_id = MAX(last_delivered_id, ?) WHERE chat_id = ? AND user_id = ?').run(r.lastInsertRowid, r.lastInsertRowid, chat.id, senderId);
    chats.touch(chat.id);
    return r.lastInsertRowid;
  })();
  return getOne(id, chat, senderId);
}

function edit(chat, id, body, sign = {}) {
  db.prepare('UPDATE messages SET body = ?, edited_at = ?, counter = COALESCE(?, counter), signed_at = COALESCE(?, signed_at), sig = COALESCE(?, sig) WHERE id = ?')
    .run(enc(chat, body), Date.now(), sign.counter ?? null, sign.signedAt ?? null, sign.sig ?? null, id);
}
/** Highest counter this sender has used in this chat (deleted messages keep theirs, so counters never repeat). */
const maxCounter = (chatId, senderId) => db.prepare('SELECT COALESCE(MAX(counter), 0) m FROM messages WHERE chat_id = ? AND sender_id = ?').get(chatId, senderId).m;
function softDelete(id) {
  const atts = db.prepare('SELECT path FROM attachments WHERE message_id = ?').all(id);
  db.transaction(() => {
    db.prepare('UPDATE messages SET deleted_at = ?, body = NULL, sig = NULL WHERE id = ?').run(Date.now(), id);
    db.prepare('DELETE FROM attachments WHERE message_id = ?').run(id);
    db.prepare('DELETE FROM reactions WHERE message_id = ?').run(id);
    db.prepare('DELETE FROM pins WHERE message_id = ?').run(id);
  })();
  return atts.map((a) => a.path);
}

function toggleReaction(messageId, userId, emoji) {
  const has = db.prepare('SELECT 1 FROM reactions WHERE message_id = ? AND user_id = ? AND emoji = ?').get(messageId, userId, emoji);
  if (has) db.prepare('DELETE FROM reactions WHERE message_id = ? AND user_id = ? AND emoji = ?').run(messageId, userId, emoji);
  else db.prepare('INSERT INTO reactions VALUES (?,?,?)').run(messageId, userId, emoji);
  return !has;
}

function pin(chatId, messageId, userId) { db.prepare('INSERT OR IGNORE INTO pins VALUES (?,?,?,?)').run(chatId, messageId, userId, Date.now()); }
function unpin(chatId, messageId) { db.prepare('DELETE FROM pins WHERE chat_id = ? AND message_id = ?').run(chatId, messageId); }
function pinned(chat, me) {
  const rows = db.prepare(`${BASE} JOIN pins p ON p.message_id = m.id WHERE p.chat_id = ? ORDER BY p.created_at DESC`).all(chat.id);
  return hydrate(rows, chat, me);
}

// Server-side search: only for standard chats (bodies are decrypted on the server).
function search(chat, me, term, limit = 50) {
  const t = term.toLowerCase();
  const rows = db.prepare(`${BASE} WHERE m.chat_id = ? AND m.deleted_at IS NULL ORDER BY m.id DESC LIMIT 5000`).all(chat.id);
  const hits = [];
  for (const r of rows) {
    if (dec(chat, r.body).toLowerCase().includes(t)) { hits.push(r); if (hits.length >= limit) break; }
  }
  return hydrate(hits, chat, me);
}

function around(chat, id, n = 5, me = 0) {
  const before = db.prepare(`${BASE} WHERE m.chat_id = ? AND m.id < ? ORDER BY m.id DESC LIMIT ?`).all(chat.id, id, n).reverse();
  const after = db.prepare(`${BASE} WHERE m.chat_id = ? AND m.id >= ? ORDER BY m.id ASC LIMIT ?`).all(chat.id, id, n + 1);
  return hydrate([...before, ...after], chat, me);
}

function markRead(chatId, userId, upTo) {
  const max = db.prepare('SELECT COALESCE(MAX(id),0) m FROM messages WHERE chat_id = ?').get(chatId).m;
  const id = Math.min(upTo || max, max);
  db.prepare('UPDATE chat_members SET last_read_id = MAX(last_read_id, ?), last_delivered_id = MAX(last_delivered_id, ?) WHERE chat_id = ? AND user_id = ?').run(id, id, chatId, userId);
  return db.prepare('SELECT last_read_id, last_delivered_id FROM chat_members WHERE chat_id = ? AND user_id = ?').get(chatId, userId);
}
function markDelivered(chatId, userId) {
  const max = db.prepare('SELECT COALESCE(MAX(id),0) m FROM messages WHERE chat_id = ?').get(chatId).m;
  db.prepare('UPDATE chat_members SET last_delivered_id = MAX(last_delivered_id, ?) WHERE chat_id = ? AND user_id = ?').run(max, chatId, userId);
  return max;
}
function receipts(chatId) {
  return db.prepare('SELECT user_id, last_read_id, last_delivered_id FROM chat_members WHERE chat_id = ?').all(chatId);
}

module.exports = { getRaw, getOne, list, create, edit, maxCounter, softDelete, toggleReaction, pin, unpin, pinned, search, around, markRead, markDelivered, receipts, hydrate, dec };
