const db = require('../db');

const PUBLIC = 'id, username, display_name, bio, status_text, avatar, role, last_seen, created_at, public_key, sign_key, key_updated_at';

const q = {
  byId: db.prepare('SELECT * FROM users WHERE id = ?'),
  byUsername: db.prepare('SELECT * FROM users WHERE username = ?'),
  byEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  count: db.prepare('SELECT COUNT(*) c FROM users'),
};

function create({ username, display_name, email, password_hash, role = 'user' }) {
  const r = db.prepare('INSERT INTO users (username, display_name, email, password_hash, role, created_at) VALUES (?,?,?,?,?,?)')
    .run(username, display_name, email, password_hash, role, Date.now());
  return q.byId.get(r.lastInsertRowid);
}

function publicView(u, extra = {}) {
  if (!u) return null;
  return {
    id: u.id, username: u.username, display_name: u.display_name, bio: u.bio, status_text: u.status_text,
    avatar: u.avatar, role: u.role, last_seen: u.last_seen, created_at: u.created_at, has_key: !!(u.public_key && u.sign_key), ...extra,
  };
}

function search(term, meId, limit = 20) {
  const like = `%${term.replace(/[%_\\]/g, (m) => '\\' + m)}%`;
  return db.prepare(`SELECT ${PUBLIC} FROM users WHERE id != ? AND (username LIKE ? ESCAPE '\\' OR display_name LIKE ? ESCAPE '\\')
    AND id NOT IN (SELECT blocker_id FROM blocks WHERE blocked_id = ?) ORDER BY username LIMIT ?`).all(meId, like, like, meId, limit);
}

function update(id, fields) {
  const allowed = ['display_name', 'bio', 'status_text', 'avatar', 'email', 'role', 'username', 'suspended_until', 'suspend_reason', 'last_seen'];
  const keys = Object.keys(fields).filter((k) => allowed.includes(k));
  if (!keys.length) return q.byId.get(id);
  db.prepare(`UPDATE users SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`).run(...keys.map((k) => fields[k]), id);
  return q.byId.get(id);
}

function setPublicKeys(id, rsaJson, signJson) {
  db.prepare('UPDATE users SET public_key = ?, sign_key = ?, key_updated_at = ? WHERE id = ?').run(rsaJson, signJson, Date.now(), id);
}

function isSuspended(u) { return !!(u && u.suspended_until && u.suspended_until > Date.now()); }

function remove(id) {
  // Messages keep rows with sender_id NULL via FK; remove sole-owned empty chats afterwards.
  const chats = db.prepare('SELECT chat_id FROM chat_members WHERE user_id = ?').all(id).map((r) => r.chat_id);
  db.transaction(() => {
    db.prepare("DELETE FROM chats WHERE type = 'direct' AND id IN (SELECT chat_id FROM chat_members WHERE user_id = ?)").run(id);
    db.prepare('DELETE FROM users WHERE id = ?').run(id);
  })();
  return chats;
}

// ---- SEC-01 helpers ----
const sc = require('../lib/crypto');
function setPassword(id, hash) {
  db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?').run(hash, Date.now(), id);
}
function setMfaPending(id, secret) {
  db.prepare('UPDATE users SET mfa_secret = ?, mfa_enabled = 0, mfa_last_step = 0 WHERE id = ?').run(sc.encrypt(secret), id);
}
const mfaSecret = (u) => (u && u.mfa_secret ? sc.decrypt(u.mfa_secret) : null);
function enableMfa(id) { db.prepare('UPDATE users SET mfa_enabled = 1 WHERE id = ?').run(id); }
function clearMfa(id) { db.prepare('UPDATE users SET mfa_secret = NULL, mfa_enabled = 0, mfa_last_step = 0 WHERE id = ?').run(id); }
/** Accept a TOTP step only if it is newer than the last accepted one (no replay inside the window). */
function consumeTotpStep(id, step) {
  return db.prepare('UPDATE users SET mfa_last_step = ? WHERE id = ? AND mfa_last_step < ?').run(step, id, step).changes === 1;
}

module.exports = { ...q, setPassword, setMfaPending, mfaSecret, enableMfa, clearMfa, consumeTotpStep, create, publicView, search, update, setPublicKeys, isSuspended, remove, PUBLIC };
