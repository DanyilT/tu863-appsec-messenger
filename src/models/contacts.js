const db = require('../db');

function between(a, b) {
  return db.prepare('SELECT * FROM contacts WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)').get(a, b, b, a);
}
function isBlocked(blocker, blocked) {
  return !!db.prepare('SELECT 1 FROM blocks WHERE blocker_id = ? AND blocked_id = ?').get(blocker, blocked);
}
function eitherBlocked(a, b) { return isBlocked(a, b) || isBlocked(b, a); }
function areContacts(a, b) { const c = between(a, b); return !!c && c.status === 'accepted'; }

function relation(me, other) {
  const c = between(me, other);
  let status = 'none';
  if (c) status = c.status === 'accepted' ? 'contact' : (c.requester_id === me ? 'outgoing' : 'incoming');
  return { relation: status, blocked_by_me: isBlocked(me, other), blocked_me: isBlocked(other, me) };
}

function request(from, to) {
  return db.prepare('INSERT INTO contacts (requester_id, addressee_id, created_at) VALUES (?,?,?)').run(from, to, Date.now()).lastInsertRowid;
}
function accept(id) { db.prepare("UPDATE contacts SET status = 'accepted' WHERE id = ?").run(id); }
function removeRow(id) { db.prepare('DELETE FROM contacts WHERE id = ?').run(id); }

function list(me) {
  return db.prepare(`SELECT u.id, u.username, u.display_name, u.avatar, u.status_text, u.last_seen FROM contacts c
    JOIN users u ON u.id = CASE WHEN c.requester_id = ? THEN c.addressee_id ELSE c.requester_id END
    WHERE c.status = 'accepted' AND (c.requester_id = ? OR c.addressee_id = ?) ORDER BY u.display_name COLLATE NOCASE`).all(me, me, me);
}
function incoming(me) {
  return db.prepare(`SELECT c.id request_id, c.created_at, u.id, u.username, u.display_name, u.avatar FROM contacts c JOIN users u ON u.id = c.requester_id
    WHERE c.addressee_id = ? AND c.status = 'pending' ORDER BY c.created_at DESC`).all(me);
}
function outgoing(me) {
  return db.prepare(`SELECT c.id request_id, c.created_at, u.id, u.username, u.display_name, u.avatar FROM contacts c JOIN users u ON u.id = c.addressee_id
    WHERE c.requester_id = ? AND c.status = 'pending' ORDER BY c.created_at DESC`).all(me);
}
function block(me, other) {
  db.transaction(() => {
    db.prepare('INSERT OR IGNORE INTO blocks VALUES (?,?,?)').run(me, other, Date.now());
    const c = between(me, other); if (c) removeRow(c.id);
  })();
}
function unblock(me, other) { db.prepare('DELETE FROM blocks WHERE blocker_id = ? AND blocked_id = ?').run(me, other); }
function blockedList(me) {
  return db.prepare('SELECT u.id, u.username, u.display_name, u.avatar FROM blocks b JOIN users u ON u.id = b.blocked_id WHERE b.blocker_id = ?').all(me);
}
// ids of everyone who should see my presence: contacts
function contactIds(me) { return list(me).map((u) => u.id); }

module.exports = { between, isBlocked, eitherBlocked, areContacts, relation, request, accept, removeRow, list, incoming, outgoing, block, unblock, blockedList, contactIds };
