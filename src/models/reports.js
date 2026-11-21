const db = require('../db');

function create({ reporterId, reportedUserId, messageId, chatId, snapshot, reason }) {
  return db.prepare('INSERT INTO reports (reporter_id, reported_user_id, message_id, chat_id, snapshot, reason, created_at) VALUES (?,?,?,?,?,?,?)')
    .run(reporterId, reportedUserId, messageId || null, chatId || null, snapshot || null, reason, Date.now()).lastInsertRowid;
}
function list(status) {
  return db.prepare(`SELECT r.*, rep.username reporter_username, tu.username reported_username, tu.display_name reported_display_name, tu.suspended_until
    FROM reports r LEFT JOIN users rep ON rep.id = r.reporter_id LEFT JOIN users tu ON tu.id = r.reported_user_id
    WHERE (? IS NULL OR r.status = ?) ORDER BY (r.status = 'open') DESC, r.created_at DESC LIMIT 200`).all(status || null, status || null);
}
const get = (id) => db.prepare('SELECT * FROM reports WHERE id = ?').get(id);
function resolve(id, status, by, resolution) {
  db.prepare('UPDATE reports SET status = ?, handled_by = ?, resolution = ?, resolved_at = ? WHERE id = ?').run(status, by, resolution || null, Date.now(), id);
}
function audit(actor, action, detail) {
  db.prepare('INSERT INTO audit_log (actor_id, action, detail, created_at) VALUES (?,?,?,?)').run(actor, action, detail || null, Date.now());
}
function stats() {
  const c = (t, w = '') => db.prepare(`SELECT COUNT(*) c FROM ${t} ${w}`).get().c;
  return {
    users: c('users'), chats: c('chats'), groups: c('chats', "WHERE type='group'"), messages: c('messages', 'WHERE deleted_at IS NULL'),
    reports_open: c('reports', "WHERE status='open'"), reports_total: c('reports'), suspended: c('users', `WHERE suspended_until > ${Date.now()}`),
    e2e_chats: c('chats', "WHERE mode='e2e'"),
  };
}
const auditList = () => db.prepare('SELECT a.*, u.username actor FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT 50').all();
module.exports = { create, list, get, resolve, audit, stats, auditList };
