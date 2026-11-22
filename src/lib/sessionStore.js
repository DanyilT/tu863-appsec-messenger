// SEC-02: SQLite session store that enforces an idle timeout and an absolute lifetime on the server.
const session = require('express-session');
const db = require('../db');
const config = require('../config');

const q = {
  get: db.prepare('SELECT * FROM sessions WHERE sid = ?'),
  del: db.prepare('DELETE FROM sessions WHERE sid = ?'),
  upsert: db.prepare(`INSERT INTO sessions (sid, sess, expires, user_id, created_at, last_activity, ip, user_agent) VALUES (@sid, @sess, @expires, @user_id, @now, @now, @ip, @ua)
    ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, user_id = excluded.user_id, ip = COALESCE(excluded.ip, sessions.ip), user_agent = COALESCE(excluded.user_agent, sessions.user_agent),
      expires = sessions.created_at + @abs`),
  touch: db.prepare('UPDATE sessions SET last_activity = ? WHERE sid = ? AND last_activity < ?'),
  sweep: db.prepare('DELETE FROM sessions WHERE created_at + ? <= ? OR last_activity + ? <= ?'),
};

/** A session row is alive only inside BOTH the idle window and the absolute lifetime. */
function alive(row, now = Date.now()) {
  return !!row && now - row.created_at < config.sessionAbsoluteMs && now - row.last_activity < config.sessionIdleMs;
}

// express-session assigns `store.generate` per middleware instance, so each instance needs its own store object.
class SqliteStore extends session.Store {
  get(sid, cb) {
    try {
      const r = q.get.get(sid);
      if (!r) return cb(null, null);
      if (!alive(r)) { q.del.run(sid); return cb(null, null); }
      cb(null, JSON.parse(r.sess));
    } catch (e) { cb(e); }
  }
  set(sid, sess, cb) {
    try {
      const meta = sess.meta || {};
      q.upsert.run({ sid, sess: JSON.stringify(sess), expires: Date.now() + config.sessionAbsoluteMs, user_id: sess.userId || null, now: Date.now(), ip: meta.ip || null, ua: meta.ua || null, abs: config.sessionAbsoluteMs });
      cb && cb(null);
    } catch (e) { cb && cb(e); }
  }
  destroy(sid, cb) { try { q.del.run(sid); cb && cb(null); } catch (e) { cb && cb(e); } }
  // Lifetimes are tracked in columns (never extended by express-session's own touch).
  touch(sid, sess, cb) { cb && cb(null); }
}

const sweep = () => q.sweep.run(config.sessionAbsoluteMs, Date.now(), config.sessionIdleMs, Date.now());
setInterval(sweep, 5 * 60000).unref();
/** Record user activity (throttled to one write per 20 s). */
const touchActivity = (sid) => { const n = Date.now(); q.touch.run(n, sid, n - 20000); };
/** True if the session still exists and is inside both timeouts (used by long-lived sockets). */
const isValid = (sid) => alive(q.get.get(sid));

module.exports = { SqliteStore, touchActivity, isValid, alive, sweep };
