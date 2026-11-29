// SEC-02: listing and revoking sessions, and session-ID rotation.
const crypto = require('crypto');
const db = require('../db');
const bus = require('../sockets/bus');

/** Public, non-secret identifier of a session (the raw sid never leaves the server). */
const publicId = (sid) => crypto.createHash('sha256').update(sid).digest('hex').slice(0, 24);

function list(userId, currentSid) {
  return db.prepare('SELECT sid, created_at, last_activity, ip, user_agent FROM sessions WHERE user_id = ? ORDER BY last_activity DESC').all(userId)
    .map((r) => ({ id: publicId(r.sid), created_at: r.created_at, last_seen: r.last_activity, ip: r.ip, user_agent: r.user_agent, current: r.sid === currentSid }));
}

function revokeOne(userId, id, currentSid) {
  const row = db.prepare('SELECT sid FROM sessions WHERE user_id = ?').all(userId).find((r) => publicId(r.sid) === id);
  if (!row || row.sid === currentSid) return false;
  db.prepare('DELETE FROM sessions WHERE sid = ?').run(row.sid);
  bus.disconnectSession(row.sid);
  return true;
}

/** Delete every session of the user except `keepSid`, and cut their sockets immediately. */
function revokeUser(userId, keepSid = null) {
  const rows = db.prepare('SELECT sid FROM sessions WHERE user_id = ? AND sid IS NOT ?').all(userId, keepSid);
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND sid IS NOT ?').run(userId, keepSid);
  // F-06: also remove logins waiting at the MFA step; they name the user only inside the session data
  db.prepare("DELETE FROM sessions WHERE user_id IS NULL AND json_extract(sess, '$.pendingMfa.userId') = ? AND sid IS NOT ?").run(userId, keepSid);
  if (keepSid === null) bus.disconnectUser(userId); else bus.disconnectUserExcept(userId, keepSid);
  return rows.length;
}

const newToken = () => crypto.randomBytes(32).toString('hex');
const regenerate = (req) => new Promise((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));

/** Give the session a brand-new ID (and CSRF token) while keeping it signed in. */
async function rotate(req, res) {
  const keep = { userId: req.session.userId };
  const old = req.sessionID;
  await regenerate(req);
  bus.disconnectSession(old); // sockets re-authenticate with the new cookie
  Object.assign(req.session, keep);
  init(req, res);
}
/** Initialise a fresh session: CSRF token + device metadata. */
function init(req, res) {
  req.session.csrf = newToken();
  req.session.meta = { ip: req.ip, ua: String(req.get('user-agent') || '').slice(0, 200) };
  if (res) res.set('X-CSRF-Token', req.session.csrf);
}
/** Start an authenticated session with a fresh ID (login, MFA completion, registration). */
async function start(req, res, userId) {
  await regenerate(req);
  req.session.userId = userId;
  init(req, res);
}

module.exports = { list, revokeOne, revokeUser, rotate, start, init, regenerate, publicId, newToken };
