const users = require('../models/users');
const sessionStore = require('../lib/sessionStore');
const policy = require('../policy');

function loadUser(req, res, next) {
  req.user = null;
  if (req.session && req.session.userId) {
    const u = users.byId.get(req.session.userId);
    if (u && !users.isSuspended(u)) { req.user = u; sessionStore.touchActivity(req.sessionID); }
    else if (!u || users.isSuspended(u)) { req.session.userId = null; req.suspended = u || null; }
  }
  res.locals.me = req.user;
  next();
}
const wantsJson = (req) => req.originalUrl.startsWith('/api/') || req.xhr || (req.headers.accept || '').includes('application/json');

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (wantsJson(req)) return res.status(401).json({ error: 'Not authenticated' });
  res.redirect('/login');
}
// SEC-03: authorisation is decided by src/policy.js; this only adapts the decision to JSON or HTML responses.
const requireAction = (action) => (req, res, next) => {
  if (!req.user) return requireAuth(req, res, next);
  const d = policy.decide(action, req.user, {});
  if (d === true) return next();
  if (wantsJson(req)) return res.status(d.status).json({ error: d.message });
  return res.status(d.status).render('error', { title: 'Forbidden', message: d.message });
};
module.exports = { loadUser, requireAuth, requireAction, wantsJson };
