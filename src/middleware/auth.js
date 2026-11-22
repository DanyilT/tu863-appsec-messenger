const users = require('../models/users');
const sessionStore = require('../lib/sessionStore');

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
const requireRole = (...roles) => (req, res, next) => {
  if (!req.user) return requireAuth(req, res, next);
  if (!roles.includes(req.user.role)) {
    if (wantsJson(req)) return res.status(403).json({ error: 'Forbidden' });
    return res.status(403).render('error', { title: 'Forbidden', message: 'You do not have access to this page.' });
  }
  next();
};
module.exports = { loadUser, requireAuth, requireRole, wantsJson,
  requireStaff: requireRole('moderator', 'admin'), requireAdmin: requireRole('admin') };
