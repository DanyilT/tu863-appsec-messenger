// SEC-02: synchroniser-token CSRF protection. Every POST/PUT/PATCH/DELETE must carry the session's token.
const crypto = require('crypto');
const sessions = require('../lib/sessions');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// Anonymous sessions only exist to carry a CSRF token; cap how many one IP may create per hour.
const ANON_PER_IP_HOUR = 200;
const db = require('../db');
const anonCount = db.prepare('SELECT COUNT(*) c FROM sessions WHERE user_id IS NULL AND ip = ? AND created_at > ?');

function attach(req, res, next) {
  const wantsPage = SAFE.has(req.method) && !req.path.startsWith('/api/') && req.path !== '/healthz' && req.accepts(['html', 'json']) === 'html';
  if (req.session && !req.session.csrf && (wantsPage || req.path === '/api/auth/csrf')) {
    if (anonCount.get(String(req.ip), Date.now() - 3600000).c >= ANON_PER_IP_HOUR) return res.status(429).json({ error: 'Too many requests' });
    sessions.init(req, res);
  }
  res.locals.csrfToken = (req.session && req.session.csrf) || '';
  if (req.session && req.session.csrf) res.set('X-CSRF-Token', req.session.csrf);
  next();
}

function protect(req, res, next) {
  if (SAFE.has(req.method)) return next();
  const sent = req.get('x-csrf-token') || (req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '');
  if (req.body && '_csrf' in req.body) delete req.body._csrf;
  const have = req.session && req.session.csrf;
  if (!have || !sent || !eq(have, sent)) return res.status(403).json({ error: 'Invalid or missing CSRF token', code: 'csrf' });
  next();
}
module.exports = { attach, protect };
