// SEC-02: CSRF protection. Every POST/PUT/PATCH/DELETE must carry the token.
// - Signed-in (and pending-MFA) sessions: synchroniser token stored in the session.
// - Anonymous visitors (login and register pages): no session row is stored any more (F-05: a per-IP cap on stored
//   anonymous sessions let one client lock everyone behind the same IP out of the login page). They get a signed
//   double-submit token instead: the cookie holds nonce.HMAC(secret, nonce), the page or header carries the nonce.
//   The cookie is HttpOnly, SameSite=Strict and __Host- prefixed over HTTPS.
const crypto = require('crypto');
const config = require('../config');
const { isHttps } = require('../lib/http');

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

const mac = (nonce) => crypto.createHmac('sha256', config.sessionSecret).update('csrf-anon|' + nonce).digest('base64url');
const cookieName = (req) => (isHttps(req) ? '__Host-csrf' : 'csrf');
function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}
/** The nonce from a valid anonymous CSRF cookie, or null. */
function anonNonce(req) {
  const v = readCookie(req, cookieName(req));
  if (!v || !/^[a-f0-9]{64}\.[A-Za-z0-9_-]{43}$/.test(v)) return null;
  const [nonce, sig] = v.split('.');
  return eq(sig, mac(nonce)) ? nonce : null;
}
function issueAnon(req, res) {
  const nonce = crypto.randomBytes(32).toString('hex');
  const secure = isHttps(req);
  res.cookie(cookieName(req), `${nonce}.${mac(nonce)}`, { httpOnly: true, sameSite: 'strict', secure, path: '/', maxAge: 12 * 3600 * 1000 });
  return nonce;
}

function attach(req, res, next) {
  let token = req.session && req.session.csrf;
  if (!token) {
    const wantsPage = SAFE.has(req.method) && !req.path.startsWith('/api/') && req.path !== '/healthz' && req.accepts(['html', 'json']) === 'html';
    token = anonNonce(req) || (wantsPage || req.path === '/api/auth/csrf' ? issueAnon(req, res) : null);
  }
  res.locals.csrfToken = token || '';
  if (token) res.set('X-CSRF-Token', token);
  next();
}

function protect(req, res, next) {
  if (SAFE.has(req.method)) return next();
  const sent = req.get('x-csrf-token') || (req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '');
  if (req.body && '_csrf' in req.body) delete req.body._csrf;
  const have = (req.session && req.session.csrf) || anonNonce(req);
  if (!have || !sent || !eq(have, sent)) return res.status(403).json({ error: 'Invalid or missing CSRF token', code: 'csrf' });
  next();
}
module.exports = { attach, protect, anonNonce };
