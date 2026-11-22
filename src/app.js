const path = require('path');
const express = require('express');
const session = require('express-session');
const config = require('./config');
const { SqliteStore } = require('./lib/sessionStore');
const csrf = require('./middleware/csrf');
const { loadUser } = require('./middleware/auth');
const uploads = require('./lib/uploads');

// SEC-02: over HTTPS the cookie is `__Host-sid` (Secure, Path=/, no Domain); browsers refuse the __Host- prefix
// without Secure, so plain-HTTP development falls back to `sid` (HttpOnly + SameSite=Strict, not Secure).
const makeSession = (secure) => session({
  name: secure ? '__Host-sid' : 'sid', secret: config.sessionSecret, resave: false, saveUninitialized: false, store: new SqliteStore(), proxy: true,
  cookie: { httpOnly: true, sameSite: 'strict', secure, path: '/', maxAge: config.sessionAbsoluteMs },
});
const secureSession = makeSession(true), plainSession = makeSession(false);
const { isHttps } = require('./lib/http');
const sessionMiddleware = (req, res, next) => (isHttps(req) ? secureSession : plainSession)(req, res, next);

function createApp() {
  const app = express();
  app.set('view engine', 'ejs');
  app.set('views', path.join(config.root, 'views'));
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'same-origin');
    if (isHttps(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
  });
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: false }));
  app.use(express.static(path.join(config.root, 'public')));
  app.use('/uploads/avatars', express.static(uploads.dirs.avatars, { maxAge: '1h' }));
  app.use(sessionMiddleware);
  app.use(loadUser);
  app.use(csrf.attach);
  app.use(csrf.protect);
  app.use((req, res, next) => { res.locals.page = ''; res.locals.suspended = null; next(); });
  app.get('/api/auth/csrf', (req, res) => res.json({ csrf_token: req.session.csrf }));

  app.get('/healthz', (req, res) => res.json({ ok: true }));
  app.use('/api/auth', require('./routes/auth'));
  app.use('/api/me', require('./routes/me'));
  app.use('/api/users', require('./routes/users'));
  app.use('/api/contacts', require('./routes/contacts'));
  app.use('/api/chats', require('./routes/chats'));
  app.use('/api/messages', require('./routes/messages'));
  app.use('/api/attachments', require('./routes/messages').attachments);
  const moderation = require('./routes/moderation');
  app.use('/api/reports', moderation.filing);
  app.use('/api/moderation', moderation.mod);
  app.use('/api/admin', require('./routes/admin'));
  app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
  app.use('/', require('./routes/pages'));
  app.post('/logout', require('./routes/auth').logout);

  app.use((req, res) => res.status(404).render('error', { title: 'Not found', message: 'Page not found.' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status || (err.code === 'EBADCSRFTOKEN' ? 403 : 500);
    if (status >= 500) console.error(err);
    const message = status >= 500 ? 'Internal server error' : err.message;
    if (err.retryAfter) res.set('Retry-After', String(err.retryAfter));
    if (err.code && status < 500 && typeof err.code === 'string' && !err.code.startsWith('E')) return res.status(status).json({ error: message, code: err.code, next_counter: err.next_counter });
    if (req.originalUrl.startsWith('/api/') || req.accepts(['json', 'html']) === 'json') return res.status(status).json({ error: message });
    res.status(status).render('error', { title: 'Error', message });
  });
  return app;
}
module.exports = { createApp, sessionMiddleware, isHttps };
