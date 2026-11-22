const wrap = (fn) => (req, res, next) => Promise.resolve().then(() => fn(req, res, next)).catch(next);
// adapts an async callback (e.g. multer's) so rejections reach Express' error handler
const cb = (next, fn) => (...a) => Promise.resolve().then(() => fn(...a)).catch(next);
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const bad = (msg) => new HttpError(400, msg);
const str = (v, max = 500) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const int = (v) => { const n = parseInt(v, 10); return Number.isFinite(n) ? n : null; };
const USERNAME_RE = /^[a-zA-Z0-9_]{3,24}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
module.exports = { wrap, cb, HttpError, bad, str, int, USERNAME_RE, EMAIL_RE };
