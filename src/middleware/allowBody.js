// SEC-03: per-endpoint allow-list of request-body fields. Unknown fields (role, suspended_until, ...) are rejected,
// never silently copied, so mass assignment is impossible even if a handler is later changed carelessly.
const { HttpError } = require('../lib/util');

function check(body, fields) {
  if (body === undefined || body === null) return;
  if (typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'Invalid request body');
  const extra = Object.keys(body).filter((k) => !fields.includes(k));
  if (extra.length) throw new HttpError(400, `Unexpected field${extra.length > 1 ? 's' : ''}: ${extra.slice(0, 5).join(', ')}`);
}
const allowBody = (...fields) => (req, res, next) => { try { check(req.body, fields); next(); } catch (e) { next(e); } };
allowBody.check = check; // for multipart routes, after multer has parsed the text fields
module.exports = allowBody;
