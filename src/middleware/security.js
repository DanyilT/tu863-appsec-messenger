// SEC-05: security headers for every response, including a strict Content-Security-Policy.
const { isHttps } = require('../lib/http');

/**
 * script-src 'self' and style-src 'self' (no 'unsafe-inline', no 'unsafe-eval'): the pages contain no inline
 * scripts, no inline event handlers and no inline style attributes. img-src allows data: (QR code) and blob:
 * (decrypted end-to-end images). connect-src names the page's own ws(s) origin explicitly for older browsers.
 */
function csp(req) {
  const host = /^[a-z0-9.-]+(:\d{1,5})?$/i.test(req.headers.host || '') ? req.headers.host : null;
  const ws = host ? ` ${isHttps(req) ? 'wss' : 'ws'}://${host}` : '';
  return [
    "default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data: blob:", "font-src 'self'",
    `connect-src 'self'${ws}`, "media-src 'self' blob:", "object-src 'none'", "frame-src 'none'", "worker-src 'self'", "manifest-src 'self'",
    "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'",
  ].join('; ');
}

module.exports = function security(req, res, next) {
  res.setHeader('Content-Security-Policy', csp(req));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  if (isHttps(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  next();
};
module.exports.csp = csp;
