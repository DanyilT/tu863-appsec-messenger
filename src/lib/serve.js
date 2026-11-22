// SEC-05: the one way user-supplied files leave the server.
const path = require('path');

/**
 * Sends a stored file with headers that stop it from ever running in the page's origin:
 * - Content-Type comes from our own detection, never from the client
 * - nosniff, Content-Disposition (inline only for re-encoded raster images), and a sandboxing CSP on the response
 */
function sendUserFile(res, absPath, { mime, filename, inline = false }) {
  const safe = String(filename || 'file').replace(/[\r\n"]/g, '_');
  res.setHeader('Content-Type', mime || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'; style-src 'none'; script-src 'none'");
  res.setHeader('Content-Disposition', `${inline ? 'inline' : 'attachment'}; filename="${safe.replace(/[^\x20-\x7e]/g, '_')}"; filename*=UTF-8''${encodeURIComponent(safe).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase())}`);
  res.setHeader('Cache-Control', 'private, max-age=3600');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.sendFile(path.resolve(absPath), { dotfiles: 'deny' });
}
module.exports = { sendUserFile };
