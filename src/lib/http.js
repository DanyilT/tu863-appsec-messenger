// True when the request reached us over TLS (directly or via a proxy that sets X-Forwarded-Proto).
const isHttps = (req) => !!(req.secure || (req.socket && req.socket.encrypted) || String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https');
module.exports = { isHttps };
