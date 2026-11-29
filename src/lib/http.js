// True when the request reached us over TLS, directly or through a trusted proxy (req.secure reads X-Forwarded-Proto
// only when TRUST_PROXY is set; a client cannot claim HTTPS on its own: F-02).
const isHttps = (req) => !!(req.secure || (req.socket && req.socket.encrypted));
module.exports = { isHttps };
