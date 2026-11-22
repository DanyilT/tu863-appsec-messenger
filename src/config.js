const path = require('path');
const root = path.join(__dirname, '..');
module.exports = {
  root,
  port: parseInt(process.env.PORT || '3000', 10),
  dbPath: process.env.DB_PATH || path.join(root, 'data', 'messenger.db'),
  uploadDir: process.env.UPLOAD_DIR || path.join(root, 'uploads'),
  dataDir: process.env.DATA_DIR || path.join(root, 'data'),
  sessionSecret: process.env.SESSION_SECRET || 'dev-only-secret-change-me',
  messageKeyHex: process.env.MESSAGE_KEY || null, // 64 hex chars; else data/server.key is generated
  maxFileSize: 10 * 1024 * 1024,
  maxAvatarSize: 2 * 1024 * 1024,
  // SEC-02: server-enforced session lifetimes
  sessionIdleMs: parseInt(process.env.SESSION_IDLE_MS || String(30 * 60 * 1000), 10),
  sessionAbsoluteMs: parseInt(process.env.SESSION_ABSOLUTE_MS || String(12 * 3600 * 1000), 10),
  // extra allowed Origins for the Socket.IO handshake (comma separated); same-origin is always allowed
  allowedOrigins: (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),
  pageSize: 30,
  // SEC-05 upload limits (per user)
  uploadFilesPerMinute: parseInt(process.env.UPLOAD_FILES_PER_MINUTE || '20', 10),
  uploadAvatarsPerHour: parseInt(process.env.UPLOAD_AVATARS_PER_HOUR || '10', 10),
  uploadQuotaBytes: parseInt(process.env.UPLOAD_QUOTA_BYTES || String(200 * 1024 * 1024), 10),
  uploadMaxFiles: parseInt(process.env.UPLOAD_MAX_FILES || '500', 10),
  uploadMaxPending: parseInt(process.env.UPLOAD_MAX_PENDING || '20', 10),
  maxImagePixels: 40e6,
  orphanGraceMs: 3600000,
  // SEC-01 login throttling (account lock after 5 failures; IP threshold is higher because NAT shares IPs)
  authAccountLimit: parseInt(process.env.AUTH_ACCOUNT_LIMIT || '5', 10),
  authIpLimit: parseInt(process.env.AUTH_IP_LIMIT || '20', 10),
};
