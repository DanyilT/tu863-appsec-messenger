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
  sessionMaxAgeMs: 14 * 24 * 3600 * 1000,
  pageSize: 30,
  // SEC-01 login throttling (account lock after 5 failures; IP threshold is higher because NAT shares IPs)
  authAccountLimit: parseInt(process.env.AUTH_ACCOUNT_LIMIT || '5', 10),
  authIpLimit: parseInt(process.env.AUTH_IP_LIMIT || '20', 10),
};
