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
};
