const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const config = require('../config');

const dirs = { files: path.join(config.uploadDir, 'files'), avatars: path.join(config.uploadDir, 'avatars') };
Object.values(dirs).forEach((d) => fs.mkdirSync(d, { recursive: true }));

const storage = (dir) => multer.diskStorage({
  destination: dir,
  filename: (req, file, cb) => cb(null, crypto.randomBytes(16).toString('hex') + path.extname(file.originalname).toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 8)),
});
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
const files = multer({ storage: storage(dirs.files), limits: { fileSize: config.maxFileSize, files: 5 } });
const avatar = multer({
  storage: storage(dirs.avatars), limits: { fileSize: config.maxAvatarSize, files: 1 },
  fileFilter: (req, file, cb) => (IMAGE_TYPES.includes(file.mimetype) ? cb(null, true) : cb(new Error('Avatar must be a PNG, JPEG, GIF or WebP image'))),
});
function removeFile(kind, name) { if (name) fs.unlink(path.join(dirs[kind], path.basename(name)), () => {}); }
module.exports = { dirs, files, avatar, removeFile, IMAGE_TYPES };
