const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const config = require('../config');
const db = require('../db');

const dirs = { files: path.join(config.uploadDir, 'files'), avatars: path.join(config.uploadDir, 'avatars') };
Object.values(dirs).forEach((d) => fs.mkdirSync(d, { recursive: true }));

const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
// Memory storage: the bytes are inspected (magic numbers) before anything is written to disk.
const files = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxFileSize, files: 5 } });
const avatar = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxAvatarSize, files: 1 } });

function sniff(buf) {
  if (buf.length < 12) return null;
  if (buf[0] === 0x89 && buf.toString('latin1', 1, 4) === 'PNG') return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8) return 'image/jpeg';
  if (buf.toString('latin1', 0, 3) === 'GIF') return 'image/gif';
  if (buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}
const randomName = (ext = '') => crypto.randomBytes(16).toString('hex') + ext;
function writeFile(kind, buf, ext) {
  const name = randomName(ext);
  fs.writeFileSync(path.join(dirs[kind], name), buf, { mode: 0o600 });
  return name;
}
function removeFile(kind, name) { if (name) fs.unlink(path.join(dirs[kind], path.basename(name)), () => {}); }

async function saveAvatar(userId, file) {
  const mime = sniff(file.buffer);
  if (!mime) { const e = new Error('Avatar must be a PNG, JPEG, GIF or WebP image'); e.status = 400; throw e; }
  return writeFile('avatars', file.buffer, '.' + mime.split('/')[1]);
}
async function saveAttachments(userId, chat, list) {
  return list.map((f) => {
    let name = Buffer.from(f.originalname, 'latin1').toString('utf8').slice(0, 200);
    let mime = 'application/octet-stream';
    if (chat.mode === 'e2e') name = 'encrypted.bin';
    else mime = sniff(f.buffer) || 'application/octet-stream';
    const stored = writeFile('files', f.buffer);
    const id = db.prepare('INSERT INTO attachments (chat_id, uploader_id, filename, mime, size, path, created_at) VALUES (?,?,?,?,?,?,?)')
      .run(chat.id, userId, name, mime, f.size, stored, Date.now()).lastInsertRowid;
    return { id, filename: name, mime, size: f.size };
  });
}
module.exports = { dirs, files, avatar, removeFile, saveAvatar, saveAttachments, sniff, IMAGE_TYPES };
