// SEC-05: upload handling. Types are decided from the file's magic bytes (never from the client's MIME type or
// file name), raster images are re-encoded with sharp (drops metadata and anything appended/embedded), and
// limits (count, size, rate, quota) are enforced per user. Files live outside the web root and are served only
// through authorised routes.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const multer = require('multer');
const sharp = require('sharp');
const config = require('../config');
const db = require('../db');
const { HttpError } = require('./util');

const dirs = { files: path.join(config.uploadDir, 'files'), avatars: path.join(config.uploadDir, 'avatars') };
Object.values(dirs).forEach((d) => fs.mkdirSync(d, { recursive: true }));

const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp'];
// Memory storage: the bytes are inspected before anything is written to disk.
const files = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxFileSize, files: 5, fields: 10 } });
const avatar = multer({ storage: multer.memoryStorage(), limits: { fileSize: config.maxAvatarSize, files: 1, fields: 5 } });

const text = (b, from, to) => b.toString('latin1', from, to);
/** Detect a file type from its leading bytes. Returns a MIME type or null (unknown). */
function sniff(b) {
  if (b.length >= 8 && b[0] === 0x89 && text(b, 1, 4) === 'PNG') return 'image/png';
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (text(b, 0, 6) === 'GIF87a' || text(b, 0, 6) === 'GIF89a') return 'image/gif';
  if (b.length >= 12 && text(b, 0, 4) === 'RIFF' && text(b, 8, 12) === 'WEBP') return 'image/webp';
  if (text(b, 0, 5) === '%PDF-') return 'application/pdf';
  if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 || b[2] === 5) && (b[3] === 4 || b[3] === 6)) return 'application/zip';
  if (b.length >= 3 && b[0] === 0x1f && b[1] === 0x8b) return 'application/gzip';
  if (b.length >= 12 && text(b, 4, 8) === 'ftyp') return 'video/mp4';
  if (b.length >= 12 && text(b, 0, 4) === 'RIFF' && text(b, 8, 12) === 'WAVE') return 'audio/wav';
  if (text(b, 0, 4) === 'OggS') return 'audio/ogg';
  if (text(b, 0, 3) === 'ID3' || (b.length > 2 && b[0] === 0xff && (b[1] & 0xe0) === 0xe0)) return 'audio/mpeg';
  if (b.length >= 4 && b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'video/webm';
  return null;
}
/** Plain text is accepted only if it is valid UTF-8 without control bytes and carries no markup that browsers could execute. */
function isSafeText(b) {
  if (b.length === 0 || b.length > 2 * 1024 * 1024) return false;
  const s = b.toString('utf8');
  if (s.includes('�') || /[\x00-\x08\x0e-\x1f]/.test(s)) return false;
  return !/<\s*(!doctype|html|head|body|script|svg|iframe|object|embed|style|meta|link|xml|\?xml|base|form|math)\b/i.test(s) && !/<\s*\/?\s*[a-z][^>]*\bon[a-z]+\s*=/i.test(s) && !/^#!/.test(s);
}
const EXECUTABLE = (b) => (b[0] === 0x4d && b[1] === 0x5a) || (b[0] === 0x7f && text(b, 1, 4) === 'ELF') || [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(b.readUInt32BE(0) >>> 0) || (b[0] === 0xca && b[1] === 0xfe && b[2] === 0xba && b[3] === 0xbe) || text(b, 0, 2) === '#!';
const reject = (msg, status = 415) => new HttpError(status, msg);

/** -> { mime, kind: 'image'|'file' } or throws 415. */
function classify(buf) {
  if (buf.length < 4) throw reject('File is empty or too small');
  if (EXECUTABLE(buf)) throw reject('Executable files are not allowed');
  const mime = sniff(buf);
  if (mime) return { mime, kind: IMAGE_TYPES.includes(mime) ? 'image' : 'file' };
  if (isSafeText(buf)) return { mime: 'text/plain', kind: 'file' };
  throw reject('This file type is not allowed (images, PDF, ZIP, plain text, audio and video are accepted)');
}

const FORMAT = { 'image/png': 'png', 'image/jpeg': 'jpeg', 'image/gif': 'gif', 'image/webp': 'webp' };
/** Decode and re-encode: strips EXIF/XMP/ICC and any trailing or embedded payload. */
async function reencode(buf, mime) {
  try {
    const animated = mime === 'image/gif' || mime === 'image/webp';
    let img = sharp(buf, { animated, limitInputPixels: config.maxImagePixels, failOn: 'error' }).rotate(); // rotate() bakes in EXIF orientation
    img = mime === 'image/png' ? img.png() : mime === 'image/jpeg' ? img.jpeg({ quality: 88 }) : mime === 'image/gif' ? img.gif() : img.webp({ quality: 88 });
    const out = await img.toBuffer();
    if (sniff(out) !== mime) throw new Error('unexpected output');
    return out;
  } catch { throw reject('The image is invalid or too large', 400); }
}
async function avatarImage(buf) {
  try {
    return await sharp(buf, { animated: false, limitInputPixels: config.maxImagePixels, failOn: 'error' }).rotate().resize(512, 512, { fit: 'cover' }).webp({ quality: 85 }).toBuffer();
  } catch { throw reject('The image is invalid or too large', 400); }
}

const randomName = (ext = '') => crypto.randomBytes(16).toString('hex') + ext;
function writeFile(kind, buf, ext) {
  const name = randomName(ext);
  fs.writeFileSync(path.join(dirs[kind], name), buf, { mode: 0o600 });
  return name;
}
function removeFile(kind, name) { if (name) fs.unlink(path.join(dirs[kind], path.basename(name)), () => {}); }

// ---- per-user limits ----
const recent = (uid, kind, ms) => db.prepare('SELECT COUNT(*) c FROM upload_events WHERE user_id = ? AND kind = ? AND created_at > ?').get(uid, kind, Date.now() - ms).c;
const logEvent = (uid, kind, bytes) => db.prepare('INSERT INTO upload_events (user_id, kind, bytes, created_at) VALUES (?,?,?,?)').run(uid, kind, bytes, Date.now());
// F-12: uploads in progress are reserved before the first await (image re-encoding) and released only after their
// rows are written. Check and reservation are one synchronous step, so parallel requests from one user see each
// other and cannot all pass on the same old counts. The reservation is per process: run one app process per database.
const inflight = new Map(); // userId -> { files, bytes, avatars }
const held = (uid) => inflight.get(uid) || { files: 0, bytes: 0, avatars: 0 };
function reserve(uid, d) {
  const add = (sign) => { const h = held(uid); const n = { files: h.files + sign * (d.files || 0), bytes: h.bytes + sign * (d.bytes || 0), avatars: h.avatars + sign * (d.avatars || 0) }; if (n.files || n.bytes || n.avatars) inflight.set(uid, n); else inflight.delete(uid); };
  add(1);
  let released = false;
  return () => { if (!released) { released = true; add(-1); } };
}
/** Checks every per-user limit, counting uploads still in progress, and reserves this one. Returns release(). */
function checkFileLimits(uid, incoming, count) {
  const h = held(uid);
  if (recent(uid, 'file', 60000) + h.files + count > config.uploadFilesPerMinute) throw reject('Too many uploads. Slow down and try again in a minute.', 429);
  const t = db.prepare('SELECT COUNT(*) n, COALESCE(SUM(size),0) bytes, COALESCE(SUM(message_id IS NULL),0) pending FROM attachments WHERE uploader_id = ?').get(uid);
  if (t.pending + h.files + count > config.uploadMaxPending) throw reject('Too many unsent attachments. Send or remove them first.', 429);
  if (t.n + h.files + count > config.uploadMaxFiles) throw reject('Upload limit reached for your account', 413);
  if (t.bytes + h.bytes + incoming > config.uploadQuotaBytes) throw reject('Your upload storage quota is full', 413);
  return reserve(uid, { files: count, bytes: incoming });
}

async function saveAvatar(userId, file) {
  if (recent(userId, 'avatar', 3600000) + held(userId).avatars >= config.uploadAvatarsPerHour) throw reject('Too many picture changes. Try again later.', 429);
  const release = reserve(userId, { avatars: 1 });
  try {
    const { kind } = classify(file.buffer);
    if (kind !== 'image') throw reject('The picture must be a PNG, JPEG, GIF or WebP image');
    const out = await avatarImage(file.buffer);
    logEvent(userId, 'avatar', out.length);
    return writeFile('avatars', out, '.webp');
  } finally { release(); }
}

async function saveAttachments(userId, chat, list) {
  const total = list.reduce((n, f) => n + f.size, 0);
  const release = checkFileLimits(userId, total, list.length);
  try { return await storeAttachments(userId, chat, list); } finally { release(); }
}
async function storeAttachments(userId, chat, list) {
  const prepared = [];
  for (const f of list) {
    let name = Buffer.from(f.originalname, 'latin1').toString('utf8').replace(/[\u0000-\u001f\u007f/\\"<>]/g, '_').slice(0, 200) || 'file';
    let mime = 'application/octet-stream', buf = f.buffer;
    if (chat.mode === 'e2e') name = 'encrypted.bin'; // ciphertext: nothing to inspect; stored and served as opaque bytes
    else {
      const c = classify(buf);
      mime = c.mime;
      if (c.kind === 'image') buf = await reencode(buf, mime);
    }
    prepared.push({ name, mime, buf });
  }
  return db.transaction(() => prepared.map(({ name, mime, buf }) => {
    const stored = writeFile('files', buf);
    const id = db.prepare('INSERT INTO attachments (chat_id, uploader_id, filename, mime, size, path, created_at) VALUES (?,?,?,?,?,?,?)')
      .run(chat.id, userId, name, mime, buf.length, stored, Date.now()).lastInsertRowid;
    logEvent(userId, 'file', buf.length);
    return { id, filename: name, mime, size: buf.length };
  }))();
}

/** Remove uploads that no database row refers to any more (unsent attachments, replaced avatars, crashed requests). */
function cleanupOrphans(now = Date.now(), graceMs = config.orphanGraceMs) {
  const cutoff = now - graceMs; const out = { attachments: 0, files: 0, avatars: 0, events: 0 };
  for (const a of db.prepare('SELECT id, path FROM attachments WHERE message_id IS NULL AND created_at < ?').all(cutoff)) {
    db.prepare('DELETE FROM attachments WHERE id = ?').run(a.id); removeFile('files', a.path); out.attachments++;
  }
  const sweepDir = (kind, used, counter) => {
    for (const name of fs.readdirSync(dirs[kind])) {
      if (used.has(name)) continue;
      const p = path.join(dirs[kind], name);
      try { if (fs.statSync(p).mtimeMs < cutoff) { fs.unlinkSync(p); out[counter]++; } } catch { /* raced */ }
    }
  };
  sweepDir('files', new Set(db.prepare('SELECT path FROM attachments').all().map((r) => r.path)), 'files');
  const av = new Set([...db.prepare('SELECT avatar a FROM users WHERE avatar IS NOT NULL').all(), ...db.prepare('SELECT picture a FROM chats WHERE picture IS NOT NULL').all()].map((r) => r.a));
  sweepDir('avatars', av, 'avatars');
  out.events = db.prepare('DELETE FROM upload_events WHERE created_at < ?').run(now - 24 * 3600000).changes;
  return out;
}
function startCleanup() { cleanupOrphans(); return setInterval(() => { try { cleanupOrphans(); } catch (e) { console.error('upload cleanup failed', e); } }, 3600000).unref(); }

module.exports = { dirs, files, avatar, removeFile, saveAvatar, saveAttachments, sniff, classify, isSafeText, cleanupOrphans, startCleanup, IMAGE_TYPES };
