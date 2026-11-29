// Server-managed at-rest encryption for STANDARD chats (AES-256-GCM).
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const config = require('../config');

function loadKey() {
  if (config.messageKeyHex) {
    const k = Buffer.from(config.messageKeyHex, 'hex');
    if (k.length !== 32) throw new Error('MESSAGE_KEY must be 64 hex chars');
    return k;
  }
  if (config.dbPath === ':memory:') return crypto.randomBytes(32);
  const file = path.join(config.dataDir, 'server.key');
  fs.mkdirSync(config.dataDir, { recursive: true });
  if (fs.existsSync(file)) return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  const k = crypto.randomBytes(32);
  fs.writeFileSync(file, k.toString('hex'), { mode: 0o600 });
  return k;
}
const KEY = loadKey();

function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const ct = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
}
function decrypt(blob) {
  if (blob == null) return null;
  const [v, iv, tag, ct] = String(blob).split(':');
  if (v !== 'v1') return '[unreadable]';
  try {
    const t = Buffer.from(tag, 'base64');
    if (t.length !== 16) return '[unreadable]'; // F-14: Node 22 would accept a tag cut down to 4 bytes
    const d = crypto.createDecipheriv('aes-256-gcm', KEY, Buffer.from(iv, 'base64'), { authTagLength: 16 });
    d.setAuthTag(t);
    return Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8');
  } catch { return '[unreadable]'; }
}
// Keyed hash with a purpose label (recovery codes etc.); derived from the server key, never stored in the DB.
const hmac = (label, data) => crypto.createHmac('sha256', KEY).update(label + '\0' + data).digest('hex');
module.exports = { encrypt, decrypt, hmac };
