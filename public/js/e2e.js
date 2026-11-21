/* End-to-end encryption helpers (Web Crypto API).
 * - Each user has an RSA-OAEP-2048 key pair generated in the browser.
 * - The private key lives in IndexedDB; only the public key is sent to the server.
 * - Each message gets a fresh AES-256-GCM key; that key is wrapped (RSA-OAEP) for every chat member.
 * - Attachments are encrypted with the same per-message key and a separate IV. */
const E2E = (() => {
  const subtle = window.crypto && window.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const RSA = { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };

  const b64 = (buf) => { let s = ''; new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  // ---- IndexedDB ----
  let dbp;
  function db() {
    if (!dbp) dbp = new Promise((res, rej) => {
      const r = indexedDB.open('messenger-e2e', 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('keys', { keyPath: 'userId' }); r.result.createObjectStore('known', { keyPath: 'k' }); };
      r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
    });
    return dbp;
  }
  async function idb(store, mode, fn) {
    const d = await db();
    return new Promise((res, rej) => { const t = d.transaction(store, mode); const rq = fn(t.objectStore(store)); t.oncomplete = () => res(rq && rq.result); t.onerror = () => rej(t.error); });
  }
  const getRec = (userId) => idb('keys', 'readonly', (s) => s.get(userId));
  const putRec = (rec) => idb('keys', 'readwrite', (s) => s.put(rec));
  const delRec = (userId) => idb('keys', 'readwrite', (s) => s.delete(userId));

  const pubJwkOnly = (j) => ({ kty: 'RSA', n: j.n, e: j.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt', 'wrapKey'] });

  async function fingerprint(jwk) {
    if (!jwk) return null;
    const h = new Uint8Array(await subtle.digest('SHA-256', enc.encode(`${jwk.n}.${jwk.e}`)));
    const hex = [...h].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    return hex.match(/.{1,4}/g).join(' ');
  }

  async function generate(userId) {
    const kp = await subtle.generateKey(RSA, true, ['encrypt', 'decrypt']);
    const publicJwk = pubJwkOnly(await subtle.exportKey('jwk', kp.publicKey));
    await putRec({ userId, privateKey: kp.privateKey, publicJwk });
    return publicJwk;
  }
  async function publish(publicJwk) { await api('/api/me/key', { method: 'PUT', body: { public_key: publicJwk } }); }

  // state: 'ok' | 'missing' (no local key) | 'mismatch' (server has a different key than this browser)
  async function status(userId, serverPublicJwk) {
    if (!subtle) return { state: 'unsupported' };
    const rec = await getRec(userId);
    if (!rec) return { state: serverPublicJwk ? 'missing-published' : 'missing' };
    if (!serverPublicJwk) return { state: 'unpublished', rec };
    if (serverPublicJwk.n !== rec.publicJwk.n) return { state: 'mismatch', rec };
    return { state: 'ok', rec };
  }
  async function setup(userId) { const pub = await generate(userId); await publish(pub); return pub; }

  // ---- passphrase-protected backup ----
  async function deriveBackupKey(pass, salt) {
    const base = await subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function exportBackup(userId, pass) {
    const rec = await getRec(userId); if (!rec) throw new Error('No key on this browser');
    const priv = await subtle.exportKey('jwk', rec.privateKey);
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveBackupKey(pass, salt);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(priv)));
    return JSON.stringify({ app: 'messenger-e2e-backup', v: 1, kdf: 'PBKDF2-SHA256-310000', salt: b64(salt), iv: b64(iv), data: b64(ct) });
  }
  async function importBackup(userId, text, pass) {
    let o; try { o = JSON.parse(text); } catch { throw new Error('Not a valid backup file'); }
    if (o.app !== 'messenger-e2e-backup') throw new Error('Not a Messenger key backup');
    let priv;
    try {
      const key = await deriveBackupKey(pass, unb64(o.salt));
      priv = JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.iv) }, key, unb64(o.data))));
    } catch { throw new Error('Wrong passphrase or corrupted backup'); }
    const privateKey = await subtle.importKey('jwk', priv, { name: 'RSA-OAEP', hash: 'SHA-256' }, true, ['decrypt']);
    const publicJwk = pubJwkOnly(priv);
    await putRec({ userId, privateKey, publicJwk });
    await publish(publicJwk);
    return publicJwk;
  }

  // ---- key change detection (trust on first use) ----
  async function checkContactKey(me, user) {
    if (!user.public_key) return 'none';
    const fp = await fingerprint(user.public_key);
    const k = `${me}:${user.id}`;
    const known = await idb('known', 'readonly', (s) => s.get(k));
    if (!known) { await idb('known', 'readwrite', (s) => s.put({ k, fp })); return 'new'; }
    return known.fp === fp ? 'same' : 'changed';
  }
  async function acceptKey(me, user) {
    const fp = await fingerprint(user.public_key);
    await idb('known', 'readwrite', (s) => s.put({ k: `${me}:${user.id}`, fp }));
  }

  // ---- messages ----
  const importPub = (jwk) => subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);

  async function newContext() {
    const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    return { key };
  }
  async function encryptFile(ctx, file) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, ctx.key, await file.arrayBuffer());
    return { blob: new Blob([ct], { type: 'application/octet-stream' }), iv: b64(iv) };
  }
  // members: [{id, public_key}] — every current member must have a key
  async function seal(ctx, content, members) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, ctx.key, enc.encode(JSON.stringify(content)));
    const raw = await subtle.exportKey('raw', ctx.key);
    const keys = {};
    for (const m of members) {
      if (!m.public_key) throw new Error(`${m.display_name || 'A member'} has no encryption key`);
      keys[m.id] = b64(await subtle.encrypt({ name: 'RSA-OAEP' }, await importPub(m.public_key), raw));
    }
    return JSON.stringify({ v: 1, iv: b64(iv), ct: b64(ct), keys });
  }
  const keyCache = new Map();
  async function open(payload, myId, messageId) {
    const rec = await getRec(myId);
    if (!rec) throw new Error('no-key');
    const p = typeof payload === 'string' ? JSON.parse(payload) : payload;
    const wrapped = p.keys && p.keys[myId];
    if (!wrapped) throw new Error('not-for-you');
    const raw = await subtle.decrypt({ name: 'RSA-OAEP' }, rec.privateKey, unb64(wrapped));
    const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
    const content = JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct))));
    if (messageId) keyCache.set(messageId, key);
    return content;
  }
  async function decryptFile(messageId, bytes, ivB64) {
    const key = keyCache.get(messageId); if (!key) throw new Error('Key not available');
    return subtle.decrypt({ name: 'AES-GCM', iv: unb64(ivB64) }, key, bytes);
  }
  return { supported: !!subtle, status, setup, generate, publish, fingerprint, exportBackup, importBackup, checkContactKey, acceptKey, newContext, encryptFile, seal, open, decryptFile, getRec, delRec };
})();
