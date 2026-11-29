/* End-to-end encryption helpers (Web Crypto API) — SEC-04.
 *
 * Keys (per user, generated in the browser):
 *   - RSA-OAEP-2048 pair: wraps the per-message AES key for every chat member.
 *   - ECDSA P-256 pair:   signs every message; receivers verify before showing it.
 * Private keys live in IndexedDB as NON-EXTRACTABLE CryptoKeys. The only copy of the key material outside
 * the browser is the passphrase-protected backup produced once, at creation time (PBKDF2-SHA256 600 000
 * iterations + AES-256-GCM, versioned, header authenticated as AAD). That is why keys are generated extractable
 * for a moment, exported into the backup and then re-imported as non-extractable.
 *
 * Messages: payload = { v:2, iv, ct, keys:{userId: wrappedKey} } plus counter, ts and an ECDSA signature over
 * (kind, chatId, senderId, msgId, counter, ts, iv, ct, wrapped keys). Attachments are encrypted with the message
 * key; the SHA-256 of each encrypted blob sits inside the signed content. */
const E2E = (() => {
  const subtle = window.crypto && window.crypto.subtle;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const RSA = { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
  const EC = { name: 'ECDSA', namedCurve: 'P-256' };
  const SIGN = { name: 'ECDSA', hash: 'SHA-256' };
  const PBKDF2_ITERATIONS = 600000, MIN_PASSPHRASE = 12, BACKUP_VERSION = 2;

  const b64 = (buf) => { let s = ''; new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); }); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();

  // ---------- IndexedDB (keys, pinned contact keys, highest counters seen) ----------
  let dbp;
  function db() {
    if (!dbp) dbp = new Promise((res, rej) => {
      const r = indexedDB.open('messenger-e2e', 2);
      r.onupgradeneeded = () => {
        const d = r.result;
        if (!d.objectStoreNames.contains('keys')) d.createObjectStore('keys', { keyPath: 'userId' });
        if (!d.objectStoreNames.contains('known')) d.createObjectStore('known', { keyPath: 'k' });
        if (!d.objectStoreNames.contains('seen')) d.createObjectStore('seen', { keyPath: 'k' });
      };
      r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
    });
    return dbp;
  }
  async function idb(store, mode, fn) {
    const d = await db();
    return new Promise((res, rej) => { const t = d.transaction(store, mode); const rq = fn(t.objectStore(store)); t.oncomplete = () => res(rq && rq.result); t.onerror = () => rej(t.error); });
  }
  async function getRec(userId) { const r = await idb('keys', 'readonly', (s) => s.get(userId)); return r && r.v === 2 ? r : null; }
  const putRec = (rec) => idb('keys', 'readwrite', (s) => s.put(rec));
  const delRec = (userId) => idb('keys', 'readwrite', (s) => s.delete(userId));

  // ---------- public key helpers ----------
  const rsaPub = (j) => ({ kty: 'RSA', n: j.n, e: j.e, alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt', 'wrapKey'] });
  const ecPub = (j) => ({ kty: 'EC', crv: 'P-256', x: j.x, y: j.y, ext: true, key_ops: ['verify'] });
  const hasKeys = (u) => !!(u && u.public_key && u.sign_key);

  /** SHA-256 over "n.e|x.y" (same canonical string as the server). Returns uppercase hex, no spaces. */
  async function fpHex(u) { return hex(await subtle.digest('SHA-256', enc.encode(`${u.public_key.n}.${u.public_key.e}|${u.sign_key.x}.${u.sign_key.y}`))); }
  const group = (h) => h.match(/.{1,4}/g).join(' ');
  async function fingerprint(u) { return hasKeys(u) ? group(await fpHex(u)) : null; }
  /** 60-digit number both parties compute identically from the two key fingerprints. */
  async function safetyNumber(a, b) {
    if (!hasKeys(a) || !hasKeys(b)) return null;
    const [x, y] = [await fpHex(a), await fpHex(b)].sort();
    const h = new Uint8Array(await subtle.digest('SHA-512', enc.encode(`messenger-safety-number-v1|${x}|${y}`)));
    const groups = [];
    for (let i = 0; i < 12; i++) groups.push(String(((h[i * 4] << 24 >>> 0) + (h[i * 4 + 1] << 16) + (h[i * 4 + 2] << 8) + h[i * 4 + 3]) % 100000).padStart(5, '0'));
    return groups.join(' ');
  }

  // ---------- key creation, installation, backup ----------
  /** Fresh key material (extractable, in memory only) so a backup can be made before it is locked away. */
  async function generate() {
    const encKp = await subtle.generateKey(RSA, true, ['encrypt', 'decrypt']);
    const signKp = await subtle.generateKey(EC, true, ['sign', 'verify']);
    const encPriv = await subtle.exportKey('jwk', encKp.privateKey), signPriv = await subtle.exportKey('jwk', signKp.privateKey);
    return { encPriv, signPriv, encPub: rsaPub(encPriv), signPub: ecPub(signPriv) };
  }
  /** Store the keys in IndexedDB as non-extractable CryptoKeys. */
  async function install(userId, k) {
    const encPriv = await subtle.importKey('jwk', k.encPriv, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
    const signPriv = await subtle.importKey('jwk', k.signPriv, EC, false, ['sign']);
    await putRec({ userId, v: 2, encPriv, signPriv, encPub: rsaPub(k.encPriv), signPub: ecPub(k.signPriv), extractable: false, createdAt: Date.now() });
  }
  async function publish(pubs, auth) {
    return api('/api/me/key', { method: 'PUT', body: { public_key: pubs.encPub, sign_key: pubs.signPub, password: auth.password, code: auth.code || undefined } });
  }

  async function deriveBackupKey(pass, salt, iterations) {
    const base = await subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  // The whole header is authenticated: tampering with version, KDF parameters, salt or IV makes decryption fail.
  const aad = (h) => enc.encode(['messenger-e2e-backup', h.v, h.kdf.name, h.kdf.hash, h.kdf.iterations, h.kdf.salt, h.cipher.name, h.cipher.iv].join('|'));
  async function makeBackup(k, pass) {
    if ([...String(pass)].length < MIN_PASSPHRASE) throw new Error(`The backup passphrase must be at least ${MIN_PASSPHRASE} characters`);
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const header = { app: 'messenger-e2e-backup', v: BACKUP_VERSION, kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, salt: b64(salt) }, cipher: { name: 'AES-GCM', iv: b64(iv) } };
    const key = await deriveBackupKey(pass, salt, PBKDF2_ITERATIONS);
    const plain = enc.encode(JSON.stringify({ encPriv: k.encPriv, signPriv: k.signPriv }));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(header) }, key, plain);
    return JSON.stringify({ ...header, data: b64(ct) });
  }
  async function readBackup(text, pass) {
    let o; try { o = JSON.parse(text); } catch { throw new Error('Not a valid backup file'); }
    if (!o || o.app !== 'messenger-e2e-backup') throw new Error('Not a Messenger key backup');
    if (o.v !== BACKUP_VERSION) throw new Error(`Unsupported backup version (${o.v}). Re-create the backup from a browser that still has the key.`);
    if (!o.kdf || o.kdf.name !== 'PBKDF2' || o.kdf.hash !== 'SHA-256' || !(o.kdf.iterations >= PBKDF2_ITERATIONS && o.kdf.iterations <= 5000000)) throw new Error('Backup uses unsupported or weak key-derivation settings');
    if (!o.cipher || o.cipher.name !== 'AES-GCM') throw new Error('Unsupported backup cipher');
    let k;
    try {
      const key = await deriveBackupKey(pass, unb64(o.kdf.salt), o.kdf.iterations);
      k = JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(o.cipher.iv), additionalData: aad(o) }, key, unb64(o.data))));
    } catch { throw new Error('Wrong passphrase, or the backup was modified'); }
    if (!k || k.encPriv?.kty !== 'RSA' || k.signPriv?.kty !== 'EC' || !k.encPriv.d || !k.signPriv.d) throw new Error('Backup does not contain the expected keys');
    return { encPriv: k.encPriv, signPriv: k.signPriv, encPub: rsaPub(k.encPriv), signPub: ecPub(k.signPriv) };
  }

  // state: unsupported | missing | missing-published | unpublished | mismatch | ok
  async function status(userId, me) {
    if (!subtle) return { state: 'unsupported' };
    const rec = await getRec(userId);
    const published = hasKeys(me);
    if (!rec) return { state: published ? 'missing-published' : 'missing' };
    if (!published) return { state: 'unpublished', rec };
    if (rec.encPub.n !== me.public_key.n || rec.signPub.x !== me.sign_key.x || rec.signPub.y !== me.sign_key.y) return { state: 'mismatch', rec };
    return { state: 'ok', rec };
  }

  // ---------- pinned contact keys (trust on first use) ----------
  // A pin stores the contact's public keys, not only their fingerprint, plus every key the user accepted before,
  // so signatures are checked against keys this browser trusts rather than whatever the server serves now (F-11).
  const keyEntry = (fp, u, from) => ({ fp, sign_key: { x: u.sign_key.x, y: u.sign_key.y }, public_key: { n: u.public_key.n, e: u.public_key.e }, from });
  /**
   * -> { state: none|gone|new|same|changed, verified, fp, pinned, keys }
   * none: no key anywhere; gone: pinned, but the server serves no key now; new: first sight (pinned unless dryRun).
   */
  async function pin(me, user, { dryRun = false } = {}) {
    const k = `${me}:${user.id}`;
    let known = await idb('known', 'readonly', (s) => s.get(k));
    if (!hasKeys(user)) return known && known.keys ? { state: 'gone', verified: false, pinned: known.fp, keys: known.keys } : { state: 'none', verified: false, keys: [] };
    const fp = await fpHex(user);
    if (!known) {
      const rec = { k, fp, verified: false, at: Date.now(), keys: [keyEntry(fp, user, Date.now())] };
      if (!dryRun) await idb('known', 'readwrite', (s) => s.put(rec));
      return { state: 'new', verified: false, fp, keys: rec.keys };
    }
    if (!known.keys && known.fp === fp) { // pin made by an older version: only the fingerprint was kept
      known = { ...known, keys: [keyEntry(fp, user, known.at || Date.now())] };
      await idb('known', 'readwrite', (s) => s.put(known));
    }
    if (known.fp === fp) return { state: 'same', verified: !!known.verified, fp, keys: known.keys };
    return { state: 'changed', verified: false, fp, pinned: known.fp, keys: known.keys || [] };
  }
  /** The user reviewed the new fingerprint and accepts it; earlier keys stay, to check messages signed before the change. */
  async function acceptKey(me, user) {
    const fp = await fpHex(user), k = `${me}:${user.id}`, now = Date.now();
    const known = await idb('known', 'readonly', (s) => s.get(k));
    const keys = ((known && known.keys) || []).map((x) => (x.until ? x : { ...x, until: now })).filter((x) => x.fp !== fp);
    keys.push(keyEntry(fp, user, now));
    await idb('known', 'readwrite', (s) => s.put({ k, fp, verified: false, at: now, keys }));
  }
  async function markVerified(me, user) {
    const fp = await fpHex(user), k = `${me}:${user.id}`;
    const known = await idb('known', 'readonly', (s) => s.get(k));
    if (!known || known.fp !== fp) throw new Error('Accept the current key first');
    await idb('known', 'readwrite', (s) => s.put({ ...known, verified: true, verifiedAt: Date.now() }));
  }
  async function unverify(me, user) {
    const k = `${me}:${user.id}`; const known = await idb('known', 'readonly', (s) => s.get(k));
    if (known) await idb('known', 'readwrite', (s) => s.put({ ...known, verified: false }));
  }

  // ---------- signed messages ----------
  /** Must stay byte-identical to canonical() in src/lib/keys.js. */
  function canonical({ kind, chatId, senderId, msgId, counter, ts, payload }) {
    const keys = Object.keys(payload.keys).map(Number).sort((a, b) => a - b).map((id) => [id, payload.keys[id]]);
    return JSON.stringify(['messenger-e2e-v2', kind, chatId, senderId, msgId, counter, ts, payload.iv, payload.ct, keys]);
  }
  const importPub = (jwk) => subtle.importKey('jwk', jwk, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);

  async function newContext() { return { key: await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']) }; }
  async function encryptFile(ctx, file) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, ctx.key, await file.arrayBuffer());
    return { blob: new Blob([ct], { type: 'application/octet-stream' }), iv: b64(iv), hash: hex(await subtle.digest('SHA-256', ct)) };
  }
  /** Encrypt `content` for every member and sign the result. members: [{id, public_key}] (all current members). */
  async function seal(ctx, content, members, { chatId, senderId, counter, kind = 'msg', msgId = 0 }) {
    const rec = await getRec(senderId); if (!rec) throw new Error('no-key');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, ctx.key, enc.encode(JSON.stringify(content)));
    const raw = await subtle.exportKey('raw', ctx.key);
    const keys = {};
    for (const m of members) {
      if (!m.public_key) throw new Error(`${m.display_name || 'A member'} has no encryption key`);
      keys[m.id] = b64(await subtle.encrypt({ name: 'RSA-OAEP' }, await importPub(m.public_key), raw));
    }
    const payload = { v: 2, iv: b64(iv), ct: b64(ct), keys };
    const ts = Date.now();
    const sig = b64(await subtle.sign(SIGN, rec.signPriv, enc.encode(canonical({ kind, chatId, senderId, msgId, counter, ts, payload }))));
    return { body: JSON.stringify(payload), counter, ts, sig };
  }
  /** 'ok' | 'bad' (signature present but wrong) | 'nosig' | 'nokey' */
  async function verifyMessage(chatId, msg, signKey) {
    if (!msg.sig || msg.counter == null || msg.signed_at == null) return 'nosig';
    if (!signKey) return 'nokey';
    try {
      const payload = JSON.parse(msg.body);
      const data = canonical({ kind: msg.edited_at ? 'edit' : 'msg', chatId, senderId: msg.sender.id, msgId: msg.edited_at ? msg.id : 0, counter: msg.counter, ts: msg.signed_at, payload });
      const key = await subtle.importKey('jwk', ecPub(signKey), EC, false, ['verify']);
      return (await subtle.verify(SIGN, key, unb64(msg.sig), enc.encode(data))) ? 'ok' : 'bad';
    } catch { return 'bad'; }
  }
  /**
   * Checks a message against the sender's trusted keys (F-11). -> { v: 'verified'|'held'|'rejected', why }
   * verified: signed by the pinned key, or by an earlier accepted key before it was replaced.
   * held: signed by a key the server serves but the user has not accepted (or no trusted key exists): not shown.
   * rejected: no trusted or served key matches, or the message is not signed (the server refuses unsigned ones).
   */
  async function verifyTrusted(chatId, msg, trust, served) {
    if (!msg.sig || msg.counter == null || msg.signed_at == null) return { v: 'rejected', why: 'not signed' };
    const keys = [...((trust && trust.keys) || [])].sort((a, b) => (a.until ? 1 : 0) - (b.until ? 1 : 0));
    for (const key of keys) {
      if ((await verifyMessage(chatId, msg, key.sign_key)) !== 'ok') continue;
      if (!key.until || msg.signed_at <= key.until) return { v: 'verified' };
      return { v: 'rejected', why: 'signed with a replaced key after it was replaced' };
    }
    if (served && hasKeys(served) && (await verifyMessage(chatId, msg, served.sign_key)) === 'ok') {
      return { v: 'held', why: 'it is signed with a key you have not accepted yet: review the sender\'s key' };
    }
    if (!keys.length && !(served && hasKeys(served))) return { v: 'held', why: 'there is no key to check it against' };
    return { v: 'rejected', why: 'invalid signature' };
  }
  const keyCache = new Map();
  async function open(payload, myId, messageId) {
    const rec = await getRec(myId);
    if (!rec) throw new Error('no-key');
    const p = typeof payload === 'string' ? JSON.parse(payload) : payload;
    const wrapped = p.keys && p.keys[myId];
    if (!wrapped) throw new Error('not-for-you');
    const raw = await subtle.decrypt({ name: 'RSA-OAEP' }, rec.encPriv, unb64(wrapped));
    const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
    const content = JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct))));
    if (messageId) keyCache.set(messageId, key);
    return content;
  }
  /** Refuses blobs whose SHA-256 differs from the hash the sender signed. */
  async function decryptFile(messageId, bytes, ivB64, expectedHash) {
    const key = keyCache.get(messageId); if (!key) throw new Error('Key not available');
    if (!expectedHash || hex(await subtle.digest('SHA-256', bytes)) !== String(expectedHash).toUpperCase()) throw new Error('Attachment failed its integrity check');
    return subtle.decrypt({ name: 'AES-GCM', iv: unb64(ivB64) }, key, bytes);
  }

  // ---------- replay / reorder detection ----------
  /**
   * Marks messages that repeat a counter or go backwards for their sender (edited messages are exempt from the
   * ordering rule because an edit takes a fresh counter). Returns Map(messageId -> reason).
   */
  function sequenceViolations(list) {
    const bad = new Map(), last = new Map(), used = new Map();
    for (const m of [...list].sort((a, b) => a.id - b.id)) {
      if (m.deleted || m.counter == null || !m.sender || m.sender.id == null) continue;
      const s = m.sender.id; const set = used.get(s) || new Set(); used.set(s, set);
      if (set.has(m.counter)) { bad.set(m.id, 'repeated counter (replayed message)'); continue; }
      set.add(m.counter);
      if (!m.edited_at) { if (m.counter <= (last.get(s) || 0)) bad.set(m.id, 'counter went backwards (reordered message)'); else last.set(s, m.counter); }
    }
    return bad;
  }
  /** Live check: a message arriving with a counter at or below the highest already seen for that sender is a replay. */
  async function seenCheck(chatId, senderId, msgId, counter) {
    const k = `${chatId}:${senderId}`;
    const r = await idb('seen', 'readonly', (s) => s.get(k));
    if (r && counter <= r.max && r.id !== msgId) return false;
    return true;
  }
  async function seenRecord(chatId, senderId, msgId, counter) {
    const k = `${chatId}:${senderId}`;
    const r = await idb('seen', 'readonly', (s) => s.get(k));
    if (!r || counter > r.max) await idb('seen', 'readwrite', (s) => s.put({ k, max: counter, id: msgId }));
  }

  return {
    supported: !!subtle, MIN_PASSPHRASE, hasKeys, fingerprint, safetyNumber, generate, install, publish, makeBackup, readBackup, status,
    pin, acceptKey, markVerified, unverify, newContext, encryptFile, seal, verifyMessage, verifyTrusted, open, decryptFile, sequenceViolations, seenCheck, seenRecord, getRec, delRec,
  };
})();
