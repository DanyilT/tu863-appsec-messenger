// SEC-04: runs the real browser module public/js/e2e.js (Web Crypto) inside Node against the real server.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const { makeUser, PASSWORD } = require('./helpers');
const db = require('../src/db');

// Minimal in-memory IndexedDB (stores CryptoKey objects by reference) - one instance per simulated browser.
function fakeIndexedDB() {
  const stores = {}; let created = false;
  return { open() {
    const req = {};
    setTimeout(() => {
      const dbo = {
        objectStoreNames: { contains: (n) => n in stores },
        createObjectStore: (n, { keyPath }) => { stores[n] = { keyPath, data: new Map() }; },
        transaction(n) {
          const tx = {}, st = stores[n];
          tx.objectStore = () => ({
            get: (k) => ({ result: st.data.get(k) }),
            put: (v) => { st.data.set(v[st.keyPath], v); return { result: undefined }; },
            delete: (k) => { st.data.delete(k); return {}; },
          });
          setTimeout(() => tx.oncomplete && tx.oncomplete(), 0);
          return tx;
        },
      };
      req.result = dbo;
      if (!created) { created = true; req.onupgradeneeded && req.onupgradeneeded(); }
      req.onsuccess && req.onsuccess();
    }, 0);
    return req;
  } };
}

/** A "browser": the real e2e.js with an `api()` that talks to the server as `user`. */
function browser(user) {
  const ctx = {
    window: { crypto: webcrypto }, crypto: webcrypto, indexedDB: fakeIndexedDB(), TextEncoder, TextDecoder, btoa, atob, Blob, console, Uint8Array, setTimeout,
    api: async (url, { method = 'GET', body } = {}) => {
      const r = await user.agent[method.toLowerCase()](url).send(body);
      if (r.status >= 400) { const e = new Error(r.body.error); e.code = r.body.code; e.status = r.status; throw e; }
      return r.body;
    },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'e2e.js'), 'utf8') + '\nthis.E2E = E2E;', ctx);
  return ctx.E2E;
}
const meOf = async (u) => (await u.agent.get('/api/me')).body.user;
async function enroll(u, E2E) {
  const keys = await E2E.generate();
  await E2E.publish(keys, { password: PASSWORD });
  await E2E.install(u.id, keys);
  return keys;
}
const members = async (u, chatId) => (await u.agent.get(`/api/chats/${chatId}`)).body.chat;

async function sendFrom(u, E2E, chat, text, extra = {}) {
  const detail = await members(u, chat.id);
  const ctx = await E2E.newContext();
  const sealed = await E2E.seal(ctx, { t: text, a: extra.metas || [] }, detail.members, { chatId: chat.id, senderId: u.id, counter: detail.next_counter, ...(extra.seal || {}) });
  return u.agent.post(`/api/chats/${chat.id}/messages`).send({ body: sealed.body, counter: sealed.counter, ts: sealed.ts, sig: sealed.sig, attachmentIds: extra.ids || [] });
}

describe('SEC-04 browser module <-> server', () => {
  let a, b, A, B, chat;
  beforeAll(async () => {
    a = await makeUser('ca'); b = await makeUser('cb'); A = browser(a); B = browser(b);
    await enroll(a, A); await enroll(b, B);
    chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).body.chat;
  });

  test('private keys are stored as non-extractable CryptoKeys', async () => {
    const rec = await A.getRec(a.id);
    expect(rec.v).toBe(2);
    expect(rec.encPriv.extractable).toBe(false); expect(rec.signPriv.extractable).toBe(false);
    await expect(webcrypto.subtle.exportKey('jwk', rec.signPriv)).rejects.toThrow();
    await expect(webcrypto.subtle.exportKey('jwk', rec.encPriv)).rejects.toThrow();
    expect((await A.status(a.id, await meOf(a))).state).toBe('ok');
  });

  test('a browser-signed message is accepted by the server, verified and decrypted by the recipient', async () => {
    const r = await sendFrom(a, A, chat, 'hello bob');
    expect(r.status).toBe(201);
    const msg = (await b.agent.get(`/api/chats/${chat.id}/messages`)).body.messages[0];
    const detail = await members(b, chat.id);
    const sender = detail.members.find((m) => m.id === a.id);
    expect(await B.verifyMessage(chat.id, msg, sender.sign_key)).toBe('ok');
    expect((await B.open(msg.body, b.id, msg.id)).t).toBe('hello bob');
  });

  test('verification fails for the wrong key, a tampered payload, another chat or another sender', async () => {
    const msg = (await b.agent.get(`/api/chats/${chat.id}/messages`)).body.messages[0];
    const detail = await members(b, chat.id);
    const aKey = detail.members.find((m) => m.id === a.id).sign_key, bKey = detail.members.find((m) => m.id === b.id).sign_key;
    expect(await B.verifyMessage(chat.id, msg, bKey)).toBe('bad');                               // not the sender's key
    expect(await B.verifyMessage(chat.id + 1, msg, aKey)).toBe('bad');                            // wrong chat
    const p = JSON.parse(msg.body); p.ct = p.ct.slice(0, -4) + 'AAAA';
    expect(await B.verifyMessage(chat.id, { ...msg, body: JSON.stringify(p) }, aKey)).toBe('bad'); // ciphertext tampered
    const k = JSON.parse(msg.body); k.keys[b.id] = k.keys[a.id];
    expect(await B.verifyMessage(chat.id, { ...msg, body: JSON.stringify(k) }, aKey)).toBe('bad'); // wrapped key swapped
    expect(await B.verifyMessage(chat.id, { ...msg, sender: { id: b.id } }, aKey)).toBe('bad');   // claimed sender swapped
    expect(await B.verifyMessage(chat.id, { ...msg, counter: msg.counter + 1 }, aKey)).toBe('bad');
    expect(await B.verifyMessage(chat.id, { ...msg, sig: undefined }, aKey)).toBe('nosig');
    expect(await B.verifyMessage(chat.id, msg, null)).toBe('nokey');
  });

  test('edits are signed as edits bound to the message id', async () => {
    const m = (await sendFrom(a, A, chat, 'original')).body.message;
    const detail = await members(a, chat.id);
    const ctx = await A.newContext();
    const s = await A.seal(ctx, { t: 'edited', a: [] }, detail.members, { chatId: chat.id, senderId: a.id, counter: detail.next_counter, kind: 'edit', msgId: m.id });
    const r = await a.agent.patch(`/api/messages/${m.id}`).send({ body: s.body, counter: s.counter, ts: s.ts, sig: s.sig });
    expect(r.status).toBe(200);
    const fresh = (await b.agent.get(`/api/chats/${chat.id}/messages`)).body.messages.find((x) => x.id === m.id);
    const aKey = (await members(b, chat.id)).members.find((x) => x.id === a.id).sign_key;
    expect(await B.verifyMessage(chat.id, fresh, aKey)).toBe('ok');
    expect(await B.verifyMessage(chat.id, { ...fresh, edited_at: null }, aKey)).toBe('bad'); // an edit cannot pass as an original
  });

  test('replay detection: repeated or backwards counters are flagged, edited messages are exempt', () => {
    const mk = (id, sender, counter, extra = {}) => ({ id, sender: { id: sender }, counter, ...extra });
    expect([...B.sequenceViolations([mk(1, 1, 1), mk(2, 1, 2), mk(3, 2, 1)]).keys()]).toEqual([]);
    expect([...B.sequenceViolations([mk(1, 1, 1), mk(2, 1, 2), mk(3, 1, 2)]).keys()]).toEqual([3]);          // repeated counter
    expect([...B.sequenceViolations([mk(1, 1, 5), mk(2, 1, 3)]).keys()]).toEqual([2]);                         // reordered
    expect([...B.sequenceViolations([mk(1, 1, 1), mk(2, 1, 2), mk(3, 1, 9, { edited_at: 1 })]).keys()]).toEqual([]); // edit took a fresh counter
    expect([...B.sequenceViolations([mk(1, 1, 1, { deleted: true }), mk(2, 1, 1)]).keys()]).toEqual([]);
  });
  test('live replay check uses the highest counter seen per sender and chat', async () => {
    expect(await B.seenCheck(7, 1, 100, 5)).toBe(true);
    await B.seenRecord(7, 1, 100, 5);
    expect(await B.seenCheck(7, 1, 100, 5)).toBe(true);    // the same message again (re-render) is fine
    expect(await B.seenCheck(7, 1, 101, 5)).toBe(false);   // a different message reusing counter 5
    expect(await B.seenCheck(7, 1, 102, 3)).toBe(false);   // older counter
    expect(await B.seenCheck(7, 1, 103, 6)).toBe(true);
    expect(await B.seenCheck(7, 2, 104, 1)).toBe(true);    // another sender
  });

  test('attachments: the signed hash must match the downloaded ciphertext', async () => {
    const ctx = await A.newContext();
    const file = new Blob([Buffer.from('secret file contents')]);
    const e = await A.encryptFile(ctx, file);
    const bytes = await e.blob.arrayBuffer();
    // (the same key is cached by open(); emulate the recipient by opening a message that carries the key)
    const detail = await members(a, chat.id);
    const s = await A.seal(ctx, { t: '', a: [{ id: 1, name: 'f.txt', type: 'text/plain', size: 20, iv: e.iv, h: e.hash }] }, detail.members, { chatId: chat.id, senderId: a.id, counter: detail.next_counter });
    const content = await A.open(s.body, a.id, 424242);
    expect(content.a[0].h).toBe(e.hash);
    const plain = await A.decryptFile(424242, bytes, e.iv, e.hash);
    expect(Buffer.from(plain).toString()).toBe('secret file contents');
    const tampered = new Uint8Array(bytes); tampered[0] ^= 1;
    await expect(A.decryptFile(424242, tampered.buffer, e.iv, e.hash)).rejects.toThrow(/integrity/);
    await expect(A.decryptFile(424242, bytes, e.iv, '')).rejects.toThrow(/integrity/);
  });

  test('pinning: first use pins, a changed key blocks until accepted, the verified mark does not carry over', async () => {
    const c = await makeUser('pinC'), d = await makeUser('pinD'); const C = browser(c), D = browser(d);
    await enroll(c, C); await enroll(d, D);
    const dUser = { id: d.id, ...(await meOf(d)) };
    let st = await C.pin(c.id, dUser);
    expect(st.state).toBe('new'); expect(st.verified).toBe(false);
    expect((await C.pin(c.id, dUser)).state).toBe('same');
    await C.markVerified(c.id, dUser);
    expect((await C.pin(c.id, dUser)).verified).toBe(true);
    // D replaces their keys (re-authenticated), C sees a changed key and the verified mark does not carry over
    await enroll(d, D);
    const changed = { id: d.id, ...(await meOf(d)) };
    st = await C.pin(c.id, changed);
    expect(st.state).toBe('changed'); expect(st.verified).toBe(false);
    await expect(C.markVerified(c.id, changed)).rejects.toThrow();         // must accept first
    expect((await C.pin(c.id, changed)).state).toBe('changed');             // still blocked
    await C.acceptKey(c.id, changed);
    st = await C.pin(c.id, changed);
    expect(st.state).toBe('same'); expect(st.verified).toBe(false);
    await C.markVerified(c.id, changed);
    expect((await C.pin(c.id, changed)).verified).toBe(true);
    await C.unverify(c.id, changed);
    expect((await C.pin(c.id, changed)).verified).toBe(false);
  });

  test('safety number: identical on both sides, 60 digits, changes when a key changes', async () => {
    const x = await makeUser('snx'), y = await makeUser('sny'); const X = browser(x), Y = browser(y);
    await enroll(x, X); await enroll(y, Y);
    const xu = await meOf(x), yu = await meOf(y);
    const n1 = await X.safetyNumber(xu, yu), n2 = await Y.safetyNumber(yu, xu);
    expect(n1).toBe(n2);
    expect(n1.replace(/ /g, '')).toMatch(/^\d{60}$/);
    await enroll(y, Y);
    expect(await X.safetyNumber(xu, await meOf(y))).not.toBe(n1);
    expect(await X.fingerprint(xu)).toBe(require('../src/lib/keys').fingerprint(xu.public_key, xu.sign_key)); // same fingerprint as the server computes
  });

  describe('key backup', () => {
    test('requires a passphrase of at least 12 characters', async () => {
      const k = await A.generate();
      await expect(A.makeBackup(k, 'short-pass')).rejects.toThrow(/12/);
      await expect(A.makeBackup(k, '')).rejects.toThrow();
    });
    test('format is versioned, authenticated (AES-GCM) and uses PBKDF2 with >= 600000 iterations', async () => {
      const k = await A.generate();
      const text = await A.makeBackup(k, 'a-long-backup-passphrase');
      const o = JSON.parse(text);
      expect(o).toMatchObject({ app: 'messenger-e2e-backup', v: 2, kdf: { name: 'PBKDF2', hash: 'SHA-256' }, cipher: { name: 'AES-GCM' } });
      expect(o.kdf.iterations).toBeGreaterThanOrEqual(600000);
      expect(text).not.toContain(k.signPriv.d); expect(text).not.toContain(k.encPriv.d);   // private material is not in the clear
      const back = await A.readBackup(text, 'a-long-backup-passphrase');
      expect(back.signPriv.d).toBe(k.signPriv.d); expect(back.encPriv.d).toBe(k.encPriv.d);
      expect(back.signPub.x).toBe(k.signPub.x);
      await expect(A.readBackup(text, 'a-wrong-passphrase-x')).rejects.toThrow(/passphrase|modified/);
    });
    test('any modification of the file is detected, including header fields (they are authenticated data)', async () => {
      const k = await A.generate(); const pass = 'another-long-passphrase';
      const o = JSON.parse(await A.makeBackup(k, pass));
      const flip = (b64) => { const buf = Buffer.from(b64, 'base64'); buf[buf.length - 1] ^= 1; return buf.toString('base64'); };
      await expect(A.readBackup(JSON.stringify({ ...o, data: flip(o.data) }), pass)).rejects.toThrow();
      await expect(A.readBackup(JSON.stringify({ ...o, cipher: { ...o.cipher, iv: flip(o.cipher.iv) } }), pass)).rejects.toThrow();
      await expect(A.readBackup(JSON.stringify({ ...o, kdf: { ...o.kdf, salt: flip(o.kdf.salt) } }), pass)).rejects.toThrow();
      await expect(A.readBackup(JSON.stringify({ ...o, kdf: { ...o.kdf, iterations: 100000 } }), pass)).rejects.toThrow(/weak|unsupported/);   // downgrade attempt
      await expect(A.readBackup(JSON.stringify({ ...o, v: 1 }), pass)).rejects.toThrow(/version/);
      await expect(A.readBackup('not json', pass)).rejects.toThrow();
      await expect(A.readBackup(JSON.stringify({ ...o, app: 'other' }), pass)).rejects.toThrow();
    });
    test('restoring in another browser yields non-extractable keys that can sign and decrypt', async () => {
      const e = await makeUser('bk'); const E1 = browser(e), E2 = browser(e);
      const keys = await E1.generate(); const text = await E1.makeBackup(keys, 'restore-me-passphrase');
      await E1.publish(keys, { password: PASSWORD }); await E1.install(e.id, keys);
      const peer = await makeUser('bkpeer'); const P = browser(peer); await enroll(peer, P);
      const c = (await e.agent.post('/api/chats').send({ type: 'direct', userId: peer.id, mode: 'e2e' })).body.chat;
      // second browser: nothing yet -> restore from the backup file
      expect((await E2.status(e.id, await meOf(e))).state).toBe('missing-published');
      await E2.install(e.id, await E2.readBackup(text, 'restore-me-passphrase'));
      expect((await E2.status(e.id, await meOf(e))).state).toBe('ok');
      const rec = await E2.getRec(e.id);
      expect(rec.signPriv.extractable).toBe(false);
      const r = await sendFrom(e, E2, c, 'sent from the restored browser');
      expect(r.status).toBe(201);
      const msg = (await peer.agent.get(`/api/chats/${c.id}/messages`)).body.messages[0];
      expect((await P.open(msg.body, peer.id, msg.id)).t).toBe('sent from the restored browser');
    });
  });

  test('a browser that holds different keys than the account publishes is reported as a mismatch', async () => {
    const m = await makeUser('mm'); const M = browser(m);
    await enroll(m, M);
    const other = await M.generate();
    await M.install(m.id, other);          // local key differs from what the server has
    expect((await M.status(m.id, await meOf(m))).state).toBe('mismatch');
  });
});
