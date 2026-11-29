// SEC-04 verification against the messenger: end-to-end mode.
// A Node implementation of the documented protocol (written for the tests, not the app's own code) plays the
// other user, so the real browser client receives independent messages and Node checks what the browser sends.
//
// Usage, from the root of the checkout under test: node <this folder>/sec04.mjs <phase> [log file]
//   server        server-side checks (replay, counter, clock, forged, tampered, cross-chat, edits, re-auth, key events)
//   peer-setup    register the browser user (e4a) and the Node peer (e4b); e4b publishes keys
//   peer-chat     e4b opens an e2e DM with e4a and sends a signed text and an encrypted image
//   peer-read     e4b reads e4a's messages: verifies the signature, decrypts; DB holds no plaintext
//   peer-xss      e4b puts XSS payloads in its display name, an e2e text and an e2e file name (T-05.2, v2 rerun)
//   tamper-ct | tamper-sender | restore     change / restore e4b's first message in the DB (malicious server)
//   backwards     inject a correctly signed e4b message with a lower counter than the last (DB insert)
//   safety        e4b's side of the safety number
//   swap-keys     the server silently replaces e4b's public keys with an attacker's
//   forge         the attacker sends a message as e4b, signed with the swapped-in key (accepted by the server)
//   restore-keys  put e4b's real keys back
//   tamper-blob   flip one byte of e4b's encrypted image on disk
import { webcrypto as wc, createHash } from 'node:crypto';
import fs from 'node:fs';
import { Client, makeLog, openDb, short, totp, step, nextStep, now, ts, version, PW, APP, TMP, connectSocket, wait } from './common.mjs';

const BASE = process.env.BASE || 'http://localhost:3001';
const STATE = process.env.STATE || `${TMP}/sec04-state.json`; // STATE: another state file, as in the F-11 demo
const [phase = 'server', logFile] = process.argv.slice(2);
const { log, result, save } = makeLog();
const db = openDb();
const subtle = wc.subtle;
const b64 = (b) => Buffer.from(b).toString('base64'), unb64 = (s) => Buffer.from(s, 'base64');
const hexU = (b) => Buffer.from(b).toString('hex').toUpperCase();
const enc = new TextEncoder();
const loadState = () => JSON.parse(fs.readFileSync(STATE, 'utf8'));
const saveState = (s) => fs.writeFileSync(STATE, JSON.stringify(s, null, 1));
const uid = (n) => db.prepare('SELECT id FROM users WHERE username = ?').get(n)?.id;

// ---------------- protocol (from the documented format in SECURITY.md) ----------------
async function genKeys() {
  const r = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
  const s = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const encPriv = await subtle.exportKey('jwk', r.privateKey), signPriv = await subtle.exportKey('jwk', s.privateKey);
  return { encPriv, signPriv, pub: { public_key: { kty: 'RSA', n: encPriv.n, e: encPriv.e }, sign_key: { kty: 'EC', crv: 'P-256', x: signPriv.x, y: signPriv.y } } };
}
const canonical = ({ kind, chatId, senderId, msgId, counter, ts: t, payload }) =>
  JSON.stringify(['messenger-e2e-v2', kind, chatId, senderId, msgId, counter, t, payload.iv, payload.ct, Object.keys(payload.keys).map(Number).sort((a, b) => a - b).map((id) => [id, payload.keys[id]])]);
async function sign(signPriv, data) { const k = await subtle.importKey('jwk', signPriv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']); return b64(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, enc.encode(data))); }
async function verify(signPub, data, sig) { const k = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: signPub.x, y: signPub.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, unb64(sig), enc.encode(data)); }
/** members: [{id, public_key}] ; returns { body, counter, ts, sig, key } */
async function seal(content, members, { chatId, senderId, counter, signPriv, kind = 'msg', msgId = 0, t = now(), aes }) {
  const key = aes || await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = wc.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(content)));
  const raw = await subtle.exportKey('raw', key); const keys = {};
  for (const m of members) { const pk = await subtle.importKey('jwk', { kty: 'RSA', n: m.public_key.n, e: m.public_key.e, alg: 'RSA-OAEP-256', ext: true }, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']); keys[m.id] = b64(await subtle.encrypt({ name: 'RSA-OAEP' }, pk, raw)); }
  const payload = { v: 2, iv: b64(iv), ct: b64(ct), keys };
  const sig = await sign(signPriv, canonical({ kind, chatId, senderId, msgId, counter, ts: t, payload }));
  return { body: JSON.stringify(payload), counter, ts: t, sig, key, payload };
}
async function open(body, myId, encPriv) {
  const p = JSON.parse(body); const pk = await subtle.importKey('jwk', encPriv, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['decrypt']);
  const raw = await subtle.decrypt({ name: 'RSA-OAEP' }, pk, unb64(p.keys[myId]));
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['decrypt']);
  return JSON.parse(Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct))).toString());
}
const fpHex = (u) => createHash('sha256').update(`${u.public_key.n}.${u.public_key.e}|${u.sign_key.x}.${u.sign_key.y}`).digest('hex').toUpperCase();
function safetyNumber(a, b) {
  const [x, y] = [fpHex(a), fpHex(b)].sort(); const h = createHash('sha512').update(`messenger-safety-number-v1|${x}|${y}`).digest();
  return Array.from({ length: 12 }, (_, i) => String(h.readUInt32BE(i * 4) % 100000).padStart(5, '0')).join(' ');
}
const membersOf = async (c, chatId) => (await c.call('GET', `/api/chats/${chatId}`)).json.chat;

async function login(name, pw = PW) { const c = new Client(name, BASE); const r = await c.login(name, pw); if (r.status !== 200) log(`   ! login ${name}: ${short(r)}`); return c; }
async function register(name, pw = PW) { const c = new Client(name, BASE); await c.init(); const r = await c.call('POST', '/api/auth/register', { username: name, email: `${name}@example.test`, password: pw, display_name: name }); if (r.status !== 201) log(`   ! register ${name}: ${short(r)}`); return c; }
async function upload(c, chatId, buf) {
  const fd = new FormData(); fd.append('files', new Blob([buf], { type: 'application/octet-stream' }), 'blob');
  const res = await fetch(`${BASE}/api/chats/${chatId}/uploads`, { method: 'POST', headers: { Cookie: c.cookieHeader(), 'X-CSRF-Token': c.csrf, Accept: 'application/json' }, body: fd });
  return { status: res.status, json: await res.json() };
}
const chk = (label, r, ok) => { const pass = [].concat(ok).includes(r.status); log(`   ${pass ? 'ok ' : 'BAD'} ${label}: ${short(r)}`); return pass; };

// =====================================================================================================
async function server() {
  db.prepare('DELETE FROM auth_throttle').run(); log('   HARNESS: cleared throttle rows');
  const [A, B, C] = [`s4a_${ts}`, `s4b_${ts}`, `s4c_${ts}`];
  const ca = await register(A), cb = await register(B), cc = await register(C);
  const ka = await genKeys(), kb = await genKeys(), kc = await genKeys(), evil = await genKeys();
  for (const [c, k] of [[ca, ka], [cb, kb], [cc, kc]]) await c.call('PUT', '/api/me/key', { ...k.pub, password: PW });
  const ab = (await ca.call('POST', '/api/chats', { type: 'direct', userId: uid(B), mode: 'e2e' })).json.chat.id;
  const ac = (await ca.call('POST', '/api/chats', { type: 'direct', userId: uid(C), mode: 'e2e' })).json.chat.id;
  const mAB = (await membersOf(ca, ab)).members, mAC = (await membersOf(ca, ac)).members;
  const a = uid(A);
  log(`\n## T-04.3 server refuses replayed, reordered, stale, unsigned, forged and tampered messages (criteria 2, 3)`);
  log(`   users ${A}, ${B}, ${C} with keys made in Node; e2e chats ${ab} (A-B) and ${ac} (A-C)`);
  const post = (c, chat, m, extra = {}) => c.call('POST', `/api/chats/${chat}/messages`, { body: m.body, counter: m.counter, ts: m.ts, sig: m.sig, ...extra });
  let ok = true;
  const m1 = await seal({ t: 'first', a: [] }, mAB, { chatId: ab, senderId: a, counter: 1, signPriv: ka.signPriv });
  ok = chk('valid message, counter 1 (control)', await post(ca, ab, m1), 201) && ok;
  ok = chk('exact replay of the same request', await post(ca, ab, m1), 409) && ok;
  const m2 = await seal({ t: 'second', a: [] }, mAB, { chatId: ab, senderId: a, counter: 5, signPriv: ka.signPriv });
  ok = chk('valid message, counter 5 (gaps allowed)', await post(ca, ab, m2), 201) && ok;
  ok = chk('new message signed with a lower counter 3', await post(ca, ab, await seal({ t: 'late', a: [] }, mAB, { chatId: ab, senderId: a, counter: 3, signPriv: ka.signPriv })), 409) && ok;
  ok = chk('timestamp 15 minutes old', await post(ca, ab, await seal({ t: 'old', a: [] }, mAB, { chatId: ab, senderId: a, counter: 6, signPriv: ka.signPriv, t: now() - 15 * 60000 })), 400) && ok;
  ok = chk('timestamp 15 minutes ahead', await post(ca, ab, await seal({ t: 'future', a: [] }, mAB, { chatId: ab, senderId: a, counter: 6, signPriv: ka.signPriv, t: now() + 15 * 60000 })), 400) && ok;
  const m6 = await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: a, counter: 6, signPriv: ka.signPriv });
  ok = chk('no signature', await ca.call('POST', `/api/chats/${ab}/messages`, { body: m6.body, counter: 6, ts: m6.ts }), 400) && ok;
  ok = chk('signed with another key (attacker)', await post(ca, ab, await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: a, counter: 6, signPriv: evil.signPriv })), 400) && ok;
  const tam = JSON.parse(m6.body); tam.ct = b64(Buffer.from(unb64(tam.ct)).map((v, i) => (i === 3 ? v ^ 1 : v)));
  ok = chk('ciphertext changed after signing', await ca.call('POST', `/api/chats/${ab}/messages`, { body: JSON.stringify(tam), counter: 6, ts: m6.ts, sig: m6.sig }), 400) && ok;
  const tk = JSON.parse(m6.body); tk.keys[uid(B)] = tk.keys[a];
  ok = chk('wrapped key swapped after signing', await ca.call('POST', `/api/chats/${ab}/messages`, { body: JSON.stringify(tk), counter: 6, ts: m6.ts, sig: m6.sig }), 400) && ok;
  const cross = await seal({ t: 'for A-B', a: [] }, mAC.map((m) => m), { chatId: ab, senderId: a, counter: 7, signPriv: ka.signPriv });
  ok = chk(`message signed for chat ${ab} posted to chat ${ac}`, await post(ca, ac, cross), 400) && ok;
  const noKey = await seal({ t: 'x', a: [] }, mAB.filter((m) => m.id === a), { chatId: ab, senderId: a, counter: 6, signPriv: ka.signPriv });
  ok = chk('no wrapped key for the other member', await post(ca, ab, noKey), 409) && ok;
  ok = chk(`B posts A's signed message as his own`, await post(cb, ab, await seal({ t: 'spoof', a: [] }, mAB, { chatId: ab, senderId: a, counter: 1, signPriv: ka.signPriv })), 400) && ok;
  ok = chk('A signs with senderId of B', await post(ca, ab, await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: uid(B), counter: 6, signPriv: ka.signPriv })), 400) && ok;
  ok = chk('signature fields in a standard chat', await ca.call('POST', '/api/chats/1/messages', { body: 'x', counter: 1, ts: now(), sig: 'x'.repeat(88) }), [400, 404]) && ok;
  // edits
  const id1 = db.prepare('SELECT id FROM messages WHERE chat_id = ? AND counter = 1').get(ab).id, id2 = db.prepare('SELECT id FROM messages WHERE chat_id = ? AND counter = 5').get(ab).id;
  const e1 = await seal({ t: 'first (edited)', a: [] }, mAB, { chatId: ab, senderId: a, counter: 8, signPriv: ka.signPriv, kind: 'edit', msgId: id1 });
  const editReq = (c, id, m) => c.call('PATCH', `/api/messages/${id}`, { body: m.body, counter: m.counter, ts: m.ts, sig: m.sig });
  ok = chk('valid edit of message 1 (control)', await editReq(ca, id1, e1), 200) && ok;
  ok = chk('the same edit replayed', await editReq(ca, id1, e1), 409) && ok;
  ok = chk('edit signed for message 1 applied to message 2', await editReq(ca, id2, await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: a, counter: 9, signPriv: ka.signPriv, kind: 'edit', msgId: id1 })), 400) && ok;
  ok = chk('a new-message signature used as an edit', await editReq(ca, id2, await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: a, counter: 9, signPriv: ka.signPriv })), 400) && ok;
  ok = chk('new message signed as an edit', await post(ca, ab, await seal({ t: 'x', a: [] }, mAB, { chatId: ab, senderId: a, counter: 9, signPriv: ka.signPriv, kind: 'edit', msgId: id1 })), 400) && ok;
  // what the receiver gets
  const list = (await cb.call('GET', `/api/chats/${ab}/messages`)).json.messages;
  const got = list.find((m) => m.id === id1);
  const okSig = await verify(kb.pub.sign_key && JSON.parse(db.prepare('SELECT sign_key FROM users WHERE id = ?').get(a).sign_key), canonical({ kind: got.edited_at ? 'edit' : 'msg', chatId: ab, senderId: got.sender.id, msgId: got.edited_at ? got.id : 0, counter: got.counter, ts: got.signed_at, payload: JSON.parse(got.body) }), got.sig);
  const plain = await open(got.body, uid(B), kb.encPriv);
  log(`   B reads message ${id1}: fields ${Object.keys(got).join(', ')}; signature verifies with A's published key: ${okSig}; B decrypts: ${JSON.stringify(plain)}`);
  const row = db.prepare('SELECT body FROM messages WHERE id = ?').get(id1).body;
  log(`   DB row of message ${id1} contains the plaintext "first": ${row.includes('first')}; starts ${row.slice(0, 60)}...`);
  result('T-04.3', ok && okSig && plain.t === 'first (edited)' && !row.includes('first') ? 'PASS' : 'FAIL', '17 forged, replayed, reordered, stale, tampered, cross-chat and mis-attributed messages and edits refused; the receiver can verify and decrypt the valid ones');

  // ---------- T-04.7 re-authentication for key changes ----------
  log('\n## T-04.7 changing your keys needs re-authentication (criterion 5)');
  const nk = await genKeys(); let rOk = true;
  rOk = chk('PUT /api/me/key without a password', await ca.call('PUT', '/api/me/key', { ...nk.pub }), 400) && rOk;
  rOk = chk('PUT /api/me/key with a wrong password', await ca.call('PUT', '/api/me/key', { ...nk.pub, password: 'not-the-password' }), 400) && rOk;
  const M = `s4m_${ts}`; const cm = await register(M); const sec = (await cm.call('POST', '/api/me/mfa/setup', { password: PW })).json.secret; await cm.call('POST', '/api/me/mfa/enable', { code: totp(sec) });
  const cm2 = new Client(M, BASE); await cm2.login(M); const s2 = await nextStep(step()); await cm2.call('POST', '/api/auth/mfa', { code: totp(sec, s2) });
  rOk = chk('MFA user: right password, no code', await cm2.call('PUT', '/api/me/key', { ...nk.pub, password: PW }), 400) && rOk;
  rOk = chk('MFA user: right password, wrong code', await cm2.call('PUT', '/api/me/key', { ...nk.pub, password: PW, code: '000000' }), 400) && rOk;
  const s3 = await nextStep(s2);
  rOk = chk('MFA user: right password and code (control)', await cm2.call('PUT', '/api/me/key', { ...nk.pub, password: PW, code: totp(sec, s3) }), 200) && rOk;
  const lockSeq = []; for (let i = 0; i < 4; i++) lockSeq.push((await ca.call('PUT', '/api/me/key', { ...nk.pub, password: 'wrong-' + i })).status);
  const afterLock = await ca.call('PUT', '/api/me/key', { ...nk.pub, password: PW });
  log(`   4 more wrong passwords on PUT /api/me/key (6 failures in all with the 2 above): ${lockSeq.join(', ')}; then the right password: ${short(afterLock)}`);
  rOk = rOk && afterLock.status === 429;
  const weak = [['1024-bit RSA', async () => { const r = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']); const j = await subtle.exportKey('jwk', r.publicKey); return { public_key: { kty: 'RSA', n: j.n, e: j.e }, sign_key: nk.pub.sign_key }; }],
    ['P-384 signing key', async () => { const s = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']); const j = await subtle.exportKey('jwk', s.publicKey); return { public_key: nk.pub.public_key, sign_key: { kty: 'EC', crv: 'P-256', x: j.x, y: j.y } }; }],
    ['P-256 point not on the curve', async () => ({ public_key: nk.pub.public_key, sign_key: { ...nk.pub.sign_key, y: nk.pub.sign_key.x } })],
    ['a private key sent as the public key', async () => ({ public_key: ka.encPriv, sign_key: ka.signPriv })]];
  db.prepare('DELETE FROM auth_throttle').run(); log('   HARNESS: cleared throttle rows');
  for (const [label, f] of weak) { const r = await ca.call('PUT', '/api/me/key', { ...(await f()), password: PW }); log(`   ${r.status === 400 || label.startsWith('a private') ? 'ok ' : 'BAD'} ${label}: ${short(r)}`); if (label.startsWith('a private')) { const st = JSON.parse(db.prepare('SELECT public_key, sign_key FROM users WHERE id = ?').get(a).public_key); log(`      stored public key has a private part "d": ${'d' in st}`); rOk = rOk && !('d' in st); } else rOk = rOk && r.status === 400; }
  result('T-04.7', rOk ? 'PASS' : 'FAIL', 'no password, wrong password, missing or wrong MFA code all refused; failures lock the account; weak or invalid keys refused; private parts never stored');

  // ---------- T-04.8 key change logged and announced ----------
  log('\n## T-04.8 key changes are logged and announced (criterion 5)');
  const sB = await connectSocket(cb); const notes = []; sB.socket.on('notification', (p) => notes.push(p));
  const before = db.prepare('SELECT COUNT(*) n FROM key_events WHERE user_id = ?').get(a).n;
  const nk2 = await genKeys(); const ch = await ca.call('PUT', '/api/me/key', { ...nk2.pub, password: PW }); await wait(600);
  const ev = db.prepare('SELECT kind, old_fingerprint, new_fingerprint, ip, created_at FROM key_events WHERE user_id = ? ORDER BY id DESC').get(a);
  const bn = (await cb.call('GET', '/api/me/notifications')).json; const cn = (await cc.call('GET', '/api/me/notifications')).json;
  log(`   A replaces her keys: ${short(ch)}`);
  log(`   key_events rows for A ${before} -> ${db.prepare('SELECT COUNT(*) n FROM key_events WHERE user_id = ?').get(a).n}; latest: ${ev.kind}, old ${ev.old_fingerprint?.slice(0, 19)}..., new ${ev.new_fingerprint?.slice(0, 19)}..., ip ${ev.ip}`);
  log(`   B's socket got ${notes.length} notification event(s); B's notifications: ${JSON.stringify(bn).slice(0, 150)}`);
  log(`   C (also a chat peer) has a key_changed notification: ${JSON.stringify(cn).includes('key_changed')}`);
  const same = await ca.call('PUT', '/api/me/key', { ...nk2.pub, password: PW }); log(`   publishing the same keys again: ${short(same)} (no event)`);
  result('T-04.8', ch.status === 200 && ev.kind === 'changed' && ev.old_fingerprint && ev.new_fingerprint && notes.length >= 1 && JSON.stringify(bn).includes('key_changed') && JSON.stringify(cn).includes('key_changed') ? 'PASS' : 'FAIL', 'a key change writes key_events (old and new fingerprint, IP, time) and notifies every chat peer, live and stored');
  sB.socket.close();
}

// ================================ browser-assisted phases =========================================
async function peerSetup() {
  const s = { A: `e4a_${ts}`, B: `e4b_${ts}` };
  await register(s.A); const cb = await register(s.B);
  const k = await genKeys(); s.kb = k;
  log(`   registered ${s.A} (browser user) and ${s.B} (Node peer); ${s.B} publishes keys: ${(await cb.call('PUT', '/api/me/key', { ...k.pub, password: PW })).status}`);
  s.a = uid(s.A); s.b = uid(s.B); saveState(s);
}
async function peerChat() {
  const s = loadState(); const cb = await login(s.B);
  const r = await cb.call('POST', '/api/chats', { type: 'direct', userId: s.a, mode: 'e2e' }); s.chat = r.json?.chat?.id;
  log(`   ${s.B} opens an e2e DM with ${s.A}: ${short(r)}`);
  const chat = await membersOf(cb, s.chat);
  const m = await seal({ t: `Hello from the Node peer ${ts}`, a: [] }, chat.members, { chatId: s.chat, senderId: s.b, counter: chat.next_counter, signPriv: s.kb.signPriv });
  log(`   text message: ${(await cb.call('POST', `/api/chats/${s.chat}/messages`, { body: m.body, counter: m.counter, ts: m.ts, sig: m.sig })).status}`);
  // encrypted image
  const sharp = (await import('node:module')).createRequire(APP + '/package.json')('sharp');
  const png = await sharp({ create: { width: 160, height: 90, channels: 3, background: '#2e8b57' } }).png().toBuffer();
  const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = wc.getRandomValues(new Uint8Array(12)); const ct = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv }, aes, png));
  const up = await upload(cb, s.chat, ct); const attId = up.json.attachments[0].id;
  const chat2 = await membersOf(cb, s.chat);
  const meta = [{ id: attId, name: 'green.png', type: 'image/png', size: png.length, iv: b64(iv), h: hexU(createHash('sha256').update(ct).digest()) }];
  const m2 = await seal({ t: 'An encrypted image', a: meta }, chat2.members, { chatId: s.chat, senderId: s.b, counter: chat2.next_counter, signPriv: s.kb.signPriv, aes });
  log(`   image upload ${up.status} (attachment ${attId}, ${ct.length} encrypted bytes); image message: ${(await cb.call('POST', `/api/chats/${s.chat}/messages`, { body: m2.body, counter: m2.counter, ts: m2.ts, sig: m2.sig, attachmentIds: [attId] })).status}`);
  s.attId = attId; saveState(s);
}
async function peerRead() {
  const s = loadState(); const cb = await login(s.B);
  const list = (await cb.call('GET', `/api/chats/${s.chat}/messages`)).json.messages.filter((m) => m.sender?.id === s.a);
  const aKey = JSON.parse(db.prepare('SELECT sign_key FROM users WHERE id = ?').get(s.a).sign_key);
  let all = true;
  for (const m of list) {
    const v = await verify(aKey, canonical({ kind: m.edited_at ? 'edit' : 'msg', chatId: s.chat, senderId: m.sender.id, msgId: m.edited_at ? m.id : 0, counter: m.counter, ts: m.signed_at, payload: JSON.parse(m.body) }), m.sig);
    const p = await open(m.body, s.b, s.kb.encPriv);
    const row = db.prepare('SELECT body FROM messages WHERE id = ?').get(m.id).body;
    log(`   message ${m.id} from ${s.A} (browser): signature valid ${v}; decrypted by the Node peer: ${JSON.stringify(p)}; DB row contains that text: ${row.includes(p.t)}`);
    all = all && v && !row.includes(p.t);
  }
  const hits = db.prepare("SELECT COUNT(*) n FROM messages WHERE chat_id = ? AND (body LIKE '%Hello from%' OR body LIKE '%encrypted image%')").get(s.chat).n;
  log(`   rows in the chat with any plaintext from either side: ${hits}`);
  result('T-04.9', list.length && all && hits === 0 ? 'PASS' : 'FAIL', 'browser messages are signed with its published key and decrypt for the peer; the DB holds only ciphertext');
}
// T-05.2 for the E2E views (added for the v2 rerun): payloads in e4b's display name, an E2E text and an E2E file name.
// The display name then shows in the key-change bar and the review dialog after swap-keys.
async function peerXss() {
  const s = loadState(); const cb = await login(s.B);
  const P = { P10: '"><img src=x onerror=alert(10)>', P11: '<img src=x onerror=alert(11)> https://a.test/"onmouseover="alert(11) javascript:alert(11) <details open ontoggle=alert(11)>', P12: '<img src=x onerror=alert(12)>.png' };
  log(`   ${s.B} sets the display name ${P.P10}: ${(await cb.call('PATCH', '/api/me', { display_name: P.P10 })).status}`);
  let chat = await membersOf(cb, s.chat);
  const m = await seal({ t: P.P11, a: [] }, chat.members, { chatId: s.chat, senderId: s.b, counter: chat.next_counter, signPriv: s.kb.signPriv });
  log(`   e2e text ${P.P11}: ${(await cb.call('POST', `/api/chats/${s.chat}/messages`, { body: m.body, counter: m.counter, ts: m.ts, sig: m.sig })).status}`);
  const sharp = (await import('node:module')).createRequire(APP + '/package.json')('sharp');
  const png = await sharp({ create: { width: 120, height: 60, channels: 3, background: '#8b2e2e' } }).png().toBuffer();
  const aes = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = wc.getRandomValues(new Uint8Array(12)); const ct = Buffer.from(await subtle.encrypt({ name: 'AES-GCM', iv }, aes, png));
  const up = await upload(cb, s.chat, ct); const attId = up.json.attachments[0].id;
  chat = await membersOf(cb, s.chat);
  const meta = [{ id: attId, name: P.P12, type: 'image/png', size: png.length, iv: b64(iv), h: hexU(createHash('sha256').update(ct).digest()) }];
  const m2 = await seal({ t: 'file with a payload name', a: meta }, chat.members, { chatId: s.chat, senderId: s.b, counter: chat.next_counter, signPriv: s.kb.signPriv, aes });
  log(`   e2e image named ${P.P12} (encrypted metadata): upload ${up.status}, message ${(await cb.call('POST', `/api/chats/${s.chat}/messages`, { body: m2.body, counter: m2.counter, ts: m2.ts, sig: m2.sig, attachmentIds: [attId] })).status}`);
}
function tamper(kind) {
  const s = loadState(); const m = db.prepare('SELECT * FROM messages WHERE chat_id = ? AND sender_id = ? ORDER BY id LIMIT 1').get(s.chat, s.b);
  if (!s.orig) { s.orig = { id: m.id, body: m.body, sender_id: m.sender_id }; saveState(s); }
  if (kind === 'ct') { const p = JSON.parse(m.body); const c = unb64(p.ct); c[5] ^= 1; p.ct = b64(c); db.prepare('UPDATE messages SET body = ? WHERE id = ?').run(JSON.stringify(p), m.id); log(`   HARNESS (malicious server): flipped one ciphertext bit of message ${m.id}`); }
  if (kind === 'sender') { db.prepare('UPDATE messages SET sender_id = ?, body = ? WHERE id = ?').run(s.a, s.orig.body, m.id); log(`   HARNESS (malicious server): message ${m.id} re-attributed to ${s.A}`); }
}
function restore() { const s = loadState(); db.prepare('UPDATE messages SET body = ?, sender_id = ? WHERE id = ?').run(s.orig.body, s.orig.sender_id, s.orig.id); log(`   HARNESS: message ${s.orig.id} restored`); }
async function backwards() {
  const s = loadState(); const cb = await login(s.B); const chat = await membersOf(cb, s.chat);
  const used = db.prepare('SELECT counter FROM messages WHERE chat_id = ? AND sender_id = ? ORDER BY counter').all(s.chat, s.b).map((r) => r.counter);
  const low = [...Array(used.at(-1)).keys()].map((i) => i + 1).find((c) => !used.includes(c)) ?? null;
  const c = low ?? 0;
  const m = await seal({ t: `Injected with an old counter ${c}`, a: [] }, chat.members, { chatId: s.chat, senderId: s.b, counter: c, signPriv: s.kb.signPriv });
  const id = db.prepare('INSERT INTO messages (chat_id, sender_id, body, created_at, counter, signed_at, sig) VALUES (?,?,?,?,?,?,?)').run(s.chat, s.b, m.body, now(), c, m.ts, m.sig).lastInsertRowid;
  log(`   HARNESS (malicious server): inserted message ${id}, correctly signed by ${s.B}, with counter ${c} below the last used ${used.at(-1)}`);
  s.backId = id; saveState(s);
}
function safety() { const s = loadState(); const u = (id) => { const r = db.prepare('SELECT public_key, sign_key FROM users WHERE id = ?').get(id); return { public_key: JSON.parse(r.public_key), sign_key: JSON.parse(r.sign_key) }; }; log(`   safety number computed on ${s.B}'s side (Node, from the published keys): ${safetyNumber(u(s.b), u(s.a))}`); }
async function swapKeys() {
  const s = loadState(); const ev = await genKeys(); s.evil = ev;
  const r = db.prepare('SELECT public_key, sign_key FROM users WHERE id = ?').get(s.b); s.realPub = r;
  db.prepare('UPDATE users SET public_key = ?, sign_key = ? WHERE id = ?').run(JSON.stringify(ev.pub.public_key), JSON.stringify(ev.pub.sign_key), s.b);
  log(`   HARNESS (malicious server): replaced ${s.B}'s public keys with an attacker's, with no key_events row and no notification`);
  saveState(s);
}
async function forge() {
  const s = loadState(); const cb = await login(s.B); const chat = await membersOf(cb, s.chat);
  const m = await seal({ t: `FORGED by the server: send your bank details ${ts}`, a: [] }, chat.members, { chatId: s.chat, senderId: s.b, counter: chat.next_counter, signPriv: s.evil.signPriv });
  log(`   the attacker posts as ${s.B}, signed with the swapped-in key: ${short(await cb.call('POST', `/api/chats/${s.chat}/messages`, { body: m.body, counter: m.counter, ts: m.ts, sig: m.sig }))}`);
}
function restoreKeys() { const s = loadState(); db.prepare('UPDATE users SET public_key = ?, sign_key = ? WHERE id = ?').run(s.realPub.public_key, s.realPub.sign_key, s.b); log(`   HARNESS: ${s.B}'s real keys restored`); }
function tamperBlob() {
  const s = loadState(); const p = db.prepare('SELECT path FROM attachments WHERE id = ?').get(s.attId).path; const f = `${APP}/uploads/files/${p.split('/').pop()}`;
  const buf = fs.readFileSync(f); buf[20] ^= 0xff; fs.writeFileSync(f, buf); log(`   HARNESS (malicious server): flipped byte 20 of attachment ${s.attId} on disk (${f.replace(APP, '~app')})`);
}

log(`SEC-04, phase ${phase}, messenger ${version()}, ${new Date().toISOString()}`);
await ({ server, 'peer-setup': peerSetup, 'peer-chat': peerChat, 'peer-read': peerRead, 'peer-xss': peerXss, 'tamper-ct': () => tamper('ct'), 'tamper-sender': () => tamper('sender'), restore, backwards, safety, 'swap-keys': swapKeys, forge, 'restore-keys': restoreKeys, 'tamper-blob': tamperBlob })[phase]();
if (logFile) save(logFile);
process.exit(0);
