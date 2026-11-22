// SEC-04: signed end-to-end messages, replay protection, re-authenticated key changes, key-change announcements
const { app, request, makeUser, newAgent, genKeys, publishKeys, signedBody, PASSWORD } = require('./helpers');
const db = require('../src/db');
const totp = require('../src/lib/totp');
const keysLib = require('../src/lib/keys');
const chatsModel = require('../src/models/chats');

async function e2ePair() {
  const a = await makeUser('sa'), b = await makeUser('sb');
  await publishKeys(a); await publishKeys(b);
  const chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).body.chat;
  return { a, b, chat, members: [a.id, b.id] };
}
const post = (u, chat, body) => u.agent.post(`/api/chats/${chat.id}/messages`).send(body);

describe('SEC-04 key publication needs re-authentication', () => {
  test('password required; MFA code too when MFA is on; bad/weak keys refused', async () => {
    const u = await makeUser('keyauth');
    const k = genKeys();
    const body = { public_key: k.public_key, sign_key: k.sign_key };
    expect((await u.agent.put('/api/me/key').send(body)).status).toBe(400);                                   // no password
    expect((await u.agent.put('/api/me/key').send({ ...body, password: 'wrong-password-xx' })).status).toBe(400);
    expect(db.prepare('SELECT public_key FROM users WHERE id = ?').get(u.id).public_key).toBeNull();
    expect((await u.agent.put('/api/me/key').send({ ...body, sign_key: undefined, password: PASSWORD })).status).toBe(400); // signing key missing
    const weak = require('crypto').generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
    expect((await u.agent.put('/api/me/key').send({ ...body, public_key: { kty: 'RSA', n: weak.n, e: weak.e }, password: PASSWORD })).body.error).toMatch(/2048/);
    const p384 = require('crypto').generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ format: 'jwk' });
    expect((await u.agent.put('/api/me/key').send({ ...body, sign_key: p384, password: PASSWORD })).status).toBe(400);
    expect((await u.agent.put('/api/me/key').send({ ...body, sign_key: { kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'AAAA' }, password: PASSWORD })).status).toBe(400);
    expect((await u.agent.put('/api/me/key').send({ ...body, password: PASSWORD })).status).toBe(200);
    // with MFA enabled the code is required as well
    const setup = await u.agent.post('/api/me/mfa/setup').send({ password: PASSWORD });
    const step = totp.stepAt();
    await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret, step) });
    const k2 = genKeys();
    const b2 = { public_key: k2.public_key, sign_key: k2.sign_key, password: PASSWORD };
    expect((await u.agent.put('/api/me/key').send(b2)).status).toBe(400);
    expect((await u.agent.put('/api/me/key').send({ ...b2, code: '000000' })).status).toBe(400);
    const ok = await u.agent.put('/api/me/key').send({ ...b2, code: totp.code(setup.body.secret, step + 1) });
    expect(ok.status).toBe(200); expect(ok.body.changed).toBe(true);
  });
  test('failed re-authentication feeds the lock-out', async () => {
    const u = await makeUser('keylock'); const k = genKeys();
    for (let i = 0; i < 5; i++) await u.agent.put('/api/me/key').send({ public_key: k.public_key, sign_key: k.sign_key, password: 'nope-nope-nope-1' });
    expect((await u.agent.put('/api/me/key').send({ public_key: k.public_key, sign_key: k.sign_key, password: PASSWORD })).status).toBe(429);
  });
  test('every key change is logged and announced to contacts and chat peers (but not the first publication)', async () => {
    const a = await makeUser('ann'), friend = await makeUser('friend'), peer = await makeUser('peer'), stranger = await makeUser('stranger');
    await a.agent.post('/api/contacts/request').send({ userId: friend.id });
    await friend.agent.post(`/api/contacts/${db.prepare('SELECT id FROM contacts WHERE requester_id = ?').get(a.id).id}/accept`).send({});
    chatsModel.createDirect(a.id, peer.id, 'standard');
    await publishKeys(a);
    expect(db.prepare('SELECT COUNT(*) c FROM notifications WHERE user_id IN (?,?)').get(friend.id, peer.id).c).toBe(0); // first publish: nothing to announce
    expect(db.prepare("SELECT kind FROM key_events WHERE user_id = ?").all(a.id).map((r) => r.kind)).toEqual(['set']);
    const first = a.keys;
    const second = await publishKeys(a);
    expect(second.body.changed).toBe(true);
    const events = db.prepare('SELECT * FROM key_events WHERE user_id = ? ORDER BY id').all(a.id);
    expect(events.map((e) => e.kind)).toEqual(['set', 'changed']);
    expect(events[1].old_fingerprint).toBe(keysLib.fingerprint(first.public_key, first.sign_key));
    expect(events[1].new_fingerprint).toBe(keysLib.fingerprint(a.keys.public_key, a.keys.sign_key));
    expect(events[1].ip).toBeTruthy();
    for (const who of [friend, peer]) {
      const n = (await who.agent.get('/api/me/notifications')).body.notifications;
      expect(n).toHaveLength(1);
      expect(n[0].type).toBe('key_changed'); expect(n[0].data.user_id).toBe(a.id); expect(n[0].data.new_fingerprint).toBe(events[1].new_fingerprint);
      await who.agent.post('/api/me/notifications/read').send({});
      expect((await who.agent.get('/api/me/notifications')).body.notifications).toHaveLength(0);
    }
    expect((await stranger.agent.get('/api/me/notifications')).body.notifications).toHaveLength(0);
    expect((await a.agent.get('/api/me/key-events')).body.events).toHaveLength(2);
    // re-publishing identical keys is a no-op
    await a.agent.put('/api/me/key').send({ public_key: a.keys.public_key, sign_key: a.keys.sign_key, password: PASSWORD });
    expect(db.prepare('SELECT COUNT(*) c FROM key_events WHERE user_id = ?').get(a.id).c).toBe(2);
  });
});

describe('SEC-04 signed messages (server side)', () => {
  test('a correctly signed message is accepted and returned with counter, timestamp and signature', async () => {
    const { a, chat, members } = await e2ePair();
    const r = await post(a, chat, signedBody(a, chat, members, { counter: 1 }));
    expect(r.status).toBe(201);
    expect(r.body.message.counter).toBe(1); expect(r.body.message.sig).toBeTruthy(); expect(r.body.message.signed_at).toBeGreaterThan(0);
    expect(r.body.message.sender.sign_key.kty).toBe('EC');
    expect((await a.agent.get(`/api/chats/${chat.id}`)).body.chat.next_counter).toBe(2);
  });
  test('unsigned, wrongly signed, tampered and cross-chat messages are refused', async () => {
    const { a, b, chat, members } = await e2ePair();
    const good = signedBody(a, chat, members, { counter: 1 });
    const missing = { ...good }; delete missing.sig;
    expect((await post(a, chat, missing)).status).toBe(400);
    expect((await post(a, chat, { body: good.body })).status).toBe(400);
    expect((await post(a, chat, { ...good, sig: 'A'.repeat(88) })).body.code).toBe('bad_signature');
    // someone else's signing key (forgery by another member or the server)
    const forged = signedBody(a, chat, members, { counter: 1, signer: b.keys });
    expect((await post(a, chat, forged)).body.code).toBe('bad_signature');
    // ciphertext swapped after signing
    const p = JSON.parse(good.body); p.ct = 'dGFtcGVyZWQ=';
    expect((await post(a, chat, { ...good, body: JSON.stringify(p) })).body.code).toBe('bad_signature');
    // wrapped key swapped after signing
    const q = JSON.parse(good.body); q.keys[b.id] = 'swapped';
    expect((await post(a, chat, { ...good, body: JSON.stringify(q) })).body.code).toBe('bad_signature');
    // counter or timestamp changed after signing
    expect((await post(a, chat, { ...good, counter: 5 })).body.code).toBe('bad_signature');
    expect((await post(a, chat, { ...good, ts: good.ts + 1 })).body.code).toBe('bad_signature');
    // signed for another chat
    const other = (await a.agent.post('/api/chats').send({ type: 'group', name: 'G', mode: 'e2e', memberIds: [b.id] })).body.chat;
    const crossed = signedBody(a, other, [a.id, b.id], { counter: 1 });
    expect((await post(a, chat, crossed)).body.code).toBe('bad_signature');
    // a message cannot be signed as if it came from someone else
    const asB = signedBody(b, chat, members, { counter: 1 });
    expect((await post(a, chat, asB)).body.code).toBe('bad_signature');
    expect(db.prepare('SELECT COUNT(*) c FROM messages WHERE chat_id = ?').get(chat.id).c).toBe(0);
    expect((await post(a, chat, good)).status).toBe(201);
  });
  test('stale or far-future timestamps are refused', async () => {
    const { a, chat, members } = await e2ePair();
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 1, ts: Date.now() - 3600000 }))).status).toBe(400);
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 1, ts: Date.now() + 3600000 }))).status).toBe(400);
  });
  test('replayed and reordered messages are rejected (counter must strictly increase per sender and chat)', async () => {
    const { a, b, chat, members } = await e2ePair();
    const m1 = signedBody(a, chat, members, { counter: 1 });
    expect((await post(a, chat, m1)).status).toBe(201);
    const replay = await post(a, chat, m1);                             // exact replay of a captured request
    expect([replay.status, replay.body.code, replay.body.next_counter]).toEqual([409, 'bad_counter', 2]);
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 3 }))).status).toBe(201);
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 2 }))).body.code).toBe('bad_counter'); // reordered
    // counters are per sender: b starts at 1 as well
    expect((await post(b, chat, signedBody(b, chat, members, { counter: 1 }))).status).toBe(201);
    // deleting a message does not free its counter
    const m4 = (await post(a, chat, signedBody(a, chat, members, { counter: 4 }))).body.message;
    await a.agent.delete(`/api/messages/${m4.id}`);
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 4 }))).body.code).toBe('bad_counter');
    expect((await a.agent.get(`/api/chats/${chat.id}`)).body.chat.next_counter).toBe(5);
  });
  test('edits need their own signature bound to the message id, with a fresh counter', async () => {
    const { a, chat, members } = await e2ePair();
    const m = (await post(a, chat, signedBody(a, chat, members, { counter: 1 }))).body.message;
    const asNew = signedBody(a, chat, members, { counter: 2, kind: 'msg', msgId: 0 });     // signed as a new message, not an edit
    expect((await a.agent.patch(`/api/messages/${m.id}`).send(asNew)).body.code).toBe('bad_signature');
    const other = (await post(a, chat, signedBody(a, chat, members, { counter: 2 }))).body.message;
    const forOther = signedBody(a, chat, members, { counter: 3, kind: 'edit', msgId: other.id }); // bound to a different message
    expect((await a.agent.patch(`/api/messages/${m.id}`).send(forOther)).body.code).toBe('bad_signature');
    const ok = await a.agent.patch(`/api/messages/${m.id}`).send(signedBody(a, chat, members, { counter: 3, kind: 'edit', msgId: m.id, ct: 'ZWRpdGVk' }));
    expect(ok.status).toBe(200); expect(ok.body.message.counter).toBe(3); expect(ok.body.message.edited_at).toBeTruthy();
    expect((await a.agent.patch(`/api/messages/${m.id}`).send(signedBody(a, chat, members, { counter: 3, kind: 'edit', msgId: m.id }))).body.code).toBe('bad_counter');
    expect((await a.agent.patch(`/api/messages/${m.id}`).send({ body: 'plain' })).status).toBe(400);
  });
  test('a member who is not in the signed key list is detected (membership change)', async () => {
    const { a, b, chat } = await e2ePair();
    expect((await post(a, chat, signedBody(a, chat, [a.id], { counter: 1 }))).body.code).toBe('members_changed');
    expect((await post(a, chat, signedBody(a, chat, [a.id, b.id], { counter: 1 }))).status).toBe(201);
  });
  test('standard chats refuse signature fields; chats need both keys', async () => {
    const a = await makeUser('stdsig'), b = await makeUser('stdsig2');
    const std = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat;
    expect((await post(a, std, { body: 'hi', counter: 1, ts: Date.now(), sig: 'x'.repeat(90) })).status).toBe(400);
    expect((await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).status).toBe(400);
    await publishKeys(a);
    expect((await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).status).toBe(400); // b still has no keys
  });
  test('a key change invalidates old signatures: messages signed with the previous key no longer verify for the new key', async () => {
    const { a, b, chat, members } = await e2ePair();
    const old = a.keys;
    await publishKeys(a);                                               // a rotates keys
    const stale = signedBody(a, chat, members, { counter: 1, signer: old });
    expect((await post(a, chat, stale)).body.code).toBe('bad_signature');
    expect((await post(a, chat, signedBody(a, chat, members, { counter: 1 }))).status).toBe(201);
    void b;
  });
});
