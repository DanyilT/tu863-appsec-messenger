const { makeUser, fakeKey, newAgent } = require('./helpers');

describe('chats & messages', () => {
  test('direct chat is reused; send, edit, delete, react, pin, search', async () => {
    const a = await makeUser('ma'), b = await makeUser('mb');
    const c1 = await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id });
    expect(c1.status).toBe(201);
    const c2 = await b.agent.post('/api/chats').send({ type: 'direct', userId: a.id });
    expect(c2.body.chat.id).toBe(c1.body.chat.id);
    const id = c1.body.chat.id;
    const m = (await a.agent.post(`/api/chats/${id}/messages`).send({ body: 'Hello banana' })).body.message;
    expect(m.body).toBe('Hello banana');
    expect((await a.agent.post(`/api/chats/${id}/messages`).send({ body: '   ' })).status).toBe(400);
    // unread + list
    const list = (await b.agent.get('/api/chats')).body.chats;
    expect(list[0].unread).toBe(1);
    expect(list[0].last_message.body).toBe('Hello banana');
    await b.agent.post(`/api/chats/${id}/read`).send({});
    expect((await b.agent.get('/api/chats')).body.chats[0].unread).toBe(0);
    // reply
    const r = (await b.agent.post(`/api/chats/${id}/messages`).send({ body: 'reply', replyTo: m.id })).body.message;
    expect(r.reply_to.id).toBe(m.id);
    // edit own only
    expect((await b.agent.patch(`/api/messages/${m.id}`).send({ body: 'x' })).status).toBe(403);
    expect((await a.agent.patch(`/api/messages/${m.id}`).send({ body: 'Hello cherry' })).body.message.edited_at).toBeTruthy();
    // reactions
    expect((await b.agent.post(`/api/messages/${m.id}/reactions`).send({ emoji: '👍' })).body.added).toBe(true);
    expect((await b.agent.post(`/api/messages/${m.id}/reactions`).send({ emoji: '👍' })).body.added).toBe(false);
    await b.agent.post(`/api/messages/${m.id}/reactions`).send({ emoji: '🎉' });
    // pin
    await a.agent.put(`/api/messages/${m.id}/pin`);
    expect((await a.agent.get(`/api/chats/${id}/pins`)).body.messages[0].id).toBe(m.id);
    // search
    expect((await a.agent.get(`/api/chats/${id}/search?q=cherry`)).body.messages).toHaveLength(1);
    expect((await a.agent.get(`/api/chats/${id}/search?q=banana`)).body.messages).toHaveLength(0);
    // mute
    expect((await a.agent.put(`/api/chats/${id}/mute`).send({ muted: true })).body.muted).toBe(true);
    // delete
    expect((await b.agent.delete(`/api/messages/${m.id}`)).status).toBe(403);
    expect((await a.agent.delete(`/api/messages/${m.id}`)).status).toBe(200);
    const msgs = (await a.agent.get(`/api/chats/${id}/messages`)).body.messages;
    expect(msgs.find((x) => x.id === m.id).deleted).toBe(true);
    expect(msgs.find((x) => x.id === m.id).body).toBeNull();
  });
  test('non-members cannot read a chat', async () => {
    const a = await makeUser('na'), b = await makeUser('nb'), x = await makeUser('nx');
    const id = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat.id;
    expect((await x.agent.get(`/api/chats/${id}/messages`)).status).toBe(404);
    expect((await x.agent.post(`/api/chats/${id}/messages`).send({ body: 'hi' })).status).toBe(404);
  });
  test('pagination returns older messages', async () => {
    const a = await makeUser('pa'), b = await makeUser('pb');
    const id = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat.id;
    for (let i = 1; i <= 7; i++) await a.agent.post(`/api/chats/${id}/messages`).send({ body: 'm' + i });
    const p1 = (await a.agent.get(`/api/chats/${id}/messages?limit=3`)).body;
    expect(p1.messages.map((m) => m.body)).toEqual(['m5', 'm6', 'm7']);
    expect(p1.has_more).toBe(true);
    const p2 = (await a.agent.get(`/api/chats/${id}/messages?limit=3&before=${p1.messages[0].id}`)).body;
    expect(p2.messages.map((m) => m.body)).toEqual(['m2', 'm3', 'm4']);
  });
  test('group lifecycle: roles, members, ownership, delete', async () => {
    const o = await makeUser('go'), m1 = await makeUser('g1'), m2 = await makeUser('g2'), m3 = await makeUser('g3');
    const g = (await o.agent.post('/api/chats').send({ type: 'group', name: 'Team', memberIds: [m1.id, m2.id] })).body.chat;
    expect(g.members).toHaveLength(3);
    expect((await m1.agent.patch(`/api/chats/${g.id}`).send({ name: 'Nope' })).status).toBe(403);
    expect((await o.agent.put(`/api/chats/${g.id}/members/${m1.id}/role`).send({ role: 'admin' })).status).toBe(200);
    expect((await m1.agent.patch(`/api/chats/${g.id}`).send({ name: 'Renamed', description: 'd' })).body.chat.name).toBe('Renamed');
    expect((await m1.agent.post(`/api/chats/${g.id}/members`).send({ userIds: [m3.id] })).body.chat.members).toHaveLength(4);
    expect((await m1.agent.delete(`/api/chats/${g.id}/members/${o.id}`)).status).toBe(403);
    expect((await m1.agent.delete(`/api/chats/${g.id}/members/${m3.id}`)).status).toBe(200);
    expect((await o.agent.post(`/api/chats/${g.id}/leave`)).status).toBe(400); // owner must transfer
    expect((await o.agent.post(`/api/chats/${g.id}/transfer`).send({ userId: m1.id })).status).toBe(200);
    expect((await o.agent.post(`/api/chats/${g.id}/leave`)).status).toBe(200);
    expect((await m2.agent.delete(`/api/chats/${g.id}`)).status).toBe(403);
    expect((await m1.agent.delete(`/api/chats/${g.id}`)).status).toBe(200);
    expect((await m2.agent.get(`/api/chats/${g.id}`)).status).toBe(404);
  });
  test('attachments upload, download, access control', async () => {
    const a = await makeUser('ua'), b = await makeUser('ub'), x = await makeUser('ux');
    const id = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat.id;
    const up = await a.agent.post(`/api/chats/${id}/uploads`).attach('files', Buffer.from('file body'), 'notes.txt');
    expect(up.status).toBe(201);
    const att = up.body.attachments[0];
    const msg = (await a.agent.post(`/api/chats/${id}/messages`).send({ body: 'see file', attachmentIds: [att.id] })).body.message;
    expect(msg.attachments[0].filename).toBe('notes.txt');
    const dl = await b.agent.get(`/api/attachments/${att.id}`);
    expect(dl.status).toBe(200);
    expect(dl.headers['content-disposition']).toMatch(/attachment/);
    expect((await x.agent.get(`/api/attachments/${att.id}`)).status).toBe(404);
    // a fake "image" is not served inline
    const fake = (await a.agent.post(`/api/chats/${id}/uploads`).attach('files', Buffer.from('<svg onload=alert(1)>'), { filename: 'x.png', contentType: 'image/png' })).body.attachments[0];
    expect(fake.mime).toBe('application/octet-stream');
  });
  test('end-to-end chat stores ciphertext only and requires keys', async () => {
    const a = await makeUser('ea'), b = await makeUser('eb');
    expect((await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).status).toBe(400); // no keys yet
    await a.agent.put('/api/me/key').send({ public_key: fakeKey() });
    await b.agent.put('/api/me/key').send({ public_key: fakeKey() });
    const chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).body.chat;
    expect(chat.mode).toBe('e2e');
    const payload = JSON.stringify({ v: 1, iv: 'aXY=', ct: 'Y2lwaGVydGV4dA==', keys: { [a.id]: 'k1', [b.id]: 'k2' } });
    const m = (await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: payload })).body.message;
    expect(m.encrypted).toBe(true);
    expect(JSON.parse(m.body).ct).toBe('Y2lwaGVydGV4dA==');
    expect((await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'plaintext' })).status).toBe(400);
    const missing = JSON.stringify({ v: 1, iv: 'aXY=', ct: 'x', keys: { [a.id]: 'k1' } });
    expect((await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: missing })).body.code).toBe('members_changed');
    const s = await a.agent.get(`/api/chats/${chat.id}/search?q=x`);
    expect(s.status).toBe(409);
    // standard messages are encrypted at rest
    const std = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat;
    await a.agent.post(`/api/chats/${std.id}/messages`).send({ body: 'findable-secret' });
    const raw = require('../src/db').prepare('SELECT body FROM messages WHERE chat_id = ?').get(std.id).body;
    expect(raw).not.toContain('findable-secret');
    expect(raw.startsWith('v1:')).toBe(true);
  });
});
