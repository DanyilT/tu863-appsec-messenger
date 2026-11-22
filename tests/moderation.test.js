const { app, request, makeUser, fakeKey, PASSWORD, newAgent } = require('./helpers');
const db = require('../src/db');

async function setup() {
  const admin = await makeUser('adm'); // may or may not be first; force role
  db.prepare("UPDATE users SET role='admin' WHERE id=?").run(admin.id);
  const mod = await makeUser('mod'); db.prepare("UPDATE users SET role='moderator' WHERE id=?").run(mod.id);
  const bad = await makeUser('bad'), rep = await makeUser('rep');
  const chat = (await rep.agent.post('/api/chats').send({ type: 'group', name: 'Lounge', memberIds: [bad.id] })).body.chat;
  const msg = (await bad.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'abusive text' })).body.message;
  return { admin, mod, bad, rep, chat, msg };
}

describe('moderation & admin', () => {
  test('report a message, moderator reviews context, deletes, suspends', async () => {
    const { mod, bad, rep, chat, msg } = await setup();
    expect((await rep.agent.post('/api/reports').send({ messageId: msg.id, reason: 'x' })).status).toBe(400);
    expect((await bad.agent.post('/api/reports').send({ messageId: msg.id, reason: 'self report' })).status).toBe(400);
    const r = await rep.agent.post('/api/reports').send({ messageId: msg.id, reason: 'Abusive language' });
    expect(r.status).toBe(201);
    expect((await rep.agent.get('/api/moderation/reports')).status).toBe(403);
    const q = (await mod.agent.get('/api/moderation/reports?status=open')).body.reports;
    expect(q.find((x) => x.id === r.body.id).snapshot).toBe('abusive text');
    const d = (await mod.agent.get(`/api/moderation/reports/${r.body.id}`)).body;
    expect(d.context.some((m) => m.id === msg.id)).toBe(true);
    expect((await mod.agent.post(`/api/moderation/reports/${r.body.id}/delete-message`)).status).toBe(200);
    const after = (await rep.agent.get(`/api/chats/${chat.id}/messages`)).body.messages.find((m) => m.id === msg.id);
    expect(after.deleted).toBe(true);
    expect((await mod.agent.post(`/api/moderation/reports/${r.body.id}/suspend`).send({ days: 3, reason: 'abuse' })).status).toBe(200);
    expect((await (await newAgent()).post('/api/auth/login').send({ username: bad.username, password: PASSWORD })).status).toBe(403);
    expect((await bad.agent.get('/api/me')).status).toBe(401); // existing session is cut off
  });
  test('dismiss a report; user reports; e2e messages cannot be reported', async () => {
    const { mod, bad, rep } = await setup();
    const r = await rep.agent.post('/api/reports').send({ userId: bad.id, reason: 'Harassment' });
    expect((await mod.agent.post(`/api/moderation/reports/${r.body.id}/dismiss`).send({})).status).toBe(200);
    expect((await mod.agent.get('/api/moderation/reports?status=dismissed')).body.reports.some((x) => x.id === r.body.id)).toBe(true);
    await bad.agent.put('/api/me/key').send({ public_key: fakeKey() }); await rep.agent.put('/api/me/key').send({ public_key: fakeKey() });
    const c = (await rep.agent.post('/api/chats').send({ type: 'direct', userId: bad.id, mode: 'e2e' })).body.chat;
    const p = JSON.stringify({ iv: 'a', ct: 'b', keys: { [bad.id]: 'x', [rep.id]: 'y' } });
    const m = (await bad.agent.post(`/api/chats/${c.id}/messages`).send({ body: p })).body.message;
    expect((await rep.agent.post('/api/reports').send({ messageId: m.id, reason: 'bad stuff' })).status).toBe(400);
  });
  test('moderators cannot suspend staff; admin endpoints are admin-only', async () => {
    const { admin, mod, bad } = await setup();
    const mod2 = await makeUser('mod2'); db.prepare("UPDATE users SET role='moderator' WHERE id=?").run(mod2.id);
    const r = await bad.agent.post('/api/reports').send({ userId: mod.id, reason: 'revenge' });
    expect((await mod2.agent.post(`/api/moderation/reports/${r.body.id}/suspend`).send({ days: 1 })).status).toBe(403);
    expect((await mod.agent.get('/api/admin/stats')).status).toBe(403);
    expect((await bad.agent.get('/api/admin/users')).status).toBe(403);
    const s = await admin.agent.get('/api/admin/stats');
    expect(s.body.stats.users).toBeGreaterThan(3);
  });
  test('admin manages users and groups', async () => {
    const { admin, bad, chat } = await setup();
    expect((await admin.agent.put(`/api/admin/users/${bad.id}/role`).send({ role: 'moderator' })).status).toBe(200);
    expect((await bad.agent.get('/api/moderation/reports')).status).toBe(401); // SEC-02: role change revokes their sessions
    const again = await newAgent();
    await again.post('/api/auth/login').send({ username: bad.username, password: PASSWORD });
    expect((await again.get('/api/moderation/reports')).status).toBe(200);
    await admin.agent.put(`/api/admin/users/${bad.id}/role`).send({ role: 'user' });
    expect((await admin.agent.put(`/api/admin/users/${admin.id}/role`).send({ role: 'user' })).status).toBe(400);
    expect((await admin.agent.post(`/api/admin/users/${bad.id}/suspend`).send({ days: 2 })).status).toBe(200);
    expect((await admin.agent.post(`/api/admin/users/${bad.id}/unsuspend`)).status).toBe(200);
    expect((await (await newAgent()).post('/api/auth/login').send({ username: bad.username, password: PASSWORD })).status).toBe(200);
    expect((await admin.agent.patch(`/api/admin/users/${bad.id}`).send({ display_name: 'Renamed' })).body.user.display_name).toBe('Renamed');
    expect((await admin.agent.get('/api/admin/groups')).body.groups.some((g) => g.id === chat.id)).toBe(true);
    expect((await admin.agent.delete(`/api/admin/groups/${chat.id}`)).status).toBe(200);
    expect((await admin.agent.delete(`/api/admin/users/${bad.id}`)).status).toBe(200);
    expect((await admin.agent.get(`/api/admin/users/${bad.id}`)).status).toBe(404);
  });
});
