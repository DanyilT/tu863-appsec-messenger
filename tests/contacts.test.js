const { makeUser, newAgent } = require('./helpers');

describe('contacts & blocking', () => {
  test('request, accept, list, remove', async () => {
    const a = await makeUser('ca'), b = await makeUser('cb');
    expect((await a.agent.post('/api/contacts/request').send({ userId: b.id })).status).toBe(201);
    expect((await a.agent.post('/api/contacts/request').send({ userId: b.id })).status).toBe(400);
    const inc = (await b.agent.get('/api/contacts')).body.incoming;
    expect(inc).toHaveLength(1);
    expect((await a.agent.post(`/api/contacts/${inc[0].request_id}/accept`)).status).toBe(404); // only addressee
    expect((await b.agent.post(`/api/contacts/${inc[0].request_id}/accept`)).status).toBe(200);
    expect((await a.agent.get('/api/contacts')).body.contacts[0].id).toBe(b.id);
    expect((await a.agent.delete(`/api/contacts/${b.id}`)).status).toBe(200);
    expect((await a.agent.get('/api/contacts')).body.contacts).toHaveLength(0);
  });
  test('decline and cancel', async () => {
    const a = await makeUser('da'), b = await makeUser('db'), c = await makeUser('dc');
    await a.agent.post('/api/contacts/request').send({ userId: b.id });
    const id = (await b.agent.get('/api/contacts')).body.incoming[0].request_id;
    expect((await b.agent.post(`/api/contacts/${id}/decline`)).status).toBe(200);
    await a.agent.post('/api/contacts/request').send({ userId: c.id });
    const out = (await a.agent.get('/api/contacts')).body.outgoing[0].request_id;
    expect((await a.agent.delete(`/api/contacts/requests/${out}`)).status).toBe(200);
    expect((await c.agent.get('/api/contacts')).body.incoming).toHaveLength(0);
  });
  test('blocked users cannot message or add to groups', async () => {
    const a = await makeUser('ba'), b = await makeUser('bb');
    const { body } = await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id });
    expect((await a.agent.post(`/api/users/${b.id}/block`)).status).toBe(200);
    expect((await b.agent.post(`/api/chats/${body.chat.id}/messages`).send({ body: 'hi' })).status).toBe(403);
    expect((await b.agent.post('/api/chats').send({ type: 'direct', userId: a.id })).status).toBe(403);
    expect((await b.agent.post('/api/chats').send({ type: 'group', name: 'G', memberIds: [a.id] })).status).toBe(403);
    expect((await b.agent.post('/api/contacts/request').send({ userId: a.id })).status).toBe(403);
    await a.agent.delete(`/api/users/${b.id}/block`);
    expect((await b.agent.post(`/api/chats/${body.chat.id}/messages`).send({ body: 'hi' })).status).toBe(201);
  });
});
