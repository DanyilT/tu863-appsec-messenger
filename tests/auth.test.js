const { app, request, makeUser, PASSWORD, newAgent } = require('./helpers');

describe('auth & profile', () => {
  test('first registered user is admin, later ones are users', async () => {
    const a = await makeUser('first');
    const b = await makeUser('second');
    expect(a.role).toBe('admin');
    expect(b.role).toBe('user');
  });
  test('rejects duplicate username, bad email and short password', async () => {
    const u = await makeUser('dup');
    const base = { username: u.username, display_name: 'X', email: 'new@t.test', password: PASSWORD };
    expect((await (await newAgent()).post('/api/auth/register').send(base)).status).toBe(400);
    expect((await (await newAgent()).post('/api/auth/register').send({ ...base, username: 'okname', email: 'bad' })).status).toBe(400);
    expect((await (await newAgent()).post('/api/auth/register').send({ ...base, username: 'okname', password: 'short' })).status).toBe(400);
  });
  test('login, session, logout', async () => {
    const u = await makeUser('login');
    const agent = (await newAgent());
    expect((await agent.post('/api/auth/login').send({ username: u.username, password: 'wrong-pass' })).status).toBe(401);
    expect((await agent.get('/api/me')).status).toBe(401);
    expect((await agent.post('/api/auth/login').send({ username: u.username, password: PASSWORD })).status).toBe(200);
    expect((await agent.get('/api/me')).body.user.username).toBe(u.username);
    await agent.post('/api/auth/logout');
    expect((await agent.get('/api/me')).status).toBe(401);
  });
  test('edit profile, change password, delete account', async () => {
    const u = await makeUser('prof');
    const r = await u.agent.patch('/api/me').send({ display_name: 'New Name', bio: 'hi', status_text: 'busy' });
    expect(r.body.user.display_name).toBe('New Name');
    expect((await u.agent.post('/api/me/password').send({ current: 'nope', password: 'Another-Fine-Passphrase-7' })).status).toBe(400);
    expect((await u.agent.post('/api/me/password').send({ current: PASSWORD, password: 'Another-Fine-Passphrase-7' })).status).toBe(200);
    expect((await (await newAgent()).post('/api/auth/login').send({ username: u.username, password: 'Another-Fine-Passphrase-7' })).status).toBe(200);
    expect((await u.agent.delete('/api/me').send({ password: 'bad' })).status).toBe(400);
    expect((await u.agent.delete('/api/me').send({ password: 'Another-Fine-Passphrase-7' })).status).toBe(200);
    expect((await (await newAgent()).post('/api/auth/login').send({ username: u.username, password: 'Another-Fine-Passphrase-7' })).status).toBe(401);
  });
  test('user search and public profile', async () => {
    await makeUser('findme');
    const s = await makeUser('searcher');
    const r = await s.agent.get('/api/users/search?q=findme');
    expect(r.body.users.length).toBeGreaterThan(0);
    expect(r.body.users[0].email).toBeUndefined();
    const p = await s.agent.get(`/api/users/${r.body.users[0].id}`);
    expect(p.body.user.username).toMatch(/findme/);
  });
  test('API requires authentication', async () => {
    expect((await request(app).get('/api/chats')).status).toBe(401);
    expect((await request(app).get('/')).headers.location).toBe('/login');
  });
});
