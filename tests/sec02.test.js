// SEC-02: session timeouts, ID regeneration, device list/revocation, CSRF, cookies, Socket.IO guards
const http = require('http');
const { io: ioc } = require('socket.io-client');
const { app, request, makeUser, newAgent, PASSWORD } = require('./helpers');
const db = require('../src/db');
const totp = require('../src/lib/totp');
const sockets = require('../src/sockets');
const { sessionMiddleware } = require('../src/app');
const sessionStore = require('../src/lib/sessionStore');

const cookieOf = (agent) => agent.jar.getCookies({ domain: '127.0.0.1', path: '/', secure: false, script: false })
  .map((c) => `${c.name}=${c.value}`).join('; ');
const sidOf = (agent) => decodeURIComponent((cookieOf(agent).match(/sid=s%3A([^.;]+)/) || cookieOf(agent).match(/sid=s:([^.;]+)/) || [])[1] || '');
const login = async (username, password = PASSWORD) => { const a = await newAgent(); const r = await a.post('/api/auth/login').send({ username, password }); return { a, r }; };
const rowFor = (userId) => db.prepare('SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at').all(userId);

describe('SEC-02 timeouts (HTTP)', () => {
  test('idle timeout of 30 minutes is enforced on the server', async () => {
    const u = await makeUser('idle');
    expect((await u.agent.get('/api/me')).status).toBe(200);
    db.prepare('UPDATE sessions SET last_activity = ? WHERE user_id = ?').run(Date.now() - 29 * 60000, u.id);
    expect((await u.agent.get('/api/me')).status).toBe(200); // 29 min idle: still fine, and activity is refreshed
    db.prepare('UPDATE sessions SET last_activity = ? WHERE user_id = ?').run(Date.now() - 31 * 60000, u.id);
    expect((await u.agent.get('/api/me')).status).toBe(401);
    expect(rowFor(u.id)).toHaveLength(0);
  });
  test('absolute lifetime of 12 hours holds even for an active session', async () => {
    const u = await makeUser('abs');
    db.prepare('UPDATE sessions SET created_at = ? WHERE user_id = ?').run(Date.now() - 12 * 3600000 - 1000, u.id);
    expect((await u.agent.get('/api/me')).status).toBe(401);
  });
  test('activity keeps a session alive past the idle window', async () => {
    const u = await makeUser('active');
    for (let i = 0; i < 3; i++) {
      db.prepare('UPDATE sessions SET last_activity = ? WHERE user_id = ?').run(Date.now() - 25 * 60000, u.id);
      expect((await u.agent.get('/api/me')).status).toBe(200);
    }
  });
});

describe('SEC-02 session ID regeneration', () => {
  test('ID changes on login and on MFA completion', async () => {
    const u = await makeUser('regen');
    const a = await newAgent();
    const before = sidOf(a);
    await a.post('/api/auth/login').send({ username: u.username, password: PASSWORD });
    expect(sidOf(a)).not.toBe(before);
    // MFA
    const setup = await u.agent.post('/api/me/mfa/setup').send({ password: PASSWORD });
    const step = totp.stepAt();
    await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret, step) });
    const b = await newAgent();
    await b.post('/api/auth/login').send({ username: u.username, password: PASSWORD });
    const pending = sidOf(b);
    expect((await b.post('/api/auth/mfa').send({ code: totp.code(setup.body.secret, step + 1) })).status).toBe(200);
    expect(sidOf(b)).not.toBe(pending);
    // the pending ID is dead
    expect(db.prepare('SELECT 1 FROM sessions WHERE sid = ?').get(pending)).toBeUndefined();
  });
  test('ID changes on password change; every other session is revoked', async () => {
    const u = await makeUser('pwrev');
    const { a: other } = await login(u.username);
    const before = sidOf(u.agent);
    const r = await u.agent.post('/api/me/password').send({ current: PASSWORD, password: 'Brand-New-Passphrase-42' });
    expect(r.status).toBe(200); expect(r.body.revoked_sessions).toBe(1);
    expect(sidOf(u.agent)).not.toBe(before);
    expect((await u.agent.get('/api/me')).status).toBe(200);
    expect((await other.get('/api/me')).status).toBe(401);
  });
  test('a role change kills every session of that user (new IDs only via fresh login)', async () => {
    const admin = await makeUser('adm'); // first user overall may not be admin in this file; promote explicitly
    db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.id);
    const t = await makeUser('target');
    const { a: second } = await login(t.username);
    expect((await admin.agent.put(`/api/admin/users/${t.id}/role`).send({ role: 'moderator' })).status).toBe(200);
    expect((await t.agent.get('/api/me')).status).toBe(401);
    expect((await second.get('/api/me')).status).toBe(401);
    expect(rowFor(t.id)).toHaveLength(0);
  });
});

describe('SEC-02 devices', () => {
  test('list shows created, last seen, IP and user agent; revoke one and revoke all others', async () => {
    const u = await makeUser('dev');
    const mk = async (ua) => { const a = await newAgent(); await a.post('/api/auth/login').set('User-Agent', ua).set('X-Forwarded-For', '198.51.100.7').send({ username: u.username, password: PASSWORD }); return a; };
    const b = await mk('Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120');
    const c = await mk('Mozilla/5.0 (Android) Firefox/120');
    const list = (await u.agent.get('/api/me/sessions')).body.sessions;
    expect(list).toHaveLength(3);
    expect(list.filter((s) => s.current)).toHaveLength(1);
    const dev = list.find((s) => /Chrome/.test(s.user_agent));
    expect(dev.ip).toBe('198.51.100.7');
    expect(dev.created_at).toBeGreaterThan(0); expect(dev.last_seen).toBeGreaterThan(0);
    expect(dev.sid).toBeUndefined(); // raw session IDs are never exposed
    expect((await u.agent.delete(`/api/me/sessions/${dev.id}`)).status).toBe(200);
    expect((await b.get('/api/me')).status).toBe(401);
    expect((await c.get('/api/me')).status).toBe(200);
    const cur = list.find((s) => s.current);
    expect((await u.agent.delete(`/api/me/sessions/${cur.id}`)).status).toBe(404); // cannot revoke "this" one here
    expect((await u.agent.post('/api/me/sessions/revoke-others')).body.revoked).toBe(1);
    expect((await c.get('/api/me')).status).toBe(401);
    expect((await u.agent.get('/api/me')).status).toBe(200);
  });
  test("one user cannot see or revoke another user's sessions", async () => {
    const a = await makeUser('own'), b = await makeUser('thief');
    const mine = (await a.agent.get('/api/me/sessions')).body.sessions[0];
    expect((await b.agent.delete(`/api/me/sessions/${mine.id}`)).status).toBe(404);
    expect((await a.agent.get('/api/me')).status).toBe(200);
  });
  test('MFA change revokes other sessions', async () => {
    const u = await makeUser('mfarev');
    const { a: other } = await login(u.username);
    const setup = await u.agent.post('/api/me/mfa/setup').send({ password: PASSWORD });
    const r = await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret) });
    expect(r.status).toBe(200);
    expect((await other.get('/api/me')).status).toBe(401);
    expect((await u.agent.get('/api/me')).status).toBe(200);
  });
  test('suspension revokes every session of the user', async () => {
    const admin = await makeUser('susadm'); db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.id);
    const t = await makeUser('sustarget');
    const { a: second } = await login(t.username);
    expect((await admin.agent.post(`/api/admin/users/${t.id}/suspend`).send({ days: 1 })).status).toBe(200);
    expect((await t.agent.get('/api/me')).status).toBe(401);
    expect((await second.get('/api/me')).status).toBe(401);
    expect(rowFor(t.id)).toHaveLength(0);
  });
});

describe('SEC-02 CSRF', () => {
  test('every state-changing method is rejected without a valid token', async () => {
    const u = await makeUser('csrf');
    const raw = request.agent(app);                    // same cookie, no token
    raw.jar.setCookies(cookieOf(u.agent).split('; ').map((c) => c)); // copy session cookie
    const withCookie = (m, url) => { const r = request(app)[m](url); return r.set('Cookie', cookieOf(u.agent)); };
    for (const [m, url] of [['post', '/api/me/avatar'], ['patch', '/api/me'], ['put', '/api/me/key'], ['delete', '/api/me/avatar'], ['post', '/api/chats']]) {
      const r = await withCookie(m, url).send({});
      expect([m, url, r.status, r.body.code]).toEqual([m, url, 403, 'csrf']);
    }
    const bad = await withCookie('patch', '/api/me').set('X-CSRF-Token', 'x'.repeat(64)).send({ bio: 'x' });
    expect(bad.status).toBe(403);
    const good = await withCookie('patch', '/api/me').set('X-CSRF-Token', u.agent.csrf).send({ bio: 'ok' });
    expect(good.status).toBe(200);
  });
  test('login, register, MFA and logout are protected too; GET stays open', async () => {
    const bare = await request(app).post('/api/auth/login').send({ username: 'a', password: 'b' });
    expect(bare.status).toBe(403);
    expect((await request(app).post('/api/auth/register').send({})).status).toBe(403);
    expect((await request(app).post('/logout')).status).toBe(403);
    expect((await request(app).get('/healthz')).status).toBe(200);
  });
  test('token is per session: a token from another session is refused, and logout form accepts _csrf', async () => {
    const a = await makeUser('csrfA'), b = await makeUser('csrfB');
    const r = await a.agent.patch('/api/me').set('X-CSRF-Token', b.agent.csrf).send({ bio: 'x' });
    expect(r.status).toBe(403);
    const out = await a.agent.post('/logout').set('Accept', 'text/html').type('form').send({ _csrf: a.agent.csrf });
    expect(out.status).toBe(302);
    expect((await a.agent.get('/api/me')).status).toBe(401);
  });
  test('rendered pages carry the token (meta tag and sign-out form)', async () => {
    const u = await makeUser('csrfpage');
    const html = (await u.agent.get('/profile')).text;
    expect(html).toContain(`<meta name="csrf-token" content="${u.agent.csrf}">`);
    expect(html).toContain(`name="_csrf" value="${u.agent.csrf}"`);
    const login = (await request(app).get('/login')).text;
    expect(login).toMatch(/name="csrf-token" content="[0-9a-f]{64}"/);
  });
  test('token is renewed when the session ID rotates', async () => {
    const u = await makeUser('csrfrot');
    const old = u.agent.csrf;
    await u.agent.post('/api/me/password').send({ current: PASSWORD, password: 'Rotated-Passphrase-77' });
    expect(u.agent.csrf).not.toBe(old);
    expect((await u.agent.patch('/api/me').send({ bio: 'still works' })).status).toBe(200);
  });
});

describe('SEC-02 cookie attributes', () => {
  // v2 (F-05): anonymous visitors get a signed CSRF cookie and no stored session; the session cookie is set at sign-in.
  const register = (https) => async () => {
    const anon = request(app).get('/api/auth/csrf'); if (https) anon.set('X-Forwarded-Proto', 'https');
    const a = await anon;
    const n = (Date.now().toString(36) + Math.random().toString(36).slice(2, 6)).slice(-10);
    const reg = request(app).post('/api/auth/register').set('Cookie', a.headers['set-cookie'][0].split(';')[0]).set('X-CSRF-Token', a.body.csrf_token)
      .send({ username: `ck${n}`, display_name: 'C', email: `ck${n}@t.test`, password: 'Cookie-Attr-Passphrase-1' });
    if (https) reg.set('X-Forwarded-Proto', 'https');
    return { anon: a, reg: await reg };
  };
  test('over HTTPS: __Host- prefix, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain, plus HSTS', async () => {
    const { anon, reg } = await register(true)();
    expect(reg.status).toBe(201);
    for (const c of [anon.headers['set-cookie'].find((x) => x.startsWith('__Host-csrf=')), reg.headers['set-cookie'].find((x) => x.startsWith('__Host-sid='))]) {
      expect(c).toBeDefined();
      expect(c).toMatch(/;\s*Secure/i); expect(c).toMatch(/HttpOnly/i); expect(c).toMatch(/SameSite=Strict/i); expect(c).toMatch(/Path=\//);
      expect(c).not.toMatch(/Domain=/i);
      expect(c).toMatch(/Max-Age=43200|Expires=/);
    }
    expect(anon.headers['set-cookie'].some((x) => x.startsWith('__Host-sid='))).toBe(false); // no session for anonymous visitors
    expect(anon.headers['strict-transport-security']).toMatch(/max-age=\d+/);
  });
  test('over plain HTTP (dev): HttpOnly + SameSite=Strict, not Secure, no HSTS', async () => {
    const { anon, reg } = await register(false)();
    expect(reg.status).toBe(201);
    for (const c of [anon.headers['set-cookie'][0], reg.headers['set-cookie'].find((x) => x.startsWith('sid='))]) {
      expect(c).toBeDefined();
      expect(c).toMatch(/HttpOnly/i); expect(c).toMatch(/SameSite=Strict/i); expect(c).not.toMatch(/Secure/i);
    }
    expect(anon.headers['set-cookie'][0].startsWith('csrf=')).toBe(true);
    expect(anon.headers['strict-transport-security']).toBeUndefined();
  });
  test('a session created over HTTPS works over HTTPS and logout clears the __Host- cookie', async () => {
    const reg = await request(app).get('/api/auth/csrf').set('X-Forwarded-Proto', 'https');
    const cookie = reg.headers['set-cookie'][0].split(';')[0];
    const csrf = reg.body.csrf_token;
    const n = Date.now().toString(36);
    const r = await request(app).post('/api/auth/register').set('X-Forwarded-Proto', 'https').set('Cookie', cookie).set('X-CSRF-Token', csrf)
      .send({ username: `https${n}`.slice(0, 24), display_name: 'H', email: `h${n}@t.test`, password: 'Https-Session-Passphrase-1' });
    expect(r.status).toBe(201);
    const newCookie = r.headers['set-cookie'].find((x) => x.startsWith('__Host-sid=')).split(';')[0];
    const me = await request(app).get('/api/me').set('X-Forwarded-Proto', 'https').set('Cookie', newCookie);
    expect(me.status).toBe(200);
    const out = await request(app).post('/api/auth/logout').set('X-Forwarded-Proto', 'https').set('Cookie', newCookie).set('X-CSRF-Token', r.body.csrf_token);
    expect(out.headers['set-cookie'].join(';')).toMatch(/__Host-sid=;/);
  });
});

describe('SEC-02 Socket.IO', () => {
  let server, io, port;
  beforeAll((done) => {
    server = http.createServer(app);
    io = sockets.init(server, sessionMiddleware);
    server.listen(0, '127.0.0.1', () => { port = server.address().port; done(); });
  });
  afterAll((done) => { io.close(); server.close(done); });

  const connect = (cookie, origin, transports = ['websocket']) => new Promise((resolve) => {
    const headers = { cookie: cookie || '' }; if (origin !== null) headers.origin = origin === undefined ? `http://127.0.0.1:${port}` : origin;
    const s = ioc(`http://127.0.0.1:${port}`, { transports, extraHeaders: headers, reconnection: false, forceNew: true });
    s.on('connect', () => resolve({ ok: true, s }));
    s.on('connect_error', (e) => { s.close(); resolve({ ok: false, err: e.message }); });
  });

  test('handshake checks the Origin header', async () => {
    const u = await makeUser('sockorigin');
    const ck = cookieOf(u.agent);
    const evil = await connect(ck, 'https://evil.example');
    expect(evil.ok).toBe(false);
    const evilPoll = await connect(ck, 'https://evil.example', ['polling']);
    expect(evilPoll.ok).toBe(false);
    const same = await connect(ck);
    expect(same.ok).toBe(true); same.s.close();
    const anon = await connect('');
    expect(anon.ok).toBe(false);
  });
  test('idle timeout disconnects live sockets and refuses new handshakes', async () => {
    const u = await makeUser('sockidle');
    const ck = cookieOf(u.agent);
    const c = await connect(ck); expect(c.ok).toBe(true);
    const gone = new Promise((r) => c.s.on('disconnect', r));
    db.prepare('UPDATE sessions SET last_activity = ? WHERE user_id = ?').run(Date.now() - 31 * 60000, u.id);
    io.sweep();
    await gone;
    expect((await connect(ck)).ok).toBe(false);
  });
  test('absolute lifetime disconnects sockets too', async () => {
    const u = await makeUser('sockabs');
    const c = await connect(cookieOf(u.agent)); expect(c.ok).toBe(true);
    const gone = new Promise((r) => c.s.on('disconnect', r));
    db.prepare('UPDATE sessions SET created_at = ? WHERE user_id = ?').run(Date.now() - 13 * 3600000, u.id);
    io.sweep();
    await gone;
  });
  test('revoking a device / password change / suspension disconnect that user\'s sockets immediately', async () => {
    const u = await makeUser('sockrev');
    const { a: other } = await login(u.username);
    const c1 = await connect(cookieOf(u.agent)), c2 = await connect(cookieOf(other));
    expect(c1.ok && c2.ok).toBe(true);
    const gone2 = new Promise((r) => c2.s.on('disconnect', r));
    let c1Dropped = false; c1.s.on('disconnect', () => { c1Dropped = true; });
    const id = (await u.agent.get('/api/me/sessions')).body.sessions.find((s) => !s.current).id;
    await u.agent.delete(`/api/me/sessions/${id}`);
    await gone2;                                 // revoked device's socket is cut at once
    await new Promise((r) => setTimeout(r, 150));
    expect(c1Dropped).toBe(false);               // this device's socket stays
    // password change cuts other devices
    const { a: third } = await login(u.username);
    const c3 = await connect(cookieOf(third));
    const gone3 = new Promise((r) => c3.s.on('disconnect', r));
    await u.agent.post('/api/me/password').send({ current: PASSWORD, password: 'Socket-Rev-Passphrase-9' });
    await gone3;
    c1.s.close();
    // suspension
    const admin = await makeUser('sockadm'); db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.id);
    const t = await makeUser('socksus');
    const c4 = await connect(cookieOf(t.agent));
    const gone4 = new Promise((r) => c4.s.on('disconnect', r));
    await admin.agent.post(`/api/admin/users/${t.id}/suspend`).send({ days: 1 });
    await gone4;
  });
});
