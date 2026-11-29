// v2 regression tests: one block per finding fixed after the independent verification of v1 (F-01 to F-16).
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const sharp = require('sharp');
const crypto = require('crypto');
const { app, request, makeUser, newAgent, PASSWORD } = require('./helpers');
const { browser, enroll, members, sendFrom } = require('./browser-harness');
const config = require('../src/config');
const db = require('../src/db');
const totp = require('../src/lib/totp');
const serverCrypto = require('../src/lib/crypto');
const root = path.join(__dirname, '..');

describe('F-11: E2E signatures are checked against the pinned key, not the key the server serves', () => {
  let a, b, A, B, chat, genuine;
  beforeAll(async () => {
    a = await makeUser('fa'); b = await makeUser('fb'); A = browser(a); B = browser(b);
    await enroll(a, A); await enroll(b, B);
    chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).body.chat;
    expect((await sendFrom(b, B, chat, 'genuine from b')).status).toBe(201);
  });
  const msgs = async () => (await a.agent.get(`/api/chats/${chat.id}/messages`)).body.messages;
  const bServed = async () => (await members(a, chat.id)).members.find((m) => m.id === b.id);

  test('first sight pins the key; a genuine message verifies', async () => {
    const trust = await A.pin(a.id, await bServed());
    expect(trust.state).toBe('new');
    genuine = (await msgs()).find((m) => m.sender.id === b.id);
    expect((await A.verifyTrusted(chat.id, genuine, trust, await bServed())).v).toBe('verified');
  });

  test('server swaps b\'s keys and posts as b: forged message held, genuine one still verified, sending blocked', async () => {
    // the malicious server: an attacker key pair published as b's, then a message signed with it, posted as b
    const E = browser(b); const evil = await E.generate(); await E.install(b.id, evil);
    db.prepare('UPDATE users SET public_key = ?, sign_key = ? WHERE id = ?').run(JSON.stringify(evil.encPub), JSON.stringify(evil.signPub), b.id);
    expect((await sendFrom(b, E, chat, 'FORGED by the server')).status).toBe(201);
    const served = await bServed();
    const trust = await A.pin(a.id, served, { dryRun: true });
    expect(trust.state).toBe('changed'); // the UI blocks sending on this state
    const list = await msgs();
    const forged = list.find((m) => m.id !== genuine.id && m.sender.id === b.id);
    expect(await A.verifyMessage(chat.id, forged, served.sign_key)).toBe('ok'); // what v1 checked: it passes
    expect(await A.verifyTrusted(chat.id, forged, trust, served)).toEqual({ v: 'held', why: expect.stringMatching(/not accepted/) });
    expect((await A.verifyTrusted(chat.id, list.find((m) => m.id === genuine.id), trust, served)).v).toBe('verified');
  });

  test('accepting the new key shows new messages; messages signed before the change still verify', async () => {
    const served = await bServed();
    await A.acceptKey(a.id, served);
    const trust = await A.pin(a.id, served);
    expect(trust.state).toBe('same');
    for (const m of (await msgs()).filter((x) => x.sender.id === b.id)) expect((await A.verifyTrusted(chat.id, m, trust, served)).v).toBe('verified');
  });

  test('a key the server removes does not make pinned messages unverifiable', async () => {
    const served = await bServed();
    db.prepare('UPDATE users SET public_key = NULL, sign_key = NULL WHERE id = ?').run(b.id);
    const gone = await bServed();
    const trust = await A.pin(a.id, gone);
    expect(trust.state).toBe('gone');
    const m = (await msgs()).find((x) => x.sender.id === b.id && x.id !== genuine.id);
    expect((await A.verifyTrusted(chat.id, m, trust, gone)).v).toBe('verified');
    db.prepare('UPDATE users SET public_key = ?, sign_key = ? WHERE id = ?').run(JSON.stringify(served.public_key), JSON.stringify(served.sign_key), b.id);
  });

  test('an unsigned message is rejected, not shown as unverified', async () => {
    const m = { ...genuine, sig: null };
    expect((await A.verifyTrusted(chat.id, m, await A.pin(a.id, await bServed()), await bServed())).v).toBe('rejected');
  });
});

describe('F-12: parallel uploads cannot exceed the per-user limits', () => {
  let png;
  beforeAll(async () => {
    png = await sharp({ create: { width: 600, height: 600, channels: 3, noise: { type: 'gaussian', mean: 128, sigma: 60 } } }).png().toBuffer();
  });
  test('30 uploads at once: no more than the 20 per minute are accepted', async () => {
    const u = await makeUser('race');
    const g = (await u.agent.post('/api/chats').send({ type: 'group', name: 'race' })).body.chat;
    const res = await Promise.all(Array.from({ length: 30 }, (_, i) => u.agent.post(`/api/chats/${g.id}/uploads`).attach('files', png, `p${i}.png`)));
    const ok = res.filter((r) => r.status === 201).length;
    expect(ok).toBeLessThanOrEqual(config.uploadFilesPerMinute);
    expect(res.every((r) => r.status === 201 || r.status === 429)).toBe(true);
  });
  test('file-count quota holds under a burst', async () => {
    const old = config.uploadMaxFiles; config.uploadMaxFiles = 5;
    try {
      const u = await makeUser('quota');
      const g = (await u.agent.post('/api/chats').send({ type: 'group', name: 'quota' })).body.chat;
      const res = await Promise.all(Array.from({ length: 12 }, (_, i) => u.agent.post(`/api/chats/${g.id}/uploads`).attach('files', png, `q${i}.png`)));
      expect(res.filter((r) => r.status === 201).length).toBeLessThanOrEqual(5);
      expect(db.prepare('SELECT COUNT(*) c FROM attachments WHERE uploader_id = ?').get(u.id).c).toBeLessThanOrEqual(5);
    } finally { config.uploadMaxFiles = old; }
  });
  test('avatar changes: no more than 10 per hour under a burst', async () => {
    const u = await makeUser('avrace');
    const res = await Promise.all(Array.from({ length: 15 }, () => u.agent.post('/api/me/avatar').attach('avatar', png, 'a.png')));
    expect(res.filter((r) => r.status === 200 || r.status === 201).length).toBeLessThanOrEqual(config.uploadAvatarsPerHour);
  });
});

describe('F-02: X-Forwarded-For is ignored unless TRUST_PROXY is set', () => {
  test('default (no proxy): forged header values all count against the real IP', async () => {
    const { createApp } = require('../src/app');
    const saved = config.trustProxy, oldLimit = config.authIpLimit;
    config.trustProxy = false; const direct = createApp(); config.trustProxy = saved;
    config.authIpLimit = 3;
    db.prepare('DELETE FROM auth_throttle').run();
    try {
      const agent = request.agent(direct); const t = (await agent.get('/api/auth/csrf')).body.csrf_token;
      const tryLogin = (i) => agent.post('/api/auth/login').set('X-CSRF-Token', t).set('X-Forwarded-For', `10.9.0.${i}`).send({ username: `ghost${i}`, password: 'wrong-wrong-wrong' });
      for (let i = 0; i < 3; i++) expect((await tryLogin(i)).status).toBe(401);
      expect((await tryLogin(9)).status).toBe(429);
      expect(db.prepare("SELECT COUNT(*) c FROM auth_throttle WHERE scope = 'ip' AND key LIKE '10.9.0.%'").get().c).toBe(0);
    } finally { config.authIpLimit = oldLimit; db.prepare('DELETE FROM auth_throttle').run(); }
  });
});

describe('F-16 / F-03: registration is limited per IP and refused while signed in', () => {
  test('the 3rd account from one IP within the hour is refused (limit 2 here)', async () => {
    const old = config.registerIpPerHour; config.registerIpPerHour = 2;
    try {
      const reg = async (i) => { const ag = await newAgent(); return ag.post('/api/auth/register').set('X-Forwarded-For', '198.51.100.7').send({ username: `regl${i}${Date.now() % 1e5}`, email: `regl${i}${Date.now()}@t.test`, password: PASSWORD }); };
      expect((await reg(1)).status).toBe(201);
      expect((await reg(2)).status).toBe(201);
      const third = await reg(3);
      expect(third.status).toBe(429);
      expect(Number(third.headers['retry-after'])).toBeGreaterThan(0);
      // the limit counts before the "taken" checks, so it also slows down username/email enumeration
      const taken = await (await newAgent()).post('/api/auth/register').set('X-Forwarded-For', '198.51.100.7').send({ username: 'alice', email: 'alice@example.test', password: PASSWORD });
      expect(taken.status).toBe(429);
    } finally { config.registerIpPerHour = old; }
  });
  test('a signed-in session cannot register another account', async () => {
    const u = await makeUser('signedin');
    const r = await u.agent.post('/api/auth/register').send({ username: `second${Date.now() % 1e6}`, email: `second${Date.now()}@t.test`, password: PASSWORD });
    expect(r.status).toBe(400);
    expect((await u.agent.get('/api/me')).body.user.id).toBe(u.id);
  });
});

describe('F-05: anonymous visitors do not create stored sessions', () => {
  test('300 anonymous token requests store nothing, and login still works afterwards', async () => {
    const before = db.prepare('SELECT COUNT(*) c FROM sessions WHERE user_id IS NULL').get().c;
    for (let i = 0; i < 300; i++) expect((await request(app).get('/api/auth/csrf')).status).toBe(200);
    expect(db.prepare('SELECT COUNT(*) c FROM sessions WHERE user_id IS NULL').get().c).toBe(before);
    const u = await makeUser('anonok');
    const ag = await newAgent();
    expect((await ag.post('/api/auth/login').send({ username: u.username, password: PASSWORD })).status).toBe(200);
  });
  test('the anonymous token is bound to its signed cookie', async () => {
    const a1 = await request(app).get('/api/auth/csrf'), a2 = await request(app).get('/api/auth/csrf');
    const cookie1 = a1.headers['set-cookie'][0].split(';')[0];
    const send = (cookie, token) => request(app).post('/api/auth/login').set('Cookie', cookie).set('X-CSRF-Token', token).send({ username: 'nobody', password: 'wrong-wrong-wrong' });
    expect((await send(cookie1, a2.body.csrf_token)).status).toBe(403); // someone else's token
    expect((await send(cookie1.replace(/.$/, (c) => (c === 'A' ? 'B' : 'A')), a1.body.csrf_token)).status).toBe(403); // tampered cookie
    expect((await send(cookie1, a1.body.csrf_token)).status).toBe(401); // matching pair: CSRF passes, login fails
  });
});

describe('F-06: a password change also ends logins waiting at the MFA step', () => {
  test('the pending login cannot complete after the owner changes the password', async () => {
    const u = await makeUser('pend');
    const setup = await u.agent.post('/api/me/mfa/setup').send({ password: PASSWORD });
    const step = totp.stepAt();
    expect((await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret, step) })).status).toBe(200);
    const attacker = await newAgent();
    expect((await attacker.post('/api/auth/login').send({ username: u.username, password: PASSWORD })).body.mfa_required).toBe(true);
    expect((await u.agent.post('/api/me/password').send({ current: PASSWORD, password: 'Changed-After-Phish-2026' })).status).toBe(200);
    const r = await attacker.post('/api/auth/mfa').send({ code: totp.code(setup.body.secret, step + 1) });
    expect([401, 403]).toContain(r.status); // the waiting session is gone: "Sign in again", or its CSRF token no longer exists
    expect((await attacker.get('/api/me')).status).toBe(401);
    expect(db.prepare("SELECT COUNT(*) c FROM sessions WHERE json_extract(sess, '$.pendingMfa.userId') = ?").get(u.id).c).toBe(0);
  });
});

describe('F-14: AES-GCM tags must be 16 bytes', () => {
  test('a truncated tag is refused; the full tag decrypts', () => {
    const blob = serverCrypto.encrypt('secret text');
    expect(serverCrypto.decrypt(blob)).toBe('secret text');
    const [v, iv, tag, ct] = blob.split(':');
    const short = [v, iv, Buffer.from(tag, 'base64').subarray(0, 4).toString('base64'), ct].join(':');
    expect(serverCrypto.decrypt(short)).toBe('[unreadable]');
  });
});

describe('F-15: password forms never submit with GET', () => {
  test('every form on the login, register and profile pages posts to /nojs', () => {
    for (const v of ['login', 'register', 'profile']) {
      const html = fs.readFileSync(path.join(root, 'views', `${v}.ejs`), 'utf8');
      for (const f of html.match(/<form[^>]*>/g)) expect(f).toMatch(/method="post" action="\/nojs"/);
    }
  });
  test('/nojs answers 400 and does nothing', async () => {
    const r = await request(app).post('/nojs').type('form').send({ username: 'alice', password: 'Messenger-Demo-2026' });
    expect(r.status).toBe(400);
    expect(r.headers['set-cookie']).toBeUndefined();
  });
});

describe('F-04, F-13, F-01: deployment and repository', () => {
  test('the image runs as "node" and seeds demo accounts only with SEED_DEMO=1', () => {
    const df = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
    expect(df).toMatch(/^USER node$/m);
    expect(df).toMatch(/SEED_DEMO\\?" = 1/);
    expect(df).not.toMatch(/node src\/db\/seed\.js && node src\/server\.js/);
  });
  test('demo mode is off in production unless SEED_DEMO=1, and the login page hides the demo password then', async () => {
    const env = { ...process.env };
    try {
      process.env.NODE_ENV = 'production'; delete process.env.SEED_DEMO;
      jest.isolateModules(() => { expect(require('../src/config').demoMode).toBe(false); });
      process.env.SEED_DEMO = '1';
      jest.isolateModules(() => { expect(require('../src/config').demoMode).toBe(true); });
    } finally { process.env = env; }
    const saved = app.locals.demoMode; app.locals.demoMode = false;
    try { expect((await request(app).get('/login')).text).not.toContain('Messenger-Demo-2026'); } finally { app.locals.demoMode = saved; }
  });
  test('the common-password list is tracked by git, not ignored', () => {
    expect(fs.existsSync(path.join(root, 'src/data/common-passwords.txt'))).toBe(true);
    let ignored = true;
    try { execFileSync('git', ['-C', root, 'check-ignore', '-q', 'src/data/common-passwords.txt']); } catch { ignored = false; }
    expect(ignored).toBe(false);
  });
});

describe('F-02 (HTTPS detection): a client cannot claim HTTPS without a trusted proxy', () => {
  test('X-Forwarded-Proto is ignored when TRUST_PROXY is off', async () => {
    const { createApp } = require('../src/app');
    const saved = config.trustProxy; config.trustProxy = false; const direct = createApp(); config.trustProxy = saved;
    const r = await request(direct).get('/api/auth/csrf').set('X-Forwarded-Proto', 'https');
    expect(r.headers['strict-transport-security']).toBeUndefined();
    expect(r.headers['set-cookie'][0].startsWith('csrf=')).toBe(true);
  });
});

afterAll(() => { crypto.randomBytes(1); });
