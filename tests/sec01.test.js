// SEC-01: Argon2id, password policy, TOTP MFA, recovery codes, persistent lock-out
const bcrypt = require('bcryptjs');
const { app, request, makeUser, PASSWORD, newAgent } = require('./helpers');
const db = require('../src/db');
const totp = require('../src/lib/totp');
const users = require('../src/models/users');
const throttle = require('../src/lib/throttle');

const login = (agent, username, password = PASSWORD) => agent.post('/api/auth/login').send({ username, password });

async function enableMfa(u) {
  const setup = await u.agent.post('/api/me/mfa/setup').send({ password: u.password });
  expect(setup.status).toBe(200);
  const step = totp.stepAt();
  const r = await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret, step) });
  expect(r.status).toBe(200);
  return { secret: setup.body.secret, codes: r.body.recovery_codes, step };
}

describe('SEC-01 password hashing and policy', () => {
  test('new passwords are hashed with Argon2id (>= 19 MiB, t >= 2)', async () => {
    const u = await makeUser('hash');
    const h = users.byId.get(u.id).password_hash;
    expect(h).toMatch(/^\$argon2id\$/);
    const m = /m=(\d+),t=(\d+)/.exec(h);
    expect(+m[1]).toBeGreaterThanOrEqual(19456);
    expect(+m[2]).toBeGreaterThanOrEqual(2);
  });
  test('legacy bcrypt hashes are rehashed to Argon2id on the next successful login', async () => {
    const u = await makeUser('legacy');
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(bcrypt.hashSync(PASSWORD, 4), u.id);
    expect(users.byId.get(u.id).password_hash).toMatch(/^\$2/);
    expect((await login((await newAgent()), u.username, 'wrong-password-xx')).status).toBe(401);
    expect(users.byId.get(u.id).password_hash).toMatch(/^\$2/); // failed login does not rehash
    expect((await login((await newAgent()), u.username)).status).toBe(200);
    expect(users.byId.get(u.id).password_hash).toMatch(/^\$argon2id\$/);
    expect((await login((await newAgent()), u.username)).status).toBe(200);
  });
  test('passwords under 12 characters or on the common list are rejected (register and change)', async () => {
    const base = { username: 'policyuser', display_name: 'P', email: 'policy@t.test' };
    const reg = async (password, extra = {}) => (await newAgent()).post('/api/auth/register').send({ ...base, password, ...extra });
    expect((await reg('Short1!')).status).toBe(400);
    expect((await reg('elevenchars')).body.error).toMatch(/12/);
    for (const common of ['password1234', 'Password123456', 'qwertyuiop12', 'iloveyou12345', 'p@ssw0rd2024!']) {
      const r = await reg(common);
      expect(r.status).toBe(400);
      expect(r.body.error).toMatch(/common/i);
    }
    expect((await reg('aaaaaaaaaaaaaaaa')).status).toBe(400);
    expect((await reg('policyuser-and-more')).body.error).toMatch(/username/);
    const u = await makeUser('chg');
    expect((await u.agent.post('/api/me/password').send({ current: u.password, password: 'welcome12345' })).status).toBe(400);
    expect((await u.agent.post('/api/me/password').send({ current: u.password, password: 'Fine-New-Passphrase-3' })).status).toBe(200);
  });
});

describe('SEC-01 TOTP, recovery codes and two-step login', () => {
  test('RFC 6238 test vector', () => {
    const secret = totp.base32encode(Buffer.from('12345678901234567890'));
    // RFC 6238 Appendix B (SHA-1): T=59s -> 94287082 (8 digits); last 6 digits are 287082
    expect(totp.code(secret, Math.floor(59 / 30))).toBe('287082');
    expect(totp.code(secret, Math.floor(1111111109 / 30))).toBe('081804');
  });
  test('enable MFA from the profile flow, recovery codes shown once and stored only as hashes', async () => {
    const u = await makeUser('mfa');
    expect((await u.agent.post('/api/me/mfa/setup').send({ password: 'wrong-password!!' })).status).toBe(400);
    const setup = await u.agent.post('/api/me/mfa/setup').send({ password: u.password });
    expect(setup.body.uri).toMatch(/^otpauth:\/\/totp\//);
    expect(setup.body.qr).toMatch(/^data:image\/png;base64,/);
    expect((await u.agent.post('/api/me/mfa/enable').send({ code: '000000' })).status).toBe(400);
    const r = await u.agent.post('/api/me/mfa/enable').send({ code: totp.code(setup.body.secret) });
    expect(r.status).toBe(200);
    expect(r.body.recovery_codes).toHaveLength(10);
    const stored = db.prepare('SELECT code_hash FROM recovery_codes WHERE user_id = ?').all(u.id);
    expect(stored).toHaveLength(10);
    for (const c of r.body.recovery_codes) {
      expect(stored.some((s) => s.code_hash.includes(c.replace(/-/g, '')))).toBe(false);
      expect(JSON.stringify(stored)).not.toContain(c);
    }
    // secret is not stored in the clear either
    expect(users.byId.get(u.id).mfa_secret).not.toContain(setup.body.secret);
    expect((await u.agent.get('/api/me')).body.user.mfa_enabled).toBe(true);
  });
  test('login with MFA is two-step: the pending session cannot use any other API', async () => {
    const u = await makeUser('twostep');
    const { secret } = await enableMfa(u);
    const a = (await newAgent());
    const first = await login(a, u.username);
    expect(first.status).toBe(200);
    expect(first.body.mfa_required).toBe(true);
    expect(first.body.user).toBeUndefined();
    for (const url of ['/api/me', '/api/chats', '/api/contacts', '/api/users/search?q=zz']) expect((await a.get(url)).status).toBe(401);
    expect((await a.post('/api/auth/mfa').send({ code: '123456' })).status).toBe(401);
    const ok = await a.post('/api/auth/mfa').send({ code: totp.code(secret, totp.stepAt() + 1) });
    expect(ok.status).toBe(200);
    expect((await a.get('/api/me')).status).toBe(200);
    // no pending session without having passed step 1
    expect((await (await newAgent()).post('/api/auth/mfa').send({ code: totp.code(secret) })).status).toBe(401);
  });
  test('a TOTP code is accepted only once (no replay inside its window)', async () => {
    const u = await makeUser('replay');
    const { secret, step } = await enableMfa(u);
    const code = totp.code(secret, step + 1);
    const a = (await newAgent()); await login(a, u.username);
    expect((await a.post('/api/auth/mfa').send({ code })).status).toBe(200);
    const b = (await newAgent()); await login(b, u.username);
    expect((await b.post('/api/auth/mfa').send({ code })).status).toBe(401);
    // the code used while enabling MFA is burned as well
    const c = (await newAgent()); await login(c, u.username);
    expect((await c.post('/api/auth/mfa').send({ code: totp.code(secret, step) })).status).toBe(401);
  });
  test('recovery codes work once each', async () => {
    const u = await makeUser('recov');
    const { codes } = await enableMfa(u);
    const a = (await newAgent()); await login(a, u.username);
    expect((await a.post('/api/auth/mfa').send({ code: codes[0] })).status).toBe(200);
    const b = (await newAgent()); await login(b, u.username);
    expect((await b.post('/api/auth/mfa').send({ code: codes[0] })).status).toBe(401);
    expect((await b.post('/api/auth/mfa').send({ code: codes[1].toLowerCase() })).status).toBe(200);
    expect((await a.get('/api/me')).body.user.recovery_codes_remaining).toBe(8);
  });
  test('disabling MFA needs the password and a current code', async () => {
    const u = await makeUser('disable');
    const { secret, step } = await enableMfa(u);
    expect((await u.agent.post('/api/me/mfa/disable').send({ password: u.password })).status).toBe(400);
    expect((await u.agent.post('/api/me/mfa/disable').send({ password: 'nope-nope-nope-1', code: totp.code(secret, step + 1) })).status).toBe(400);
    expect((await u.agent.post('/api/me/mfa/disable').send({ password: u.password, code: totp.code(secret, step + 1) })).status).toBe(200);
    expect(users.byId.get(u.id).mfa_enabled).toBe(0);
    expect(db.prepare('SELECT COUNT(*) c FROM recovery_codes WHERE user_id = ?').get(u.id).c).toBe(0);
    const a = (await newAgent());
    expect((await login(a, u.username)).body.user).toBeTruthy();
  });
});

describe('SEC-01 persistent lock-out', () => {
  const row = (scope, key) => db.prepare('SELECT * FROM auth_throttle WHERE scope = ? AND key = ?').get(scope, key);

  test('5 failures lock the account, even for the correct password; counters are in the database', async () => {
    const u = await makeUser('lock');
    for (let i = 0; i < 4; i++) expect((await login((await newAgent()), u.username, 'bad-bad-bad-bad')).status).toBe(401);
    expect(row('account', `u:${u.id}`).failures).toBe(4);
    expect((await login((await newAgent()), u.username, 'bad-bad-bad-bad')).status).toBe(401); // 5th
    const locked = await login((await newAgent()), u.username);   // correct password, but locked
    expect(locked.status).toBe(429);
    expect(locked.headers['retry-after']).toBeDefined();
    const r = row('account', `u:${u.id}`);
    expect(r.locked_until - Date.now()).toBeGreaterThan(50000);
    expect(r.locked_until - Date.now()).toBeLessThanOrEqual(60000);
  });
  test('back-off doubles (1, 2, 4 ... min) and is capped at 1 hour', async () => {
    expect([0, 1, 2, 3, 4, 5, 6, 7, 20].map(throttle.lockMinutes)).toEqual([1, 2, 4, 8, 16, 32, 60, 60, 60]);
    const u = await makeUser('backoff');
    const key = `u:${u.id}`;
    const fiveFails = async () => { for (let i = 0; i < 5; i++) await login((await newAgent()), u.username, 'bad-bad-bad-bad'); };
    await fiveFails();
    db.prepare("UPDATE auth_throttle SET locked_until = ? WHERE scope = 'account' AND key = ?").run(Date.now() - 1, key); // lock expires
    await fiveFails();
    const mins = (row('account', key).locked_until - Date.now()) / 60000;
    expect(mins).toBeGreaterThan(1.9); expect(mins).toBeLessThanOrEqual(2);
    db.prepare("UPDATE auth_throttle SET locked_until = ?, lock_level = 9 WHERE scope = 'account' AND key = ?").run(Date.now() - 1, key);
    await fiveFails();
    expect((row('account', key).locked_until - Date.now()) / 60000).toBeLessThanOrEqual(60);
    expect((row('account', key).locked_until - Date.now()) / 60000).toBeGreaterThan(59);
  });
  test('unknown usernames get exactly the same responses and are locked the same way', async () => {
    const u = await makeUser('exists');
    const shape = async (name) => {
      const out = [];
      for (let i = 0; i < 6; i++) { const r = await login((await newAgent()), name, 'bad-bad-bad-bad'); out.push([r.status, r.body.error]); }
      return out;
    };
    const real = await shape(u.username);
    const ghost = await shape('no_such_user_xyz');
    expect(ghost.slice(0, 5)).toEqual(real.slice(0, 5));
    expect(ghost[0]).toEqual([401, 'Invalid username or password']);
    expect(ghost[5][0]).toBe(429);
    expect(real[5][0]).toBe(429);
    expect(ghost[5]).toEqual(real[5]);
    expect(row('account', 'n:no_such_user_xyz')).toBeTruthy();
  });
  test('failed MFA codes are counted and lock the account; counters survive a "restart" (they live in SQLite)', async () => {
    const u = await makeUser('mfalock');
    const { secret, step } = await enableMfa(u);
    const a = (await newAgent()); await login(a, u.username);
    for (let i = 0; i < 5; i++) expect((await a.post('/api/auth/mfa').send({ code: '000000' })).status).toBe(401);
    expect(row('account', `u:${u.id}`).locked_until).toBeGreaterThan(Date.now());
    const good = await a.post('/api/auth/mfa').send({ code: totp.code(secret, step + 1) });
    expect(good.status).toBe(429);
    const fresh = (await newAgent());
    expect((await login(fresh, u.username)).status).toBe(429); // password step is locked too
  });
  test('the IP counter locks an IP after too many failures against different accounts', async () => {
    const config = require('../src/config');
    const old = config.authIpLimit; config.authIpLimit = 3;
    try {
      const ip = '203.0.113.9';
      const try1 = async (n) => (await newAgent()).post('/api/auth/login').set('X-Forwarded-For', ip).send({ username: `ghost${n}`, password: 'bad-bad-bad-bad' });
      for (let i = 0; i < 3; i++) expect((await try1(i)).status).toBe(401);
      expect((await try1(99)).status).toBe(429);
      expect(row('ip', ip)).toBeTruthy();
      // other IPs unaffected
      expect((await (await newAgent()).post('/api/auth/login').set('X-Forwarded-For', '203.0.113.10').send({ username: 'ghost', password: 'bad-bad-bad-bad' })).status).toBe(401);
    } finally { config.authIpLimit = old; }
  });
  test('a successful login clears the account counter', async () => {
    const u = await makeUser('clear');
    for (let i = 0; i < 3; i++) await login((await newAgent()), u.username, 'bad-bad-bad-bad');
    expect((await login((await newAgent()), u.username)).status).toBe(200);
    expect(row('account', `u:${u.id}`)).toBeUndefined();
  });
});
