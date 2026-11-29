// SEC-01 verification tests against the messenger (black-box over HTTP, plus read/write of the test DB).
// Usage, from the root of the checkout under test: node <this folder>/sec01.mjs <phase> <log file>
//   phase main     T-01.1-4, 6-8, 9 (part A), 10-14
//   phase lock2    T-01.9 part B: second lock (2 min); restart the server right after it
//   phase restart  T-01.9 part C: lock survived the restart; third lock lasts 4 min
//   phase pending  T-01.5: pending-MFA state expires after 5 minutes (takes about 5.5 minutes)
// TOTP codes come from oathtool (independent of the app). Harness resets of auth_throttle rows are logged as HARNESS.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import { APP, PW, TMP, version } from './common.mjs';

const BASE = process.env.BASE || 'http://localhost:3001';
const HTTPS = process.env.HTTPS_BASE || 'https://localhost:8443';
const [phase = 'main', logFile = `sec01-${phase}.txt`] = process.argv.slice(2);
const STATE = `${TMP}/sec01-state.json`;
const req = createRequire(APP + '/package.json');
const db = new (req('better-sqlite3'))(APP + '/data/messenger.db');
const bcrypt = req('bcryptjs');
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // Caddy's local CA is not trusted on purpose

const out = [];
const results = [];
const log = (s = '') => { out.push(s); console.log(s); };
const result = (id, verdict, detail) => { results.push({ id, verdict, detail }); log(`>> ${id}: ${verdict}${detail ? ' (' + detail + ')' : ''}`); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => Date.now();
const ts = Date.now().toString(36);

// ---------- HTTP client with its own cookie jar and CSRF token ----------
class Client {
  constructor(name, base = BASE, headers = {}) { this.name = name; this.base = base; this.jar = new Map(); this.csrf = ''; this.headers = headers; }
  async call(method, path, body, extra = {}) {
    const h = { Accept: 'application/json', ...this.headers, ...extra };
    if (this.jar.size) h.Cookie = [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
    if (this.csrf && method !== 'GET') h['X-CSRF-Token'] = this.csrf;
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const t0 = performance.now();
    const res = await fetch(this.base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
    const ms = performance.now() - t0;
    for (const c of res.headers.getSetCookie()) {
      const [kv] = c.split(';'); const i = kv.indexOf('='); const k = kv.slice(0, i), v = kv.slice(i + 1);
      if (!v || /expires=Thu, 01 Jan 1970/i.test(c)) this.jar.delete(k); else this.jar.set(k, v);
    }
    const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch {}
    if (json?.csrf_token) this.csrf = json.csrf_token;
    const hdr = res.headers.get('x-csrf-token'); if (hdr) this.csrf = hdr;
    return { status: res.status, json, text, ms, retryAfter: res.headers.get('retry-after'), location: res.headers.get('location') };
  }
  async init() { const r = await this.call('GET', '/api/auth/csrf'); return r; }
  async login(username, password = PW) { if (!this.csrf) await this.init(); return this.call('POST', '/api/auth/login', { username, password }); }
  async logout() { return this.call('POST', '/api/auth/logout', {}); }
}
const short = (r) => `${r.status} ${r.text.slice(0, 110).replace(/\s+/g, ' ')}${r.retryAfter ? ' [Retry-After ' + r.retryAfter + ']' : ''}`;

// ---------- TOTP from oathtool, at a chosen 30 s step ----------
const step = (ms = now()) => Math.floor(ms / 30000);
const totp = (secret, s = step()) => execFileSync('oathtool', ['--totp', '-b', secret, '--now', '@' + s * 30]).toString().trim();
async function nextStep(after) { while (step() <= after) await wait(500); return step(); }
// a step the app has not consumed yet for this user (codes are single use, the window is +-1 step)
const freshStep = (name) => nextStep(Math.max(step() - 1, user(name).mfa_last_step));

// ---------- DB helpers (test instance only) ----------
const user = (name) => db.prepare('SELECT * FROM users WHERE username = ?').get(name);
const throttleRows = (where = '1=1', ...a) => db.prepare(`SELECT scope, key, failures, lock_level, locked_until FROM auth_throttle WHERE ${where}`).all(...a);
function resetAccount(name) { const u = user(name); const n = db.prepare("DELETE FROM auth_throttle WHERE scope='account' AND key IN (?, ?)").run(u ? `u:${u.id}` : '-', `n:${name.toLowerCase()}`).changes; log(`   HARNESS: cleared ${n} account throttle row(s) for ${name}`); }
function resetIps() { const n = db.prepare("DELETE FROM auth_throttle WHERE scope='ip'").run().changes; log(`   HARNESS: cleared ${n} IP throttle row(s)`); }
const median = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };

async function register(username, password, email = `${username}@example.test`) {
  const c = new Client(username); await c.init();
  const r = await c.call('POST', '/api/auth/register', { username, email, password, display_name: username });
  return { c, r };
}

// ======================================================================
async function main() {
  const T1 = `t1_${ts}`, T1PW = `Gl4cier-Notebook-${ts}`;
  const S = {};

  // ---- T-01.13 password policy ----
  log('\n## T-01.13 password policy (criterion 6)');
  const cases = [
    ['11 characters', 'Ab3$efgh!jk', false],
    ['common: password1234', 'password1234', false],
    ['common with leet: P@ssw0rd2024!', 'P@ssw0rd2024!', false],
    ['contains the username', `p13_${ts}Zebra!42`, false],
    ['12+ random', `qT7-vLp9-${ts}-Xr`, true],
  ];
  let policyOk = true;
  for (const [label, pw, shouldPass] of cases) {
    const { r } = await register(`p13_${ts}`, pw);
    const passed = r.status === 201;
    log(`   ${label}: ${short(r)}`);
    if (passed !== shouldPass) policyOk = false;
  }
  result('T-01.13', policyOk ? 'PASS' : 'FAIL', 'four weak passwords refused, random 12+ accepted');

  // ---- T-01.7 Argon2id ----
  log('\n## T-01.7 Argon2id parameters (criterion 4)');
  const reg = await register(T1, T1PW);
  log(`   register ${T1}: ${reg.r.status}`);
  const h = user(T1).password_hash; log(`   password_hash: ${h.slice(0, 40)}...`);
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(h);
  result('T-01.7', m && +m[1] >= 19456 && +m[2] >= 2 ? 'PASS' : 'FAIL', m ? `m=${m[1]} KiB, t=${m[2]}, p=${m[3]}` : 'not argon2id');

  // ---- T-01.1 MFA setup ----
  log('\n## T-01.1 MFA setup and confirmation (criteria 1, 2)');
  const a = reg.c;
  const noPw = await a.call('POST', '/api/me/mfa/setup', {}); log(`   setup without password: ${short(noPw)}`);
  const setup = await a.call('POST', '/api/me/mfa/setup', { password: T1PW });
  S.secret = setup.json?.secret;
  log(`   setup with password: ${setup.status}, secret length ${S.secret?.length}, uri ${setup.json?.uri?.replace(/secret=[A-Z2-7]+/, 'secret=<hidden>')}, qr ${setup.json?.qr?.slice(0, 22)}...`);
  const dbSecret = user(T1).mfa_secret; log(`   DB mfa_secret is stored ${dbSecret && !dbSecret.includes(S.secret) ? 'encrypted (not the base32 secret)' : 'IN CLEAR'}: ${String(dbSecret).slice(0, 24)}...`);
  const badEnable = await a.call('POST', '/api/me/mfa/enable', { code: '000000' }); log(`   enable with wrong code: ${short(badEnable)}`);
  S.enableStep = step(); const enableCode = totp(S.secret, S.enableStep);
  const en = await a.call('POST', '/api/me/mfa/enable', { code: enableCode });
  const codes = en.json?.recovery_codes || [];
  log(`   enable with oathtool code (step ${S.enableStep}): ${en.status}, recovery codes: ${codes.length}, example format ${codes[0]?.replace(/[A-Za-z0-9]/g, 'x')}`);
  const me = await a.call('GET', '/api/me'); const meText = me.text;
  const leak = codes.some((c) => meText.includes(c)) || meText.includes(S.secret);
  log(`   GET /api/me after enable: ${me.status}; contains a recovery code or the secret: ${leak}`);
  const rows = db.prepare('SELECT code_hash, used_at FROM recovery_codes WHERE user_id = ?').all(user(T1).id);
  const plainInDb = rows.some((r) => codes.some((c) => r.code_hash.includes(c.replace(/\W/g, ''))));
  log(`   DB recovery_codes rows: ${rows.length}, hash format ${rows[0]?.code_hash.length} chars ${/^[0-9a-f]+$/.test(rows[0]?.code_hash) ? 'hex' : ''}, plaintext code found: ${plainInDb}`);
  result('T-01.1', noPw.status >= 400 && setup.status === 200 && badEnable.status >= 400 && en.status === 200 && codes.length === 10 && !leak && rows.length === 10 && !plainInDb && user(T1).mfa_enabled === 1 ? 'PASS' : 'FAIL',
    'password needed for setup, wrong code refused, 10 codes shown once, stored hashed, secret encrypted');
  S.codes = codes;

  // ---- T-01.4a replay of the enabling code ----
  log('\n## T-01.4 TOTP replay (criterion 3)');
  const p1 = new Client('pending1'); const l1 = await p1.login(T1, T1PW); log(`   login with password: ${short(l1)}`);
  const replayEnable = await p1.call('POST', '/api/auth/mfa', { code: enableCode });
  log(`   reuse the code that enabled MFA (step ${S.enableStep}, now step ${step()}): ${short(replayEnable)}`);

  // ---- T-01.3 pending MFA gate ----
  log('\n## T-01.3 pending-MFA session cannot use the API (criterion 3)');
  const probes = [['GET', '/api/me'], ['GET', '/api/chats'], ['GET', '/api/me/sessions'], ['POST', '/api/chats', { type: 'direct', userId: 3 }], ['PATCH', '/api/me', { bio: 'pwned' }], ['GET', '/api/users/search?q=a'], ['GET', '/']];
  let gated = true;
  for (const [mth, path, body] of probes) {
    const r = await p1.call(mth, path, body);
    const blocked = r.status === 401 || r.status === 403 || (r.status === 302 && /login/.test(r.location || ''));
    if (!blocked) gated = false;
    log(`   ${mth} ${path}: ${r.status}${r.location ? ' -> ' + r.location : ''} ${blocked ? 'blocked' : 'NOT BLOCKED'}`);
  }
  result('T-01.3', gated && l1.json?.mfa_required ? 'PASS' : 'FAIL', 'every API call with the pending-MFA session refused');

  // ---- T-01.4b replay of a login code ----
  const s2 = await nextStep(S.enableStep); const loginCode = totp(S.secret, s2);
  const ok2 = await p1.call('POST', '/api/auth/mfa', { code: loginCode }); log(`   new code at step ${s2}: ${short(ok2)}`);
  await p1.logout();
  const p2 = new Client('pending2'); await p2.login(T1, T1PW);
  const replay2 = await p2.call('POST', '/api/auth/mfa', { code: loginCode }); log(`   same code again after logout and new password step: ${short(replay2)}`);
  const older = await p2.call('POST', '/api/auth/mfa', { code: totp(S.secret, s2 - 1) }); log(`   code of the previous step ${s2 - 1}: ${short(older)}`);
  result('T-01.4', replayEnable.status === 401 && ok2.status === 200 && replay2.status === 401 && older.status === 401 ? 'PASS' : 'FAIL',
    'enable code, used login code and older step code all refused');
  resetAccount(T1);
  // informative: drift window
  const fut = await p2.call('POST', '/api/auth/mfa', { code: totp(S.secret, step() + 1) });
  log(`   INFO drift window: code for the NEXT step (${step() + 1}) accepted now? ${fut.status === 200 ? 'yes (+-1 step, 30 s drift, as SECURITY.md says)' : 'no: ' + short(fut)}`);
  if (fut.status === 200) await p2.logout();
  resetAccount(T1);

  // ---- T-01.6 recovery codes ----
  log('\n## T-01.6 recovery codes are single use (criterion 2)');
  const r1 = new Client('rec1'); await r1.login(T1, T1PW);
  const rc1 = await r1.call('POST', '/api/auth/mfa', { code: S.codes[0] }); log(`   login with recovery code #1: ${short(rc1)}`);
  await r1.logout();
  const r2 = new Client('rec2'); await r2.login(T1, T1PW);
  const rc1b = await r2.call('POST', '/api/auth/mfa', { code: S.codes[0] }); log(`   recovery code #1 again: ${short(rc1b)}`);
  const used = db.prepare('SELECT COUNT(*) n FROM recovery_codes WHERE user_id = ? AND used_at IS NOT NULL').get(user(T1).id).n;
  log(`   DB: ${used} code(s) marked used`);
  result('T-01.6', rc1.status === 200 && rc1b.status === 401 && used === 1 ? 'PASS' : 'FAIL', 'first use works, second refused; stored as keyed HMAC (see SECURITY.md limitation)');
  resetAccount(T1);

  // ---- T-01.2 disabling MFA needs both factors ----
  log('\n## T-01.2 disabling MFA needs the password and a fresh code (criterion 1)');
  const d = new Client('dis'); await d.login(T1, T1PW);
  const s3 = await freshStep(T1); const dl = await d.call('POST', '/api/auth/mfa', { code: totp(S.secret, s3) }); log(`   signed in: ${dl.status}`);
  const s4 = await freshStep(T1);
  const da = await d.call('POST', '/api/me/mfa/disable', { password: 'wrong-password-123', code: totp(S.secret, s4) }); log(`   right code, wrong password: ${short(da)}`);
  const db2 = await d.call('POST', '/api/me/mfa/disable', { password: T1PW, code: '123456' }); log(`   right password, wrong code: ${short(db2)}`);
  const dc = await d.call('POST', '/api/me/mfa/disable', { password: T1PW, code: totp(S.secret, s3) }); log(`   right password, the code already used to sign in: ${short(dc)}`);
  const still = user(T1).mfa_enabled; log(`   DB mfa_enabled after the attempts: ${still}`);
  result('T-01.2', dl.status === 200 && da.status >= 400 && db2.status >= 400 && dc.status >= 400 && still === 1 ? 'PASS' : 'FAIL', 'signed in first; all three refused, MFA stays on');
  resetAccount(T1);

  // ---- T-01.14 MFA brute force feeds the lock ----
  log('\n## T-01.14 failed MFA codes count towards the lock (criteria 3, 5)');
  const b = new Client('mfabrute'); await b.login(T1, T1PW);
  const st = [];
  for (let i = 1; i <= 6; i++) st.push((await b.call('POST', '/api/auth/mfa', { code: String(100000 + i) })).status);
  const goodWhileLocked = await b.call('POST', '/api/auth/mfa', { code: totp(S.secret, await freshStep(T1)) });
  const pwWhileLocked = await new Client('x').login(T1, T1PW);
  log(`   6 wrong codes: ${st.join(', ')}; valid code while locked: ${short(goodWhileLocked)}; password step while locked: ${pwWhileLocked.status}`);
  result('T-01.14', st.slice(0, 5).every((s) => s === 401) && st[5] === 429 && goodWhileLocked.status === 429 && pwWhileLocked.status === 429 ? 'PASS' : 'FAIL', 'locked after 5 wrong codes, valid code refused while locked');
  resetAccount(T1); resetIps();

  // ---- T-01.8 bcrypt -> Argon2id rehash ----
  log('\n## T-01.8 legacy bcrypt hash is rehashed on login (criterion 4)');
  db.prepare('UPDATE users SET password_hash = ? WHERE username = ?').run(bcrypt.hashSync(PW, 10), 'bob');
  log(`   HARNESS: bob's hash set to bcrypt: ${user('bob').password_hash.slice(0, 7)}...`);
  const bl = await new Client('bob').login('bob');
  const after = user('bob').password_hash; log(`   login: ${bl.status}; hash now ${after.slice(0, 32)}...`);
  result('T-01.8', bl.status === 200 && after.startsWith('$argon2id$') ? 'PASS' : 'FAIL', 'bcrypt hash replaced by Argon2id at login');

  // ---- T-01.9 part A: lock after 5 ----
  log('\n## T-01.9 lock after 5 failures, exponential back-off, survives restart (criterion 5) - part A');
  const LK = `lk_${ts}`; await register(LK, T1PW);
  const lc = new Client('lock');
  const ls = []; for (let i = 0; i < 6; i++) { const r = await lc.login(LK, 'wrong-' + i); ls.push(r.status + (r.retryAfter ? `(RA ${r.retryAfter})` : '')); }
  const right = await lc.login(LK, T1PW);
  const row = throttleRows("scope='account' AND key = ?", `u:${user(LK).id}`)[0];
  log(`   6 wrong: ${ls.join(', ')}; correct password while locked: ${short(right)}`);
  log(`   DB: lock_level ${row.lock_level}, locked for ${Math.round((row.locked_until - now()) / 1000)} s more`);
  fs.writeFileSync(STATE, JSON.stringify({ LK, pw: T1PW, T1, T1PW, secret: S.secret, lockedUntil: row.locked_until }));
  result('T-01.9a', ls.slice(0, 5).every((s) => s.startsWith('401')) && ls[5].startsWith('429') && right.status === 429 && row.lock_level === 1 ? 'PASS' : 'FAIL', 'first lock after 5 failures, about 60 s, correct password refused; restart part pending');
  resetIps();

  // ---- T-01.10 / T-01.12 enumeration ----
  log('\n## T-01.10 same response for real and unknown usernames (criterion 5)');
  const GH = `ghost_${ts}`;
  const seq = async (name) => { const c = new Client(name); const o = []; for (let i = 0; i < 6; i++) { const r = await c.login(name, 'wrong-pass-' + i); o.push(`${r.status} ${r.text}`); } return o; };
  const realSeq = await seq('erin'), fakeSeq = await seq(GH);
  const same = realSeq.every((s, i) => s === fakeSeq[i]);
  log(`   erin (real): ${realSeq.map((s) => s.slice(0, 3)).join(', ')}; ${GH} (unknown): ${fakeSeq.map((s) => s.slice(0, 3)).join(', ')}; bodies identical: ${same}`);
  // alias oracle: a locked real account is also locked under its email; an unknown name is not linked to anything
  const viaEmailReal = await new Client('e').login('erin@example.test', 'wrong');
  const viaEmailFake = await new Client('g').login(`${GH}@example.test`, 'wrong');
  log(`   INFO after the locks: erin@example.test -> ${viaEmailReal.status}; ${GH}@example.test -> ${viaEmailFake.status}`);
  resetAccount('erin'); resetAccount(GH); db.prepare("DELETE FROM auth_throttle WHERE key = ?").run(`n:${GH}@example.test`); resetIps();
  // timing: throttle rows cleared before every request so no lock interferes
  await new Client('warm').login(GH, 'x'); await new Client('warm').login('dave', 'x');
  const tr = [], tf = [];
  for (let i = 0; i < 20; i++) {
    for (const [name, arr] of [['dave', tr], [GH, tf]]) {
      db.prepare("DELETE FROM auth_throttle WHERE scope='ip' OR key IN (?, ?)").run(`u:${user('dave').id}`, `n:${GH.toLowerCase()}`);
      arr.push((await new Client('t').login(name, 'wrong-password-x')).ms);
    }
  }
  const mr = median(tr), mf = median(tf);
  log(`   timing over 20 requests each (ms): real median ${mr.toFixed(1)} [${Math.min(...tr).toFixed(0)}-${Math.max(...tr).toFixed(0)}], unknown median ${mf.toFixed(1)} [${Math.min(...tf).toFixed(0)}-${Math.max(...tf).toFixed(0)}]`);
  log('   HARNESS: dave\'s, the unknown name\'s and the IP throttle rows cleared before each timed request');
  const timingOk = Math.abs(mr - mf) < Math.max(10, 0.15 * mr);
  result('T-01.10', same && timingOk && viaEmailReal.status === 429 && viaEmailFake.status === 401 ? 'PASS WITH NOTE' : same && timingOk ? 'PASS' : 'FAIL',
    `status and body identical, median difference ${(mr - mf).toFixed(1)} ms; note: a lock set by username also applies to that account's email (an oracle only if the attacker already has both)`);

  log('\n## T-01.12 registration reveals existing accounts (criterion 5, residual)');
  const ru = await register('alice', `Zx9-unique-${ts}-pw`, `new_${ts}@example.test`);
  const re = await register(`new_${ts}`, `Zx9-unique-${ts}-pw`, 'alice@example.test');
  log(`   existing username: ${short(ru.r)}`);
  log(`   existing email: ${short(re.r)}`);
  const leaks = /taken/.test(ru.r.text) && /already registered/.test(re.r.text);
  result('T-01.12', leaks ? 'FINDING' : 'PASS', leaks ? 'registration says whether a username or email exists, with no rate limit; login itself does not leak' : 'no difference');
  resetIps();

  // ---- T-01.11 per-IP counter and X-Forwarded-For ----
  log('\n## T-01.11 per-IP counting and X-Forwarded-For (criterion 5)');
  const ipSeq = []; for (let i = 0; i < 21; i++) ipSeq.push((await new Client('ip').login(`ipn_${ts}_${i}`, 'wrong')).status);
  const firstLock = ipSeq.indexOf(429) + 1;
  log(`   21 wrong logins, different unknown usernames, no header: first 429 at attempt ${firstLock || 'never'}`);
  resetIps(); db.prepare("DELETE FROM auth_throttle WHERE key LIKE ?").run(`n:ipn_${ts}%`);
  const spoofSeq = []; for (let i = 0; i < 40; i++) spoofSeq.push((await new Client('ip', BASE, { 'X-Forwarded-For': `198.51.100.${i + 1}` }).login(`ips_${ts}_${i}`, 'wrong')).status);
  const ipKeys = throttleRows("scope='ip'").map((r) => r.key);
  log(`   40 wrong logins, a new X-Forwarded-For each time: 429 count ${spoofSeq.filter((s) => s === 429).length}; IP keys in the DB: ${ipKeys.length} (e.g. ${ipKeys.slice(0, 3).join(', ')})`);
  const acc = []; for (let i = 0; i < 6; i++) acc.push((await new Client('ip', BASE, { 'X-Forwarded-For': `203.0.113.${i + 1}` }).login('carol', 'wrong')).status);
  log(`   carol, 6 wrong logins with rotating X-Forwarded-For: ${acc.join(', ')} (account lock still holds)`);
  resetAccount('carol'); resetIps();
  const al = new Client('alice-spoof', BASE, { 'X-Forwarded-For': '203.0.113.66' }); await al.login('alice');
  const sess = await al.call('GET', '/api/me/sessions'); const cur = sess.json?.sessions?.find((x) => x.current) || sess.json?.sessions?.[0];
  log(`   alice logs in with X-Forwarded-For 203.0.113.66: Devices list shows IP ${cur?.ip}`);
  const ah = new Client('alice-https', HTTPS, { 'X-Forwarded-For': '203.0.113.77' }); await ah.login('alice');
  const sh = await ah.call('GET', '/api/me/sessions'); const curh = sh.json?.sessions?.find((x) => x.current) || sh.json?.sessions?.[0];
  log(`   same through Caddy (HTTPS proxy) with X-Forwarded-For 203.0.113.77: Devices list shows IP ${curh?.ip}`);
  const spoofable = spoofSeq.every((s) => s === 401) && cur?.ip === '203.0.113.66';
  result('T-01.11', spoofable ? 'FAIL' : 'PASS', spoofable
    ? `IP lock works at attempt ${firstLock}, but with direct access (docker-compose publishes the port, no proxy) any client can set X-Forwarded-For: the per-IP limit is bypassed and the Devices list shows a forged IP; account lock still holds`
    : 'per-IP limit not bypassed');
  resetIps();
}

async function lockRound(s, label) {
  const c = new Client('lock-' + label);
  const st = []; for (let i = 0; i < 6; i++) { const x = await c.login(s.LK, 'wrong-' + label + i); st.push(x.status + (x.retryAfter ? `(RA ${x.retryAfter})` : '')); }
  const row = throttleRows("scope='account' AND key = ?", `u:${user(s.LK).id}`)[0];
  const secs = Math.round((row.locked_until - now()) / 1000);
  log(`   5 more wrong after the previous lock ended: ${st.join(', ')}; DB lock_level ${row.lock_level}, locked for ${secs} s`);
  s.lockedUntil = row.locked_until; fs.writeFileSync(STATE, JSON.stringify(s));
  return { st, row, secs };
}
async function waitLock(s) { const left = s.lockedUntil - now(); log(`   waiting ${Math.max(0, Math.round(left / 1000)) + 2} s for the lock to end`); if (left > 0) await wait(left + 2000); }

async function lock2() {
  const s = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  log(`\n## T-01.9 part B: second lock (before the restart)`);
  await waitLock(s);
  const { row, secs } = await lockRound(s, 'b');
  result('T-01.9b', row.lock_level === 2 && secs > 100 && secs <= 120 ? 'PASS' : 'FAIL', 'second lock lasts 2 minutes (1, 2, ...)');
  resetIps();
}

async function restart() {
  const s = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  log(`\n## T-01.9 part C: after a server restart (lock expires ${new Date(s.lockedUntil).toISOString()})`);
  const r = await new Client('lockC').login(s.LK, s.pw); log(`   correct password right after the restart: ${short(r)}`);
  await waitLock(s);
  const { row, secs } = await lockRound(s, 'c');
  result('T-01.9c', r.status === 429 && row.lock_level === 3 && secs > 220 && secs <= 240 ? 'PASS' : 'FAIL', 'lock survived the restart; the third lock lasts 4 minutes (1, 2, 4)');
  resetIps();
}

async function pending() {
  const s = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  log('\n## T-01.5 pending-MFA state expires after 5 minutes (criterion 3)');
  const c = new Client('pend'); const l = await c.login(s.T1, s.T1PW); log(`   password step: ${short(l)} at ${new Date().toISOString()}`);
  await wait(5 * 60000 + 15000);
  const code = totp(s.secret, await nextStep(step()));
  const r = await c.call('POST', '/api/auth/mfa', { code }); log(`   valid fresh code after 5 min 15 s: ${short(r)}`);
  const c2 = new Client('pend2'); await c2.login(s.T1, s.T1PW);
  const ctl = await c2.call('POST', '/api/auth/mfa', { code: totp(s.secret, await nextStep(step())) }); log(`   control, new login and code at once: ${short(ctl)}`);
  result('T-01.5', r.status === 401 && ctl.status === 200 ? 'PASS' : 'FAIL', 'expired pending state refused a valid code; a fresh login works');
}

log(`SEC-01 tests, phase ${phase}, messenger ${version()}, ${new Date().toISOString()}, base ${BASE}`);
await ({ main, lock2, restart, pending })[phase]();
log('\n## Summary'); for (const r of results) log(`${r.id.padEnd(8)} ${r.verdict}`);
fs.writeFileSync(logFile, out.join('\n') + '\n');
