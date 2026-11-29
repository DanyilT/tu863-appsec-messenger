// SEC-02 verification tests against the messenger (black-box over HTTP and Socket.IO, plus reads of the test DB).
// Usage, from the root of the checkout under test:
//        node <this folder>/sec02.mjs main  <log file>   T-02.4-T-02.12 on http://localhost:3001 (and https://localhost:8443)
//        node <this folder>/sec02.mjs short <log file>   T-02.1-T-02.3 on the short-timeout instance http://localhost:3002 (about 4 minutes)
import { Client, connectSocket, waitDisconnect, makeLog, openDb, publicId, short, totp, step, nextStep, wait, now, ts, version, PW } from './common.mjs';

const BASE = process.env.BASE || 'http://localhost:3001';
const HTTPS = process.env.HTTPS_BASE || 'https://localhost:8443';
const SHORT = process.env.SHORT_BASE || 'http://localhost:3002';
const [phase = 'main', logFile = `sec02-${phase}.txt`] = process.argv.slice(2);
const { log, result, save } = makeLog();
const NEWPW = `Harbour-Lantern-${ts}`;

async function main() {
  const db = openDb();
  const user = (n) => db.prepare('SELECT * FROM users WHERE username = ?').get(n);
  const row = (sid) => db.prepare('SELECT sid, user_id, created_at, last_activity, ip, user_agent FROM sessions WHERE sid = ?').get(sid);
  const C = (name, headers) => new Client(name, BASE, headers);
  const login = async (name, pw = PW, headers) => { const c = C(name, headers); const r = await c.login(name, pw); if (r.status !== 200) log(`   ! login ${name}: ${short(r)}`); return c; };
  const me = async (c) => (await c.call('GET', '/api/me')).status;

  const n = db.prepare("DELETE FROM sessions WHERE user_id IS NULL AND sess NOT LIKE '%pendingMfa%'").run().changes;
  db.prepare('DELETE FROM auth_throttle').run();
  log(`   HARNESS: removed ${n} anonymous session rows left by earlier runs (pending-MFA rows kept) and all throttle rows`);

  // ---------- T-02.8 cookie attributes ----------
  log('\n## T-02.8 session cookie attributes (criterion 6)');
  const hs = new Client('https', HTTPS); const hl = await hs.login('alice');
  const sc = hl.setCookies.find((c) => c.startsWith('__Host-sid=')) || '';
  log(`   HTTPS login: ${hl.status}; Set-Cookie: ${sc.replace(/=s%3A[^;]+/, '=<value>')}`);
  const attrs = { secure: /;\s*Secure/i.test(sc), httpOnly: /;\s*HttpOnly/i.test(sc), strict: /SameSite=Strict/i.test(sc), path: /;\s*Path=\/(;|$)/i.test(sc), noDomain: !/Domain=/i.test(sc) };
  const exp = /Expires=([^;]+)/i.exec(sc); const hours = exp ? ((Date.parse(exp[1]) - now()) / 3600000).toFixed(2) : '?';
  log(`   attributes: ${JSON.stringify(attrs)}, Expires in ${hours} h`);
  const pl = await C('plain').login('alice'); const pc = pl.setCookies.find((c) => c.startsWith('sid=')) || '';
  log(`   HTTP login: Set-Cookie: ${pc.replace(/=s%3A[^;]+/, '=<value>')}`);
  result('T-02.8', sc && Object.values(attrs).every(Boolean) ? 'PASS WITH NOTE' : 'FAIL',
    `over HTTPS: __Host-sid, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain, ${hours} h; over plain HTTP the cookie is "sid" without Secure (documented, production must use HTTPS)`);

  // ---------- T-02.9 X-Forwarded-Proto ----------
  log('\n## T-02.9 X-Forwarded-Proto from the client (criterion 6, related to F-02)');
  const xf = C('xfp', { 'X-Forwarded-Proto': 'https' }); const xl = await xf.login('alice');
  const xc = xl.setCookies.find((c) => /sid=/.test(c)) || ''; const hsts = (await xf.call('GET', '/api/me')).headers.get('strict-transport-security');
  log(`   plain HTTP + X-Forwarded-Proto: https -> Set-Cookie ${xc.split('=')[0]} ${/Secure/i.test(xc) ? 'Secure' : ''}; HSTS on a plain-HTTP response: ${hsts || 'none'}`);
  const viaCaddy = new Client('caddy-xfp', HTTPS, { 'X-Forwarded-Proto': 'http' }); const vl = await viaCaddy.login('alice');
  log(`   through Caddy with X-Forwarded-Proto: http -> Set-Cookie ${(vl.setCookies.find((c) => /sid=/.test(c)) || '').split('=')[0]} (Caddy replaces the header)`);
  result('T-02.9', 'INFO', `with direct access the client chooses which cookie mode the app uses (${xc.split('=')[0]}); no direct security gain found, same root cause as F-02`);

  // ---------- T-02.4 session ID regeneration ----------
  log('\n## T-02.4 new session ID on login, MFA completion and rotation (criterion 2)');
  // v2 (F-05) stores no session before sign-in, so the 'anonymous sid' can be null there
  const sh = (x) => (x ? `${x.slice(0, 8)}...` : 'none (no session before sign-in)');
  const r4 = C('r4'); await r4.init(); const anon = r4.sid(); await r4.login('alice'); const after = r4.sid();
  log(`   alice: anonymous sid ${sh(anon)} -> after login ${sh(after)}; anonymous row still in DB: ${!!anon && !!row(anon)}`);
  // fixation: the attacker gets an anonymous session and plants its cookie in the victim's browser
  const att = C('attacker'); await att.init(); const planted = att.cookieHeader();
  const vic = C('victim'); vic.jar = new Map(att.jar); vic.csrf = att.csrf; await vic.call('POST', '/api/auth/login', { username: 'bob', password: PW });
  const fix = await att.call('GET', '/api/me', undefined, { Cookie: planted });
  log(`   fixation: victim logs in with a planted session cookie; sid changed: ${vic.sid() !== att.sid()}; attacker's planted cookie -> GET /api/me ${fix.status}`);
  // MFA user: anonymous -> password step -> MFA step
  const MU = `m2_${ts}`; const mu = C(MU); await mu.init();
  await mu.call('POST', '/api/auth/register', { username: MU, email: `${MU}@example.test`, password: PW + '-x', display_name: MU });
  const su = await mu.call('POST', '/api/me/mfa/setup', { password: PW + '-x' }); const secret = su.json.secret;
  await mu.call('POST', '/api/me/mfa/enable', { code: totp(secret) });
  const m4 = C('m4'); await m4.init(); const s0 = m4.sid(); await m4.login(MU, PW + '-x'); const s1 = m4.sid(); const p1 = m4.cookieHeader();
  const s1step = await nextStep(step()); await m4.call('POST', '/api/auth/mfa', { code: totp(secret, s1step) }); const s2 = m4.sid();
  const oldPending = await m4.call('GET', '/api/me', undefined, { Cookie: p1 });
  log(`   MFA user: anonymous ${sh(s0)} -> password step ${s1.slice(0, 8)}... -> MFA done ${s2.slice(0, 8)}...; pending-step cookie afterwards -> GET /api/me ${oldPending.status}`);
  // rotation on password change
  const rp = await login('carol'); const before = rp.sid(); const oldCk = rp.cookieHeader();
  const ch = await rp.call('POST', '/api/me/password', { current: PW, password: NEWPW }); const rotated = rp.sid();
  const oldUse = await rp.call('GET', '/api/me', undefined, { Cookie: oldCk });
  log(`   carol changes her password: ${ch.status}; sid ${before.slice(0, 8)}... -> ${rotated.slice(0, 8)}...; old cookie -> ${oldUse.status}; new cookie -> ${await me(rp)}`);
  await rp.call('POST', '/api/me/password', { current: NEWPW, password: PW }); log('   (password changed back)');
  result('T-02.4', anon !== after && (!anon || !row(anon)) && fix.status === 401 && s0 !== s1 && s1 !== s2 && oldPending.status === 401 && before !== rotated && oldUse.status === 401 ? 'PASS' : 'FAIL',
    'new ID on login and on the MFA step, planted cookie useless after login, ID rotated on password change (role change: see T-02.6d)');

  // ---------- T-02.11 logout ----------
  log('\n## T-02.11 logout ends the session on the server (criteria 1, 3)');
  const lo = await login('alice'); const loSid = lo.sid(); const loCk = lo.cookieHeader();
  const out = await lo.logout(); const replay = await C('replay').call('GET', '/api/me', undefined, { Cookie: loCk });
  log(`   logout: ${out.status}; replay of the old cookie -> ${replay.status}; DB row exists: ${!!row(loSid)}`);
  result('T-02.11', out.status === 200 && replay.status === 401 && !row(loSid) ? 'PASS' : 'FAIL', 'old cookie refused after logout, row deleted');

  // ---------- T-02.5 devices ----------
  log('\n## T-02.5 Devices list, revoke one, revoke all others (criterion 3)');
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(user('alice').id); log('   HARNESS: removed alice\'s earlier test sessions');
  const A = await login('alice', PW, { 'User-Agent': 'Device-A (test)' }); const B = await login('alice', PW, { 'User-Agent': 'Device-B (test)' });
  const sB = await connectSocket(B);
  const list = (await A.call('GET', '/api/me/sessions')).json.sessions;
  log(`   list as A: ${list.length} sessions; fields of the first: ${Object.keys(list[0]).join(', ')}`);
  for (const s of list) log(`     id ${s.id} current=${s.current} ip=${s.ip} ua="${s.user_agent}" created=${new Date(s.created_at).toISOString()} last_seen=${new Date(s.last_seen).toISOString()}`);
  const rawLeak = list.some((s) => s.id === A.sid() || s.id === B.sid());
  const idB = publicId(B.sid()), idA = publicId(A.sid());
  const bob = await login('bob'); const bobDel = await bob.call('DELETE', `/api/me/sessions/${idB}`);
  log(`   bob tries to revoke alice's session B: ${short(bobDel)}; B afterwards: ${await me(B)}`);
  const selfDel = await A.call('DELETE', `/api/me/sessions/${idA}`); log(`   A revokes its own session through the list: ${short(selfDel)}`);
  const t0 = now(); const del = await A.call('DELETE', `/api/me/sessions/${idB}`); const lat = await waitDisconnect(sB, t0);
  log(`   A revokes B: ${del.status}; B -> GET /api/me ${await me(B)}; B's socket (connected ${sB.ok}) dropped after ${lat} ms`);
  const Cc = await login('alice', PW, { 'User-Agent': 'Device-C' }); const D = await login('alice', PW, { 'User-Agent': 'Device-D' }); const sD = await connectSocket(D);
  const t1 = now(); const ro = await A.call('POST', '/api/me/sessions/revoke-others', {}); const latD = await waitDisconnect(sD, t1);
  log(`   A revokes all others: ${short(ro)}; C -> ${await me(Cc)}, D -> ${await me(D)}, D's socket dropped after ${latD} ms; A -> ${await me(A)}`);
  result('T-02.5', list.length === 2 && list.every((s) => s.created_at && s.last_seen && s.ip && s.user_agent) && !rawLeak && bobDel.status === 404 && selfDel.status === 404 &&
    del.status === 200 && lat !== null && ro.json?.revoked === 2 && latD !== null ? 'PASS' : 'FAIL', 'list has created, last seen, IP, user agent; raw IDs never shown; revoke one and all others work, sockets cut; another user cannot revoke');

  // ---------- T-02.6 events that revoke other sessions ----------
  log('\n## T-02.6 password, MFA, suspension and role changes end other sessions (criterion 4)');
  const trial = async (label, victim, action) => {
    const V = await login(victim); const sV = await connectSocket(V);
    const t = now(); const r = await action(); const l = await waitDisconnect(sV, t);
    const st = await me(V); log(`   ${label}: action ${r.status}; other session -> ${st}; its socket (connected ${sV.ok}) dropped after ${l} ms`);
    return st === 401 && l !== null && r.status === 200;
  };
  const okPw = await trial('a) alice changes her password', 'alice', () => A.call('POST', '/api/me/password', { current: PW, password: NEWPW }));
  await A.call('POST', '/api/me/password', { current: NEWPW, password: PW });
  // MFA enable and disable on a fresh user
  const M3 = `m3_${ts}`; const m3 = C(M3); await m3.init();
  await m3.call('POST', '/api/auth/register', { username: M3, email: `${M3}@example.test`, password: PW, display_name: M3 });
  const s3 = (await m3.call('POST', '/api/me/mfa/setup', { password: PW })).json.secret;
  const okEn = await trial('b) MFA turned on', M3, () => m3.call('POST', '/api/me/mfa/enable', { code: totp(s3) }));
  const used = step();
  const V3 = C('v3'); await V3.login(M3); const v3s = await nextStep(used); await V3.call('POST', '/api/auth/mfa', { code: totp(s3, v3s) }); const sV3 = await connectSocket(V3);
  const dStep = await nextStep(v3s); const tD = now(); const dis = await m3.call('POST', '/api/me/mfa/disable', { password: PW, code: totp(s3, dStep) }); const lD = await waitDisconnect(sV3, tD);
  const okDis = dis.status === 200 && (await me(V3)) === 401 && lD !== null;
  log(`   c) MFA turned off: action ${dis.status}; other session -> ${await me(V3)}; its socket dropped after ${lD} ms`);
  const admin = await login('admin');
  const dave = user('dave').id, erin = user('erin').id;
  const okSus = await trial('d) admin suspends dave', 'dave', () => admin.call('POST', `/api/admin/users/${dave}/suspend`, { days: 1, reason: 'test T-02.6' }));
  const dl = await C('dave2').login('dave'); log(`      dave logs in while suspended: ${short(dl)}`);
  await admin.call('POST', `/api/admin/users/${dave}/unsuspend`, {});
  const okRole = await trial('e) admin makes erin a moderator', 'erin', () => admin.call('PUT', `/api/admin/users/${erin}/role`, { role: 'moderator' }));
  await admin.call('PUT', `/api/admin/users/${erin}/role`, { role: 'user' }); log('      (dave unsuspended, erin back to user)');
  // edge: a session paused at the MFA step is not tied to the user in the sessions table
  const P = C('pend'); await P.login(MU, PW + '-x');
  const owner = C('owner'); await owner.login(MU, PW + '-x'); const os = await nextStep(step()); await owner.call('POST', '/api/auth/mfa', { code: totp(secret, os) });
  const pwc = await owner.call('POST', '/api/me/password', { current: PW + '-x', password: NEWPW });
  const ps = await nextStep(os); const pm = await P.call('POST', '/api/auth/mfa', { code: totp(secret, ps) });
  log(`   f) ${MU} has a second login waiting at the MFA step; the owner changes the password (${pwc.status}); the waiting login then sends a valid code -> ${short(pm)}`);
  result('T-02.6', okPw && okEn && okDis && okSus && okRole ? (pm.status === 200 ? 'PASS WITH NOTE' : 'PASS') : 'FAIL',
    `all five events end the other session and drop its socket within ms${pm.status === 200 ? '; but a login waiting at the MFA step survives a password change and completes afterwards (F-06)' : ''}`);

  // ---------- T-02.7 CSRF ----------
  log('\n## T-02.7 CSRF token on every state-changing request (criterion 5)');
  const K = await login('alice'); const bobK = await login('bob');
  const bioBefore = user('alice').bio;
  const cases = [
    ['no token', () => K.call('PATCH', '/api/me', { bio: 'csrf-a' }, { 'X-CSRF-Token': null })],
    ['altered token', () => K.call('PATCH', '/api/me', { bio: 'csrf-b' }, { 'X-CSRF-Token': K.csrf.slice(0, -1) + (K.csrf.endsWith('0') ? '1' : '0') })],
    ["bob's token with alice's cookie", () => K.call('PATCH', '/api/me', { bio: 'csrf-c' }, { 'X-CSRF-Token': bobK.csrf })],
    ['cross-site form POST (Origin evil, form-encoded, no token)', () => K.call('POST', '/api/chats', { type: 'group', name: 'csrf-d' }, { 'X-CSRF-Token': null, Origin: 'http://evil.localhost:8000', 'Sec-Fetch-Site': 'cross-site' }, { form: true })],
    ['DELETE without token', () => K.call('DELETE', '/api/me/avatar', {}, { 'X-CSRF-Token': null })],
    ['logout without token', () => K.call('POST', '/api/auth/logout', {}, { 'X-CSRF-Token': null })],
  ];
  const pre = C('pre'); await pre.init(); const preTok = pre.csrf; await pre.login('alice');
  cases.push(['token from before login', () => pre.call('PATCH', '/api/me', { bio: 'csrf-e' }, { 'X-CSRF-Token': preTok })]);
  cases.push(['login without token', () => C('nologin').call('POST', '/api/auth/login', { username: 'alice', password: PW })]);
  let allBlocked = true;
  for (const [label, f] of cases) { const r = await f(); if (r.status !== 403) allBlocked = false; log(`   ${label}: ${short(r)}`); }
  const good = await K.call('PATCH', '/api/me', { bio: bioBefore }); log(`   control, correct token: ${good.status}`);
  const formOk = await K.call('PATCH', '/api/me', { bio: bioBefore, _csrf: K.csrf }, { 'X-CSRF-Token': null }, { form: true }); log(`   INFO token in a form field _csrf: ${formOk.status}`);
  const cors = await K.call('GET', '/api/me', undefined, { Origin: 'http://evil.localhost:8000' });
  const pf = await K.call('OPTIONS', '/api/me', undefined, { Origin: 'http://evil.localhost:8000', 'Access-Control-Request-Method': 'PATCH', 'Access-Control-Request-Headers': 'x-csrf-token' });
  log(`   cross-origin read of the token: Access-Control-Allow-Origin on GET: ${cors.headers.get('access-control-allow-origin') || 'none'}; on preflight: ${pf.status} ${pf.headers.get('access-control-allow-origin') || 'none'}`);
  log(`   tokens differ between two sessions of alice: ${K.csrf !== pre.csrf}; bio unchanged by the attacks: ${user('alice').bio === bioBefore}`);
  result('T-02.7', allBlocked && good.status === 200 && !cors.headers.get('access-control-allow-origin') && user('alice').bio === bioBefore ? 'PASS' : 'FAIL',
    'all 8 forged or token-less requests refused with 403, no CORS, token per session and changed at login');

  // ---------- T-02.10 Socket.IO Origin ----------
  log('\n## T-02.10 Socket.IO handshake checks Origin (criterion 5)');
  const Z = await login('alice');
  const sockCases = [
    ['same origin, websocket', {}, true],
    ['evil origin, websocket', { origin: 'http://evil.localhost:8000' }, false],
    ['evil origin, polling', { origin: 'http://evil.localhost:8000', transport: 'polling' }, false],
    ['origin "null"', { origin: 'null' }, false],
    ['look-alike origin http://localhost:3001.evil.test', { origin: 'http://localhost:3001.evil.test' }, false],
    ['no Origin, no Sec-Fetch-Site (non-browser client)', { origin: null }, true],
    ['no Origin, Sec-Fetch-Site: cross-site (polling)', { origin: null, secFetchSite: 'cross-site', transport: 'polling' }, false],
    ['same origin, no cookie', { cookie: '' }, false],
  ];
  let sockOk = true;
  for (const [label, opts, expect] of sockCases) {
    const s = await connectSocket(Z, opts); if (s.ok !== expect) sockOk = false;
    log(`   ${label}: ${s.ok ? 'connected' : 'refused (' + s.error + ')'}${s.ok !== expect ? '  <-- unexpected' : ''}`); s.socket.close();
  }
  result('T-02.10', sockOk ? 'PASS' : 'FAIL', 'foreign, null and look-alike origins refused; no cookie refused; a client without Origin is accepted (non-browser, as documented)');

  // ---------- T-02.12 anonymous-session cap ----------
  log('\n## T-02.12 anonymous session cap per IP can lock others out of the login page (criterion 5, availability)');
  const VIC = '192.0.2.10';
  const v1 = await C('victim-ip', { 'X-Forwarded-For': VIC, Accept: 'text/html' }).call('GET', '/login', undefined, { Accept: 'text/html' });
  let made = 0, first429 = 0;
  for (let i = 0; i < 205; i++) { const r = await C('flood', { 'X-Forwarded-For': VIC }).call('GET', '/api/auth/csrf'); if (r.status === 200) made++; else if (!first429) first429 = i + 1; }
  const v2 = await C('victim-ip2', { 'X-Forwarded-For': VIC }).call('GET', '/login', undefined, { Accept: 'text/html' });
  const v3 = await C('victim-ip3', { 'X-Forwarded-For': VIC }).login('alice');
  log(`   victim IP ${VIC} opens /login: ${v1.status}; 205 token requests from the same IP: ${made} sessions made, first 429 at request ${first429}`);
  log(`   victim afterwards: GET /login -> ${v2.status} ${v2.text.slice(0, 40)}; login -> ${short(v3)}`);
  const nd = db.prepare('DELETE FROM sessions WHERE user_id IS NULL AND ip = ?').run(VIC).changes; log(`   HARNESS: removed the ${nd} flood sessions`);
  result('T-02.12', v2.status === 429 ? 'FINDING' : 'PASS', v2.status === 429
    ? 'after 200 token requests from one IP, every visitor from that IP gets 429 on the login page for an hour; with F-02 the attacker can pick the victim\'s IP, and behind a NAT any user can do it'
    : 'not reproduced');
}

async function shortPhase() {
  const db = openDb('data-short/messenger.db');
  const row = (sid) => db.prepare('SELECT created_at, last_activity FROM sessions WHERE sid = ?').get(sid);
  const C = (name) => new Client(name, SHORT);
  log('\n## Short-timeout instance: idle 60 s, absolute 180 s');
  const t0 = now(); const el = () => ((now() - t0) / 1000).toFixed(0) + ' s';

  const idle = C('idle'); await idle.login('alice'); const idleSid = idle.sid(); log(`   [${el()}] idle client logged in: ${(await idle.call('GET', '/api/me')).status}`);
  const keep = C('keep'); await keep.login('bob');
  const abs = C('abs'); await abs.login('carol'); const absStart = now();
  const sockIdleC = C('sock-idle'); await sockIdleC.login('dave'); const sockIdle = await connectSocket(sockIdleC); const sockIdleStart = now();
  const sockActC = C('sock-act'); await sockActC.login('erin'); const sockAct = await connectSocket(sockActC); const sockActStart = now();
  log(`   [${el()}] sockets: idle (dave) ${sockIdle.ok}, active (erin, typing every 15 s) ${sockAct.ok}`);
  const typing = setInterval(() => sockAct.socket.connected && sockAct.socket.emit('typing', { chatId: 1, typing: true }), 15000);

  // T-02.1 idle + control, T-02.2 absolute: poll every 15 s
  let idleAt = null, keepFail = null, absAt = null;
  while (now() - t0 < 230000) {
    await wait(15000);
    if (now() - t0 > 65000 && idleAt === null) { const s = (await idle.call('GET', '/api/me')).status; log(`   [${el()}] idle client (silent for ${el()}) -> ${s}; DB row exists: ${!!row(idleSid)}`); idleAt = s; }
    if (keepFail === null && now() - t0 < 160000) { const s = (await keep.call('GET', '/api/me')).status; if (s !== 200) keepFail = el(); }
    if (absAt === null) { const s = (await abs.call('GET', '/api/me')).status; if (s !== 200) { absAt = (now() - absStart) / 1000; log(`   [${el()}] active client (carol, request every 15 s) first refused after ${absAt.toFixed(0)} s`); } }
    if (sockIdle.disconnectedAt && !sockIdle.logged) { sockIdle.logged = 1; log(`   [${el()}] idle socket dropped after ${((sockIdle.disconnectedAt - sockIdleStart) / 1000).toFixed(0)} s (${sockIdle.reason})`); }
    if (sockAct.disconnectedAt && !sockAct.logged) { sockAct.logged = 1; log(`   [${el()}] active socket dropped after ${((sockAct.disconnectedAt - sockActStart) / 1000).toFixed(0)} s (${sockAct.reason})`); }
    if (idleAt !== null && absAt !== null && sockIdle.disconnectedAt && sockAct.disconnectedAt) break;
  }
  clearInterval(typing);
  log(`   control client (bob, request every 15 s) stayed signed in past the idle limit: ${keepFail === null ? 'yes, until 160 s' : 'no, refused at ' + keepFail}`);
  result('T-02.1', idleAt === 401 && keepFail === null ? 'PASS' : 'FAIL', 'a session silent for more than the idle limit is refused and deleted; an active one stays');
  result('T-02.2', absAt !== null && absAt >= 175 && absAt <= 200 ? 'PASS' : 'FAIL', `an active session ends at the absolute limit (${absAt?.toFixed(0)} s for 180 s)`);
  const si = sockIdle.disconnectedAt ? (sockIdle.disconnectedAt - sockIdleStart) / 1000 : null, sa = sockAct.disconnectedAt ? (sockAct.disconnectedAt - sockActStart) / 1000 : null;
  result('T-02.3', si !== null && si >= 55 && si <= 95 && sa !== null && sa >= 175 && sa <= 215 ? 'PASS' : 'FAIL',
    `idle socket dropped after ${si?.toFixed(0)} s (limit 60 s + up to 30 s sweep), active socket after ${sa?.toFixed(0)} s (absolute 180 s)`);
  sockIdle.socket.close(); sockAct.socket.close();
}

log(`SEC-02 tests, phase ${phase}, messenger ${version()}, ${new Date().toISOString()}`);
await ({ main, short: shortPhase })[phase]();
save(logFile);
process.exit(0);
