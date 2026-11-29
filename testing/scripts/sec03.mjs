// SEC-03 verification tests against the messenger: authorisation of every route and socket event.
// Usage, from the root of the checkout under test: node <this folder>/sec03.mjs <log file>     (main instance, http://localhost:3001; about 1 minute)
// Seeded data used: DM 1 (alice, bob), DM 2 (alice, carol), group 3 "Weekend Hikers" (alice owner, bob admin,
// carol, dave), group 4 "Open Lounge" (everyone). New groups and users are made per run; blocks, roles and
// suspensions made here are undone at the end. DB writes for set-up are logged as HARNESS.
import { webcrypto as wc } from 'node:crypto';
import { createRequire } from 'node:module';
import { Client, connectSocket, makeLog, openDb, short, wait, now, ts, version, PW, APP } from './common.mjs';

const BASE = process.env.BASE || 'http://localhost:3001';
const [logFile = 'sec03.txt'] = process.argv.slice(2);
const { log, result, save } = makeLog();
const db = openDb();
const sharp = createRequire(APP + '/package.json')('sharp');
const uid = (n) => db.prepare('SELECT id FROM users WHERE username = ?').get(n)?.id;
const median = (a) => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };

// expectation helper: logs one line, returns true when the status is one of `ok`
function chk(label, r, ok) {
  const pass = [].concat(ok).includes(r.status);
  log(`   ${pass ? 'ok ' : 'BAD'} ${label}: ${short(r)}`);
  return pass;
}
async function login(name, pw = PW) { const c = new Client(name, BASE); const r = await c.login(name, pw); if (r.status !== 200) log(`   ! login ${name}: ${short(r)}`); return c; }
async function upload(c, path, field, buf, filename, mime) {
  const fd = new FormData(); fd.append(field, new Blob([buf], { type: mime }), filename);
  const res = await fetch(BASE + path, { method: 'POST', headers: { Cookie: c.cookieHeader(), 'X-CSRF-Token': c.csrf, Accept: 'application/json' }, body: fd });
  const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json, retryAfter: null };
}
/** Collect socket events of one type for `ms`. */
function listen(sock, ev) { const got = []; sock.socket.on(ev, (p) => got.push(p)); return got; }

async function run() {
  const nA = db.prepare("DELETE FROM sessions WHERE user_id IS NULL AND sess NOT LIKE '%pendingMfa%'").run().changes;
  db.prepare('DELETE FROM auth_throttle').run();
  log(`   HARNESS: removed ${nA} anonymous session rows and all throttle rows left by earlier runs`);
  const png = await sharp({ create: { width: 32, height: 32, channels: 3, background: '#3366cc' } }).png().toBuffer();
  const U = Object.fromEntries(['admin', 'mod', 'alice', 'bob', 'carol', 'dave', 'erin', 'troll'].map((n) => [n, uid(n)]));
  let alice = await login('alice'), bob = await login('bob'), carol = await login('carol'), dave = await login('dave'), erin = await login('erin');
  let mod = await login('mod'), admin = await login('admin');

  // ======================= T-03.9 anonymous and plain users on protected routes =======================
  log('\n## T-03.9 anonymous visitors and plain users (criteria 1, 4)');
  const anon = new Client('anon', BASE); await anon.init();
  const anonRoutes = [
    ['GET', '/api/me'], ['PATCH', '/api/me', {}], ['POST', '/api/me/password', {}], ['GET', '/api/me/sessions'], ['POST', '/api/me/mfa/setup', {}], ['PUT', '/api/me/key', {}], ['GET', '/api/me/notifications'], ['DELETE', '/api/me', {}],
    ['GET', '/api/users/search?q=al'], ['GET', `/api/users/${U.alice}`], ['POST', `/api/users/${U.alice}/block`, {}], ['DELETE', `/api/users/${U.alice}/block`, {}],
    ['GET', '/api/contacts'], ['POST', '/api/contacts/request', { userId: U.alice }],
    ['GET', '/api/chats'], ['POST', '/api/chats', { type: 'direct', userId: U.alice }], ['GET', '/api/chats/1'], ['GET', '/api/chats/1/messages'], ['POST', '/api/chats/1/messages', { body: 'x' }], ['DELETE', '/api/chats/3', {}],
    ['PATCH', '/api/messages/1', { body: 'x' }], ['POST', '/api/messages/1/reactions', { emoji: 'x' }], ['GET', '/api/attachments/1'],
    ['POST', '/api/reports', { userId: U.alice, reason: 'xxx' }], ['GET', '/api/moderation/reports'], ['GET', '/api/admin/users'], ['PUT', `/api/admin/users/${U.alice}/role`, { role: 'admin' }],
  ];
  let anonOk = true;
  for (const [m, p, b] of anonRoutes) anonOk = chk(`anonymous ${m} ${p}`, await anon.call(m, p, b), 401) && anonOk;
  for (const p of ['/', '/people', '/profile', '/u/alice', '/moderation', '/admin']) {
    const r = await anon.call('GET', p, undefined, { Accept: 'text/html' }); const ok = r.status === 302 && /\/login/.test(r.location || '');
    log(`   ${ok ? 'ok ' : 'BAD'} anonymous page ${p}: ${r.status} -> ${r.location}`); anonOk = anonOk && ok;
  }
  let userOk = true;
  for (const [m, p, b] of [['GET', '/api/moderation/reports'], ['POST', '/api/moderation/reports/1/dismiss', {}], ['POST', '/api/moderation/reports/1/suspend', { days: 1 }], ['GET', '/api/admin/stats'], ['GET', '/api/admin/users'], ['GET', `/api/admin/users/${U.bob}`],
    ['PUT', `/api/admin/users/${U.alice}/role`, { role: 'admin' }], ['POST', `/api/admin/users/${U.bob}/suspend`, { days: 1 }], ['DELETE', `/api/admin/users/${U.troll}`, {}], ['DELETE', '/api/admin/groups/4', {}]]) userOk = chk(`alice (user) ${m} ${p}`, await alice.call(m, p, b), 403) && userOk;
  for (const p of ['/moderation', '/admin']) userOk = chk(`alice (user) page ${p}`, await alice.call('GET', p, undefined, { Accept: 'text/html' }), 403) && userOk;
  result('T-03.9', anonOk && userOk ? 'PASS' : 'FAIL', `${anonRoutes.length} API routes and 6 pages refused to anonymous visitors (401, pages redirect to /login); 12 staff routes and pages refused to a plain user (403)`);

  // ======================= T-03.1 IDOR matrix =======================
  log('\n## T-03.1 IDOR: carol swaps in IDs from the alice-bob DM (chat 1) (criterion 2)');
  const up = await upload(alice, '/api/chats/1/uploads', 'files', png, 'secret-plan.png', 'image/png');
  const A = up.json?.attachments?.[0]?.id;
  const sent = await alice.call('POST', '/api/chats/1/messages', { body: `attachment for T-03.1 ${ts}`, attachmentIds: [A] });
  const M = sent.json?.message?.id;
  log(`   set-up: alice uploads an image to chat 1 (${up.status}, attachment ${A}) and sends it (${sent.status}, message ${M}); bob reads it: ${(await bob.call('GET', `/api/attachments/${A}`)).status}`);
  const before = JSON.stringify(db.prepare('SELECT id, body, edited_at, deleted_at FROM messages WHERE chat_id = 1 ORDER BY id').all()) + JSON.stringify(db.prepare('SELECT * FROM chat_members WHERE chat_id = 1').all()) + JSON.stringify(db.prepare('SELECT * FROM pins WHERE chat_id = 1').all()) + JSON.stringify(db.prepare('SELECT * FROM reactions WHERE message_id = ?').all(M));
  const NX = 999999;
  const routes = [
    ['GET', '/api/chats/{c}'], ['PATCH', '/api/chats/{c}', { name: 'x' }], ['POST', '/api/chats/{c}/members', { userIds: [U.carol] }], ['DELETE', `/api/chats/{c}/members/${U.alice}`, {}],
    ['PUT', `/api/chats/{c}/members/${U.alice}/role`, { role: 'admin' }], ['POST', '/api/chats/{c}/leave', {}], ['POST', '/api/chats/{c}/transfer', { userId: U.carol }], ['DELETE', '/api/chats/{c}', {}],
    ['PUT', '/api/chats/{c}/mute', { muted: true }], ['POST', '/api/chats/{c}/read', { upTo: 1 }], ['GET', '/api/chats/{c}/messages'], ['GET', '/api/chats/{c}/pins'], ['GET', '/api/chats/{c}/search?q=at'],
    ['POST', '/api/chats/{c}/messages', { body: 'idor' }],
    ['PATCH', '/api/messages/{m}', { body: 'x' }], ['DELETE', '/api/messages/{m}', {}], ['POST', '/api/messages/{m}/reactions', { emoji: 'x' }], ['PUT', '/api/messages/{m}/pin', {}], ['DELETE', '/api/messages/{m}/pin', {}],
    ['GET', '/api/attachments/{a}'], ['POST', '/api/reports', { messageId: '{m}', reason: 'idor test' }],
  ];
  let idorOk = true; const fill = (s, v) => s.replaceAll('{c}', v.c).replaceAll('{m}', v.m).replaceAll('{a}', v.a);
  for (const [m, p, b] of routes) {
    const real = { c: 1, m: M, a: A }, fake = { c: NX, m: NX, a: NX };
    const body = (v) => (b ? JSON.parse(fill(JSON.stringify(b), v).replace(/"(\d+)"/g, '$1')) : undefined);
    const r1 = await carol.call(m, fill(p, real), body(real)), r2 = await carol.call(m, fill(p, fake), body(fake));
    const ok = r1.status === 404 && r1.status === r2.status && r1.text === r2.text; idorOk = idorOk && ok;
    log(`   ${ok ? 'ok ' : 'BAD'} ${m} ${fill(p, real)}: real ${r1.status} ${r1.text.slice(0, 40)} | non-existent ${r2.status} ${r2.text === r1.text ? '(same body)' : r2.text.slice(0, 40)}`);
  }
  for (const [label, path] of [['multipart upload', '/api/chats/{c}/uploads'], ['group picture', '/api/chats/{c}/picture']]) {
    const r1 = await upload(carol, fill(path, { c: 1 }), label === 'multipart upload' ? 'files' : 'picture', png, 'x.png', 'image/png');
    const r2 = await upload(carol, fill(path, { c: NX }), label === 'multipart upload' ? 'files' : 'picture', png, 'x.png', 'image/png');
    const ok = r1.status === 404 && r1.text === r2.text; idorOk = idorOk && ok; log(`   ${ok ? 'ok ' : 'BAD'} POST ${fill(path, { c: 1 })} (${label}): real ${r1.status} | non-existent ${r2.status} ${r1.text === r2.text ? '(same body)' : ''}`);
  }
  // re-use another chat's attachment or reply in her own chat
  const reuse = await carol.call('POST', '/api/chats/2/messages', { body: 'reuse', attachmentIds: [A], replyTo: M });
  const leaked = JSON.stringify(reuse.json || {}).includes('secret-plan') || JSON.stringify(reuse.json || {}).includes(`attachment for T-03.1`);
  log(`   ${!leaked ? 'ok ' : 'BAD'} carol sends in her own chat 2 with attachmentIds [${A}] and replyTo ${M}: ${reuse.status}; attachments ${JSON.stringify(reuse.json?.message?.attachments)}, reply ${JSON.stringify(reuse.json?.message?.reply_to ?? reuse.json?.message?.reply ?? null)}; attachment afterwards for carol: ${(await carol.call('GET', `/api/attachments/${A}`)).status}`);
  // unattached upload stays private to the uploader
  const u2 = await upload(alice, '/api/chats/3/uploads', 'files', png, 'draft.png', 'image/png'); const A2 = u2.json?.attachments?.[0]?.id;
  const c1 = (await carol.call('GET', `/api/attachments/${A2}`)).status, a1 = (await alice.call('GET', `/api/attachments/${A2}`)).status;
  await alice.call('POST', '/api/chats/3/messages', { body: 'now sent', attachmentIds: [A2] }); const c2 = (await carol.call('GET', `/api/attachments/${A2}`)).status;
  log(`   ${c1 === 404 && a1 === 200 && c2 === 200 ? 'ok ' : 'BAD'} unsent upload in group 3: carol (member) ${c1}, alice (uploader) ${a1}; after sending, carol ${c2}`);
  // same chat, someone else's message
  const am = db.prepare('SELECT id FROM messages WHERE chat_id = 3 AND sender_id = ? AND deleted_at IS NULL ORDER BY id DESC').get(U.alice).id;
  const e1 = await bob.call('PATCH', `/api/messages/${am}`, { body: 'edited by bob' }), d1 = await bob.call('DELETE', `/api/messages/${am}`, {});
  log(`   ${e1.status === 403 && d1.status === 403 ? 'ok ' : 'BAD'} bob (group admin) edits / deletes alice's message ${am} in group 3: ${e1.status} / ${d1.status}`);
  const after = JSON.stringify(db.prepare('SELECT id, body, edited_at, deleted_at FROM messages WHERE chat_id = 1 ORDER BY id').all()) + JSON.stringify(db.prepare('SELECT * FROM chat_members WHERE chat_id = 1').all()) + JSON.stringify(db.prepare('SELECT * FROM pins WHERE chat_id = 1').all()) + JSON.stringify(db.prepare('SELECT * FROM reactions WHERE message_id = ?').all(M));
  log(`   chat 1 rows (messages, members, pins, reactions) unchanged after the attempts: ${before === after}`);
  result('T-03.1', idorOk && !leaked && c1 === 404 && a1 === 200 && c2 === 200 && e1.status === 403 && d1.status === 403 && before === after ? 'PASS' : 'FAIL',
    `${routes.length + 2} chat, message and attachment routes give carol 404 with the same body as a non-existent ID; nothing changed; foreign attachment and reply IDs are not linked; unsent uploads stay private`);

  log('\n## T-03.2 existing chat vs non-existent chat, timing (criterion 2)');
  const tr = [], tf = [];
  for (let i = 0; i < 25; i++) { tr.push((await carol.call('GET', '/api/chats/1/messages')).ms); tf.push((await carol.call('GET', `/api/chats/${NX}/messages`)).ms); }
  const mr = median(tr), mf = median(tf);
  log(`   GET /api/chats/1/messages vs /api/chats/${NX}/messages, 25 each: medians ${mr.toFixed(2)} ms vs ${mf.toFixed(2)} ms`);
  result('T-03.2', Math.abs(mr - mf) < 2 ? 'PASS' : 'FAIL', `same status and body (T-03.1); median difference ${(mr - mf).toFixed(2)} ms`);

  // ======================= T-03.8 socket events =======================
  log('\n## T-03.8 socket events for a chat you are not in (criteria 1, 2)');
  const sBob = await connectSocket(bob), sCarol = await connectSocket(carol), sAlice = await connectSocket(alice);
  const bobTyping = listen(sBob, 'typing'), bobReceipt = listen(sBob, 'receipt'), carolNew = listen(sCarol, 'message:new'), bobNew = listen(sBob, 'message:new');
  sAlice.socket.emit('typing', { chatId: 1, typing: true }); await wait(600);
  const control = bobTyping.length; log(`   control: alice (member) types in chat 1 -> bob gets ${control} typing event(s)`);
  bobTyping.length = 0; bobReceipt.length = 0;
  sCarol.socket.emit('typing', { chatId: 1, typing: true }); sCarol.socket.emit('typing', { chatId: '1', typing: true });
  sCarol.socket.emit('chat:read', { chatId: 1, upTo: 999999 });
  for (const ev of ['join', 'chat:join', 'subscribe', 'chat:subscribe']) sCarol.socket.emit(ev, { chatId: 1, room: 'chat:1' });
  await wait(600);
  const strayTyping = bobTyping.length, strayReceipt = bobReceipt.length;
  log(`   carol emits typing and chat:read for chat 1 and tries join/subscribe events -> bob gets ${strayTyping} typing, ${strayReceipt} receipt event(s)`);
  await alice.call('POST', '/api/chats/1/messages', { body: `socket check ${ts}` }); await wait(600);
  const gotBob = bobNew.length, gotCarol = carolNew.length;
  log(`   alice sends in chat 1 -> bob gets ${gotBob} message:new, carol gets ${gotCarol}`);
  result('T-03.8', control === 1 && strayTyping === 0 && strayReceipt === 0 && gotBob === 1 && gotCarol === 0 ? 'PASS' : 'FAIL',
    'non-member typing and read events are dropped; unknown events have no handler; no messages reach a non-member socket');

  // ======================= T-03.3 group roles =======================
  log('\n## T-03.3 group roles: owner, group admin, member (criterion 3)');
  const g = await alice.call('POST', '/api/chats', { type: 'group', name: `T-03.3 ${ts}`, memberIds: [U.bob, U.dave, U.erin] }); const G = g.json.chat.id;
  const sDave = await connectSocket(dave); const daveNew = listen(sDave, 'message:new'), daveRemoved = listen(sDave, 'chat:removed');
  let gOk = chk(`alice creates group ${G} with bob, dave, erin`, g, 201) & chk('alice makes bob a group admin', await alice.call('PUT', `/api/chats/${G}/members/${U.bob}/role`, { role: 'admin' }), 200);
  log('   dave (member):');
  for (const [m, p, b] of [['POST', `/members`, { userIds: [U.carol] }], ['DELETE', `/members/${U.erin}`, {}], ['PUT', `/members/${U.erin}/role`, { role: 'admin' }], ['PATCH', '', { name: 'by dave' }], ['DELETE', '', {}], ['POST', '/transfer', { userId: U.dave }]])
    gOk &= chk(`  ${m} /api/chats/${G}${p}`, await dave.call(m, `/api/chats/${G}${p}`, b), 403);
  log('   bob (group admin):');
  for (const [m, p, b] of [['DELETE', `/members/${U.alice}`, {}], ['PUT', `/members/${U.alice}/role`, { role: 'member' }], ['DELETE', '', {}], ['POST', '/transfer', { userId: U.bob }]])
    gOk &= chk(`  ${m} /api/chats/${G}${p} (owner-only)`, await bob.call(m, `/api/chats/${G}${p}`, b), 403);
  gOk &= chk('  PATCH name', await bob.call('PATCH', `/api/chats/${G}`, { name: `renamed ${ts}` }), 200);
  gOk &= chk('  add carol', await bob.call('POST', `/api/chats/${G}/members`, { userIds: [U.carol] }), 200);
  gOk &= chk('  remove carol', await bob.call('DELETE', `/api/chats/${G}/members/${U.carol}`, {}), 200);
  const promote = await bob.call('PUT', `/api/chats/${G}/members/${U.dave}/role`, { role: 'admin' }); log(`   INFO bob promotes dave to group admin: ${short(promote)} (allowed by design, SECURITY.md)`);
  gOk &= chk('  bob demotes dave again (only the owner may)', await bob.call('PUT', `/api/chats/${G}/members/${U.dave}/role`, { role: 'member' }), 403);
  gOk &= chk('  bob removes dave, now an admin (only the owner may)', await bob.call('DELETE', `/api/chats/${G}/members/${U.dave}`, {}), 403);
  log('   alice (owner):');
  gOk &= chk('  leave while others are in the group', await alice.call('POST', `/api/chats/${G}/leave`, {}), 400);
  gOk &= chk('  remove dave', await alice.call('DELETE', `/api/chats/${G}/members/${U.dave}`, {}), 200);
  await alice.call('POST', `/api/chats/${G}/messages`, { body: 'after dave left' }); await wait(600);
  const dg = await dave.call('GET', `/api/chats/${G}/messages`);
  log(`   removed member dave: chat:removed events ${daveRemoved.length}, message:new after removal ${daveNew.filter((x) => JSON.stringify(x).includes('after dave left')).length}, GET messages ${dg.status}`);
  gOk &= daveRemoved.length >= 1 && daveNew.filter((x) => JSON.stringify(x).includes('after dave left')).length === 0 && dg.status === 404;
  gOk &= chk('  delete the group', await alice.call('DELETE', `/api/chats/${G}`, {}), 200);
  gOk &= chk('  erin afterwards GET the group', await erin.call('GET', `/api/chats/${G}`), 404);
  result('T-03.3', gOk ? 'PASS WITH NOTE' : 'FAIL', 'members cannot manage; group admins cannot touch the owner, delete or transfer; removed members lose access and socket events; note: a group admin can promote others to admin but not undo it');

  // ======================= T-03.4 site roles =======================
  log('\n## T-03.4 moderator limits, last admin, own role (criterion 4)');
  let sOk = true;
  for (const [m, p, b] of [['GET', '/api/admin/users'], ['GET', '/api/admin/stats'], ['PUT', `/api/admin/users/${U.troll}/role`, { role: 'moderator' }], ['DELETE', `/api/admin/users/${U.troll}`, {}],
    ['PATCH', `/api/admin/users/${U.troll}`, { bio: 'x' }], ['POST', `/api/admin/users/${U.troll}/suspend`, { days: 1 }], ['POST', `/api/admin/users/${U.troll}/unsuspend`, {}]]) sOk = chk(`mod ${m} ${p}`, await mod.call(m, p, b), 403) && sOk;
  sOk = chk('mod page /admin', await mod.call('GET', '/admin', undefined, { Accept: 'text/html' }), 403) && sOk;
  const troll = await login('troll');
  const rAdmin = (await troll.call('POST', '/api/reports', { userId: U.admin, reason: 'T-03.4 report on admin' })).json.id;
  const rMod = (await troll.call('POST', '/api/reports', { userId: U.mod, reason: 'T-03.4 report on mod' })).json.id;
  const rTroll = (await alice.call('POST', '/api/reports', { userId: U.troll, reason: 'T-03.4 report on troll' })).json.id;
  sOk = chk('mod suspends the admin through a report', await mod.call('POST', `/api/moderation/reports/${rAdmin}/suspend`, { days: 1 }), 403) && sOk;
  sOk = chk('mod suspends himself through a report', await mod.call('POST', `/api/moderation/reports/${rMod}/suspend`, { days: 1 }), [400, 403]) && sOk;
  sOk = chk('mod suspends troll (a user) through a report', await mod.call('POST', `/api/moderation/reports/${rTroll}/suspend`, { days: 1 }), 200) && sOk;
  await admin.call('POST', `/api/admin/users/${U.troll}/unsuspend`, {});
  for (const [m, p, b, st] of [['PUT', `/api/admin/users/${U.admin}/role`, { role: 'user' }, 400], ['POST', `/api/admin/users/${U.admin}/suspend`, { days: 1 }, 400], ['DELETE', `/api/admin/users/${U.admin}`, {}, 400], ['DELETE', '/api/me', { password: PW }, 403]])
    sOk = chk(`admin (the only admin) ${m} ${p} on himself`, await admin.call(m, p, b), st) && sOk;
  // two admins: suspended admins do not count
  sOk = chk('admin promotes erin to admin', await admin.call('PUT', `/api/admin/users/${U.erin}/role`, { role: 'admin' }), 200) && sOk;
  const erinA = await login('erin');
  sOk = chk('erin (admin) suspends the first admin', await erinA.call('POST', `/api/admin/users/${U.admin}/suspend`, { days: 1, reason: 'T-03.4' }), 200) && sOk;
  sOk = chk('erin, now the only active admin, deletes her own account', await erinA.call('DELETE', '/api/me', { password: PW }), 403) && sOk;
  sOk = chk('erin demotes herself', await erinA.call('PUT', `/api/admin/users/${U.erin}/role`, { role: 'user' }), 400) && sOk;
  await erinA.call('POST', `/api/admin/users/${U.admin}/unsuspend`, {}); admin = await login('admin');
  sOk = chk('admin demotes erin again', await admin.call('PUT', `/api/admin/users/${U.erin}/role`, { role: 'user' }), 200) && sOk;
  const roles = db.prepare("SELECT username, role FROM users WHERE username IN ('admin','erin','mod','troll')").all().map((r) => `${r.username}=${r.role}`).join(', ');
  log(`   roles afterwards: ${roles}`);
  erin = await login('erin'); log('   (erin signs in again: the role changes revoked her sessions, as T-02.6 showed)');
  result('T-03.4', sOk ? 'PASS' : 'FAIL', 'moderators cannot reach admin routes or suspend staff; nobody changes, suspends or deletes themselves; the last active admin cannot leave');

  // ======================= T-03.6 mass assignment =======================
  log('\n## T-03.6 request bodies are allow-listed (criterion 6)');
  let mOk = true;
  for (const extra of [{ role: 'admin' }, { suspended_until: 0 }, { mfa_enabled: 1 }, { id: 1 }, { email: 'x@example.test' }, { password_hash: 'x' }, { display_name: 'Alice', role: 'admin' }, JSON.parse('{"__proto__":{"role":"admin"}}'), { constructor: { prototype: { role: 'admin' } } }])
    mOk = chk(`PATCH /api/me ${JSON.stringify(extra)}`, await alice.call('PATCH', '/api/me', extra), 400) && mOk;
  mOk = chk('POST /api/chats with owner_id', await alice.call('POST', '/api/chats', { type: 'group', name: 'x', memberIds: [], owner_id: U.carol }), 400) && mOk;
  mOk = chk('POST /api/chats/1/messages with sender_id', await alice.call('POST', '/api/chats/1/messages', { body: 'x', sender_id: U.bob }), 400) && mOk;
  mOk = chk('POST /api/contacts/request with status', await carol.call('POST', '/api/contacts/request', { userId: U.erin, status: 'accepted' }), 400) && mOk;
  mOk = chk('POST /api/reports with status', await alice.call('POST', '/api/reports', { userId: U.troll, reason: 'xxx', status: 'dismissed' }), 400) && mOk;
  mOk = chk('bob sets his own group role to owner in group 3', await bob.call('PUT', `/api/chats/3/members/${U.bob}/role`, { role: 'owner' }), [400, 403]) && mOk;
  mOk = chk('admin PATCH /api/admin/users/:erin with role (bypassing the role rules)', await admin.call('PATCH', `/api/admin/users/${U.erin}`, { role: 'admin' }), 400) && mOk;
  const RU = `ma_${ts}`; const rc = new Client(RU, BASE); await rc.init();
  const reg = await rc.call('POST', '/api/auth/register', { username: RU, email: `${RU}@example.test`, password: PW, role: 'admin', mfa_enabled: 1, suspended_until: 9e12, id: 1 });
  const ru = db.prepare('SELECT role, mfa_enabled, suspended_until, id FROM users WHERE username = ?').get(RU);
  log(`   ${reg.status === 201 && ru.role === 'user' && !ru.mfa_enabled && !ru.suspended_until && ru.id !== 1 ? 'ok ' : 'BAD'} register with role, mfa_enabled, suspended_until, id (no allow-list here): ${reg.status}; stored ${JSON.stringify(ru)}`);
  mOk = mOk && ru.role === 'user' && !ru.mfa_enabled && !ru.suspended_until;
  const ar = db.prepare('SELECT role, email, suspended_until FROM users WHERE id = ?').get(U.alice); log(`   alice in the DB afterwards: ${JSON.stringify(ar)}; Object.prototype.role: ${({}).role}`);
  result('T-03.6', mOk && ar.role === 'user' && ({}).role === undefined ? 'PASS' : 'FAIL', 'unknown fields rejected with 400 on every tested endpoint, including __proto__; register ignores extra fields');

  // ======================= T-03.7 moderation and E2E =======================
  log('\n## T-03.7 moderators never get E2E ciphertext or keys (criterion 7)');
  const kp = async () => {
    const r = await wc.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const s = await wc.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    return { public_key: await wc.subtle.exportKey('jwk', r.publicKey), sign_key: await wc.subtle.exportKey('jwk', s.publicKey) };
  };
  log(`   alice publishes keys: ${(await alice.call('PUT', '/api/me/key', { ...(await kp()), password: PW })).status}; erin: ${(await erin.call('PUT', '/api/me/key', { ...(await kp()), password: PW })).status}`);
  const ec = await alice.call('POST', '/api/chats', { type: 'direct', userId: U.erin, mode: 'e2e' }); const EC = ec.json?.chat?.id;
  // the alice-erin chat is reused on a rerun, so take erin's next counter in it
  const ctr = (db.prepare('SELECT MAX(counter) c FROM messages WHERE chat_id = ? AND sender_id = ?').get(EC, U.erin).c || 0) + 1;
  const EM = db.prepare('INSERT INTO messages (chat_id, sender_id, body, created_at, counter, signed_at, sig) VALUES (?,?,?,?,?,?,?)').run(EC, U.erin, '{"iv":"E2E-IV-MARKER","ct":"E2E-CIPHERTEXT-MARKER","keys":[[3,"E2E-WRAPPED-KEY-MARKER"]]}', now(), ctr, now(), 'E2E-SIG-MARKER').lastInsertRowid;
  log(`   e2e chat ${EC} (${ec.status}); HARNESS: inserted e2e message ${EM} from erin with marker ciphertext`);
  let eOk = chk('alice reports the e2e message', await alice.call('POST', '/api/reports', { messageId: EM, reason: 'T-03.7' }), 400);
  const RE = db.prepare('INSERT INTO reports (reporter_id, reported_user_id, message_id, chat_id, snapshot, reason, created_at) VALUES (?,?,?,?,?,?,?)').run(U.alice, U.erin, EM, EC, 'E2E-SNAPSHOT-MARKER', 'T-03.7 forced report', now()).lastInsertRowid;
  const RU2 = (await alice.call('POST', '/api/reports', { userId: U.erin, reason: 'T-03.7 user report' })).json.id;
  const std = (await alice.call('POST', '/api/reports', { messageId: db.prepare('SELECT id FROM messages WHERE chat_id = 1 AND sender_id = ? AND deleted_at IS NULL').get(U.bob).id, reason: 'T-03.7 control' })).json.id;
  log(`   HARNESS: inserted report ${RE} on the e2e message (as if filed before the rule); alice files user report ${RU2} on erin and control report ${std} on a standard message`);
  const views = [await mod.call('GET', '/api/moderation/reports'), await mod.call('GET', `/api/moderation/reports/${RE}`), await mod.call('GET', `/api/moderation/reports/${RU2}`)];
  const all = views.map((v) => v.text).join('\n');
  const found = ['MARKER', 'public_key', 'sign_key', '"kty"', '"ct"', 'wrapped'].filter((s) => all.includes(s));
  const ctl = await mod.call('GET', `/api/moderation/reports/${std}`);
  log(`   mod views list, e2e report, user report: ${views.map((v) => v.status).join(', ')}; e2e report snapshot ${JSON.stringify(views[1].json?.report?.snapshot)}, context ${JSON.stringify(views[1].json?.context)}; forbidden strings found: ${found.length ? found.join(', ') : 'none'}`);
  log(`   control: standard-chat report shows snapshot ${JSON.stringify(ctl.json?.report?.snapshot)?.slice(0, 40)} and ${ctl.json?.context?.length} context messages`);
  eOk = eOk && views.every((v) => v.status === 200) && !found.length && views[1].json?.report?.snapshot === null && ctl.json?.report?.snapshot;
  log(`   INFO any signed-in user (moderators too) can read public keys through GET /api/users/:id: ${!!(await mod.call('GET', `/api/users/${U.erin}`)).json?.user?.public_key} (public by design, not a moderation endpoint)`);
  db.prepare('DELETE FROM reports WHERE id = ?').run(RE); log(`   HARNESS: removed report ${RE}`);
  result('T-03.7', eOk ? 'PASS' : 'FAIL', 'e2e messages cannot be reported; a forced report on one shows no snapshot, no context and no keys; standard reports still show content');

  // ======================= T-03.5 blocks =======================
  log('\n## T-03.5 blocked users (criterion 5)');
  const av = await upload(bob, '/api/me/avatar', 'avatar', png, 'bob.png', 'image/png'); const bobAv = db.prepare('SELECT avatar FROM users WHERE id = ?').get(U.bob).avatar;
  const preAv = (await alice.call('GET', `/avatars/${bobAv}`)).status, preUser = (await alice.call('GET', `/api/users/${U.bob}`)).status;
  const own = await alice.call('POST', '/api/chats', { type: 'group', name: `T-03.5 ${ts}`, memberIds: [U.carol] }); const OG = own.json.chat.id; await alice.call('PUT', `/api/chats/${OG}/members/${U.carol}/role`, { role: 'admin' });
  log(`   before the block: bob's avatar ${av.status}, alice reads it ${preAv}, alice views bob ${preUser}`);
  let bOk = chk('bob blocks alice', await bob.call('POST', `/api/users/${U.alice}/block`, {}), 200);
  for (const [label, r, st] of [
    ['alice messages bob in DM 1', await alice.call('POST', '/api/chats/1/messages', { body: 'blocked?' }), 403],
    ['alice starts a new DM with bob (e2e mode)', await alice.call('POST', '/api/chats', { type: 'direct', userId: U.bob, mode: 'e2e' }), [400, 403]],
    ['alice starts a new DM with bob', await alice.call('POST', '/api/chats', { type: 'direct', userId: U.bob }), 403],
    ['alice sends bob a contact request', await alice.call('POST', '/api/contacts/request', { userId: U.bob }), 403],
    ['alice creates a group with bob', await alice.call('POST', '/api/chats', { type: 'group', name: 'with bob', memberIds: [U.bob] }), 403],
    [`alice adds bob to her group ${OG}`, await alice.call('POST', `/api/chats/${OG}/members`, { userIds: [U.bob] }), 403],
    ["alice loads bob's avatar", await alice.call('GET', `/avatars/${bobAv}`), 404],
    ["alice views bob's profile (API)", await alice.call('GET', `/api/users/${U.bob}`), 404],
    ["alice views bob's profile page", await alice.call('GET', '/u/bob', undefined, { Accept: 'text/html' }), 404],
    ['bob (the blocker) messages alice in DM 1', await bob.call('POST', '/api/chats/1/messages', { body: 'from blocker' }), 403],
  ]) bOk = chk(label, r, st) && bOk;
  const search = (await alice.call('GET', '/api/users/search?q=bob')).json.users.map((u) => u.username);
  log(`   alice searches "bob": ${JSON.stringify(search)}`); bOk = bOk && !search.includes('bob');
  bobTyping.length = 0; sAlice.socket.emit('typing', { chatId: 1, typing: true }); await wait(600);
  log(`   ${bobTyping.length === 0 ? 'ok ' : 'BAD'} alice types in DM 1 over the socket -> bob gets ${bobTyping.length} typing event(s)`); bOk = bOk && bobTyping.length === 0;
  const gm = await alice.call('POST', '/api/chats/3/messages', { body: `group message after block ${ts}` });
  const seen = (await bob.call('GET', '/api/chats/3/messages')).text.includes(`group message after block ${ts}`);
  log(`   LIMITATION alice posts in group 3 where bob is a member: ${gm.status}; bob can read it: ${seen}`);
  const third = await carol.call('POST', `/api/chats/${OG}/members`, { userIds: [U.bob] });
  log(`   LIMITATION carol (a group admin, not blocked) adds bob to alice's group ${OG}: ${third.status}`);
  await bob.call('DELETE', `/api/users/${U.alice}/block`, {}); await alice.call('DELETE', `/api/chats/${OG}`, {});
  log('   (bob unblocks alice; alice deletes her test group)');
  result('T-03.5', bOk ? 'PASS WITH NOTE' : 'FAIL', 'every listed action refused in both directions over REST and the socket; note: blocked users still share group chats (documented limitation), and a third member can add the blocker to the blocked user\'s group');
  for (const s of [sBob, sCarol, sAlice, sDave]) s.socket.close();
}

log(`SEC-03 tests, messenger ${version()}, ${new Date().toISOString()}, ${BASE}`);
await run();
save(logFile);
process.exit(0);
