// SEC-03: central policy, deny-by-default, object-level checks, group/site roles, blocks, mass assignment, e2e redaction
const fs = require('fs');
const path = require('path');
const http = require('http');
const { io: ioc } = require('socket.io-client');
const { app, request, makeUser, newAgent, publishKeys, PASSWORD } = require('./helpers');
const db = require('../src/db');
const policy = require('../src/policy');
const sockets = require('../src/sockets');
const { sessionMiddleware } = require('../src/app');
const messagesModel = require('../src/models/messages');
const chatsModel = require('../src/models/chats');
const reportsModel = require('../src/models/reports');

const promote = (u, role) => db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, u.id);
async function relogin(u) { const a = await newAgent(); await a.post('/api/auth/login').send({ username: u.username, password: PASSWORD }); u.agent = a; return u; }
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64');

// ---------- inventory: every route in the source is covered by the deny-by-default matrix ----------
const P = { chat: ':chat', msg: ':msg', att: ':att', user: ':user', report: ':report', crow: ':crow' };
// [method, path, kind]  kind: public | self (any signed-in user may call) | object (needs membership/ownership) | staff | admin
const ROUTES = [
  ['post', '/api/auth/register', 'public'], ['post', '/api/auth/login', 'public'], ['post', '/api/auth/mfa', 'public'], ['post', '/api/auth/logout', 'public'],
  ['get', '/api/me', 'self'], ['patch', '/api/me', 'self'], ['post', '/api/me/avatar', 'self'], ['delete', '/api/me/avatar', 'self'],
  ['get', '/api/me/sessions', 'self'], ['post', '/api/me/sessions/revoke-others', 'self'], ['delete', '/api/me/sessions/zzz', 'self'],
  ['post', '/api/me/password', 'self'], ['post', '/api/me/mfa/setup', 'self'], ['post', '/api/me/mfa/enable', 'self'], ['post', '/api/me/mfa/disable', 'self'],
  ['post', '/api/me/mfa/recovery-codes', 'self'], ['put', '/api/me/key', 'self'], ['get', '/api/me/key-events', 'self'], ['get', '/api/me/notifications', 'self'], ['post', '/api/me/notifications/read', 'self'], ['delete', '/api/me', 'self'],
  ['get', '/api/users/search?q=al', 'self'], ['get', `/api/users/${P.user}`, 'self'], ['post', `/api/users/${P.user}/block`, 'self'], ['delete', `/api/users/${P.user}/block`, 'self'],
  ['get', '/api/contacts', 'self'], ['post', '/api/contacts/request', 'self'], ['post', `/api/contacts/${P.crow}/accept`, 'object'], ['post', `/api/contacts/${P.crow}/decline`, 'object'],
  ['delete', `/api/contacts/requests/${P.crow}`, 'object'], ['delete', `/api/contacts/${P.user}`, 'object'],
  ['get', '/api/chats', 'self'], ['post', '/api/chats', 'self'],
  ['get', `/api/chats/${P.chat}`, 'object'], ['patch', `/api/chats/${P.chat}`, 'object'], ['post', `/api/chats/${P.chat}/picture`, 'object'],
  ['post', `/api/chats/${P.chat}/members`, 'object'], ['delete', `/api/chats/${P.chat}/members/${P.user}`, 'object'], ['put', `/api/chats/${P.chat}/members/${P.user}/role`, 'object'],
  ['post', `/api/chats/${P.chat}/leave`, 'object'], ['post', `/api/chats/${P.chat}/transfer`, 'object'], ['delete', `/api/chats/${P.chat}`, 'object'],
  ['put', `/api/chats/${P.chat}/mute`, 'object'], ['post', `/api/chats/${P.chat}/read`, 'object'], ['get', `/api/chats/${P.chat}/messages`, 'object'],
  ['get', `/api/chats/${P.chat}/pins`, 'object'], ['get', `/api/chats/${P.chat}/search?q=hello`, 'object'], ['post', `/api/chats/${P.chat}/uploads`, 'object'],
  ['post', `/api/chats/${P.chat}/messages`, 'object'],
  ['patch', `/api/messages/${P.msg}`, 'object'], ['delete', `/api/messages/${P.msg}`, 'object'], ['post', `/api/messages/${P.msg}/reactions`, 'object'],
  ['put', `/api/messages/${P.msg}/pin`, 'object'], ['delete', `/api/messages/${P.msg}/pin`, 'object'],
  ['get', `/api/attachments/${P.att}`, 'object'], ['get', '/avatars/0123456789abcdef0123456789abcdef.webp', 'object'],
  ['post', '/api/reports', 'self'],
  ['get', '/api/moderation/reports', 'staff'], ['get', `/api/moderation/reports/${P.report}`, 'staff'], ['post', `/api/moderation/reports/${P.report}/dismiss`, 'staff'],
  ['post', `/api/moderation/reports/${P.report}/delete-message`, 'staff'], ['post', `/api/moderation/reports/${P.report}/suspend`, 'staff'],
  ['get', '/api/admin/stats', 'admin'], ['get', '/api/admin/users', 'admin'], ['get', `/api/admin/users/${P.user}`, 'admin'], ['patch', `/api/admin/users/${P.user}`, 'admin'],
  ['put', `/api/admin/users/${P.user}/role`, 'admin'], ['post', `/api/admin/users/${P.user}/suspend`, 'admin'], ['post', `/api/admin/users/${P.user}/unsuspend`, 'admin'],
  ['delete', `/api/admin/users/${P.user}`, 'admin'], ['get', '/api/admin/groups', 'admin'], ['delete', `/api/admin/groups/${P.chat}`, 'admin'],
];

describe('SEC-03 route inventory', () => {
  test('every route defined in src/routes is listed in the deny-by-default matrix', () => {
    const dir = path.join(__dirname, '..', 'src', 'routes');
    let count = 0;
    for (const f of fs.readdirSync(dir)) {
      if (f === 'pages.js') continue; // HTML pages: covered by the page test below
      count += (fs.readFileSync(path.join(dir, f), 'utf8').match(/^(router|mod|filing|attachments)\.(get|post|put|patch|delete)\(/gm) || []).length;
    }
    expect(ROUTES.length).toBe(count);
  });
  test('every action name used in the source has a rule, and unknown actions are denied', async () => {
    const root = path.join(__dirname, '..', 'src');
    const used = new Set();
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).forEach((e) => {
      const p = path.join(d, e.name);
      if (e.isDirectory()) return walk(p);
      if (!p.endsWith('.js') || p.endsWith('policy.js')) return;
      for (const m of fs.readFileSync(p, 'utf8').matchAll(/(?:enforce|requireAction|can|guard|decide)\(\s*'([a-z]+\.[A-Za-z.]+)'/g)) used.add(m[1]);
    });
    walk(root);
    expect(used.size).toBeGreaterThan(20);
    for (const a of used) expect([a, policy.RULES.includes(a)]).toEqual([a, true]);
    const admin = await makeUser('deny'); promote(admin, 'admin');
    const me = db.prepare('SELECT * FROM users WHERE id = ?').get(admin.id);
    expect(policy.can('chat.nuke', me, {})).toBe(false);
    expect(policy.can('__proto__', me, {})).toBe(false);
    expect(policy.can('constructor', me, {})).toBe(false);
    expect(() => policy.enforce('totally.unknown', me)).toThrow(/Forbidden/);
    expect(policy.can('chat.read', null, {})).toBe(false); // no actor
  });
});

describe('SEC-03 deny by default (REST)', () => {
  let alice, bob, outsider, mod, adm, ids;
  beforeAll(async () => {
    alice = await makeUser('own'); bob = await makeUser('mem'); outsider = await makeUser('out'); mod = await makeUser('modr'); adm = await makeUser('admn');
    promote(mod, 'moderator'); promote(adm, 'admin'); await relogin(mod); await relogin(adm);
    const chat = (await alice.agent.post('/api/chats').send({ type: 'group', name: 'Secret', memberIds: [bob.id] })).body.chat;
    const msg = (await alice.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'hello secret' })).body.message;
    const up = await alice.agent.post(`/api/chats/${chat.id}/uploads`).attach('files', png, { filename: 'a.png', contentType: 'image/png' });
    await alice.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'with file', attachmentIds: [up.body.attachments[0].id] });
    const report = reportsModel.create({ reporterId: bob.id, reportedUserId: alice.id, messageId: msg.id, chatId: chat.id, snapshot: 'x', reason: 'because' });
    const crow = db.prepare('INSERT INTO contacts (requester_id, addressee_id, created_at) VALUES (?,?,?)').run(alice.id, bob.id, Date.now()).lastInsertRowid;
    ids = { chat: chat.id, msg: msg.id, att: up.body.attachments[0].id, user: alice.id, report, crow };
  });
  const fill = (p) => p.replace(':chat', ids.chat).replace(':msg', ids.msg).replace(':att', ids.att).replace(':user', ids.user).replace(':report', ids.report).replace(':crow', ids.crow);

  test('anonymous callers are refused on every non-public route (401; state-changing ones fail CSRF first)', async () => {
    for (const [m, url, kind] of ROUTES) {
      if (kind === 'public') continue;
      const r = await request(app)[m](fill(url)).send({});
      expect([m, url, r.status]).toEqual([m, url, m === 'get' ? 401 : 403]);
    }
  });
  test('anonymous callers with a valid CSRF token still get 401', async () => {
    const a = await newAgent();
    for (const [m, url, kind] of ROUTES) {
      if (kind === 'public') continue;
      const r = await a[m](fill(url)).send({});
      expect([m, url, r.status]).toEqual([m, url, 401]);
    }
  });
  test("a signed-in outsider is refused on every object route (404, so existence is hidden) and on staff/admin routes (403)", async () => {
    for (const [m, url, kind] of ROUTES) {
      if (kind === 'public' || kind === 'self') continue;
      const r = await outsider.agent[m](fill(url)).send({});
      const want = kind === 'object' ? [404] : [403];
      expect([m, url, kind, want.includes(r.status) ? 'ok' : r.status]).toEqual([m, url, kind, 'ok']);
    }
  });
  test('moderators are refused on admin routes', async () => {
    for (const [m, url, kind] of ROUTES) {
      if (kind !== 'admin') continue;
      const r = await mod.agent[m](fill(url)).send({});
      expect([m, url, r.status]).toEqual([m, url, 403]);
    }
  });
  test('non-members cannot read a chat, its messages, its files or its existence (404 for real and for missing IDs alike)', async () => {
    const real = await outsider.agent.get(`/api/chats/${ids.chat}`);
    const fake = await outsider.agent.get('/api/chats/999999');
    expect(real.status).toBe(404); expect(fake.status).toBe(404);
    expect(real.body).toEqual(fake.body);
    expect((await outsider.agent.get(`/api/attachments/${ids.att}`)).status).toBe(404);
    expect((await bob.agent.get(`/api/attachments/${ids.att}`)).status).toBe(200);
    expect((await outsider.agent.get(`/api/chats/${ids.chat}/messages`)).status).toBe(404);
    const list = await outsider.agent.get('/api/chats');
    expect(JSON.stringify(list.body)).not.toContain('Secret');
  });
  test('attachment IDs cannot be guessed across chats and unattached uploads stay private to the uploader', async () => {
    const up = await alice.agent.post(`/api/chats/${ids.chat}/uploads`).attach('files', png, { filename: 'b.png', contentType: 'image/png' });
    const id = up.body.attachments[0].id;
    expect((await alice.agent.get(`/api/attachments/${id}`)).status).toBe(200);
    expect((await bob.agent.get(`/api/attachments/${id}`)).status).toBe(404); // member, but not yet part of a message
    // cannot attach someone else's (or another chat's) upload to a message
    const other = (await bob.agent.post('/api/chats').send({ type: 'group', name: 'Other', memberIds: [] })).body.chat;
    const sent = await bob.agent.post(`/api/chats/${other.id}/messages`).send({ body: 'steal', attachmentIds: [id] });
    expect(sent.body.message.attachments).toHaveLength(0);
  });
  test('public pages still render for staff and 403 for others', async () => {
    expect((await outsider.agent.get('/admin')).status).toBe(403);
    expect((await outsider.agent.get('/moderation')).status).toBe(403);
    expect((await mod.agent.get('/moderation')).status).toBe(200);
    expect((await mod.agent.get('/admin')).status).toBe(403);
    expect((await adm.agent.get('/admin')).status).toBe(200);
  });
});

describe('SEC-03 group roles', () => {
  let owner, admin, member, other, chat;
  beforeAll(async () => {
    owner = await makeUser('gown'); admin = await makeUser('gadm'); member = await makeUser('gmem'); other = await makeUser('goth');
    chat = (await owner.agent.post('/api/chats').send({ type: 'group', name: 'Roles', memberIds: [admin.id, member.id] })).body.chat;
    await owner.agent.put(`/api/chats/${chat.id}/members/${admin.id}/role`).send({ role: 'admin' });
  });
  test('only the owner deletes the group or transfers ownership', async () => {
    expect((await admin.agent.delete(`/api/chats/${chat.id}`)).status).toBe(403);
    expect((await member.agent.delete(`/api/chats/${chat.id}`)).status).toBe(403);
    expect((await admin.agent.post(`/api/chats/${chat.id}/transfer`).send({ userId: admin.id })).status).toBe(403);
    expect((await member.agent.post(`/api/chats/${chat.id}/transfer`).send({ userId: member.id })).status).toBe(403);
  });
  test('owner and admins manage members; plain members cannot', async () => {
    expect((await member.agent.post(`/api/chats/${chat.id}/members`).send({ userIds: [other.id] })).status).toBe(403);
    expect((await member.agent.patch(`/api/chats/${chat.id}`).send({ name: 'Hacked' })).status).toBe(403);
    expect((await member.agent.delete(`/api/chats/${chat.id}/members/${admin.id}`)).status).toBe(403);
    expect((await admin.agent.post(`/api/chats/${chat.id}/members`).send({ userIds: [other.id] })).status).toBe(200);
    expect((await admin.agent.delete(`/api/chats/${chat.id}/members/${other.id}`)).status).toBe(200);
  });
  test('group admins cannot remove or demote the owner, nor demote/remove other admins', async () => {
    expect((await admin.agent.delete(`/api/chats/${chat.id}/members/${owner.id}`)).status).toBe(403);
    expect((await admin.agent.put(`/api/chats/${chat.id}/members/${owner.id}/role`).send({ role: 'member' })).status).toBe(403);
    expect((await owner.agent.put(`/api/chats/${chat.id}/members/${owner.id}/role`).send({ role: 'member' })).status).toBe(403);
    const admin2 = await makeUser('gadm2');
    await owner.agent.post(`/api/chats/${chat.id}/members`).send({ userIds: [admin2.id] });
    await owner.agent.put(`/api/chats/${chat.id}/members/${admin2.id}/role`).send({ role: 'admin' });
    expect((await admin.agent.put(`/api/chats/${chat.id}/members/${admin2.id}/role`).send({ role: 'member' })).status).toBe(403);
    expect((await admin.agent.delete(`/api/chats/${chat.id}/members/${admin2.id}`)).status).toBe(403);
    expect((await admin.agent.put(`/api/chats/${chat.id}/members/${member.id}/role`).send({ role: 'admin' })).status).toBe(200);
    expect((await owner.agent.put(`/api/chats/${chat.id}/members/${admin2.id}/role`).send({ role: 'member' })).status).toBe(200);
  });
  test("messages: only the author edits or deletes; admins cannot touch others' messages", async () => {
    const m = (await member.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'mine' })).body.message;
    expect((await admin.agent.patch(`/api/messages/${m.id}`).send({ body: 'edited by admin' })).status).toBe(403);
    expect((await owner.agent.delete(`/api/messages/${m.id}`)).status).toBe(403);
    expect((await member.agent.patch(`/api/messages/${m.id}`).send({ body: 'ok' })).status).toBe(200);
    expect((await other.agent.patch(`/api/messages/${m.id}`).send({ body: 'x' })).status).toBe(404);
  });
});

describe('SEC-03 site roles', () => {
  let adm, adm2, mod, user;
  beforeAll(async () => {
    // make sure there is exactly one admin among the users created below
    db.prepare("UPDATE users SET role = 'user' WHERE role = 'admin'").run();
    adm = await makeUser('sa1'); mod = await makeUser('sm'); user = await makeUser('su'); adm2 = await makeUser('sa2');
    promote(adm, 'admin'); promote(mod, 'moderator'); await relogin(adm); await relogin(mod);
  });
  test('moderators cannot change roles or delete users, but can suspend ordinary users', async () => {
    expect((await mod.agent.put(`/api/admin/users/${user.id}/role`).send({ role: 'admin' })).status).toBe(403);
    expect((await mod.agent.delete(`/api/admin/users/${user.id}`)).status).toBe(403);
    expect((await mod.agent.patch(`/api/admin/users/${user.id}`).send({ display_name: 'x' })).status).toBe(403);
    const rid = reportsModel.create({ reporterId: adm.id, reportedUserId: user.id, reason: 'spam' });
    expect((await mod.agent.post(`/api/moderation/reports/${rid}/suspend`).send({ days: 1 })).status).toBe(200);
    expect(db.prepare('SELECT role FROM users WHERE id = ?').get(user.id).role).toBe('user');
    // a moderator cannot suspend a peer or an admin
    const rid2 = reportsModel.create({ reporterId: user.id, reportedUserId: adm.id, reason: 'spam' });
    expect((await mod.agent.post(`/api/moderation/reports/${rid2}/suspend`).send({ days: 1 })).status).toBe(403);
  });
  test('nobody can change their own role', async () => {
    expect((await adm.agent.put(`/api/admin/users/${adm.id}/role`).send({ role: 'user' })).status).toBe(400);
    expect((await adm.agent.put(`/api/admin/users/${adm.id}/role`).send({ role: 'admin' })).status).toBe(400);
  });
  test('the last admin cannot be demoted, suspended or deleted (and cannot delete themselves)', async () => {
    db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(adm2.id); // adm is the only admin
    // another admin tries (promote a second admin to act, then drop back to a single admin)
    promote(adm2, 'admin'); await relogin(adm2);
    expect((await adm2.agent.put(`/api/admin/users/${adm.id}/role`).send({ role: 'user' })).status).toBe(200); // two admins: allowed
    expect((await adm2.agent.put(`/api/admin/users/${adm.id}/role`).send({ role: 'admin' })).status).toBe(200); // restore
    // now make adm2 the only admin by demoting adm... and try to remove adm2 with adm acting
    db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(adm.id);
    await relogin(adm2);
    const rid = reportsModel.create({ reporterId: user.id, reportedUserId: adm2.id, reason: 'x' });
    promote(mod, 'moderator');
    expect((await mod.agent.post(`/api/moderation/reports/${rid}/suspend`).send({ days: 1 })).status).toBe(403);
    // sole admin: cannot be demoted by anyone (admins cannot target themselves; use a second actor via direct policy checks)
    const target = db.prepare('SELECT * FROM users WHERE id = ?').get(adm2.id);
    const actor = { id: 999999, role: 'admin' };
    expect(policy.can('user.setRole', actor, { target, role: 'user' })).toBe(false);
    expect(policy.can('user.suspend', actor, { target })).toBe(false);
    expect(policy.can('user.delete', actor, { target })).toBe(false);
    expect((await adm2.agent.delete('/api/me').send({ password: PASSWORD })).status).toBe(403);
    // with a second admin the same actions are allowed
    promote(adm, 'admin');
    expect(policy.can('user.setRole', actor, { target, role: 'user' })).toBe(true);
    expect(policy.can('user.suspend', actor, { target })).toBe(true);
    expect(policy.can('user.delete', actor, { target })).toBe(true);
    expect(policy.isLastAdmin(target)).toBe(false);
  });
});

describe('SEC-03 blocking', () => {
  let a, b, direct, group;
  beforeAll(async () => {
    a = await makeUser('blkA'); b = await makeUser('blkB');
    direct = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat;
    group = (await a.agent.post('/api/chats').send({ type: 'group', name: 'G', memberIds: [] })).body.chat;
  });
  test('a blocked user cannot message, add to a group, or send a contact request to the blocker', async () => {
    await b.agent.post(`/api/users/${a.id}/block`); // b blocks a
    expect((await a.agent.post(`/api/chats/${direct.id}/messages`).send({ body: 'hi' })).status).toBe(403);
    expect((await b.agent.post(`/api/chats/${direct.id}/messages`).send({ body: 'hi' })).status).toBe(403); // and not the other way either
    expect((await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).status).toBe(403);
    expect((await a.agent.post(`/api/chats/${group.id}/members`).send({ userIds: [b.id] })).status).toBe(403);
    expect((await a.agent.post('/api/chats').send({ type: 'group', name: 'G2', memberIds: [b.id] })).status).toBe(403);
    expect((await a.agent.post('/api/contacts/request').send({ userId: b.id })).status).toBe(403);
    expect((await b.agent.post('/api/contacts/request').send({ userId: a.id })).status).toBe(403);
    expect((await a.agent.get(`/api/users/${b.id}`)).status).toBe(404);   // the blocked user cannot even look the blocker up
    expect((await b.agent.get(`/api/users/${a.id}`)).body.user.blocked_by_me).toBe(true);
    await b.agent.delete(`/api/users/${a.id}/block`);
    expect((await a.agent.post(`/api/chats/${direct.id}/messages`).send({ body: 'hi again' })).status).toBe(201);
  });
  describe('over socket events', () => {
    let server, io, port;
    beforeAll((done) => { server = http.createServer(app); io = sockets.init(server, sessionMiddleware); server.listen(0, '127.0.0.1', () => { port = server.address().port; done(); }); });
    afterAll((done) => { io.close(); server.close(done); });
    const cookieOf = (agent) => agent.jar.getCookies({ domain: '127.0.0.1', path: '/', secure: false, script: false }).map((c) => `${c.name}=${c.value}`).join('; ');
    const connect = (u) => new Promise((resolve, reject) => {
      const s = ioc(`http://127.0.0.1:${port}`, { transports: ['websocket'], extraHeaders: { cookie: cookieOf(u.agent), origin: `http://127.0.0.1:${port}` }, reconnection: false, forceNew: true });
      s.on('connect', () => resolve(s)); s.on('connect_error', reject);
    });
    const hears = (s, ev, ms = 300) => new Promise((resolve) => { let got = false; s.once(ev, () => { got = true; }); setTimeout(() => resolve(got), ms); });

    test('typing indicators: members yes; non-members and blocked pairs no', async () => {
      const x = await makeUser('sockX'), y = await makeUser('sockY'), z = await makeUser('sockZ');
      const chat = (await x.agent.post('/api/chats').send({ type: 'direct', userId: y.id })).body.chat;
      const [sx, sy, sz] = [await connect(x), await connect(y), await connect(z)];
      let heard = hears(sy, 'typing'); sx.emit('typing', { chatId: chat.id, typing: true });
      expect(await heard).toBe(true);
      heard = hears(sy, 'typing'); sz.emit('typing', { chatId: chat.id, typing: true });       // outsider
      expect(await heard).toBe(false);
      heard = hears(sy, 'typing'); sz.emit('typing', { chatId: 'DROP TABLE', typing: true }); sz.emit('typing', null); sz.emit('typing', { chatId: {} });
      expect(await heard).toBe(false);
      await y.agent.post(`/api/users/${x.id}/block`);
      heard = hears(sy, 'typing'); sx.emit('typing', { chatId: chat.id, typing: true });       // blocked
      expect(await heard).toBe(false);
      // chat:read from a non-member must not move anyone's receipts or leak events
      heard = hears(sy, 'receipt'); sz.emit('chat:read', { chatId: chat.id, upTo: 999 });
      expect(await heard).toBe(false);
      [sx, sy, sz].forEach((s) => s.close());
    });
  });
});

describe('SEC-03 mass assignment', () => {
  test('role, suspended_until, password_hash and friends are rejected on every body-taking endpoint', async () => {
    const u = await makeUser('mass');
    const evil = { role: 'admin', suspended_until: 1, password_hash: 'x', mfa_enabled: 1, id: 1, owner_id: 1 };
    const before = db.prepare('SELECT * FROM users WHERE id = ?').get(u.id);
    for (const [m, url] of [['patch', '/api/me'], ['post', '/api/me/password'], ['put', '/api/me/key'], ['post', '/api/chats'], ['post', '/api/contacts/request'], ['post', '/api/reports']]) {
      const r = await u.agent[m](url).send({ display_name: 'x', ...evil });
      expect([m, url, r.status, /Unexpected field/.test(r.body.error)]).toEqual([m, url, 400, true]);
    }
    const g = (await u.agent.post('/api/chats').send({ type: 'group', name: 'Mass' })).body.chat;
    for (const [m, url] of [['patch', `/api/chats/${g.id}`], ['post', `/api/chats/${g.id}/messages`], ['post', `/api/chats/${g.id}/members`], ['put', `/api/chats/${g.id}/mute`], ['post', `/api/chats/${g.id}/transfer`]]) {
      const r = await u.agent[m](url).send({ ...evil, body: 'x', name: 'x', userIds: [], muted: true, userId: 1 });
      expect([m, url, r.status]).toEqual([m, url, 400]);
    }
    const after = db.prepare('SELECT * FROM users WHERE id = ?').get(u.id);
    expect(after).toEqual(before);
    expect(db.prepare('SELECT owner_id FROM chats WHERE id = ?').get(g.id).owner_id).toBe(u.id);
    // admin endpoints: no role/suspension through the profile editor
    const adm = await makeUser('massadm'); promote(adm, 'admin'); await relogin(adm);
    const t = await makeUser('masst');
    expect((await adm.agent.patch(`/api/admin/users/${t.id}`).send({ role: 'admin' })).status).toBe(400);
    expect((await adm.agent.patch(`/api/admin/users/${t.id}`).send({ suspended_until: 99999999999999 })).status).toBe(400);
    expect(db.prepare('SELECT role, suspended_until FROM users WHERE id = ?').get(t.id)).toEqual({ role: 'user', suspended_until: null });
    // allowed fields still work
    expect((await u.agent.patch('/api/me').send({ display_name: 'Fine', bio: 'b' })).status).toBe(200);
  });
});

describe('SEC-03 moderators and end-to-end content', () => {
  test('moderation endpoints never return e2e ciphertext, wrapped keys or public keys', async () => {
    const a = await makeUser('e2ea'), b = await makeUser('e2eb'), mod = await makeUser('e2emod');
    promote(mod, 'moderator'); await relogin(mod);
    await publishKeys(a); await publishKeys(b);
    const chat = chatsModel.createDirect(a.id, b.id, 'e2e').chat;
    const secret = JSON.stringify({ v: 1, iv: 'IVSECRET', ct: 'CIPHERTEXT-SECRET', keys: { [a.id]: 'WRAPPEDKEY-SECRET', [b.id]: 'WRAPPEDKEY-SECRET2' } });
    const m = messagesModel.create(chat, a.id, { body: secret });
    // even if a report row points at e2e content (crafted directly), nothing leaks
    const rid = reportsModel.create({ reporterId: b.id, reportedUserId: a.id, messageId: m.id, chatId: chat.id, snapshot: secret, reason: 'sneaky' });
    const list = await mod.agent.get('/api/moderation/reports');
    const one = await mod.agent.get(`/api/moderation/reports/${rid}`);
    for (const body of [JSON.stringify(list.body), JSON.stringify(one.body)]) {
      expect(body).not.toMatch(/CIPHERTEXT-SECRET|WRAPPEDKEY|IVSECRET|"n":|public_key/);
    }
    expect(one.body.context).toEqual([]);
    expect(one.body.report.snapshot).toBeNull();
    // and the normal path refuses to create such a report in the first place
    expect((await b.agent.post('/api/reports').send({ messageId: m.id, reason: 'please look' })).status).toBe(400);
    // admin user view does not expose keys, hashes or MFA secrets either
    const adm = await makeUser('e2eadm'); promote(adm, 'admin'); await relogin(adm);
    const av = JSON.stringify((await adm.agent.get(`/api/admin/users/${a.id}`)).body);
    expect(av).not.toMatch(/password_hash|mfa_secret|public_key|argon2/);
  });
});
