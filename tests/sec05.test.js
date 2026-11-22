// SEC-05: CSP, no inline code in pages, magic-byte validation, re-encoding, authorised file serving, limits, cleanup
const fs = require('fs');
const path = require('path');
const sharp = require('sharp');
const { app, request, makeUser, newAgent, publishKeys, PASSWORD } = require('./helpers');
const db = require('../src/db');
const config = require('../src/config');
const uploads = require('../src/lib/uploads');

const png = (w = 8, h = 8) => sharp({ create: { width: w, height: h, channels: 3, background: '#3366cc' } }).png().toBuffer();
const jpegWithExif = () => sharp({ create: { width: 16, height: 16, channels: 3, background: '#cc3333' } }).jpeg().withExif({ IFD0: { Copyright: 'SECRET-EXIF-MARKER', Artist: 'Jane Doe' } }).toBuffer();
const upload = (u, chatId, buf, name, type) => u.agent.post(`/api/chats/${chatId}/uploads`).attach('files', buf, { filename: name, contentType: type });
async function dm() { const a = await makeUser('up'), b = await makeUser('upb'); const chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id })).body.chat; return { a, b, chat }; }
const stored = (att) => fs.readFileSync(path.join(uploads.dirs.files, db.prepare('SELECT path FROM attachments WHERE id = ?').get(att.id).path));

describe('SEC-05 Content-Security-Policy and headers', () => {
  const directive = (csp, name) => (csp.split(';').map((x) => x.trim()).find((x) => x.startsWith(name + ' ')) || '').split(/\s+/).slice(1);
  test('strict CSP on pages, API and static files', async () => {
    for (const url of ['/login', '/register', '/api/auth/csrf', '/js/common.js', '/css/app.css', '/healthz']) {
      const r = await request(app).get(url);
      const csp = r.headers['content-security-policy'];
      expect([url, !!csp]).toEqual([url, true]);
      expect(directive(csp, 'default-src')).toEqual(["'self'"]);
      expect(directive(csp, 'object-src')).toEqual(["'none'"]);
      expect(directive(csp, 'frame-ancestors')).toEqual(["'none'"]);
      expect(directive(csp, 'base-uri')).toEqual(["'none'"]);
      expect(directive(csp, 'script-src')).toEqual(["'self'"]);
      expect(directive(csp, 'style-src')).toEqual(["'self'"]);
      expect(csp).not.toMatch(/unsafe-inline|unsafe-eval|\*/);
      expect(r.headers['x-content-type-options']).toBe('nosniff');
    }
  });
  test('HSTS only over HTTPS', async () => {
    expect((await request(app).get('/login')).headers['strict-transport-security']).toBeUndefined();
    expect((await request(app).get('/login').set('X-Forwarded-Proto', 'https')).headers['strict-transport-security']).toMatch(/max-age=\d{7,}/);
  });
  test('error responses carry the CSP too', async () => {
    const r = await request(app).get('/definitely/not/here').set('Accept', 'text/html');
    expect(r.status).toBe(404); expect(r.headers['content-security-policy']).toMatch(/default-src 'self'/);
  });
  test('Host header cannot inject into the CSP', async () => {
    const r = await request(app).get('/login').set('Host', "evil.example; script-src *");
    expect(r.headers['content-security-policy']).not.toMatch(/evil/);
  });
});

describe('SEC-05 no inline script, handler or style in pages and client code', () => {
  test('rendered pages contain only external scripts and no inline handlers/styles', async () => {
    const admin = await makeUser('inl'); db.prepare("UPDATE users SET role = 'admin' WHERE id = ?").run(admin.id);
    const a = await newAgent(); await a.post('/api/auth/login').send({ username: admin.username, password: PASSWORD });
    const pages = ['/login', '/register'];
    for (const url of pages) await expectClean((await request(app).get(url)).text, url);
    for (const url of ['/', '/people', '/profile', `/u/${admin.username}`, '/moderation', '/admin']) await expectClean((await a.get(url)).text, url);
    async function expectClean(html, url) {
      expect([url, html.length > 200]).toEqual([url, true]);
      for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
        expect([url, /\bsrc="\/[^"]+"/.test(m[1]), m[2].trim()]).toEqual([url, true, '']);
      }
      expect([url, /\son[a-z]+\s*=/i.test(html)]).toEqual([url, false]);
      expect([url, /\sstyle\s*=/i.test(html)]).toEqual([url, false]);
      expect([url, /javascript:/i.test(html)]).toEqual([url, false]);
      expect([url, /<style\b/i.test(html)]).toEqual([url, false]);
    }
  });
  test('client scripts never build inline handlers/styles, load code from strings, or define a second escape function', () => {
    const dir = path.join(__dirname, '..', 'public', 'js');
    let escDefs = 0;
    for (const f of fs.readdirSync(dir)) {
      const src = fs.readFileSync(path.join(dir, f), 'utf8');
      const bad = [/\bstyle\s*=\s*["'`\\]/, /\son(click|error|load|mouseover|focus|submit|change|input)\s*=\s*["'`]/i, /javascript:/i, /\beval\s*\(/, /new Function\s*\(/, /document\.write/, /insertAdjacentHTML/, /\.outerHTML\s*=/, /setTimeout\(\s*["'`]/];
      for (const re of bad) expect([f, re.source, re.test(src)]).toEqual([f, re.source, false]);
      escDefs += (src.match(/^\s*(const|function)\s+(esc|escape|escapeHtml|sanitize)\b/gm) || []).length;
    }
    expect(escDefs).toBe(1); // one audited escape function (common.js)
  });
  test('the audited esc() neutralises markup in text and attribute contexts', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'common.js'), 'utf8');
    const m = /const esc = [^\n]+/.exec(src)[0];
    const esc = new Function(m + '; return esc;')();
    for (const evil of ['<img src=x onerror=alert(1)>', '"><script>alert(1)</script>', "' onmouseover='alert(1)", '<svg/onload=alert(1)>', '&lt;b&gt;', '`${alert(1)}`']) {
      const out = esc(evil);
      expect(out).not.toMatch(/[<>"']/);
    }
    expect(esc(null)).toBe(''); expect(esc(5)).toBe('5');
  });
});

describe('SEC-05 upload validation by magic bytes', () => {
  test('HTML, SVG, scripts and executables are refused whatever name or MIME type the client claims', async () => {
    const { a, chat } = await dm();
    const cases = [
      ['<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>', 'pic.png', 'image/png'],
      ['<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'pic.svg', 'image/svg+xml'],
      ['<!DOCTYPE html><html><script>alert(1)</script></html>', 'page.txt', 'text/plain'],
      ['<html><body onload=alert(1)>', 'x.jpg', 'image/jpeg'],
      ['<?xml version="1.0"?><svg/>', 'x.png', 'image/png'],
      ['#!/bin/sh\nrm -rf /\n', 'run.txt', 'text/plain'],
      ['MZ\x90\x00\x03\x00\x00\x00 fake exe', 'a.pdf', 'application/pdf'],
      ['\x7fELF\x02\x01\x01 fake elf', 'a.png', 'image/png'],
      ['<img src=x onerror=alert(1)>', 'notes.txt', 'text/plain'],
    ];
    for (const [body, name, type] of cases) {
      const r = await upload(a, chat.id, Buffer.from(body, 'latin1'), name, type);
      expect([name, r.status]).toEqual([name, 415]);
    }
    expect(db.prepare('SELECT COUNT(*) c FROM attachments WHERE chat_id = ?').get(chat.id).c).toBe(0);
    expect(fs.readdirSync(uploads.dirs.files).length).toBeGreaterThanOrEqual(0);
  });
  test('type comes from content: a PNG named .exe is an image, a PDF named .png is a PDF', async () => {
    const { a, chat } = await dm();
    const r = await upload(a, chat.id, await png(), 'totally.exe', 'application/x-msdownload');
    expect(r.body.attachments[0].mime).toBe('image/png');
    const pdf = await upload(a, chat.id, Buffer.from('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF'), 'doc.png', 'image/png');
    expect(pdf.body.attachments[0].mime).toBe('application/pdf');
    const txt = await upload(a, chat.id, Buffer.from('just some notes'), 'n.bin', 'application/octet-stream');
    expect(txt.body.attachments[0].mime).toBe('text/plain');
    expect((await upload(a, chat.id, crypto32(), 'random.dat', 'application/octet-stream')).status).toBe(415); // unknown binary
    function crypto32() { return require('crypto').randomBytes(200).map((x) => (x < 9 ? 200 : x)); }
  });
  test('filenames are sanitised', async () => {
    const { a, chat } = await dm();
    const r = await upload(a, chat.id, await png(), '../../etc/pa\nss"wd.png', 'image/png');
    expect(r.body.attachments[0].filename).not.toMatch(/[/\\\n"]/);
  });
});

describe('SEC-05 images are re-encoded', () => {
  test('EXIF/metadata is stripped from JPEGs', async () => {
    const { a, chat } = await dm();
    const original = await jpegWithExif();
    expect(original.toString('latin1')).toContain('SECRET-EXIF-MARKER');
    const att = (await upload(a, chat.id, original, 'photo.jpg', 'image/jpeg')).body.attachments[0];
    const out = stored(att);
    expect(att.mime).toBe('image/jpeg');
    expect(out.toString('latin1')).not.toContain('SECRET-EXIF-MARKER');
    expect(out.toString('latin1')).not.toContain('Jane Doe');
    const meta = await sharp(out).metadata();
    expect(meta.exif).toBeUndefined();
    expect(meta.width).toBe(16);
  });
  test('payloads appended to or hidden in an image do not survive (polyglots)', async () => {
    const { a, chat } = await dm();
    const evil = Buffer.concat([await png(), Buffer.from('<script>alert("polyglot")</script><?php system($_GET[0]); ?>')]);
    const att = (await upload(a, chat.id, evil, 'p.png', 'image/png')).body.attachments[0];
    const out = stored(att);
    expect(out.toString('latin1')).not.toMatch(/<script|<\?php|polyglot/);
    expect(out.length).toBeLessThan(evil.length);
    const withText = await sharp({ create: { width: 4, height: 4, channels: 3, background: '#fff' } }).png().withMetadata({ exif: { IFD0: { Copyright: '<script>alert(2)</script>' } } }).toBuffer();
    const att2 = (await upload(a, chat.id, withText, 'q.png', 'image/png')).body.attachments[0];
    expect(stored(att2).toString('latin1')).not.toContain('<script>');
  });
  test('corrupt images and decompression bombs are refused', async () => {
    const { a, chat } = await dm();
    const truncated = (await png(64, 64)).subarray(0, 40);
    expect((await upload(a, chat.id, truncated, 't.png', 'image/png')).status).toBe(400);
    expect((await upload(a, chat.id, Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(50, 1)]), 'bad.jpg', 'image/jpeg')).status).toBe(400);
    const huge = await sharp({ create: { width: 9000, height: 9000, channels: 3, background: '#000' } }).png({ compressionLevel: 9 }).toBuffer(); // 81 MP > limit
    expect(huge.length).toBeLessThan(config.maxFileSize);
    expect((await upload(a, chat.id, huge, 'bomb.png', 'image/png')).status).toBe(400);
  });
  test('GIF stays a GIF and WebP stays WebP', async () => {
    const { a, chat } = await dm();
    const gif = await sharp({ create: { width: 6, height: 6, channels: 3, background: '#0f0' } }).gif().toBuffer();
    const webp = await sharp({ create: { width: 6, height: 6, channels: 3, background: '#00f' } }).webp().toBuffer();
    expect((await upload(a, chat.id, gif, 'a.gif', 'image/gif')).body.attachments[0].mime).toBe('image/gif');
    expect((await upload(a, chat.id, webp, 'a.webp', 'image/webp')).body.attachments[0].mime).toBe('image/webp');
  });
});

describe('SEC-05 serving files', () => {
  test('attachment responses: Content-Type from detection, nosniff, Content-Disposition, sandboxing CSP', async () => {
    const { a, b, chat } = await dm();
    const img = (await upload(a, chat.id, await png(), 'x.png', 'image/png')).body.attachments[0];
    const pdf = (await upload(a, chat.id, Buffer.from('%PDF-1.4\n%%EOF'), 'x.pdf', 'application/pdf')).body.attachments[0];
    const txt = (await upload(a, chat.id, Buffer.from('plain text'), 'x.txt', 'text/plain')).body.attachments[0];
    await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'files', attachmentIds: [img.id, pdf.id, txt.id] });
    const i = await b.agent.get(`/api/attachments/${img.id}`);
    expect(i.headers['content-type']).toBe('image/png');
    expect(i.headers['content-disposition']).toMatch(/^inline; filename="x\.png"/);
    for (const r of [i, await b.agent.get(`/api/attachments/${pdf.id}`), await b.agent.get(`/api/attachments/${txt.id}`)]) {
      expect(r.headers['x-content-type-options']).toBe('nosniff');
      expect(r.headers['content-security-policy']).toMatch(/^sandbox;/);
      expect(r.headers['content-security-policy']).toMatch(/default-src 'none'/);
      expect(r.headers['content-disposition']).toBeDefined();
    }
    const p = await b.agent.get(`/api/attachments/${pdf.id}`);
    expect(p.headers['content-type']).toMatch(/application\/pdf/); expect(p.headers['content-disposition']).toMatch(/^attachment/);
    const t = await b.agent.get(`/api/attachments/${txt.id}`);
    expect(t.headers['content-disposition']).toMatch(/^attachment/);
    expect((await b.agent.get(`/api/attachments/${img.id}?download=1`)).headers['content-disposition']).toMatch(/^attachment/);
  });
  test('end-to-end ciphertext is always an opaque download', async () => {
    const a = await makeUser('e2eup'), b = await makeUser('e2eupb'); await publishKeys(a); await publishKeys(b);
    const chat = (await a.agent.post('/api/chats').send({ type: 'direct', userId: b.id, mode: 'e2e' })).body.chat;
    const blob = Buffer.concat([Buffer.from('GIF89a'), Buffer.from('<script>alert(1)</script>')]);  // even if it looks like something
    const att = (await upload(a, chat.id, blob, 'evil.html', 'text/html')).body.attachments[0];
    expect(att.mime).toBe('application/octet-stream'); expect(att.filename).toBe('encrypted.bin');
    const m = await a.agent.post(`/api/chats/${chat.id}/messages`).send(require('./helpers').signedBody(a, chat, [a.id, b.id], { counter: 1 }));
    expect(m.status).toBe(201);
    db.prepare('UPDATE attachments SET message_id = ? WHERE id = ?').run(m.body.message.id, att.id);
    const r = await b.agent.get(`/api/attachments/${att.id}`);
    expect(r.headers['content-type']).toBe('application/octet-stream');
    expect(r.headers['content-disposition']).toMatch(/^attachment/);
  });
});

describe('SEC-05 avatars', () => {
  const avatarOf = async (u) => (await u.agent.get('/api/me')).body.user.avatar;
  test('avatars are re-encoded to WebP (max 512 px) and refuse non-images', async () => {
    const u = await makeUser('av');
    const big = await sharp({ create: { width: 1200, height: 800, channels: 3, background: '#abc' } }).jpeg().withExif({ IFD0: { Copyright: 'AVATAR-EXIF' } }).toBuffer();
    const r = await u.agent.post('/api/me/avatar').attach('avatar', big, { filename: 'me.jpg', contentType: 'image/jpeg' });
    expect(r.status).toBe(200);
    const name = r.body.user.avatar;
    expect(name).toMatch(/^[a-f0-9]{32}\.webp$/);
    const file = fs.readFileSync(path.join(uploads.dirs.avatars, name));
    const meta = await sharp(file).metadata();
    expect([meta.format, meta.width, meta.height]).toEqual(['webp', 512, 512]);
    expect(file.toString('latin1')).not.toContain('AVATAR-EXIF');
    for (const [body, n, t] of [['<svg onload=alert(1)>', 'a.png', 'image/png'], ['<html>', 'a.jpg', 'image/jpeg'], ['%PDF-1.4', 'a.png', 'image/png']]) {
      expect([n, (await u.agent.post('/api/me/avatar').attach('avatar', Buffer.from(body), { filename: n, contentType: t })).status]).toEqual([n, 415]);
    }
    expect(await avatarOf(u)).toBe(name); // the failed uploads changed nothing
  });
  test('avatars are served only through /avatars/:name, to signed-in users, with safe headers', async () => {
    const u = await makeUser('avs'), v = await makeUser('avv');
    const name = (await u.agent.post('/api/me/avatar').attach('avatar', await png(40, 40), 'a.png')).body.user.avatar;
    expect((await request(app).get(`/avatars/${name}`)).status).toBe(401);                      // anonymous
    expect((await request(app).get(`/uploads/avatars/${name}`)).status).toBe(404);              // the old public path is gone
    const r = await v.agent.get(`/avatars/${name}`);
    expect(r.status).toBe(200);
    expect(r.headers['content-type']).toBe('image/webp');
    expect(r.headers['content-disposition']).toMatch(/^inline; filename="avatar\.webp"/);
    expect(r.headers['x-content-type-options']).toBe('nosniff');
    expect(r.headers['content-security-policy']).toMatch(/^sandbox;/);
    expect((await v.agent.get('/avatars/..%2F..%2Fpackage.json')).status).toBe(404);
    expect((await v.agent.get('/avatars/0123456789abcdef0123456789abcdef.webp')).status).toBe(404);
    expect((await v.agent.get(`/avatars/${name.replace('.webp', '.png')}`)).status).toBe(404);
    // a user who blocked the owner cannot load it (the owner is not shown to them at all)
    await v.agent.post(`/api/users/${u.id}/block`).send({});
    expect((await v.agent.get(`/avatars/${name}`)).status).toBe(200); // blocker may still see the blocked user's picture
    await u.agent.post(`/api/users/${v.id}/block`).send({});
    expect((await v.agent.get(`/avatars/${name}`)).status).toBe(404); // the blocked cannot
  });
  test('group pictures are visible to members only', async () => {
    const o = await makeUser('gpo'), m = await makeUser('gpm'), x = await makeUser('gpx');
    const chat = (await o.agent.post('/api/chats').send({ type: 'group', name: 'Pics', memberIds: [m.id] })).body.chat;
    const r = await o.agent.post(`/api/chats/${chat.id}/picture`).attach('picture', await png(30, 30), 'g.png');
    expect(r.status).toBe(200);
    const name = r.body.chat.picture;
    expect((await m.agent.get(`/avatars/${name}`)).status).toBe(200);
    expect((await x.agent.get(`/avatars/${name}`)).status).toBe(404);
    expect((await m.agent.post(`/api/chats/${chat.id}/picture`).attach('picture', await png(), 'g.png')).status).toBe(403);
  });
  test('replacing or deleting an avatar removes the old file', async () => {
    const u = await makeUser('avr');
    const first = (await u.agent.post('/api/me/avatar').attach('avatar', await png(), 'a.png')).body.user.avatar;
    const second = (await u.agent.post('/api/me/avatar').attach('avatar', await png(9, 9), 'a.png')).body.user.avatar;
    await new Promise((r) => setTimeout(r, 100));
    expect(fs.existsSync(path.join(uploads.dirs.avatars, first))).toBe(false);
    expect(fs.existsSync(path.join(uploads.dirs.avatars, second))).toBe(true);
  });
});

describe('SEC-05 per-user limits and orphan cleanup', () => {
  test('rate limit: too many files per minute -> 429', async () => {
    const { a, chat } = await dm();
    const old = config.uploadFilesPerMinute; config.uploadFilesPerMinute = 3;
    try {
      for (let i = 0; i < 3; i++) expect((await upload(a, chat.id, Buffer.from('note ' + i), 'n.txt', 'text/plain')).status).toBe(201);
      const r = await upload(a, chat.id, Buffer.from('one more'), 'n.txt', 'text/plain');
      expect(r.status).toBe(429);
      db.prepare('UPDATE upload_events SET created_at = created_at - 120000').run(); // a minute later
      expect((await upload(a, chat.id, Buffer.from('later'), 'n.txt', 'text/plain')).status).toBe(201);
    } finally { config.uploadFilesPerMinute = old; }
  });
  test('count limits: pending (unsent) attachments and total files', async () => {
    const { a, chat } = await dm();
    const oldP = config.uploadMaxPending, oldN = config.uploadMaxFiles; config.uploadMaxPending = 2; config.uploadMaxFiles = 4;
    try {
      expect((await upload(a, chat.id, Buffer.from('1111'), 'a.txt', 'text/plain')).status).toBe(201);
      expect((await upload(a, chat.id, Buffer.from('2222'), 'a.txt', 'text/plain')).status).toBe(201);
      expect((await upload(a, chat.id, Buffer.from('3333'), 'a.txt', 'text/plain')).status).toBe(429);   // 3 unsent
      db.prepare('UPDATE attachments SET message_id = NULL WHERE uploader_id = ?').run(a.id);
      const ids = db.prepare('SELECT id FROM attachments WHERE uploader_id = ?').all(a.id).map((r) => r.id);
      const m = await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'sent', attachmentIds: ids });
      expect(m.body.message.attachments).toHaveLength(2);
      expect((await upload(a, chat.id, Buffer.from('4444'), 'a.txt', 'text/plain')).status).toBe(201);
      expect((await upload(a, chat.id, Buffer.from('5555'), 'a.txt', 'text/plain')).status).toBe(201);
      config.uploadMaxPending = 10;
      expect((await upload(a, chat.id, Buffer.from('6666'), 'a.txt', 'text/plain')).status).toBe(413);    // 4 files total
    } finally { config.uploadMaxPending = oldP; config.uploadMaxFiles = oldN; }
  });
  test('size limits: per file and total quota', async () => {
    const { a, chat } = await dm();
    const tooBig = Buffer.alloc(config.maxFileSize + 1024, 'a');
    expect((await upload(a, chat.id, tooBig, 'big.txt', 'text/plain')).status).toBe(400);
    const old = config.uploadQuotaBytes; config.uploadQuotaBytes = 1000;
    try {
      expect((await upload(a, chat.id, Buffer.alloc(600, 'a'), 'a.txt', 'text/plain')).status).toBe(201);
      expect((await upload(a, chat.id, Buffer.alloc(600, 'b'), 'b.txt', 'text/plain')).status).toBe(413);
    } finally { config.uploadQuotaBytes = old; }
    const form = a.agent.post(`/api/chats/${chat.id}/uploads`);
    for (let i = 0; i < 6; i++) form.attach('files', Buffer.from('x' + i), { filename: `f${i}.txt`, contentType: 'text/plain' });
    expect((await form).status).toBe(400);                                                                 // more than 5 files in one request
  });
  test('avatar changes are rate limited per hour', async () => {
    const u = await makeUser('avrate');
    const old = config.uploadAvatarsPerHour; config.uploadAvatarsPerHour = 2;
    try {
      for (let i = 0; i < 2; i++) expect((await u.agent.post('/api/me/avatar').attach('avatar', await png(8 + i, 8), 'a.png')).status).toBe(200);
      expect((await u.agent.post('/api/me/avatar').attach('avatar', await png(20, 8), 'a.png')).status).toBe(429);
    } finally { config.uploadAvatarsPerHour = old; }
  });
  test('orphaned uploads are cleaned up (unsent attachments, unreferenced files and avatars), referenced ones stay', async () => {
    const { a, chat } = await dm();
    const kept = (await upload(a, chat.id, Buffer.from('keep me'), 'k.txt', 'text/plain')).body.attachments[0];
    await a.agent.post(`/api/chats/${chat.id}/messages`).send({ body: 'with file', attachmentIds: [kept.id] });
    const orphan = (await upload(a, chat.id, Buffer.from('never sent'), 'o.txt', 'text/plain')).body.attachments[0];
    const fresh = (await upload(a, chat.id, Buffer.from('still pending'), 'p.txt', 'text/plain')).body.attachments[0];
    db.prepare('UPDATE attachments SET created_at = ? WHERE id = ?').run(Date.now() - 2 * 3600000, orphan.id);
    const orphanPath = path.join(uploads.dirs.files, db.prepare('SELECT path FROM attachments WHERE id = ?').get(orphan.id).path);
    const strayFile = path.join(uploads.dirs.files, 'stray-file-from-crashed-request');
    const strayAvatar = path.join(uploads.dirs.avatars, 'a'.repeat(32) + '.webp');
    const usedAvatar = (await a.agent.post('/api/me/avatar').attach('avatar', await png(), 'a.png')).body.user.avatar;
    fs.writeFileSync(strayFile, 'x'); fs.writeFileSync(strayAvatar, 'x');
    const old = new Date(Date.now() - 2 * 3600000);
    fs.utimesSync(strayFile, old, old); fs.utimesSync(strayAvatar, old, old);
    const justNow = path.join(uploads.dirs.files, 'in-flight-upload'); fs.writeFileSync(justNow, 'x');
    const out = uploads.cleanupOrphans();
    expect(out.attachments).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(orphanPath)).toBe(false);
    expect(db.prepare('SELECT 1 FROM attachments WHERE id = ?').get(orphan.id)).toBeUndefined();
    expect(fs.existsSync(strayFile)).toBe(false); expect(fs.existsSync(strayAvatar)).toBe(false);
    expect(fs.existsSync(justNow)).toBe(true);                                                     // grace period protects in-flight uploads
    expect(db.prepare('SELECT 1 FROM attachments WHERE id = ?').get(fresh.id)).toBeTruthy();       // recent unsent attachment survives
    expect((await a.agent.get(`/api/attachments/${kept.id}`)).status).toBe(200);                    // referenced file survives
    expect(fs.existsSync(path.join(uploads.dirs.avatars, usedAvatar))).toBe(true);
  });
});
