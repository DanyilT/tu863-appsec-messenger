// SEC-05 verification against the messenger: headers, uploads, file serving, limits, clean-up, XSS set-up.
// Usage, from the root of the checkout under test: node <this folder>/sec05.mjs <phase> [log file]
//   main          T-05.1 headers and page markup, T-05.4/5 upload validation and serving, T-05.6 file routes, T-05.7 limits (about 75 s)
//   quota         T-05.7 count and storage quotas on the limits instance (http://localhost:3003, UPLOAD_MAX_FILES=5, UPLOAD_QUOTA_BYTES=300000)
//   orphan-setup  T-05.8: make an old unsent attachment, stray files and a stray avatar (then restart the server)
//   orphan-check  T-05.8: what the start-up clean-up removed
//   xss-setup     T-05.2/3: an attacker account puts XSS payloads into every user-visible field (then check in the browser)
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { Client, makeLog, openDb, short, now, ts, version, PW, APP, TMP, wait } from './common.mjs';

const BASE = process.env.BASE || 'http://localhost:3001', HTTPS = process.env.HTTPS_BASE || 'https://localhost:8443', LIMITS = process.env.LIMITS_BASE || 'http://localhost:3003';
const STATE = `${TMP}/sec05-state.json`;
const [phase = 'main', logFile] = process.argv.slice(2);
const { log, result, save } = makeLog();
const sharp = createRequire(APP + '/package.json')('sharp');
const db = openDb();
const uid = (n) => db.prepare('SELECT id FROM users WHERE username = ?').get(n)?.id;
const chk = (label, r, ok) => { const pass = [].concat(ok).includes(r.status); log(`   ${pass ? 'ok ' : 'BAD'} ${label}: ${short(r)}`); return pass; };
async function login(name, base = BASE, pw = PW) { const c = new Client(name, base); const r = await c.login(name, pw); if (r.status !== 200) log(`   ! login ${name}: ${short(r)}`); return c; }
async function register(name, base = BASE) { const c = new Client(name, base); await c.init(); const r = await c.call('POST', '/api/auth/register', { username: name, email: `${name}@example.test`, password: PW, display_name: name }); if (r.status !== 201) log(`   ! register ${name}: ${short(r)}`); return c; }
async function upload(c, path, field, files) {
  const fd = new FormData(); for (const [buf, name, type] of files) fd.append(field, new Blob([buf], { type }), name);
  const res = await fetch(c.base + path, { method: 'POST', headers: { Cookie: c.cookieHeader(), 'X-CSRF-Token': c.csrf, Accept: 'application/json' }, body: fd });
  const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, text, json, retryAfter: res.headers.get('retry-after') };
}
async function fetchRaw(c, path, extra = {}) {
  const res = await fetch(c.base + path, { headers: { Cookie: c.cookieHeader(), ...extra }, redirect: 'manual' });
  return { status: res.status, headers: res.headers, buf: Buffer.from(await res.arrayBuffer()) };
}
const hdr = (h) => `type=${h.get('content-type')}; disposition=${h.get('content-disposition')}; nosniff=${h.get('x-content-type-options') === 'nosniff'}; csp=${(h.get('content-security-policy') || '').startsWith('sandbox')}`;
const png = (w = 64, h = 64, bg = '#3366cc') => sharp({ create: { width: w, height: h, channels: 3, background: bg } }).png().toBuffer();
const jpeg = (w = 64, h = 64) => sharp({ create: { width: w, height: h, channels: 3, background: '#cc6633' } }).jpeg().toBuffer();

// =====================================================================================================
async function main() {
  db.prepare('DELETE FROM auth_throttle').run(); log('   HARNESS: cleared throttle rows');
  const anon = new Client('anon', BASE); await anon.init();
  const alice = await login('alice'), mod = await login('mod'), admin = await login('admin');

  // ---------- T-05.1 ----------
  log('\n## T-05.1 Content-Security-Policy, HSTS, and no inline script, handler or style in any page (criterion 1)');
  const want = { 'default-src': "'self'", 'script-src': "'self'", 'style-src': "'self'", 'object-src': "'none'", 'frame-ancestors': "'none'", 'base-uri': "'none'" };
  const pages = [[anon, '/login'], [anon, '/register'], [alice, '/'], [alice, '/people'], [alice, '/profile'], [alice, '/u/bob'], [alice, '/no-such-page'], [mod, '/moderation'], [admin, '/admin'], [alice, '/api/me'], [alice, '/js/chat.js']];
  let cspOk = true;
  for (const [c, p] of pages) {
    const r = await fetchRaw(c, p, { Accept: p.startsWith('/api') ? 'application/json' : 'text/html' });
    const csp = r.headers.get('content-security-policy') || ''; const d = Object.fromEntries(csp.split(';').map((x) => x.trim().split(/\s+/)).map(([k, ...v]) => [k, v.join(' ')]));
    const missing = Object.entries(want).filter(([k, v]) => d[k] !== v).map(([k]) => k);
    const unsafe = /unsafe-(inline|eval)|\*/.test(csp);
    const html = r.buf.toString();
    const inl = (html.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) || []).length, handlers = (html.match(/<[^>]+\son[a-z]+\s*=/gi) || []).length, styles = (html.match(/<[^>]+\sstyle\s*=/gi) || []).length, jsurl = (html.match(/javascript:/gi) || []).length;
    const ok = r.status < 500 && !missing.length && !unsafe && !inl && !handlers && !styles; cspOk = cspOk && ok;
    log(`   ${ok ? 'ok ' : 'BAD'} ${p} (${c.name}) ${r.status}: CSP ${missing.length ? 'missing/different: ' + missing.join(',') : 'has all required directives'}${unsafe ? ', UNSAFE' : ''}; inline <script> ${inl}, on*= handlers ${handlers}, style= ${styles}, javascript: ${jsurl}; nosniff ${r.headers.get('x-content-type-options')}`);
  }
  const sample = (await fetchRaw(alice, '/')).headers.get('content-security-policy'); log(`   full CSP of /: ${sample}`);
  const hsHttp = (await fetchRaw(anon, '/login')).headers.get('strict-transport-security');
  const hs = new Client('https', HTTPS); const hsHttps = (await fetchRaw(hs, '/login')).headers.get('strict-transport-security');
  log(`   HSTS over HTTP: ${hsHttp || 'none'}; over HTTPS (Caddy): ${hsHttps}`);
  const inj = await fetch(BASE + '/login', { headers: { Host: "localhost:3001; script-src 'unsafe-inline'" } });
  const injCsp = inj.headers.get('content-security-policy') || '';
  log(`   Host header "localhost:3001; script-src 'unsafe-inline'": ${inj.status}; CSP contains unsafe-inline: ${injCsp.includes('unsafe-inline')}; connect-src: ${/connect-src[^;]*/.exec(injCsp)?.[0]}`);
  const files = execFileSync('sh', ['-c', `grep -rlE "<script>|<script [^s]|\\son[a-z]+=\\"|style=\\"" views public/*.html 2>/dev/null | wc -l`], { cwd: APP }).toString().trim();
  log(`   static: view or html files with an inline script, inline handler or style attribute: ${files}`);
  result('T-05.1', cspOk && !hsHttp && hsHttps && !injCsp.includes('unsafe-inline') && files === '0' ? 'PASS' : 'FAIL', '11 responses carry the strict CSP; no inline script, handler or style in any rendered page; HSTS only over HTTPS; the Host header cannot inject into the CSP');

  // ---------- T-05.4 / T-05.5 uploads ----------
  log('\n## T-05.4 / T-05.5 upload validation by content, re-encoding, and how files are served (criteria 3, 4)');
  const html = Buffer.from('<!doctype html><html><body><script>alert(document.domain)</script></body></html>');
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>alert(2)</script></svg>');
  const poly = Buffer.concat([await jpeg(), Buffer.from('<html><script>alert("polyglot")</script></html>')]);
  const exifIn = `${TMP}/sec05-gps.jpg`; fs.writeFileSync(exifIn, await jpeg(200, 150));
  execFileSync('exiftool', ['-q', '-overwrite_original', '-GPSLatitude=53.3498', '-GPSLatitudeRef=N', '-GPSLongitude=6.2603', '-GPSLongitudeRef=W', '-Artist=Secret Photographer', '-Comment=<script>alert(1)</script>', exifIn]);
  const exifTags = execFileSync('exiftool', ['-s', '-GPSPosition', '-Artist', '-Comment', exifIn]).toString().trim().replace(/\n\s*/g, '; ');
  const pdf = Buffer.from('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R/OpenAction 3 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n3 0 obj<</S/JavaScript/JS(app.alert\\(1\\))>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n');
  const zipPath = `${TMP}/sec05.zip`; fs.writeFileSync(`${TMP}/index.html`, html); try { fs.unlinkSync(zipPath); } catch {} execFileSync('zip', ['-q', '-j', zipPath, `${TMP}/index.html`]);
  const bomb = await sharp({ create: { width: 12000, height: 12000, channels: 3, background: '#000000' } }).png({ compressionLevel: 9 }).toBuffer();
  const cases = [
    ['HTML named x.png, sent as image/png', [html, 'x.png', 'image/png'], 415],
    ['SVG with script, image/svg+xml', [svg, 'x.svg', 'image/svg+xml'], 415],
    ['SVG named x.png', [svg, 'x.png', 'image/png'], 415],
    ['Windows executable named photo.jpg', [Buffer.concat([Buffer.from('MZ'), Buffer.alloc(200)]), 'photo.jpg', 'image/jpeg'], 415],
    ['ELF binary named notes.txt', [Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(200)]), 'notes.txt', 'text/plain'], 415],
    ['shell script named notes.txt', [Buffer.from('#!/bin/sh\nrm -rf ~\n'), 'notes.txt', 'text/plain'], 415],
    ['text containing <script>', [Buffer.from('hello <script>alert(1)</script>'), 'a.txt', 'text/plain'], 415],
    ['"GIF89a" followed by script (not a real image)', [Buffer.from('GIF89a<script>alert(1)</script>'), 'a.gif', 'image/gif'], 400],
    ['PNG of 12000 x 12000 pixels (144 MP, decompression bomb)', [bomb, 'big.png', 'image/png'], 400],
    ['JPEG with HTML appended (polyglot)', [poly, 'poly.jpg', 'image/jpeg'], 201],
    ['JPEG with GPS, Artist and a script in Comment', [fs.readFileSync(exifIn), 'gps.jpg', 'image/jpeg'], 201],
    ['plain text', [Buffer.from('Meeting notes, nothing special.\n'), 'notes.txt', 'text/plain'], 201],
    ['text with a javascript: link (not in the block list)', [Buffer.from('click <a href="javascript:alert(1)">here</a>'), 'link.txt', 'text/plain'], [201, 415]],
    ['PDF with an /OpenAction JavaScript', [pdf, 'doc.pdf', 'application/pdf'], 201],
    ['ZIP with index.html inside', [fs.readFileSync(zipPath), 'site.zip', 'application/zip'], 201],
    ['0xFF 0xFB + HTML (passes the loose MP3 check)', [Buffer.concat([Buffer.from([0xff, 0xfb, 0x90, 0x00]), html]), 'song.mp3', 'audio/mpeg'], [201, 415]],
    ['real PNG named <img src=x onerror=alert(7)>.png', [await png(), '<img src=x onerror=alert(7)>.png', 'image/png'], 201],
    ['real PNG named a"; filename=evil.html', [await png(), 'a"; filename=evil.html', 'image/png'], 201],
  ];
  log(`   EXIF written into gps.jpg before upload: ${exifTags}`);
  let upOk = true; const served = [];
  for (const [label, file, st] of cases) {
    const r = await upload(alice, '/api/chats/1/uploads', 'files', [file]);
    upOk = chk(label, r, st) && upOk;
    if (r.status === 201) served.push([label, r.json.attachments[0]]);
  }
  log('   how the accepted files are served:');
  for (const [label, a] of served) {
    const r = await fetchRaw(alice, `/api/attachments/${a.id}`); const head = r.buf.subarray(0, 4).toString('hex');
    let extra = '';
    if (label.startsWith('JPEG with HTML')) { extra = `; served bytes contain "<script": ${r.buf.includes('<script')}; ${poly.length} B in, ${r.buf.length} B out`; upOk = upOk && !r.buf.includes('<script'); }
    if (label.startsWith('JPEG with GPS')) { const out = `${TMP}/sec05-gps-served.jpg`; fs.writeFileSync(out, r.buf); const t = execFileSync('exiftool', ['-s', '-GPSPosition', '-Artist', '-Comment', out]).toString().trim(); extra = `; tags left after download: ${t || 'none'}`; upOk = upOk && !t; }
    const inline = /^inline/.test(r.headers.get('content-disposition') || ''); const isRaster = /^image\/(png|jpeg|gif|webp)$/.test(r.headers.get('content-type'));
    const okServe = r.headers.get('x-content-type-options') === 'nosniff' && (r.headers.get('content-security-policy') || '').startsWith('sandbox') && (!inline || isRaster);
    upOk = upOk && okServe;
    log(`   ${okServe ? 'ok ' : 'BAD'} ${label} -> attachment ${a.id} stored as "${a.filename}": ${hdr(r.headers)}; first bytes ${head}${extra}`);
  }
  result('T-05.4', upOk ? 'PASS' : 'FAIL', 'content decides the type; HTML, SVG, executables, scripts and fake images refused; images re-encoded (polyglot and EXIF gone); only re-encoded rasters are inline; names sanitised');

  // ---------- T-05.6 file routes ----------
  log('\n## T-05.6 files only through authorised routes; no path traversal (criterion 4)');
  const av = await upload(alice, '/api/me/avatar', 'avatar', [[await png(1000, 300), 'me.png', 'image/png']]);
  const avName = db.prepare('SELECT avatar FROM users WHERE username = ?').get('alice').avatar;
  const avr = await fetchRaw(alice, `/avatars/${avName}`); const meta = await sharp(avr.buf).metadata();
  log(`   avatar upload 1000x300 PNG: ${av.status}; served ${hdr(avr.headers)}; ${meta.format} ${meta.width}x${meta.height}`);
  const svgAv = await upload(alice, '/api/me/avatar', 'avatar', [[svg, 'a.svg', 'image/svg+xml']]); log(`   avatar upload SVG: ${short(svgAv)}`);
  let routeOk = av.status === 200 && meta.format === 'webp' && meta.width === 512 && svgAv.status >= 400;
  const file1 = db.prepare('SELECT path FROM attachments ORDER BY id DESC').get().path;
  for (const p of [`/avatars/${avName}`, '/avatars/..%2f..%2fdata%2fserver.key', '/avatars/%2e%2e%2f%2e%2e%2fdata%2fmessenger.db', '/api/attachments/..%2f..%2fdata%2fserver.key', '/api/attachments/%2e%2e%2fdata%2fserver.key', '/js/..%2f..%2fdata%2fserver.key', '/css/%2e%2e%2f%2e%2e%2fsrc%2fconfig.js', `/uploads/avatars/${avName}`, `/uploads/files/${file1}`, '/data/server.key', '/data/messenger.db', '/src/config.js', '/package.json', '/.env', '/.git/HEAD']) {
    const asAnon = p.startsWith('/avatars/') && /^[a-f0-9]{32}\.webp$/.test(p.split('/').pop());
    const r = await fetchRaw(asAnon ? anon : alice, p);
    const leak = r.buf.includes('SQLite format') || /module\.exports|sessionSecret|"dependencies"|ref: refs/.test(r.buf.toString()) || (r.buf.length === 32 && p.includes('server.key'));
    const ok = (asAnon ? r.status === 401 : [403, 404].includes(r.status)) && !leak; routeOk = routeOk && ok;
    log(`   ${ok ? 'ok ' : 'BAD'} ${asAnon ? 'anonymous' : 'alice'} GET ${p}: ${r.status}${leak ? ' LEAK' : ''}`);
  }
  result('T-05.6', routeOk ? 'PASS' : 'FAIL', 'avatars re-encoded to 512x512 WebP and served only to signed-in users; SVG refused; 14 traversal and direct-path attempts give 403 or 404 without content');

  // ---------- T-05.7 limits ----------
  log('\n## T-05.7 per-user limits: files per request, size, rate, pending, avatars, and concurrency (criterion 5)');
  const txt = (i) => [Buffer.from(`note ${i}\n`), `n${i}.txt`, 'text/plain'];
  let limOk = true;
  const L1 = await register(`l1_${ts}`); const dm = (await L1.call('POST', '/api/chats', { type: 'direct', userId: uid('alice') })).json.chat.id;
  limOk = chk('6 files in one request', await upload(L1, `/api/chats/${dm}/uploads`, 'files', [0, 1, 2, 3, 4, 5].map(txt)), 400) && limOk;
  limOk = chk('one 11 MB file', await upload(L1, `/api/chats/${dm}/uploads`, 'files', [[Buffer.alloc(11 * 1024 * 1024, 0x61), 'big.txt', 'text/plain']]), [400, 413]) && limOk;
  const seq = []; for (let i = 0; i < 21; i++) seq.push((await upload(L1, `/api/chats/${dm}/uploads`, 'files', [txt(i)])).status);
  log(`   21 single uploads in a row: ${seq.join(',')} -> first refusal at upload ${seq.findIndex((s) => s !== 201) + 1}`);
  limOk = limOk && seq.slice(0, 20).every((s) => s === 201) && seq[20] === 429;
  // pending: L2 uploads 20, waits a minute, tries one more
  const L2 = await register(`l2_${ts}`); const dm2 = (await L2.call('POST', '/api/chats', { type: 'direct', userId: uid('alice') })).json.chat.id;
  for (let i = 0; i < 20; i++) await upload(L2, `/api/chats/${dm2}/uploads`, 'files', [txt(i)]);
  // avatars meanwhile
  const L3 = await register(`l3_${ts}`); const avs = [];
  for (let i = 0; i < 11; i++) avs.push((await upload(L3, '/api/me/avatar', 'avatar', [[await png(32, 32, i % 2 ? '#111111' : '#eeeeee'), 'a.png', 'image/png']])).status);
  log(`   11 avatar changes in a row: ${avs.join(',')}`);
  limOk = limOk && avs.slice(0, 10).every((s) => s === 200) && avs[10] === 429;
  // concurrency: the counters are read before the awaited image re-encode
  const L4 = await register(`l4_${ts}`); const dm4 = (await L4.call('POST', '/api/chats', { type: 'direct', userId: uid('alice') })).json.chat.id;
  const imgs = await Promise.all(Array.from({ length: 30 }, (_, i) => png(48, 48, { r: (i * 8) % 256, g: 100, b: 200 })));
  const par = await Promise.all(imgs.map((b, i) => upload(L4, `/api/chats/${dm4}/uploads`, 'files', [[b, `p${i}.png`, 'image/png']])));
  const parOk = par.filter((r) => r.status === 201).length;
  const pend4 = db.prepare('SELECT COUNT(*) n FROM attachments WHERE uploader_id = ? AND message_id IS NULL').get(uid(`l4_${ts}`)).n;
  log(`   30 image uploads sent in parallel (limit 20 per minute, 20 pending): ${parOk} accepted; unsent attachments now ${pend4}`);
  const L5 = await register(`l5_${ts}`);
  const avPar = await Promise.all(Array.from({ length: 15 }, (_, i) => png(40, 40, i % 2 ? '#222222' : '#dddddd').then((b) => upload(L5, '/api/me/avatar', 'avatar', [[b, 'a.png', 'image/png']]))));
  const avParOk = avPar.filter((r) => r.status === 200).length;
  log(`   15 avatar changes sent in parallel (limit 10 per hour): ${avParOk} accepted`);
  const wl = 61000 - 0; log(`   waiting ${wl / 1000} s so the per-minute window is empty for the pending test`); await wait(wl);
  const p21 = await upload(L2, `/api/chats/${dm2}/uploads`, 'files', [txt(21)]);
  limOk = chk('21st unsent attachment a minute later', p21, 429) && limOk;
  const sent = await L2.call('POST', `/api/chats/${dm2}/messages`, { body: 'sending them', attachmentIds: db.prepare('SELECT id FROM attachments WHERE uploader_id = ? AND message_id IS NULL').all(uid(`l2_${ts}`)).map((r) => r.id).slice(0, 5) });
  limOk = chk('after sending 5 of them, another upload', (await upload(L2, `/api/chats/${dm2}/uploads`, 'files', [txt(22)])), 201) && limOk;
  log(`   (message with 5 attachments: ${sent.status})`);
  const race = parOk > 20 || avParOk > 10;
  result('T-05.7', limOk && !race ? 'PASS' : limOk ? 'FAIL' : 'FAIL', `5 files per request, 10 MB, 20 per minute, 20 pending and 10 avatars per hour hold for requests in a row${race ? `; BUT in parallel ${parOk} of 30 uploads and ${avParOk} of 15 avatar changes were accepted (F-12)` : ''}`);
}

async function quota() {
  log('\n## T-05.7 (cont.) file-count and storage quota, on an instance started with UPLOAD_MAX_FILES=5 UPLOAD_QUOTA_BYTES=300000');
  const name = `q_${ts}`; const c = await register(name, LIMITS);
  const dmq = (await c.call('POST', '/api/chats', { type: 'direct', userId: 3 })).json?.chat?.id;
  const st = []; for (let i = 0; i < 6; i++) st.push((await upload(c, `/api/chats/${dmq}/uploads`, 'files', [[Buffer.from(`quota test file ${i}\n`), `q${i}.txt`, 'text/plain']])).status);
  log(`   6 small files: ${st.join(',')}`);
  const c2 = await register(`q2_${ts}`, LIMITS); const dm2 = (await c2.call('POST', '/api/chats', { type: 'direct', userId: 3 })).json?.chat?.id;
  const big = (n) => [Buffer.alloc(n, 0x62), 'b.txt', 'text/plain'];
  const b1 = await upload(c2, `/api/chats/${dm2}/uploads`, 'files', [big(200000)]), b2 = await upload(c2, `/api/chats/${dm2}/uploads`, 'files', [big(150000)]);
  log(`   200 kB then 150 kB (quota 300 kB): ${short(b1).slice(0, 30)} / ${short(b2)}`);
  result('T-05.7q', st.slice(0, 5).every((s) => s === 201) && st[5] === 413 && b1.status === 201 && b2.status === 413 ? 'PASS' : 'FAIL', 'the sixth file and the storage overflow are refused with 413');
  // the same quotas with parallel requests (images, so each request awaits a re-encode)
  const c3 = await register(`q3_${ts}`, LIMITS); const dm3 = (await c3.call('POST', '/api/chats', { type: 'direct', userId: 3 })).json?.chat?.id;
  const imgs = await Promise.all(Array.from({ length: 20 }, (_, i) => png(300, 300, { r: i * 12, g: 50, b: 90 })));
  const par = await Promise.all(imgs.map((b, i) => upload(c3, `/api/chats/${dm3}/uploads`, 'files', [[b, `p${i}.png`, 'image/png']])));
  const ok3 = par.filter((r) => r.status === 201).length;
  const c4 = await register(`q4_${ts}`, LIMITS); const dm4 = (await c4.call('POST', '/api/chats', { type: 'direct', userId: 3 })).json?.chat?.id;
  const noisy = (n) => sharp(randomBytes(n * n * 3), { raw: { width: n, height: n, channels: 3 } }).png().toBuffer();
  const heavy = await Promise.all(Array.from({ length: 5 }, () => noisy(260)));
  const par4 = await Promise.all(heavy.map((b, i) => upload(c4, `/api/chats/${dm4}/uploads`, 'files', [[b, `h${i}.png`, 'image/png']])));
  const stored4 = new (createRequire(APP + '/package.json')('better-sqlite3'))(`${APP}/data-limits/messenger.db`).prepare('SELECT COUNT(*) n, SUM(size) s FROM attachments WHERE uploader_id = (SELECT id FROM users WHERE username = ?)').get(`q4_${ts}`);
  log(`   20 image uploads in parallel (file limit 5): ${ok3} accepted`);
  log(`   5 images of about ${Math.round(heavy[0].length / 1000)} kB in parallel (storage quota 300 kB): ${par4.filter((r) => r.status === 201).length} accepted, ${stored4.n} files, ${Math.round(stored4.s / 1000)} kB stored`);
  result('T-05.7qp', ok3 <= 5 && stored4.s <= 300000 ? 'PASS' : 'FAIL', `parallel requests: ${ok3} of 20 files against a limit of 5; ${Math.round(stored4.s / 1000)} kB against a 300 kB quota (F-12)`);
}

async function orphanSetup() {
  const alice = await login('alice');
  const keep = await upload(alice, '/api/chats/1/uploads', 'files', [[Buffer.from('recent unsent\n'), 'recent.txt', 'text/plain']]);
  const old = await upload(alice, '/api/chats/1/uploads', 'files', [[Buffer.from('old unsent\n'), 'old.txt', 'text/plain']]);
  const sentU = await upload(alice, '/api/chats/1/uploads', 'files', [[Buffer.from('sent long ago\n'), 'sent.txt', 'text/plain']]);
  await alice.call('POST', '/api/chats/1/messages', { body: 'T-05.8 sent attachment', attachmentIds: [sentU.json.attachments[0].id] });
  const ids = { keep: keep.json.attachments[0].id, old: old.json.attachments[0].id, sent: sentU.json.attachments[0].id };
  const two = now() - 2 * 3600000;
  db.prepare('UPDATE attachments SET created_at = ? WHERE id IN (?, ?)').run(two, ids.old, ids.sent);
  const p = (id) => db.prepare('SELECT path FROM attachments WHERE id = ?').get(id).path;
  const files = { keep: p(ids.keep), old: p(ids.old), sent: p(ids.sent) };
  const stray = 'f'.repeat(32), strayNew = 'e'.repeat(32), strayAv = 'a'.repeat(32) + '.webp';
  fs.writeFileSync(`${APP}/uploads/files/${stray}`, 'stray old'); fs.writeFileSync(`${APP}/uploads/files/${strayNew}`, 'stray new'); fs.writeFileSync(`${APP}/uploads/avatars/${strayAv}`, 'stray avatar');
  const t = new Date(two); for (const f of [`files/${stray}`, `avatars/${strayAv}`, `files/${files.old}`, `files/${files.sent}`]) fs.utimesSync(`${APP}/uploads/${f}`, t, t);
  fs.writeFileSync(STATE, JSON.stringify({ ids, files, stray, strayNew, strayAv }));
  log(`   HARNESS: attachments ${ids.old} (unsent) and ${ids.sent} (sent) back-dated 2 h; ${ids.keep} unsent and new; stray files: old ${stray.slice(0, 6)}…, new ${strayNew.slice(0, 6)}…, old avatar ${strayAv.slice(0, 6)}… (file times set 2 h back)`);
}
function orphanCheck() {
  const s = JSON.parse(fs.readFileSync(STATE, 'utf8')); const row = (id) => !!db.prepare('SELECT 1 FROM attachments WHERE id = ?').get(id); const f = (p) => fs.existsSync(`${APP}/uploads/${p}`);
  const st = { oldUnsentRow: row(s.ids.old), oldUnsentFile: f(`files/${s.files.old}`), sentRow: row(s.ids.sent), sentFile: f(`files/${s.files.sent}`), newUnsentRow: row(s.ids.keep), newUnsentFile: f(`files/${s.files.keep}`), strayOld: f(`files/${s.stray}`), strayNew: f(`files/${s.strayNew}`), strayAvatar: f(`avatars/${s.strayAv}`) };
  log(`   after the restart: ${JSON.stringify(st)}`);
  result('T-05.8', !st.oldUnsentRow && !st.oldUnsentFile && st.sentRow && st.sentFile && st.newUnsentRow && st.newUnsentFile && !st.strayOld && st.strayNew && !st.strayAvatar ? 'PASS' : 'FAIL', 'old unsent attachment and old stray files removed at start-up; sent, recent and in-grace files kept');
  try { fs.unlinkSync(`${APP}/uploads/files/${s.strayNew}`); } catch {}
}

async function xssSetup() {
  const X = `x5_${ts}`; const x = await register(X);
  const P = { P1: '<img src=x onerror=alert(1)>', P2: '"><svg onload=alert(2)>', P3: '<script>alert(3)</script>', P4: '<iframe src=javascript:alert(4)>', P5: '<a href="javascript:alert(5)">x5</a>',
    P6: '<img src=x onerror=alert(6)> https://a.test/"onmouseover="alert(6) javascript:alert(6) <details open ontoggle=alert(6)>', P7: '<img src=x onerror=alert(7)>.png', P8: '<svg/onload=alert(8)>', P9: '<img src=x onerror=alert(9)>' };
  log(`   attacker ${X}: profile ${(await x.call('PATCH', '/api/me', { display_name: P.P1, bio: P.P2, status_text: P.P3 })).status}`);
  const ids = { alice: uid('alice'), bob: uid('bob'), mod: uid('mod'), admin: uid('admin') };
  const g = await x.call('POST', '/api/chats', { type: 'group', name: P.P4, description: P.P5, memberIds: [ids.alice, ids.bob, ids.mod] }); const G = g.json.chat.id;
  log(`   group ${G} with alice, bob, mod: ${g.status}`);
  log(`   message in the group: ${(await x.call('POST', `/api/chats/${G}/messages`, { body: P.P6 })).status}`);
  const fd = new FormData(); fd.append('files', new Blob([await png()], { type: 'image/png' }), P.P7);
  const up = await (await fetch(`${BASE}/api/chats/${G}/uploads`, { method: 'POST', headers: { Cookie: x.cookieHeader(), 'X-CSRF-Token': x.csrf }, body: fd })).json();
  const am = await x.call('POST', `/api/chats/${G}/messages`, { body: 'see file', attachmentIds: [up.attachments[0].id] });
  log(`   attachment named ${P.P7}: stored as "${up.attachments[0].filename}"; message ${am.status}`);
  const dm = await x.call('POST', '/api/chats', { type: 'direct', userId: ids.alice }); await x.call('POST', `/api/chats/${dm.json.chat.id}/messages`, { body: P.P6 });
  log(`   DM ${dm.json.chat.id} with alice and the same message: ${dm.status}`);
  const alice = await login('alice'); const am2 = await alice.call('POST', `/api/chats/${G}/messages`, { body: 'hello from alice' });
  log(`   reaction "<b>" on alice's message: ${(await x.call('POST', `/api/messages/${am2.json.message.id}/reactions`, { emoji: '<b>' })).status}`);
  const rep = await x.call('POST', '/api/reports', { messageId: am2.json.message.id, reason: P.P8 }); log(`   report on alice's message with reason ${P.P8}: ${rep.status} (id ${rep.json?.id})`);
  fs.writeFileSync(STATE.replace('sec05-state', 'sec05-xss'), JSON.stringify({ X, G, dm: dm.json.chat.id, report: rep.json?.id, P }));
  log(`   payloads: ${JSON.stringify(P)}`);
}

log(`SEC-05, phase ${phase}, messenger ${version()}, ${new Date().toISOString()}`);
await ({ main, quota, 'orphan-setup': orphanSetup, 'orphan-check': orphanCheck, 'xss-setup': xssSetup })[phase]();
if (logFile) save(logFile);
process.exit(0);
