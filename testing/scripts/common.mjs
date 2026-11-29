// Shared helpers for the verification scripts (SEC-02 onwards): HTTP client with its own cookie jar and
// CSRF token, Socket.IO client, TOTP from oathtool, test-DB access and a result log.
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// The checkout under test is the folder the scripts are run from: the root of a v0, v1 or v2 checkout after `npm ci`.
// The scripts load better-sqlite3, sharp and socket.io-client from its node_modules and use its test database.
export const APP = process.cwd();
if (!fs.existsSync(path.join(APP, 'src/server.js')) || !fs.existsSync(path.join(APP, 'node_modules'))) {
  console.error(`Run the test scripts from the root of a messenger checkout with its packages installed (npm ci). ${APP} is not one.`);
  process.exit(2);
}
// Files the scripts make for themselves (state passed between phases, generated test files) go to the system temp folder.
export const TMP = path.join(os.tmpdir(), 'messenger-testing');
fs.mkdirSync(TMP, { recursive: true });
export const PW = 'Messenger-Demo-2026';
const req = createRequire(APP + '/package.json');
export const { io } = req('socket.io-client');
export const bcrypt = req('bcryptjs');
export const openDb = (file = 'data/messenger.db') => new (req('better-sqlite3'))(`${APP}/${file}`);
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // Caddy's local CA is not trusted on purpose
process.removeAllListeners('warning');

export const wait = (ms) => new Promise((r) => setTimeout(r, ms));
export const now = () => Date.now();
export const ts = Date.now().toString(36);
export const commit = () => execFileSync('git', ['-C', APP, 'rev-parse', '--short', 'HEAD']).toString().trim();
// For the log header: the branch the checkout is on or was taken from, and the commit.
export const version = () => {
  const name = execFileSync('git', ['-C', APP, 'name-rev', '--name-only', '--always', 'HEAD']).toString().trim().replace(/^remotes\/[^/]+\//, '');
  return name === commit() ? name : `${name} ${commit()}`;
};

// ---------- log ----------
export function makeLog() {
  const out = [], results = [];
  const log = (s = '') => { out.push(s); console.log(s); };
  const result = (id, verdict, detail) => { results.push({ id, verdict }); log(`>> ${id}: ${verdict}${detail ? ' (' + detail + ')' : ''}`); };
  const save = (file) => { log('\n## Summary'); for (const r of results) log(`${r.id.padEnd(9)} ${r.verdict}`); fs.writeFileSync(file, out.join('\n') + '\n'); };
  return { log, result, save };
}

// ---------- HTTP ----------
export class Client {
  constructor(name, base, headers = {}) { this.name = name; this.base = base; this.jar = new Map(); this.csrf = ''; this.headers = headers; this.setCookies = []; }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  /** The raw session ID inside the signed cookie (s:<sid>.<signature>). */
  sid() { const v = this.jar.get('sid') || this.jar.get('__Host-sid'); return v ? decodeURIComponent(v).replace(/^s:/, '').split('.')[0] : null; }
  async call(method, path, body, extra = {}, { form = false } = {}) {
    const h = { Accept: 'application/json', ...this.headers, ...extra };
    if (this.jar.size && !('Cookie' in extra)) h.Cookie = this.cookieHeader();
    if (this.csrf && method !== 'GET' && !('X-CSRF-Token' in extra)) h['X-CSRF-Token'] = this.csrf;
    for (const k of Object.keys(h)) if (h[k] === null) delete h[k];
    let payload;
    if (body !== undefined) {
      if (form) { h['Content-Type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(body).toString(); }
      else { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
    }
    const t0 = performance.now();
    const res = await fetch(this.base + path, { method, headers: h, body: payload, redirect: 'manual' });
    const ms = performance.now() - t0;
    this.setCookies = res.headers.getSetCookie();
    for (const c of this.setCookies) {
      const [kv] = c.split(';'); const i = kv.indexOf('='); const k = kv.slice(0, i), v = kv.slice(i + 1);
      if (!v || /expires=Thu, 01 Jan 1970/i.test(c)) this.jar.delete(k); else this.jar.set(k, v);
    }
    const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch {}
    if (json?.csrf_token) this.csrf = json.csrf_token;
    const hdr = res.headers.get('x-csrf-token'); if (hdr) this.csrf = hdr;
    return { status: res.status, json, text, ms, headers: res.headers, setCookies: this.setCookies, retryAfter: res.headers.get('retry-after'), location: res.headers.get('location') };
  }
  async init() { return this.call('GET', '/api/auth/csrf'); }
  async login(username, password = PW) { if (!this.csrf) await this.init(); return this.call('POST', '/api/auth/login', { username, password }); }
  async logout() { return this.call('POST', '/api/auth/logout', {}); }
}
export const short = (r) => `${r.status} ${r.text.slice(0, 100).replace(/\s+/g, ' ')}${r.retryAfter ? ' [Retry-After ' + r.retryAfter + ']' : ''}`;
export const publicId = (sid) => crypto.createHash('sha256').update(sid).digest('hex').slice(0, 24);

// ---------- Socket.IO ----------
/** Connect a socket with the client's cookie. Resolves { ok, socket, error, disconnectedAt }. */
export function connectSocket(client, { origin = client.base, secFetchSite, transport = 'websocket', cookie } = {}) {
  return new Promise((resolve) => {
    const extraHeaders = {};
    const ck = cookie ?? client.cookieHeader(); if (ck) extraHeaders.Cookie = ck;
    if (origin) extraHeaders.Origin = origin;
    if (secFetchSite) extraHeaders['Sec-Fetch-Site'] = secFetchSite;
    const socket = io(client.base, { transports: [transport], extraHeaders, reconnection: false, timeout: 4000, rejectUnauthorized: false, forceNew: true });
    const state = { ok: false, socket, error: null, disconnectedAt: null, reason: null };
    socket.on('connect', () => { state.ok = true; resolve(state); });
    socket.on('connect_error', (e) => { state.error = e.message; socket.close(); resolve(state); });
    socket.on('disconnect', (reason) => { state.disconnectedAt = now(); state.reason = reason; });
    setTimeout(() => { if (!state.ok && !state.error) { state.error = 'timeout'; socket.close(); resolve(state); } }, 5000);
  });
}
/** Wait until the socket is disconnected or `ms` passes; returns ms taken or null. */
export async function waitDisconnect(state, from, ms = 5000) {
  const end = now() + ms;
  while (now() < end) { if (state.disconnectedAt) return state.disconnectedAt - from; await wait(50); }
  return null;
}

// ---------- TOTP (oathtool, independent of the app) ----------
export const step = (ms = now()) => Math.floor(ms / 30000);
export const totp = (secret, s = step()) => execFileSync('oathtool', ['--totp', '-b', secret, '--now', '@' + s * 30]).toString().trim();
export async function nextStep(after) { while (step() <= after) await wait(500); return step(); }
