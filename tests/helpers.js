const os = require('os');
const path = require('path');
const fs = require('fs');
process.env.DB_PATH = ':memory:';
process.env.UPLOAD_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'msgr-test-'));
process.env.SESSION_SECRET = 'test';
process.env.AUTH_IP_LIMIT = '1000'; // tests share one IP; the IP limit has its own test
process.env.REGISTER_IP_PER_HOUR = '100000'; // same for registrations (own test in sec01)
process.env.TRUST_PROXY = 'loopback'; // the test app sits behind a "proxy" so tests can vary X-Forwarded-For; the default (off) has its own test
const request = require('supertest');
const { createApp } = require('../src/app');

const app = createApp();
const PASSWORD = 'Tr1cky-Unit-Test-Pw!';
// SEC-02: an agent that carries a cookie jar AND the session's CSRF token (refreshed from every response).
async function newAgent() {
  const agent = request.agent(app);
  agent.csrf = '';
  agent.use((req) => {
    if (agent.csrf) req.set('X-CSRF-Token', agent.csrf);
    req.on('response', (res) => { const t = res.headers['x-csrf-token']; if (t) agent.csrf = t; });
  });
  await agent.get('/api/auth/csrf');
  return agent;
}
let n = 0;
async function makeUser(name) {
  const agent = await newAgent();
  const username = (name || 'user') + (++n);
  const res = await agent.post('/api/auth/register').send({ username, display_name: username.toUpperCase(), email: `${username}@t.test`, password: PASSWORD });
  if (res.status !== 201) throw new Error('register failed: ' + JSON.stringify(res.body));
  return { agent, id: res.body.user.id, username, role: res.body.user.role, password: PASSWORD };
}

// ---- SEC-04 helpers: real RSA-OAEP (wrapping) and ECDSA P-256 (signing) public keys, and signed e2e payloads ----
const crypto = require('crypto');
const keysLib = require('../src/lib/keys');
const rsaPool = [];
function genKeys() {
  if (rsaPool.length < 3) rsaPool.push(crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }));
  const rsa = rsaPool[Math.floor(Math.random() * rsaPool.length)]; // RSA generation is slow; EC keys make each user unique
  const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const rj = rsa.publicKey.export({ format: 'jwk' }), ej = ec.publicKey.export({ format: 'jwk' });
  return { public_key: { kty: 'RSA', n: rj.n, e: rj.e }, sign_key: { kty: 'EC', crv: 'P-256', x: ej.x, y: ej.y }, signPrivate: ec.privateKey };
}
async function publishKeys(u, keys = genKeys(), extra = {}) {
  const r = await u.agent.put('/api/me/key').send({ public_key: keys.public_key, sign_key: keys.sign_key, password: u.password, ...extra });
  if (r.status !== 200) throw new Error('publishKeys failed: ' + JSON.stringify(r.body));
  u.keys = keys; return r;
}
/** Build a signed end-to-end request body for `u` (fake ciphertext; the server only checks structure + signature). */
function signedBody(u, chat, memberIds, { counter, kind = 'msg', msgId = 0, ts = Date.now(), ct = 'Y2lwaGVydGV4dA==', iv = 'aXY=', signer } = {}) {
  const payload = { v: 2, iv, ct, keys: Object.fromEntries(memberIds.map((id) => [id, 'wrapped' + id])) };
  const data = keysLib.canonical({ kind, chatId: chat.id, senderId: u.id, msgId, counter, ts, payload });
  const sig = crypto.sign('sha256', Buffer.from(data), { key: (signer || u.keys).signPrivate, dsaEncoding: 'ieee-p1363' }).toString('base64');
  return { body: JSON.stringify(payload), counter, ts, sig };
}
module.exports = { app, request, makeUser, newAgent, genKeys, publishKeys, signedBody, PASSWORD };
