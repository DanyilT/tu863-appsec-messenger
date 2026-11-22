const os = require('os');
const path = require('path');
const fs = require('fs');
process.env.DB_PATH = ':memory:';
process.env.UPLOAD_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'msgr-test-'));
process.env.SESSION_SECRET = 'test';
process.env.AUTH_IP_LIMIT = '1000'; // tests share one IP; the IP limit has its own test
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
const fakeKey = () => ({ kty: 'RSA', n: 'n' + Math.random().toString(36).slice(2), e: 'AQAB' });
module.exports = { app, request, makeUser, newAgent, fakeKey, PASSWORD };
