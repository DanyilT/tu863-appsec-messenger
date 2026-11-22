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
let n = 0;
async function makeUser(name) {
  const agent = request.agent(app);
  const username = (name || 'user') + (++n);
  const res = await agent.post('/api/auth/register').send({ username, display_name: username.toUpperCase(), email: `${username}@t.test`, password: PASSWORD });
  if (res.status !== 201) throw new Error('register failed: ' + JSON.stringify(res.body));
  return { agent, id: res.body.user.id, username, role: res.body.user.role, password: PASSWORD };
}
const fakeKey = () => ({ kty: 'RSA', n: 'n' + Math.random().toString(36).slice(2), e: 'AQAB' });
module.exports = { app, request, makeUser, fakeKey, PASSWORD };
