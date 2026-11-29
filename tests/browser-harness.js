// The real browser module public/js/e2e.js (Web Crypto) run inside Node against the test server.
// Taken from e2e-client.test.js so the v2 regression tests can drive the same module.
const vm = require('vm');
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('crypto');
const { PASSWORD } = require('./helpers');

// Minimal in-memory IndexedDB (stores CryptoKey objects by reference) - one instance per simulated browser.
function fakeIndexedDB() {
  const stores = {}; let created = false;
  return { open() {
    const req = {};
    setTimeout(() => {
      const dbo = {
        objectStoreNames: { contains: (n) => n in stores },
        createObjectStore: (n, { keyPath }) => { stores[n] = { keyPath, data: new Map() }; },
        transaction(n) {
          const tx = {}, st = stores[n];
          tx.objectStore = () => ({
            get: (k) => ({ result: st.data.get(k) }),
            put: (v) => { st.data.set(v[st.keyPath], v); return { result: undefined }; },
            delete: (k) => { st.data.delete(k); return {}; },
          });
          setTimeout(() => tx.oncomplete && tx.oncomplete(), 0);
          return tx;
        },
      };
      req.result = dbo;
      if (!created) { created = true; req.onupgradeneeded && req.onupgradeneeded(); }
      req.onsuccess && req.onsuccess();
    }, 0);
    return req;
  } };
}

/** A "browser": the real e2e.js with an `api()` that talks to the server as `user`. */
function browser(user) {
  const ctx = {
    window: { crypto: webcrypto }, crypto: webcrypto, indexedDB: fakeIndexedDB(), TextEncoder, TextDecoder, btoa, atob, Blob, console, Uint8Array, setTimeout,
    api: async (url, { method = 'GET', body } = {}) => {
      const r = await user.agent[method.toLowerCase()](url).send(body);
      if (r.status >= 400) { const e = new Error(r.body.error); e.code = r.body.code; e.status = r.status; throw e; }
      return r.body;
    },
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'e2e.js'), 'utf8') + '\nthis.E2E = E2E;', ctx);
  return ctx.E2E;
}
const meOf = async (u) => (await u.agent.get('/api/me')).body.user;
async function enroll(u, E2E) {
  const keys = await E2E.generate();
  await E2E.publish(keys, { password: PASSWORD });
  await E2E.install(u.id, keys);
  return keys;
}
const members = async (u, chatId) => (await u.agent.get(`/api/chats/${chatId}`)).body.chat;

async function sendFrom(u, E2E, chat, text, extra = {}) {
  const detail = await members(u, chat.id);
  const ctx = await E2E.newContext();
  const sealed = await E2E.seal(ctx, { t: text, a: extra.metas || [] }, detail.members, { chatId: chat.id, senderId: u.id, counter: detail.next_counter, ...(extra.seal || {}) });
  return u.agent.post(`/api/chats/${chat.id}/messages`).send({ body: sealed.body, counter: sealed.counter, ts: sealed.ts, sig: sealed.sig, attachmentIds: extra.ids || [] });
}


module.exports = { fakeIndexedDB, browser, meOf, enroll, members, sendFrom };
