// Prepares an authenticated ZAP automation plan for one messenger instance.
// Usage, from the root of the checkout under test: node <this folder>/zap-prep.mjs <v0|v1|v2> <base url> <out dir> [active|passive]
// Registers a scan user, creates a group, a message and an attachment so the scan has real IDs,
// then writes zap-<version>.yaml: a replacer adds the session cookie (and the CSRF header on v1) to every request.
import fs from 'node:fs';
import { Client, ts, TMP } from './common.mjs';

const [ver, base, out, mode = 'active'] = process.argv.slice(2);
const user = `zap${ver}_${ts}`, pw = 'Zap-Scan-Passphrase-2026';
const c = new Client(user, base);
if (ver !== 'v0') await c.init(); // v1 and v2 need the CSRF token
const reg = await c.call('POST', '/api/auth/register', { username: user, email: `${user}@example.test`, password: pw, display_name: 'ZAP scanner' });
if (reg.status !== 201) { console.error('register failed', reg.status, reg.text); process.exit(1); }
const g = (await c.call('POST', '/api/chats', { type: 'group', name: 'zap group', description: 'scan target', memberIds: [3, 4] })).json.chat.id;
const m = (await c.call('POST', `/api/chats/${g}/messages`, { body: 'hello from the scanner' })).json.message.id;
const fd = new FormData(); fd.append('files', new Blob([Buffer.from('scanner attachment text\n')], { type: 'text/plain' }), 'scan.txt');
const up = await (await fetch(`${base}/api/chats/${g}/uploads`, { method: 'POST', headers: { Cookie: c.cookieHeader(), ...(c.csrf ? { 'X-CSRF-Token': c.csrf } : {}) }, body: fd })).json();
const a = up.attachments?.[0]?.id;
await c.call('POST', `/api/chats/${g}/messages`, { body: 'file', attachmentIds: a ? [a] : [] });
const cookie = c.cookieHeader(), csrf = c.csrf;
const B = base.replace(/\/$/, '');
const reqs = [
  ['GET', '/'], ['GET', '/people'], ['GET', '/profile'], ['GET', '/u/alice'], ['GET', '/moderation'], ['GET', '/admin'],
  ['GET', '/api/me'], ['GET', '/api/chats'], ['GET', `/api/chats/${g}`], ['GET', `/api/chats/${g}/messages?limit=30`], ['GET', `/api/chats/${g}/pins`],
  ['GET', `/api/chats/${g}/search?q=hello`], ['GET', '/api/users/search?q=al'], ['GET', '/api/users/3'], ['GET', '/api/contacts'],
  ['GET', '/api/me/sessions'], ['GET', '/api/me/notifications'], ['GET', '/api/me/key-events'], ['GET', `/api/attachments/${a}`],
  ['GET', '/api/moderation/reports'], ['GET', '/api/admin/users?q=a'],
  ['POST', `/api/chats/${g}/messages`, { body: 'scan message' }], ['PATCH', '/api/me', { bio: 'scanner bio' }],
  ['POST', `/api/messages/${m}/reactions`, { emoji: 'ok' }], ['POST', '/api/reports', { userId: 3, reason: 'zap scan report' }],
  ['POST', '/api/contacts/request', { userId: 5 }], ['PATCH', `/api/chats/${g}`, { name: 'zap group' }], ['PUT', `/api/chats/${g}/mute`, { muted: false }],
  ['POST', `/api/chats/${g}/read`, { upTo: m }], ['PATCH', `/api/messages/${m}`, { body: 'edited by scanner' }],
];
const y = (s) => JSON.stringify(s);
const rules = [`      - description: session cookie\n        matchType: req_header\n        matchString: Cookie\n        replacementString: ${y(cookie)}`];
if (csrf) rules.push(`      - description: CSRF token\n        matchType: req_header\n        matchString: X-CSRF-Token\n        replacementString: ${y(csrf)}`);
const plan = `env:
  contexts:
    - name: messenger-${ver}
      urls: [${y(B)}]
      includePaths: [${y(B + '.*')}]
      excludePaths:
        - ${y(B + '/logout.*')}
        - ${y(B + '/api/auth/.*')}
        - ${y(B + '/api/me/password.*')}
        - ${y(B + '/api/me/mfa/.*')}
        - ${y(B + '/api/me/key.*')}
        - ${y(B + '/api/me/sessions/.+')}
        - ${y(B + '/socket\\.io/.*')}
  parameters:
    failOnError: false
    progressToStdout: true
jobs:
  - type: replacer
    parameters:
      deleteAllRules: true
    rules:
${rules.join('\n')}
  - type: requestor
    requests:
${reqs.map(([meth, p, body]) => `      - url: ${y(B + p)}\n        method: ${meth}${body ? `\n        data: ${y(JSON.stringify(body))}\n        headers: ["Content-Type: application/json", "Accept: application/json"]` : ''}`).join('\n')}
  - type: spider
    parameters:
      context: messenger-${ver}
      maxDuration: 3
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
${mode === 'active' ? `  - type: activeScan
    parameters:
      context: messenger-${ver}
      maxScanDurationInMins: 25
      maxRuleDurationInMins: 3
      threadPerHost: 4
  - type: passiveScan-wait
    parameters:
      maxDuration: 5
` : ''}  - type: report
    parameters:
      template: traditional-html
      reportDir: ${y(out)}
      reportFile: zap-${ver}
      reportTitle: "ZAP ${mode} scan, messenger ${ver}"
  - type: report
    parameters:
      template: traditional-json
      reportDir: ${y(out)}
      reportFile: zap-${ver}
`;
fs.mkdirSync(out, { recursive: true });
fs.writeFileSync(`${out}/zap-${ver}.yaml`, plan.replace(y(cookie), '"<session cookie>"').replace(csrf ? y(csrf) : '\u0000', '"<csrf token>"'));
const live = `${TMP}/zap-${ver}.yaml`;
fs.writeFileSync(live, plan);
console.log(JSON.stringify({ user, group: g, message: m, attachment: a, plan: live, sidRaw: c.sid() }));
process.exit(0);
