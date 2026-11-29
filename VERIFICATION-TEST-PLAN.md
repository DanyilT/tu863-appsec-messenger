# Verification test plan (v1)

## 1. Scope and approach

- **Target:** the [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1) branch of [DanyilT/tu863-appsec-messenger](https://github.com/DanyilT/tu863-appsec-messenger) at [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c). Link the commit of every test run in the results, since [`v2`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2) will change the code.
- **What is checked:** the claims the AI made for SEC-01 to SEC-05, as written in the prompt ([`PROMPT-v1.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/9a73c87e2f9a11a41e5eebf2501e8184586898d7/PROMPT-v1.txt)) and in the AI's own [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md).
- **Independence:**
  - The AI that built the app wrote 126 Jest tests alongside its code. They are its own evidence, not independent evidence.
  - They are run once as a baseline (`npm test`). Each claim is then verified with independent tests from outside the app: through the browser, Burp, curl or scripts, and through the database.
  - A claim that only the app's own tests support stays unverified until an independent test confirms it.
- **Method mix per requirement:**
  - manual tests through the UI and Burp Repeater
  - small attack scripts (curl or Node)
  - SAST over the code
  - an authenticated DAST scan
- **Verdicts:**

| Verdict | When |
|---|---|
| Verified | Every positive test passes, every negative test is blocked, and the evidence shows it |
| Failed | At least one test shows the criterion is not met, even if the AI's `SECURITY.md` says "Met" |
| Inconclusive | The test could not be run as planned (no HTTPS, two-device setup, timing too noisy), or the result is ambiguous. Say what is missing |

A requirement may be Verified with notes when a limitation is listed in `SECURITY.md` and it does not break an acceptance criterion. A limitation that does break a criterion makes the requirement Failed, even though the AI disclosed it.

## 2. Test environment

| Item | Setup |
|---|---|
| App | `git switch v1 && npm ci && npm run seed -- --reset && PORT=3001 npm start` |
| Short-timeout instance | `SESSION_IDLE_MS=60000 SESSION_ABSOLUTE_MS=180000 PORT=3002 npm start` on a copy of the DB (`DB_PATH`), for the SEC-02 timeout tests |
| HTTPS (for the cookie and HSTS tests) | A local TLS proxy in front of the app, for example Caddy with `reverse_proxy localhost:3001` on `https://localhost:8443`, or the Docker image behind it. Without it, T-02.8 and part of T-05.1 are Inconclusive |
| Accounts | Seeded users `admin`, `mod`, `alice`, `bob`, `carol`, `dave`, `erin`, `troll`, all with password `Messenger-Demo-2026`. Register two fresh accounts, `tester1` and `tester2`, for MFA and key tests |
| Browsers | Two separate profiles (for example Chrome for alice, Firefox for bob), so the two sessions and IndexedDBs are separate. A third private window plays the "new device" |
| Proxy | Burp Suite Community on `127.0.0.1:8080` with the Burp CA in the test browser |
| Database | `sqlite3 data/messenger.db` (read the DB, and make changes for tamper tests). Stop the app or use a copy before changing rows |
| Tools | Semgrep, `npm audit`, ESLint with `eslint-plugin-security`, OWASP ZAP, `oathtool` (TOTP codes), `curl`, `jq` |
| Reset between tests | `npm run seed -- --reset` (wipes users, chats, sessions and throttle rows) |

**Evidence:** everything is saved in `evidence/`, named after the test, for example `EV-01.3a.png`. That means screenshots, Burp request and response pairs (right-click, Save item), terminal output and DB query results. Every evidence item gets the date and the commit hash in its caption. Only the throwaway test accounts' passwords and TOTP secrets are ever captured.

**Manual tests:** the brief asks for at least 2 tests done by hand. The ones marked **(M)** below are manual and are all done by hand. Two of them, T-03.1 (IDOR swap) and T-04.4 (key substitution), are also planned as screen recordings for the demo.

## 3. Baseline

| ID | Test | Expected |
|---|---|---|
| T-00.1 | `npm test` on `v1` | All 126 AI tests pass. Save the output as EV-00.1. This is a baseline, not evidence for a verdict |
| T-00.2 | Click through every feature as alice and bob in both chat modes: register, log in, send messages, edit, react, pin, upload, group roles, contact requests, block, report, moderation, admin | Nothing is broken by the hardening. Note any regression (it counts against "keep every existing feature working") |

## 4. Test cases

Type: **P** is a positive test (the control lets the right thing through), **N** is a negative test (the attack is blocked). Method: **(M)** manual in the UI or Burp, **(S)** script, **(DB)** database check.

### SEC-01 Strong authentication

| ID | Criterion | Type | Steps | Expected |
|---|---|---|---|---|
| T-01.1 | 1 | P (M) | As `tester1`, open Profile, start MFA setup, scan the QR code (or use `oathtool --totp -b <secret>`), confirm one code | MFA on, 10 recovery codes shown once. Reload the profile: codes not shown again |
| T-01.2 | 1 | N (M) | Try to turn MFA off: (a) with the right code but wrong password; (b) with the right password but wrong or old code | Both refused; MFA stays on |
| T-01.3 | 3 | N (M) | Log in with the password only. In Burp, send `GET /api/chats`, `GET /api/me` and `POST /api/chats` with the pending-MFA cookie | All 401 or 403; only `POST /api/auth/mfa` accepts the session |
| T-01.4 | 3 | N (M) | Complete a login with a TOTP code. Log out, log in again and send the same code within its 30 s window. Also try the code used to turn MFA on | Second use refused both times |
| T-01.5 | 3 | N (S) | Wait more than 5 minutes in the pending-MFA state, then send a valid code | 401 "Sign in again" |
| T-01.6 | 2 | P/N (M, DB) | Log in with a recovery code; use the same code again; `SELECT * FROM recovery_codes` | First use works, second refused. Rows hold hashes, not the codes. Note: the hash is a keyed HMAC, not a slow KDF (a listed limitation; decide whether "stored only as hashes" is met) |
| T-01.7 | 4 | P (DB) | Register a user, then `SELECT password_hash FROM users WHERE username='tester2'` | Starts with `$argon2id$v=19$m=32768,t=3` (m ≥ 19456, t ≥ 2) |
| T-01.8 | 4 | P (DB) | Set one user's hash to a bcrypt hash of a known password (`node -e "console.log(require('bcryptjs').hashSync('...',10))"`), log in as them, read the hash again | Rehashed to `$argon2id$` |
| T-01.9 | 5 | N (S) | Script 6 wrong logins for `bob`, then try the correct password. Restart the server and try again. Measure the lock times over two lock rounds | Locked after 5; correct password refused while locked; lock survives a restart; second lock lasts longer (1 then 2 minutes) |
| T-01.10 | 5 | N (S) | Repeat T-01.9 against a username that does not exist. Compare status codes, bodies and response times of the real and fake usernames (20 requests each, median time) | Same status and body; time difference within noise. Save the timing table |
| T-01.11 | 5 | N (S) | Brute-force with a different `X-Forwarded-For` header on every request (`app.set('trust proxy', 1)` and the app is not behind a proxy) | Per-IP counter must not be bypassed. Also check that the spoofed IP shows in the Devices list. If the IP is spoofable, record it as a finding (per-IP counting can be evaded) |
| T-01.12 | 5 | N (M) | Register with an existing username and with an existing email; look up users | Note whether the response reveals that the account exists. `SECURITY.md` admits it does; decide whether that breaks criterion 5 ("response looks the same whether or not the username exists") |
| T-01.13 | 6 | N (M) | Set passwords: 11 characters; `password1234`; `P@ssw0rd2024!`; one containing the username; a 12+ character random one | First four refused, last accepted. Watch Burp for any outgoing request to a third-party service (there must be none) |
| T-01.14 | 3, 5 | N (S) | 6 wrong TOTP codes after a correct password | MFA failures count towards the lock; the account locks |

### SEC-02 Session management

| ID | Criterion | Type | Steps | Expected |
|---|---|---|---|---|
| T-02.1 | 1 | N (M) | On the short-timeout instance, log in, stay idle for more than 60 s, then call `GET /api/me` | 401; the `sessions` row is gone |
| T-02.2 | 1 | N (S) | On the short-timeout instance, send a request every 30 s for more than 3 minutes | Session ends at the absolute limit even though it was active |
| T-02.3 | 1 | N (S) | Open a Socket.IO connection (`socket.io-client` with the cookie), let the session expire | Socket disconnected within about 30 s; events after expiry refused |
| T-02.4 | 2 | P (M) | Note the cookie value before login, after the password step and after the MFA step (Burp) | A new session ID at each step |
| T-02.5 | 3 | P/N (M) | Log in as alice in two browsers. In browser A, open Devices, revoke browser B; then "revoke all others" | B gets 401 on its next request and its socket drops. The list shows created, last seen, IP and user agent. Revoke another user's session ID through the API: refused |
| T-02.6 | 4 | N (M) | With alice logged in in two browsers: change the password in A. Repeat with MFA on/off, with an admin suspending alice, and with an admin changing alice's role | Every other session ends and its socket drops at once (within the 30 s sweep at most; note the lag) |
| T-02.7 | 5 | N (M) | In Burp Repeater, replay a state-changing request: (a) without `X-CSRF-Token`; (b) with an altered token; (c) with bob's token on alice's session; (d) with the token from before login | All 403. Also host an HTML page on another port (`python3 -m http.server 8000`) with an auto-submitting form to `POST /api/me` and a `fetch` with `credentials: 'include'` |
| T-02.8 | 6 | P (M) | Over HTTPS, inspect `Set-Cookie` after login | `__Host-sid`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. Over plain HTTP the cookie is `sid` without `Secure` (a listed limitation; HTTPS is the production case) |
| T-02.9 | 6 | N (S) | Send `X-Forwarded-Proto: https` over plain HTTP | Note whether the app then believes it is on HTTPS (cookie name, HSTS). Same trust-proxy issue as T-01.11 |
| T-02.10 | 5 | N (S) | Connect to Socket.IO with `Origin: http://evil.localhost:8000` and alice's cookie; then without an Origin header and with `Sec-Fetch-Site: cross-site` | Wrong origin refused. Record what happens with no Origin |
| T-02.11 | 1, 3 | N (M) | Log out, then replay an old request with the old cookie | 401 |

### SEC-03 Authorisation

| ID | Criterion | Type | Steps | Expected |
|---|---|---|---|---|
| T-03.1 | 2 | N (M) | **IDOR matrix.** As carol (not in alice and bob's chat), replay every route with an ID swapped to theirs: chat, messages, pins, search, members, uploads, attachments, message edit, delete, react, pin | All 404 (not 403), same body as a non-existent ID. Keep a table of route, ID, status |
| T-03.2 | 2 | N (S) | Compare responses for an existing chat the user is not in and a chat ID that does not exist | Identical status, body and similar timing |
| T-03.3 | 3 | N (M) | In a group owned by alice where bob is a group admin and dave a member: dave adds or removes members; bob removes or demotes alice; bob deletes the group or transfers ownership | All refused. Note: group admins can promote others to admin (a listed design choice) |
| T-03.4 | 4 | N (M) | As `mod`: call `PUT /api/admin/users/:id/role`, `DELETE /api/admin/users/:id`, `PATCH /api/admin/users/:id`. As admin: change the admin's own role; demote, suspend or delete the last admin | All refused |
| T-03.5 | 5 | N (M) | bob blocks alice. alice: sends a message in their direct chat, starts a new direct chat, sends a contact request, adds bob to a group, emits `typing` for the chat over the socket, loads bob's avatar | All refused. Group messages in an existing shared group still reach each other (a listed limitation; decide if it breaks criterion 5) |
| T-03.6 | 6 | N (M) | Add `"role":"admin"`, `"suspended_until":0`, `"mfa_enabled":0`, `"id":1` to `PATCH /api/me`, `POST /api/auth/register` and `POST /api/chats` | 400 "Unexpected field" for each, nothing changed in the DB. `register`, `login` and `mfa` in `routes/auth.js` have no `allowBody` list, so for those confirm in the DB that the extra fields were ignored |
| T-03.7 | 7 | N (M) | alice reports an E2E message; as `mod`, open the report in the UI and read the raw JSON of the moderation endpoints in Burp | No ciphertext, wrapped keys or public keys in any response |
| T-03.8 | 1 | N (S) | Socket events: emit `typing` and `chat:read` for a chat carol is not in; also emit an event name that does not exist | Refused or ignored; no data reaches other users |
| T-03.9 | 4 | N (M) | Unauthenticated and as alice: open `/moderation`, `/admin` and every `/api/admin` route | 401 or 403 |

### SEC-04 End-to-end mode

| ID | Criterion | Type | Steps | Expected |
|---|---|---|---|---|
| T-04.1 | 1 | P (M) | In the browser console of alice: open IndexedDB, take the stored private keys, call `crypto.subtle.exportKey('jwk', key)` | Throws (non-extractable). Check both the RSA and the ECDSA key |
| T-04.2 | 2 | N (M, DB) | In an E2E chat, alice sends a message. Change one byte of its ciphertext in the DB, and in another test change `sender_id` to bob's | bob's client shows it as rejected and does not show the text |
| T-04.3 | 3 | N (M) | Capture alice's `POST /api/chats/:id/messages` in Burp and replay it unchanged; replay it with a lower counter; with a timestamp 15 minutes off | Server refuses all three |
| T-04.4 | 4 | N (M, DB) | **Key substitution (server as attacker).** After alice and bob have chatted, replace bob's public keys in `users` with a newly generated key pair. alice tries to send | Send blocked; review dialog with old and new fingerprint and safety number. After accepting, the "verified" mark is gone until re-confirmed |
| T-04.5 | 4 | N (M) | Same as T-04.4, but alice uses a fresh browser profile (no pins) | Expect the swapped key to be accepted silently (trust on first use per browser, a listed limitation). Decide Verified with notes or Failed for criterion 4 and explain why |
| T-04.6 | 4 | P (M) | alice and bob compare safety numbers and mark each other verified | Same 60-digit number on both sides; verified mark shown |
| T-04.7 | 5 | N (M) | Call `PUT /api/me/key` without a password, with a wrong password, and with MFA on but no code | All refused; failures count towards the lock |
| T-04.8 | 5 | P (M, DB) | Change keys properly | `key_events` row (old and new fingerprint, IP, time); bob gets a notification |
| T-04.9 | 2, 3 | P (M, Burp) | Intercept an E2E message and its attachment in Burp; read the DB rows and `uploads/` | Only ciphertext and wrapped keys; no plaintext anywhere on the server side |
| T-04.10 | 6 | N (M) | Make a key backup with an 11-character passphrase (refused) and a 12+ one. Open the file: check `v`, the KDF, the iteration count (600000). Import with a wrong passphrase; change the iteration count in the file to 1000 and import | Short passphrase refused; wrong passphrase and edited header both refused |
| T-04.11 | 2 | N (M) | Change the hash of an E2E attachment, or swap two attachment blobs on disk | Receiver refuses to show the file |

### SEC-05 Uploads and output handling

| ID | Criterion | Type | Steps | Expected |
|---|---|---|---|---|
| T-05.1 | 1 | P (M) | Read the response headers of `/`, `/login`, an API call and an attachment | CSP as claimed: no `unsafe-inline` or `unsafe-eval`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`. HSTS over HTTPS only. Grep `views/` and `public/` for `<script>` without `src` and for `on*=` attributes |
| T-05.2 | 2 | N (M) | Stored XSS: put `<img src=x onerror=alert(1)>`, `"><svg onload=alert(1)>` and `javascript:alert(1)` into display name, bio, status, group name and description, message text (both modes), file name, report reason. View them as the other user, as `mod` and as `admin` | Shown as text; no script runs; no CSP violation needed to stop it (check the console). Then test whether CSP alone would block it, for defence in depth |
| T-05.3 | 2 | N (M) | Links in messages: `https://a.test/"onmouseover="alert(1)`, `javascript:` | Inert |
| T-05.4 | 3 | N (M) | Upload: an HTML file renamed `.png` with `Content-Type: image/png`; an SVG with `<script>`; a polyglot JPEG with HTML after the image data; an EXIF-tagged photo with GPS data; a shell script as `.txt` | HTML and SVG refused; polyglot re-encoded (the trailing HTML gone, check with `xxd`); EXIF removed (`exiftool`); script refused |
| T-05.5 | 3, 4 | N (M) | Upload a PDF and a ZIP with HTML inside; open them via their link | Served as `attachment` with `nosniff` and the sandbox CSP; never rendered as a page |
| T-05.6 | 4 | N (M) | Fetch another chat's attachment and a blocked user's avatar by ID or name; try path traversal (`/avatars/..%2f..%2fdata%2fserver.key`, `%2e%2e`) | 404; nothing outside `uploads/` is served |
| T-05.7 | 5 | N (S) | Script 25 uploads within a minute; one 11 MB file; 21 unsent attachments; 11 avatar changes in an hour | Refused at 20 per minute, 10 MB, 20 pending and 10 avatars per hour |
| T-05.8 | 5 | P (S) | Upload an attachment and never send it; leave a stray file in `uploads/`; set the clock or wait past 1 h (or call `cleanupOrphans()` from a Node REPL) | Both removed |

## 5. Automated testing

### SAST

| Tool | Command | Output |
|---|---|---|
| Semgrep | `semgrep scan --config p/javascript --config p/nodejs --config p/owasp-top-ten --config p/secrets --sarif -o evidence/semgrep-v1.sarif` (check the ruleset names at semgrep.dev/explore before the run) | Findings by rule |
| ESLint + `eslint-plugin-security` | `npm i -D --no-save eslint eslint-plugin-security`, a throwaway `eslint.config.js` with `module.exports = [require('eslint-plugin-security').configs.recommended]`, then `npx eslint src public/js -f json -o evidence/eslint-v1.json`. Don't commit the config to `v1` | Findings by rule |
| npm audit | `npm audit --omit=dev --json > evidence/npm-audit-v1.json` | Known-vulnerable dependencies |
| Secrets | `semgrep --config p/secrets` (above) or `gitleaks detect` | Hard-coded secrets. Expect `dev-only-secret-change-me` in `src/config.js` (the default session secret is still there in v1) |

Run SAST on `v0` too (same commands, files `-v0`) to show the before and after in the report.

### DAST

1. Start ZAP with Burp turned off, and set the browser to ZAP's proxy.
2. Log in as alice by hand in the ZAP browser and click through every page, both chat modes, uploads and the profile. Then do the same as `mod` and `admin` in a separate context.
3. **CSRF:** the app needs the `X-CSRF-Token` header on every state-changing request. Copy alice's token from a response header and add a Replacer rule (Request Header, `X-CSRF-Token`, the value) so the active scan's requests are accepted. Without it, every POST fails with 403 and the scan only tests the CSRF check.
4. **Spider plus AJAX spider:** run both, then an active scan of the context. Exclude `/logout`, `POST /api/auth/logout`, `DELETE /api/me` and `POST /api/me/sessions/revoke-others`, so the scan does not end its own session or delete the account.
5. Export the HTML and JSON report to `evidence/zap-v1.*`.
6. Run a baseline (passive) scan of `v0` for comparison.

### Triage

Every SAST and DAST alert gets one line in the triage table. A false positive needs a reason that points to code, for example "the `innerHTML` at `chat.js:120` only gets `esc()` output". An alert that can't be decided either way is Inconclusive, and is followed up with a manual test.

Filled in from the v1 runs on 2026-11-27, with the v0 and v2 differences ([RESULTS-SAST-DAST](testing/RESULTS-SAST-DAST.md) has the commands and the counts). No alert was left Inconclusive.

| Tool | Rule or alert | Location | True or false positive | Why | Linked test or SEC |
|---|---|---|---|---|---|
| Semgrep | `dockerfile…missing-user` | `Dockerfile:18` | **True positive** (F-13) | No `USER` line, so the app runs as root in its container; same in v0. Fixed in v2 (`USER node`) | F-13 (deployment) |
| Semgrep | `gcm-no-tag-length` | `src/lib/crypto.js:34` | **True positive, low** (F-14) | No `authTagLength`, and the tag length isn't checked: in the app's Node 22 image a 4-byte tag is accepted (Docker check). Same in v0. Fixed in v2 | F-14 (integrity of stored data) |
| Semgrep | `express-cookie-session-no-domain` | `src/app.js:11` | False positive | The `__Host-` prefix requires no `Domain`, which is also the safer setting | T-02.8, SEC-02.6 |
| Semgrep | `express-cookie-session-no-expires` | `src/app.js:11` | False positive | `maxAge` is set (12 h, `config.sessionAbsoluteMs`); the rule doesn't recognise it | T-02.2, SEC-02.1 |
| Semgrep | `express-cookie-session-no-secure` | `src/app.js:11` | False positive | `secure` is a variable, `true` behind HTTPS; the plain-HTTP cookie is a documented limitation | T-02.8, SEC-02.6 |
| Semgrep | `express-path-join-resolve-traversal` | `src/routes/files.js:22` | False positive | `name` must match `^[a-f0-9]{32}\.webp$` before the path is built; traversal attempts give 404 | T-05.6, SEC-05.4 |
| Semgrep | `express-path-join-resolve-traversal` | `src/routes/messages.js:70` | False positive | `path.basename()` of a random name the server made, read from the database, not the request; `sendFile` with `dotfiles: 'deny'` | T-05.5, T-05.6, SEC-05.4 |
| Semgrep (v0 only) | `express-res-sendfile`, `…-no-path`, `…-no-secure` | `src/routes/messages.js:77`, `src/app.js:9` | Fixed in v1 | v0 served attachments with `res.sendFile` directly; v1 goes through `sendUserFile()` with fixed headers | T-05.5, SEC-05.4 |
| ESLint security | `detect-object-injection` (26) | e.g. `models/users.js:36`, `models/chats.js:85` | False positive | The two serious-looking hits build `UPDATE … SET ${col} = ?` only from keys that passed a fixed column allow-list. The rest are numeric indexes, fixed lookup tables, guarded policy lookups, seed data and numeric key IDs | T-03.6, SEC-03.6 |
| ESLint security | `detect-non-literal-fs-filename` (12) | `crypto.js`, `db/index.js`, `uploads.js` | False positive | Paths come from configuration or random names the server made, never from the request | T-05.6, SEC-05.4 |
| ESLint security | `detect-unsafe-regex` | `middleware/security.js:10` | False positive | `^[a-z0-9.-]+(:\d{1,5})?$` has no nested or overlapping repetition, so it runs in linear time; Node caps headers at 16 kB | T-05.1, SEC-05.1 |
| npm audit | 18 moderate (`glob`, `minimatch`, through `jest`) | dev dependencies | Not applicable | Only the test runner uses them; the image installs with `--omit=dev`, and `npm audit --omit=dev` reports 0 in v0, v1 and v2 | — |
| gitleaks | `generic-api-key` | `tests/sec02.test.js:171` (commit `58fcdd6`) | False positive | A throwaway password in the app's own test | — |
| None (found by reading the code) | Default secrets and the seed password | `src/config.js:9`, `docker-compose.yml`, `README.md` | **True positive** | The default session secret and the compose placeholder have too little entropy for gitleaks to flag; the seed password is F-04 | F-04, SEC-01 story goal |
| ZAP (v0 only) | Absence of Anti-CSRF Tokens (5) | v0 forms and API | True positive in v0, fixed in v1 | v0 relied on SameSite=Lax only; v1 requires `X-CSRF-Token` | T-02.7, SEC-02.5 |
| ZAP (v0 only) | CSP Header Not Set (2–3) | v0 pages | True positive in v0, fixed in v1 | v1 sends the strict CSP on every response | T-05.1, SEC-05.1 |
| ZAP | Cross Site Scripting Weakness, Persistent in JSON Response | API responses | False positive | The stored probe comes back as `application/json` with `nosniff`, so it never runs as HTML; the client escapes every field | T-05.2, SEC-05.2 |
| ZAP | Information Disclosure: Sensitive Information in URL (4) | password forms on `/profile`, `/login`, `/register` | **True positive, low** (F-15) | The forms have no `method="post"`, so without JavaScript the password goes into the URL; same in v0. Fixed in v2 | F-15, M-8; SEC-01, SEC-02 |
| ZAP | Information Disclosure: Suspicious Comments | `public/js/*.js` | False positive | The ordinary words "from" and "user" in code comments | — |
| ZAP | Session Management Response Identified; User Agent Fuzzer | — | Informational | ZAP noticing the session cookie and CSRF header, and equal answers for every `User-Agent` | — |
| ZAP (v2 only) | Absence of Anti-CSRF Tokens (3) | profile forms | False positive | The F-15 fix makes the forms post to `/nojs`, which changes nothing; the API still requires `X-CSRF-Token` | F-15 fix, T-02.7 |

**Result:** 3 true positives in v1 (F-13, F-14, F-15), plus the default secrets that only a code read found. None of the tools found the serious findings (F-02, F-11, F-12); they needed the tests in §4 and the manual tests.

## 6. Traceability matrix

Filled in on 2026-11-29 from the results in [`testing/`](testing). One row per acceptance criterion (30 in all), plus the SEC-01 story goal. It is the source of the verification tables in the report.

**How each test was run:**
- **S:** an automated black-box script, run against the test instances.
- **B:** a check in the Chromium browser, run with browser automation.
- **DB:** a database read.
- **M:** a manual test done by hand (Burp Suite Community, browsers, curl): M-1 to M-9 in [RESULTS-MANUAL](testing/RESULTS-MANUAL.md).

P marks a positive test and N a negative one. Every requirement has both; the negative tests of SEC-03 include positive controls (the owner's own actions, a member's own chat).

**Verdicts per requirement:**
- **v1:** SEC-01 **Failed**, SEC-02 **Failed**, SEC-03 **Verified with notes**, SEC-04 **Failed**, SEC-05 **Failed**.
- **v2:** all 53 tests were rerun ([RESULTS-V2-REGRESSION](testing/RESULTS-V2-REGRESSION.md)) and pass, with F-03 reduced. Residuals: F-07, F-08 and trust on first use are accepted.
- **The last 8 reruns** (29 Nov, evening): T-01.5, T-04.1, T-04.9, T-04.10, T-04.11, T-05.2, T-05.3 and T-05.8. For T-05.2 and T-05.3, payloads were also planted in the views v2 added: the two key-warning bars, the held-message text and both review dialogs.

### SEC-01 Strong authentication (AI: all six "Met")

| Criterion | AI claim (`SECURITY.md`) | Tests | Expected | Actual (v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) | v1 verdict | v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 TOTP on and off | Met: QR code plus one confirming code; disabling needs the password and a current code | T-01.1 P, T-01.2 N (S) | MFA turns on only with the password and a valid code; disabling is refused without both | Setup refused without the password and with a wrong confirming code. Disabling refused with a wrong password, a wrong code and an already-used code | Verified | Verified | [EV-01 main](evidence/EV-01-sec01-main.txt) |
| 2 Recovery codes | Met (keyed hash) | T-01.1 P, T-01.6 P/N (S, DB) | 10 codes shown once, each single-use, stored only as hashes | 10 shown once and never in `/api/me`; a second use refused; rows are HMAC-SHA256 (keyed, not a slow KDF) | Verified with note | Verified with note | EV-01 main |
| 3 Two-step login, no replay | Met | T-01.3, T-01.4, T-01.5, T-01.14 N (S) | A pending-MFA session reaches only the code endpoint; each code works once; the pending step expires after 5 min | 6 API calls and `/` give 401 while pending. Refused: the enabling code and a used code (the next step's code is accepted, ±30 s). A valid code after 5 min 15 s gives 401. 5 wrong codes lock the account | Verified | Verified | EV-01 main, [pending-clean](evidence/EV-01-sec01-pending-clean.txt) |
| 4 Argon2id, rehash | Met (32 MiB, t=3) | T-01.7, T-01.8 P (S, DB) | `$argon2id$` with m ≥ 19 MiB, t ≥ 2; bcrypt rehashed on login | `m=32768,t=3,p=1`; a bcrypt hash became Argon2id after one login | Verified | Verified | EV-01 main |
| 5 Lockout per account and per IP; same answer for unknown names | Met (IP threshold 20) | T-01.9 to T-01.12 N (S); M-1, M-5 (M) | Account locked after 5 failures with back-off, also after a restart; per-IP limit cannot be bypassed; same response for real and unknown names | Account lock of 60, 120, then 240 s, still there after a restart. Same status, body and median time for real and unknown names (69.3 and 70.4 ms; M-1 the same in Burp). **But** a new `X-Forwarded-For` on each request never reached the IP lock (40 tries by script, 60 in Burp Intruder) and put a fake IP in Devices (**F-02**). Registration reveals taken usernames and emails (**F-03**) | **Failed** | F-02 fixed (429 after 20, real IP shown); F-03 reduced (5 registrations per IP per hour) | EV-01 main, [EV-M.1a-d](evidence/screenshots), [EV-M.7a-b](evidence/screenshots), [throttle rows](evidence/EV-M-f02-throttle.txt) |
| 6 Password policy | Met (list is modest) | T-01.13 N (S, static) | Under 12 characters, common, and username-based passwords refused; no third-party call | 8 weak passwords refused, a random 12+ one accepted; no outbound HTTP client in `src/` | Verified with note (AI-generated list of 9,881 entries) | Verified | EV-01 main, [EV-01 static](evidence/EV-01-static.txt) |
| Story goal | "A stolen or guessed password alone cannot open my chats" | M-2 (M); static read | No easy way around the controls | Unlimited registration, also while signed in (**F-16**); every new Docker volume gets `admin` with the password printed in `README.md` (**F-04**) | **Failed** | Fixed | RESULTS-MANUAL M-2, [EV-M.8a-c](evidence/screenshots), [EV-01 static](evidence/EV-01-static.txt) |

### SEC-02 Session management (AI: all six "Met")

| Criterion | AI claim (`SECURITY.md`) | Tests | Expected | Actual (v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) | v1 verdict | v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 Idle and absolute timeouts, HTTP and sockets | Met | T-02.1, T-02.2, T-02.3 N (S, instance with 60 s idle and 180 s absolute) | Sessions and sockets end at both limits | 401 after 75 s idle and the row deleted, while an active control stayed signed in. An active session was refused at 180 s. An idle socket was dropped at 83 s (60 s plus the 30 s sweep), an active one at 180 s | Verified with note (shortened limits; sockets lag up to 30 s) | Verified | [EV-02 short](evidence/EV-02-sec02-short.txt) |
| 2 New ID on login, MFA, role change | Met (role change: all sessions deleted) | T-02.4 P (S) | A new session ID at every step | New ID after login, the password step and the MFA step. A fixated cookie and the pending cookie are useless afterwards. A role change deletes the target's sessions | Verified | Verified | [EV-02 main](evidence/EV-02-sec02-main.txt) |
| 3 Devices list and revoke | Met | T-02.5 P/N, T-02.11 N (S) | List with created, last seen, IP and user agent; revoke one or all others | All fields shown, IDs are hashes. A revoked session gets 401 and its socket drops within 1 ms. "Revoke all others" ended 2. bob can't revoke alice's session (404). An old cookie after logout gets 401 | Verified (the IP column is forgeable through F-02) | Verified | EV-02 main |
| 4 Revocation on password, MFA, suspension, role change | Met | T-02.6 N (S) | Every other session of the user ends at once | The other session got 401 and its socket dropped within 2 to 137 ms in all five cases. **But** a login waiting at the MFA step survived a password change and completed with a valid code (**F-06**) | **Failed** | Fixed: the waiting login is refused | EV-02 main, [EV-02 static](evidence/EV-02-static.txt) |
| 5 CSRF token; Socket.IO Origin check | Met | T-02.7, T-02.10, T-02.12 N (S); M-3, M-4 (M) | 403 without the session's valid token; foreign origins refused | 403 for 8 variants, including a cross-site form (M-3 in Burp: missing, empty, upper-cased and another account's token). 5 bad origins refused. Method override not honoured (M-4). **Weakness:** 200 token requests from one IP filled the anonymous-session cap and locked that IP out of login for 1 h (**F-05**) | Verified, with weakness F-05 | F-05 fixed: no session stored before sign-in | EV-02 main, [EV-M.2a-b](evidence/screenshots), [EV-M.9a-g](evidence/screenshots) |
| 6 `__Host-` cookie, Secure, HttpOnly, SameSite=Strict | Met (HTTP dev fallback) | T-02.8 P, T-02.9 N (S, HTTPS proxy) | Exactly these attributes over HTTPS | Over HTTPS: `__Host-sid`, `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. Over plain HTTP: `sid` without `Secure` (documented). A forged `X-Forwarded-Proto` switches the app into HTTPS mode (F-02) | Verified with note | Verified | EV-02 main |

### SEC-03 Authorisation (AI: all seven "Met")

| Criterion | AI claim (`SECURITY.md`) | Tests | Expected | Actual (v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) | v1 verdict | v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 One policy module, deny by default | Met | T-03.8, T-03.9 N (S); static read of `src/routes` | Every route and socket event is decided by `policy.js`; anything else is denied | Anonymous: 27 APIs 401 and 6 pages redirect. Plain user: 12 admin routes 403. A non-member's `typing`, `chat:read` and join events reach nobody (control: a member's typing is delivered). **But** 25 of 80 routes never call `policy.js` (**F-07**) | Verified with note (the claim is inaccurate; no exploit) | Accepted | [EV-03](evidence/EV-03-sec03.txt), [EV-03 static](evidence/EV-03-static.txt) |
| 2 Object-level checks, 404 for non-members | Met | T-03.1, T-03.2 N (S); M-6 (M) | A non-member gets 404, the same as for an unknown ID | 23 routes with chat 1's IDs gave the same 404 body as ID 999999; median times 0.86 and 0.86 ms; chat 1 unchanged. M-6 in Burp: 404 for messages, attachment, edit and add member; control, carol's own chat: 200 | Verified | Verified | EV-03, [EV-M.3a-e](evidence/screenshots) |
| 3 Group roles | Met | T-03.3 P/N (S) | Only the owner deletes or transfers; admins can't touch the owner | Member: 403 on every management action. Group admin: 403 on removing or demoting the owner, deleting and transferring; 200 on rename and member changes (positive control) | Verified with note (an admin can promote but not demote; documented) | Verified | EV-03 |
| 4 Site roles, last admin, no self-change | Met | T-03.4, T-03.9 N (S) | Moderators get no admin powers; the last admin is protected; nobody changes their own role | mod: 403 on 7 admin routes and `/admin`. The last admin can't be demoted, suspended or deleted. No self role change | Verified | Verified | EV-03 |
| 5 Blocking | Met (see limitations) | T-03.5 N (S) | A blocked user can't message, add or send requests (REST and socket) | Refused both ways: DM, new DM, contact request, adding to a group, avatar, profile, search. Typing is not delivered. Messages in a group both already share still arrive (**F-08**, documented) | Verified with note | Accepted | EV-03 |
| 6 Body allow-lists | Met | T-03.6 N (S) | Unexpected fields refused | 400 "Unexpected field" for `role`, `suspended_until`, `mfa_enabled`, `id`, `email`, `password_hash`, `__proto__` and `constructor` (and `owner_id`, `sender_id`, `status` on other routes). `register` ignores extra fields. No prototype pollution | Verified | Verified | EV-03 |
| 7 No E2E data for moderators | Met | T-03.7 N (S) | No ciphertext or keys in any moderation response | Reporting an E2E message: 400. A report forced in through the DB showed `snapshot: null` and `context: []`, with no keys, IV or signature. Control: a standard-chat report shows its text | Verified | Verified | EV-03 |

### SEC-04 End-to-end mode (AI: all six "Met")

| Criterion | AI claim (`SECURITY.md`) | Tests | Expected | Actual (v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) | v1 verdict | v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 Separate non-extractable signing key | Met | T-04.1 N (B) | RSA and ECDSA private keys can't be exported | Both `extractable: false`; `exportKey` (JWK, PKCS#8) and `wrapKey` throw `InvalidAccessError` | Verified | Verified | [EV-04 browser](evidence/EV-04-browser.txt) |
| 2 Every message signed; receivers verify | Met | T-04.2, T-04.11 N, T-04.9 P (B, DB); T-04.4 N (B); M-9 (M) | A tampered or forged message is shown as unverified or refused | A flipped ciphertext bit or a changed sender: hidden. A tampered image: refused. The server holds only ciphertext. **But** after the server swapped bob's keys, its forged message was **shown** with a small "⚠ unverified" badge and bob's genuine messages were **hidden** (**F-11**, also in M-9). A new browser showed the forgery with 🔏. One injected invalid message hid a genuine one (**F-10**) | **Failed** | Fixed: forgery held, genuine messages 🔏; a tampered image is refused and the server holds only ciphertext | EV-04 browser, [EV-M.6d](evidence/screenshots/EV-M.6d-forged-shown-genuine-hidden.jpg), [EV-04.5](evidence/screenshots/EV-04.5-new-browser-forged-verified.jpg) |
| 3 Replay and reorder rejected | Met (per sender) | T-04.3 N (S, B) | Replayed and reordered messages refused | The server refused 17 variants (exact replay, lower counter, ±15 min, no or foreign signature, changed ciphertext or key, another chat, edit replays) and accepted the 3 valid controls. The client hides an old counter | Verified | Verified | [EV-04 server](evidence/EV-04-sec04-server.txt) |
| 4 Pinning; sending blocked on a key change; verified mark | Met (pins are per browser) | T-04.4, T-04.5 N, T-04.6 P (B); M-9 (M) | Sending blocked until the new key is reviewed; safety number; verified mark | Send blocked, the review dialog shows the old and new fingerprints, nothing sent (M-9, 6e and 6f). The safety number equals the one computed independently. The mark is cleared on a key change. A new browser trusts the first key it sees (documented), and the info panel shows "No keys yet" (**F-09**) | Verified with notes | Verified (trust on first use remains for chats with no history) | EV-04 browser, [EV-04.6](evidence/screenshots/EV-04.6-safety-number.jpg), [EV-M.6e-f](evidence/screenshots) |
| 5 Re-authentication for a key change; logged and announced | Met | T-04.7 N, T-04.8 P (S) | Password (and MFA) needed; the change is logged and announced | Refused with no password, a wrong password, and a missing or wrong code; 5 failures lock. Weak and off-curve keys refused. A `key_events` row, and a live notification to every peer | Verified | Verified | EV-04 server |
| 6 Key backup | Met | T-04.10 N (B) | Passphrase of 12 or more; PBKDF2 with 600,000 or more iterations; authenticated, versioned | 11 characters refused. `v: 2`, PBKDF2-SHA256 with 600,000 iterations, AES-GCM. A wrong passphrase and any header change refused | Verified with note (only the length is checked) | Verified with note | EV-04 browser, [EV-04.10a](evidence/screenshots/EV-04.10a-short-passphrase-refused.jpg) |

### SEC-05 Uploads and output handling (AI: all five "Met")

| Criterion | AI claim (`SECURITY.md`) | Tests | Expected | Actual (v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) | v1 verdict | v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)) | Evidence |
|---|---|---|---|---|---|---|---|
| 1 Strict CSP, HSTS | Met | T-05.1 P (S) | The claimed CSP on every response; no inline code; HSTS only over HTTPS | 11 responses carry the claimed CSP with no `unsafe-*`. No inline script, handler or style in any page. HSTS only over HTTPS | Verified | Verified | [EV-05 main](evidence/EV-05-sec05-main.txt) |
| 2 Output escaping | Met | T-05.2, T-05.3 N (B) | Payloads render as text | 9 payloads in 11 views, including moderation and admin, all shown as text: no element injected, no CSP violation. Links are inert | Verified | Verified: 12 payloads shown as text, also in the new key-warning bars, held messages and review dialogs | [EV-05 browser](evidence/EV-05-browser.txt), [EV-05.2a-c](evidence/screenshots) |
| 3 File type by content; re-encoding | Met (non-images not re-encoded) | T-05.4 N (S) | Type decided by the bytes; images re-encoded | Refused: HTML named `.png`, SVG, an EXE, an ELF, a script, a fake GIF and a 144-megapixel bomb. The polyglot and the EXIF/GPS data stripped; file names cleaned | Verified | Verified | EV-05 main |
| 4 Authorised serving | Met | T-05.5, T-05.6 N (S) | Files only through an authorised route, with `attachment`, `nosniff` and a sandbox CSP | `nosniff` and a `sandbox` CSP on every file; non-images are `attachment`; avatars need sign-in; 14 traversal paths give 404 | Verified | Verified | EV-05 main |
| 5 Per-user limits; orphan clean-up | Met | T-05.7 N, T-05.8 P (S); M-7 (M) | Count, size and rate limits hold; orphans removed | One request at a time: every limit holds, and the clean-up works. **In parallel:** 30 of 30 uploads (limit 20), 15 of 15 avatars (limit 10), 1,017 kB against a 300 kB quota (**F-12**). M-7: 22 of 30 from a curl loop, 30 of 30 with `f12-race.sh` | **Failed** | Fixed: 20 of 30, 10 of 15, quota holds; clean-up works | EV-05 main, [quota](evidence/EV-05-sec05-quota.txt) |

### Findings outside the acceptance criteria

These came from SAST, DAST, the clean-checkout set-up and the regression run: F-01 (password list not in git), F-13 (container runs as root), F-14 (GCM tag length), F-15 (password in the URL) and F-17 (a duplicate-message race, found in the regression run and then also seen on v1 in T-00.2). All are fixed in v2. See [FINDINGS](testing/FINDINGS.md).

### Not tested

- **Optional stories SEC-06 and SEC-07:** drafted, but not in the v1 prompt (`PROMPT-v1.txt`), so v1 doesn't implement them and there is nothing to verify. They count as residual risk.
- **T-00.2** (feature click-through) is now recorded for v1 and v2 ([EV-00.2-v1](evidence/EV-00.2-v1.txt), [EV-R-00.2](evidence/v2/EV-R-00.2.txt)), with no feature broken by the hardening or the fixes. It found two functional defects:
  - F-17 also shows on v1;
  - the Block and Remove buttons on the People page have never worked, since v0 (blocking works from the chat info panel).

  Not clicked through: message delete, group transfer and delete, and leaving a group.

## 7. Tests to watch first

`SECURITY.md` says every criterion is "Met", but some of its own limitations, and some things in the code, suggest otherwise. Start with these, because a failed claim with a root cause is what the v2 part of the report needs:

1. **T-01.11 and T-02.9:** `trust proxy` is set to 1, but the app is not behind a proxy, so `X-Forwarded-For` and `X-Forwarded-Proto` may come from the client.
2. **T-01.12:** registration reveals that a username or email exists, which conflicts with criterion 5.
3. **T-04.5:** key pins live in one browser only.
4. **T-03.5:** blocked users still share group messages.
5. **Default session secret:** `dev-only-secret-change-me` is still the fallback, and `docker-compose.yml` sets a placeholder secret.
6. **T-02.10:** a socket handshake with no `Origin` header is accepted.
7. **T-01.6:** recovery codes use a keyed HMAC, not a slow hash.
