# SAST and DAST: results

Tested on v0 [`60493b7`](https://github.com/DanyilT/tu863-appsec-messenger/commit/60493b70243aa12acd6507197a6052251e3760ec) and v1 [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c), 2026-11-27. The same tools on v2 are in [RESULTS-V2-REGRESSION](RESULTS-V2-REGRESSION.md#sast-and-dast-v1--v2).

**What these tools do.** Static analysis (SAST) reads the code without running it and looks for risky patterns: Semgrep with its JavaScript, Node, Express, OWASP Top 10 and secrets rules, ESLint's security plugin, `npm audit` for packages with known vulnerabilities, and gitleaks for secrets in the git history. Dynamic analysis (DAST) attacks the running app from outside: OWASP ZAP crawls the pages and the API while signed in and sends attack payloads. Running both on v0 and v1 shows what the AI's security work changed.

**What they showed.**
- **Two real problems in the code, both about hardening:** the container runs as root (F-13), and the encryption doesn't check the length of its integrity tag (F-14). The other 44 static results are false positives, each explained by the code.
- **One real problem in the running app:** the password forms can put the password in the URL (F-15).
- **Two v0 problems fixed in v1:** v0 had no CSRF tokens and no Content Security Policy; v1 has both.
- **None of the serious problems:** no tool found the forged-IP bypass (F-02), the key swap (F-11) or the upload race (F-12). These are flaws in trust decisions, logic and timing, and finding them took tests written for this app.

So the AI that built the app avoided the classic mistakes that tools catch, such as SQL injection and unsafe file paths. Its mistakes were in decisions that pattern-matching tools can't see. Every alert was sorted into true positive, false positive or inconclusive, with a reason that points to the code. The raw outputs are in [`evidence/sast/`](../evidence/sast) and [`evidence/dast/`](../evidence/dast).

## SAST

| Tool | Version | Command (run in each checkout) | v0 | v1 |
|---|---|---|---|---|
| Semgrep | 1.182.0 | `semgrep scan --metrics=off --config p/javascript --config p/nodejs --config p/expressjs --config p/owasp-top-ten --config p/secrets` (excluding `node_modules`, data, uploads, tests) | 8 findings, 55 files | 7 findings, 79 files |
| ESLint + eslint-plugin-security | 9.39.5 / 3.0.1 | `security.configs.recommended` over `src/**` and `public/js/**`, installed outside the checkouts | 25 warnings | 39 warnings |
| npm audit | npm 11.12.1 | `npm audit --omit=dev` and `npm audit` | 0 production; 18 moderate dev-only | 0 production; 18 moderate dev-only |
| gitleaks | 8.30.1 | `gitleaks git --log-opts="v0 v1"` over the messenger repo (20 commits) | 1 hit, shared history | same |

### Triage (v1; v0 noted where it differs)

| # | Tool and rule | Location | Verdict | Reason |
|---|---|---|---|---|
| S-1 | Semgrep `dockerfile…missing-user` | `Dockerfile:18` | **True positive** (F-13) | No `USER` line, so the app runs as root inside the `node:22-slim` container. If the Node process were compromised, the attacker would be root in the container and could, for example, rewrite `src/` or the key file. Same in v0 |
| S-2 | Semgrep `gcm-no-tag-length` | `src/lib/crypto.js:34` | **True positive, low** (F-14) | `createDecipheriv('aes-256-gcm')` with no `authTagLength`, and the tag length isn't checked. Tested: **inside the app's own Docker image (Node 22.23.5), a 4-byte tag is accepted**; on Node 26 a short tag is refused. So in the shipped image, standard messages, TOTP secrets and report snapshots are protected by a tag an attacker can shorten. That makes forging a stored value much easier for someone with database write access. Same in v0 |
| S-3 | Semgrep `express-cookie-session-no-domain` | `src/app.js:11` | False positive | No `Domain` is required for the `__Host-` prefix (T-02.8) and is the safer setting |
| S-4 | Semgrep `…-no-expires` | `src/app.js:11` | False positive | `maxAge` is set (12 h, `config.sessionAbsoluteMs`); the rule doesn't recognise it |
| S-5 | Semgrep `…-no-secure` | `src/app.js:11` | False positive | `secure` is a variable: `true` for the HTTPS instance. Plain HTTP uses `sid` without `Secure`, which is a documented limitation (T-02.8) |
| S-6 | Semgrep `express-path-join-resolve-traversal` | `src/routes/files.js:22` | False positive | `name` must match `^[a-f0-9]{32}\.webp$` before the path is built; traversal attempts give 404 (T-05.6) |
| S-7 | Semgrep `express-path-join-resolve-traversal` | `src/routes/messages.js:70` | False positive | `path.basename()` of a server-generated random name, read from the database, not the request; `sendFile` with `dotfiles: 'deny'` |
| S-8 | v0 only: Semgrep `express-res-sendfile`, `…-no-path`, `…-no-secure` on the session cookie | `src/routes/messages.js:77`, `src/app.js:9` | Fixed in v1 | v0 served attachments with `res.sendFile` directly; v1 goes through `sendUserFile()` with fixed headers |
| E-1 | ESLint `detect-object-injection` (26) | e.g. `models/users.js:36`, `models/chats.js:85` | False positive | The two serious-looking hits build `UPDATE … SET ${col} = ?` from object keys, but both filter the keys through a fixed column allow-list first. The rest are numeric array indexes, fixed lookup tables (`esc`, `LEET`, `ADMIN_FIELDS`), `hasOwnProperty`-guarded policy lookups, seed data, and `payload.keys[id]` with numeric IDs |
| E-2 | ESLint `detect-non-literal-fs-filename` (12) | `crypto.js`, `db/index.js`, `uploads.js` | False positive | Paths come from configuration or server-generated random names, never from the request |
| E-3 | ESLint `detect-unsafe-regex` | `middleware/security.js:10` | False positive | `^[a-z0-9.-]+(:\d{1,5})?$` has no nested or overlapping repetition, so it runs in linear time. Node also caps headers at 16 kB |
| N-1 | npm audit, 18 moderate (`glob` GHSA-3g3m-2fjr-6pw4, `minimatch` GHSA-g3hv-75wg-m249, through `jest`) | dev dependencies | Not applicable to production | Only the test runner pulls them in; the image installs with `npm ci --omit=dev`, and `npm audit --omit=dev` reports 0 in both versions |
| G-1 | gitleaks `generic-api-key` | [`tests/sec02.test.js:171`](https://github.com/DanyilT/tu863-appsec-messenger/blob/58fcdd6056836f672b891c34dd2e49e2890cb1d2/tests/sec02.test.js#L171) (commit [`58fcdd6`](https://github.com/DanyilT/tu863-appsec-messenger/commit/58fcdd6056836f672b891c34dd2e49e2890cb1d2)) | False positive | A throwaway password in the app's own test (`'Rotated-Passphrase-77'`) |
| — | Not caught by any tool | `src/config.js:9`, `docker-compose.yml`, `README.md` | Known true positives, found by reading the code | The default session secret `dev-only-secret-change-me` and the compose placeholder `change-me-in-production` (low entropy, so gitleaks ignores them), and the published seed password (F-04). None of the tools flags F-02, F-11 or F-12 |

### What the SAST results mean

- **The 2 true positives are about hardening, not the app's logic.** Running as root (S-1) doesn't open a hole by itself, but it makes any other hole worse. The short GCM tag (S-2) only matters to someone who can already write to the database, and it then lets them forge stored encrypted values far more easily.
- **The false positives come from rules that can't see the checks in front of a risky call:** an allow-list before a dynamic SQL column, a strict pattern before a file path, a variable that is `true` in production. Each was checked against the code, and the related tests (T-02.8, T-05.6) confirm the checks work.
- **v0 and v1 look alike to these tools.** v1 removed one risky file-serving pattern (S-8) and otherwise added code without adding warnings. The weaknesses that matter most came from decisions, not from patterns.

## DAST

**Set-up.** OWASP ZAP 2.17.0 ran headless through its automation framework (`zap.sh -cmd -autorun`), with a separate ZAP home and update checks off.
- **Plans:** generated by [`scripts/zap-prep.mjs`](scripts/zap-prep.mjs), one per version. Copies with the cookie and token redacted are in [`evidence/dast/`](../evidence/dast).
- **Signed in:**
  1. The script registers a scan user and creates a group, a message and an attachment, so the scan has real IDs.
  2. A replacer job adds that user's session cookie to every request, and on v1 the `X-CSRF-Token` header too.
  3. A requestor job seeds 30 GET and JSON requests (ZAP's spider can't find a JSON API on its own), then the spider (52 URLs), the passive scan and the default active-scan policy.
- **Left out of the scan:** routes that would end or rotate the scan's session, or that are covered by their own tests (`/api/auth/*`, sign-out, password, MFA, keys, revoking sessions), and the Socket.IO endpoint.
- **Targets:** v1 on its separate instance on port 3003, so the main test database stays clean; v0 from its own checkout on port 3004 (seeded, demo password `password123`).
- **The scan stayed signed in.** After the v1 run, the scan user's session still existed, and the active scan had created 228 messages and 301 reports through the signed-in API. So the cookie and CSRF header were accepted throughout. The active scan took 45 s (v0: 48 s), because the local app answers in about a millisecond.

| Alert (ZAP risk / confidence) | v0 | v1 | Verdict | Reason |
|---|---|---|---|---|
| Absence of Anti-CSRF Tokens (Medium / Low) | 5 | — | True positive in v0, fixed in v1 | v0 forms and API had no token (SameSite=Lax only). v1 requires `X-CSRF-Token`; T-02.7 confirmed it |
| CSP Header Not Set (Medium / High) | 2–3 | — | True positive in v0, fixed in v1 | v1 sends the strict CSP on every response (T-05.1) |
| Cross Site Scripting Weakness, Persistent in JSON Response (Low / Low) | 1 | 1 | False positive | ZAP's stored probe comes back inside `application/json` with `nosniff`, so it never runs as HTML. The client shows every field through `esc()`; T-05.2 showed 9 payloads in 11 views as text |
| Information Disclosure: Sensitive Information in URL (Info) | 4 | 4 | **True positive, low** (F-15) | The spider submitted the forms on `/profile` (and they're the same on `/login` and `/register`) as `GET /profile?current=…&password=…`. None of the password forms has `method="post"`; the JavaScript turns them into API calls. Submit before the script has attached, or after a script error, and the password goes into the URL, browser history and any proxy or server request log. Present in v0, not fixed in v1 |
| Information Disclosure: Suspicious Comments (Info) | 2 | 4 | False positive | The words "from" and "user" in ordinary code comments in `public/js/*.js`; no secrets or internal notes |
| Session Management Response Identified (Info) | — | 52 | Informational | ZAP noticing the `X-CSRF-Token` and session cookie responses |
| User Agent Fuzzer (Info) | 3 | 3 | Informational | Same responses for different `User-Agent` values; no issue |

### What the DAST results mean

- **v1 closed the two gaps a scanner sees first:** every change now needs a CSRF token, and every page has a strict CSP.
- **The scanner found no SQL injection, reflected or stored XSS, path traversal, header injection or open redirect, in either version.**
- **It confirmed one real problem (F-15),** which M-8 then showed by hand: with JavaScript off, the sign-in form puts the password in the URL.
- **It can't find what needs knowledge of the app.** These exist but were found only by the tests in RESULTS-SEC-01 to 05:
  - F-02, the forged `X-Forwarded-For`: ZAP doesn't vary that header to test rate limits.
  - F-05, the anonymous-session cap.
  - F-06, F-07 and F-08 (sessions, authorisation, blocking): ZAP has no idea whose data is whose.
  - F-11, the E2E key swap, which happens in the browser.
  - F-12, the parallel-upload race: ZAP doesn't send one user's requests at the same moment.
- **It can't test DOM-based XSS** in this single-page app without the AJAX spider and a browser driver (not installed). T-05.2 covered that in a real browser instead.

## New findings from SAST and DAST

Added to [FINDINGS.md](FINDINGS.md):
- **F-13:** the container runs as root (S-1).
- **F-14:** AES-GCM tags aren't length-checked, so short tags are accepted on Node 22 (S-2).
- **F-15:** the password forms have no `method="post"` (ZAP).

All three are fixed in v2.

## Manual checks

Done by hand: **M-8** in [RESULTS-MANUAL](RESULTS-MANUAL.md#m-8-password-in-the-url-fail-f-15) confirmed F-15 with JavaScript turned off.

Still to do by hand:
- **Semgrep:** one run by hand, with a screenshot of the summary line and one false positive with its code, for the triage section.
- **ZAP:** one screenshot of the alert summary in [`zap-v1.html`](../evidence/dast/zap-v1.html) and in [`zap-v0.html`](../evidence/dast/zap-v0.html), for the before-and-after comparison.
