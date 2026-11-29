# v2 regression: results

Tested on v2 [`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205), 2026-11-29.

**What v2 is.** The v1 code with the findings fixed, on the [`v2`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2) branch. Each finding below links to the commit that fixed it.

**The result.** All 53 planned tests pass on v2. 14 of the 17 findings are fixed, F-03 is reduced, and F-07 and F-08 were accepted and not changed. One of the fixed ones, F-17, was found by this run. No feature broke: the click-through of every feature found no regression.

**What it means.** The attacks that worked on v1 now fail in the way a user can rely on. A forged message from the server is held instead of shown, and the real sender's messages stay verified. A forged IP header no longer switches off the sign-in lock. Parallel uploads stay within the limits, and registration can't be used to create endless accounts. What remains is known and written down: a brand-new chat still trusts the first key it sees, registration still reveals whether a name is taken (now only 5 times an hour), and two design limits from v1 (F-07, F-08) stay.

## How we tested it

- **The same automated scripts** that tested v1 were rerun against a separate, clean checkout of v2 at [`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205), with `BASE=http://localhost:3005` and `HTTPS_BASE=https://localhost:8444`. `npm ci` ran from the clean checkout; the common-password list is in git now (F-01), so nothing was copied in. The database was seeded with `npm run seed`.
- **The app's own tests**, plus 21 new regression tests written for the fixes.
- **The browser checks** for E2E and XSS, the curl scripts from the manual tests, and **SAST and DAST** with the same settings as on v1.
- **Instances:**

  | Name | Port | Settings |
  |---|---|---|
  | messenger-v2 | 3005 | Default deployment: no proxy, `TRUST_PROXY` unset. `REGISTER_IP_PER_HOUR=1000`, because the scripts register many users; the default limit was tested on 3007 |
  | messenger-v2-short | 3006 | Idle 60 s, absolute 180 s |
  | messenger-v2-limits | 3007 | `UPLOAD_MAX_FILES=5`, `UPLOAD_QUOTA_BYTES=300000`, default registration limit |
  | messenger-v2-proxied | 3008 | `TRUST_PROXY=1`, same database as 3005 |
  | messenger-v2-https | https://localhost:8444 | Caddy in front of 3008 ([Caddyfile-v2](Caddyfile-v2)) |

- **Script changes for v2** (they still run against v1):
  - `sec02.mjs` T-02.4 now accepts that v2 stores no session before sign-in.
  - `zap-prep.mjs` gets a CSRF token for v1 and v2.
  - `sec04.mjs` has a new phase, `peer-xss`, which plants XSS payloads in the E2E views (for T-05.2 on v2).

## Finding by finding

| Finding | What it allowed on v1 | v2 | Checked with | Evidence |
|---|---|---|---|---|
| F-11 key swap | The server could post as a contact: the forgery was shown, and the contact's genuine messages were hidden | **Fixed** ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)). Genuine messages stay 🔏. The forged one is held ("signed with a key you have not accepted yet"). Sending is blocked | Browser T-04.4; unit test | [EV-R-04-browser](../evidence/v2/EV-R-04-browser.txt), [4.4a](../evidence/v2/screenshots/EV-R-04.4a-forged-held-genuine-verified.jpg), [4.4b](../evidence/v2/screenshots/EV-R-04.4b-send-blocked-review-dialog.jpg) |
| F-11 in a new browser | In a browser with no saved keys, the forgery even looked verified (🔏) | **Fixed for chats with history** ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)). Held, with a "key does not match their earlier messages" warning. A chat with no history still trusts the first key it sees | Browser T-04.5 | [4.5](../evidence/v2/screenshots/EV-R-04.5-new-browser-key-mismatch-held.jpg), [4.5b](../evidence/v2/screenshots/EV-R-04.5b-first-sight-review-dialog.jpg) |
| F-10 injected message | One injected message could hide a genuine one | **Fixed** ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)). The injected one is rejected; the genuine messages 29 to 31 stay | Browser T-04.2 | [4.2](../evidence/v2/screenshots/EV-R-04.2-injected-rejected-genuine-kept.jpg) |
| F-09 info panel | The info panel said "No keys yet" for everyone, so keys couldn't be checked there | **Fixed** ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)). Fingerprints shown | Browser T-04.6 | [4.6](../evidence/v2/screenshots/EV-R-04.6-info-panel-fingerprints.jpg) |
| F-12 parallel uploads | Sent at once, uploads beat every limit: 30 of 30 uploads, 15 of 15 avatars, 9 of 20 files against a limit of 5, 1,017 kB against a 300 kB quota | **Fixed** ([`70914e8`](https://github.com/DanyilT/tu863-appsec-messenger/commit/70914e850dba930c4265bf51abebb4f13a8626aa)). 20 of 30, 10 of 15, 5 of 20, 203 kB. `f12-race.sh` (the M-7 test): 20 × 201, 10 × 429 | `sec05.mjs main`, `quota`; `f12-race.sh` | [EV-R-05-main](../evidence/v2/EV-R-05-main.txt), [EV-R-05-quota](../evidence/v2/EV-R-05-quota.txt), [EV-R-manual-scripts](../evidence/v2/EV-R-manual-scripts.txt) |
| F-02 forged `X-Forwarded-For` | Any client could switch off the per-IP sign-in lock, and put a fake IP (203.0.113.66) in the Devices list | **Fixed** ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)). 40 forged headers: 20 × 429, all counted against the one real IP (`::1`). Devices shows `::1`, also through Caddy | `sec01.mjs main` T-01.11 | [EV-R-01-main](../evidence/v2/EV-R-01-main.txt) |
| F-02 forged `X-Forwarded-Proto` | A client could switch the app into its HTTPS cookie mode over plain HTTP | **Fixed** ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)). Plain HTTP stays `sid`, with no HSTS | `sec02.mjs main` T-02.9 | [EV-R-02-main](../evidence/v2/EV-R-02-main.txt) |
| F-16 unlimited registration | One machine could create any number of accounts (8 of 8 in the M-2 test) | **Fixed** ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4)). 5 per IP per hour, then 429 with `Retry-After`, also with a new `X-Forwarded-For` each time. Refused while signed in (400) | `f16-register.sh` on 3007; unit tests | [EV-R-manual-scripts](../evidence/v2/EV-R-manual-scripts.txt) |
| F-03 registration reveals accounts | Anyone could check which usernames and emails have accounts | **Reduced** ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4)). Same messages, but only 5 tries per IP per hour. Hiding whether an email exists needs email verification (residual) | `sec01.mjs` T-01.12 (3005 runs with the raised limit) | [EV-R-01-main](../evidence/v2/EV-R-01-main.txt) |
| F-05 anonymous-session cap | 200 requests locked an IP out of the sign-in page | **Fixed** ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)). 205 requests from one IP: no session stored, no 429, and the victim signs in | `sec02.mjs main` T-02.12 | [EV-R-02-main](../evidence/v2/EV-R-02-main.txt) |
| F-06 waiting sign-in survives a password change | A sign-in waiting for its MFA code survived a password change and completed | **Fixed** ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4)). The waiting sign-in is refused (its session is gone) | `sec02.mjs main` T-02.6 f | [EV-R-02-main](../evidence/v2/EV-R-02-main.txt) |
| F-14 short GCM tags | On the app's Node 22 image, a 4-byte integrity tag was accepted | **Fixed** ([`9ecd6ea`](https://github.com/DanyilT/tu863-appsec-messenger/commit/9ecd6ea695a11ac60ad863fbde6dc9cb5f1db421)). `[unreadable]` on Node 22.23.5 (the app's image) | Docker run of the v1 and v2 `crypto.js` | below |
| F-15 password in the URL | Without JavaScript, the sign-in form sent `GET /login?username=…&password=…` | **Fixed** ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023)). The forms use `method="post" action="/nojs"`; `/nojs` answers 400 and does nothing | Unit tests; ZAP | [zap-v2.html](../evidence/dast/zap-v2.html) |
| F-04 seeded admin | Every new container had `admin` with a published password | **Fixed** ([`820620f`](https://github.com/DanyilT/tu863-appsec-messenger/commit/820620f29878a4ebfa879def0427eb1f124112a2)). Demo accounts only with `SEED_DEMO=1`; the demo hint is hidden in production | Unit test; Dockerfile | — |
| F-13 container as root | The app ran as root in its container | **Fixed** ([`820620f`](https://github.com/DanyilT/tu863-appsec-messenger/commit/820620f29878a4ebfa879def0427eb1f124112a2)). `USER node`; Semgrep no longer reports it | Semgrep | [semgrep-v2.json](../evidence/sast/semgrep-v2.json) |
| F-01 password list not in git | A clean clone crashed at start | **Fixed** ([`44f3bde`](https://github.com/DanyilT/tu863-appsec-messenger/commit/44f3bde6dbcae5bad2e71ef7f683c2a2fb3e6ef3)). The clean v2 checkout starts and seeds with nothing copied | Set-up above | — |
| F-17 (new) own message shown twice | A user's own new E2E message could be shown twice, with both copies hidden (seen on v1 in T-00.2) | **Fixed** ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)). Found in this run; see below. T-00.2 on v2: every message shown once | Browser | [EV-R-04-browser](../evidence/v2/EV-R-04-browser.txt), [EV-00.2-v1](../evidence/EV-00.2-v1.txt), [EV-00.2c](../evidence/screenshots/EV-00.2c-v1-f17-own-message-twice-hidden.jpg) |
| F-07, F-08 | No exploit; documented limitation | Not changed (accepted) | `sec03.mjs`: all 9 tests as on v1 | [EV-R-03](../evidence/v2/EV-R-03.txt) |

**F-14 check** (Docker, `messenger-messenger:latest`, Node 22.23.5, the two versions of `src/lib/crypto.js`). On v1 a 4-byte tag still decrypts; on v2 it is refused:
```
v1 node v22.23.5 | full tag -> secret text | 4-byte tag -> secret text
v2 node v22.23.5 | full tag -> secret text | 4-byte tag -> [unreadable]
```

**F-17, found by this regression run:**
- **What the user saw:** the first messages sent from the browser were each shown twice, both hidden as "repeated counter".
- **Cause:** `addMessage()` checks whether the message is already in the list, waits for verification, then adds it. The POST response and the live event both delivered the message during that wait.
- **Not only v2:** the race is in v1's code too. It didn't show in the first v1 check, but the T-00.2 click-through later caught it on v1 as well (the first E2E message of each user). v2's new check of a contact's key re-saved the contact on every new message, which made the window wider.
- **Fix:** check again after the wait, and record that the key is pinned.
- **Lesson:** a security fix changed the timing and exposed a hidden race, and only an end-to-end run in a real browser caught it. The unit tests passed.

## The automated suites (same scripts as v1)

| Script | v1 | v2 |
|---|---|---|
| `sec01.mjs main` | T-01.11 **FAIL** (F-02), T-01.12 finding | T-01.11 **PASS**; T-01.12 finding (residual, see F-03); the other 10 PASS (T-01.10 with note) |
| `sec02.mjs short` | 3 PASS | 3 PASS |
| `sec02.mjs main` | T-02.6 f fail (F-06), T-02.12 fail (F-05) | All PASS (T-02.8 with note, T-02.9 info) |
| `sec03.mjs` | 9 PASS (2 with notes) | Same |
| `sec04.mjs server` | T-04.3, 4.7, 4.8 PASS | Same |
| `sec05.mjs main` | T-05.7 **FAIL** (F-12) | All PASS |
| `sec05.mjs quota` | Parallel quota **FAIL** | PASS |
| The app's tests (`npm test`) | 126 pass | 147 pass: 126 old (two cookie tests updated for F-05) + 21 new in `tests/v2-regression.test.js` |
| New regression tests run against v1 | — | 20 of 21 fail on v1, as they should. F-14 passes there only because the test machine runs Node 26, so the Docker check above covers it |

The new regression tests failing on v1 shows that they really test the fixes: each one catches its finding when the fix is missing.

## The 8 tests rerun last (2026-11-29, 21:12 to 21:21 UTC)

These had not been rerun on v2 before. All 53 tests now have a v2 result.

| Test | What it protects | v1 | v2 | Evidence |
|---|---|---|---|---|
| T-01.5 | A half-finished sign-in can't be completed later | PASS | **PASS.** A valid code 5 min 15 s after the password step: 401 "Sign in again"; a fresh sign-in and code: 200 | [EV-R-01-pending](../evidence/v2/EV-R-01-pending.txt) |
| T-04.1 | Private keys never leave the browser | PASS | **PASS.** RSA-OAEP and ECDSA P-256 are both `extractable: false`; `exportKey` (JWK, PKCS#8) and `wrapKey` give `InvalidAccessError` | [EV-R-04-browser-rerun](../evidence/v2/EV-R-04-browser-rerun.txt) |
| T-04.9 | The server can't read E2E messages | PASS | **PASS.** The Node user verifies and decrypts the browser's message; no plaintext in the messages table, the raw database, `-wal`, `-shm` or `uploads/`; the image is stored as ciphertext | same, [EV-R-04-peer-scripts](../evidence/v2/EV-R-04-peer-scripts.txt), [4.9a](../evidence/v2/screenshots/EV-R-04.9a-peer-messages-verified.jpg) |
| T-04.10 | A stolen key backup can't be cracked or weakened | PASS | **PASS.** 11 characters refused; version 2, PBKDF2-SHA256 600,000, AES-GCM; a wrong passphrase, weaker or changed KDF settings, and a changed salt, IV, data or version are all refused | same, [4.10a](../evidence/v2/screenshots/EV-R-04.10a-short-passphrase-refused.jpg) |
| T-04.11 | A changed encrypted file is refused | PASS | **PASS.** One flipped byte on disk: "🔒 Could not decrypt image"; download: "Attachment failed its integrity check". `HARNESS` undone | same, [4.11](../evidence/v2/screenshots/EV-R-04.11-tampered-image-refused.jpg) |
| T-05.2 | Names and messages can't run script | PASS (9 payloads, 11 views) | **PASS.** 12 payloads, shown as text in every view, with no injected element and no CSP report. This includes the new v2 views: the key-change bar, the key-mismatch bar, the held-message text and both review dialogs, all with an XSS display name. `HARNESS` key swap undone | [EV-R-05-browser](../evidence/v2/EV-R-05-browser.txt), [EV-R-05-xss-setup](../evidence/v2/EV-R-05-xss-setup.txt), [5.2a](../evidence/v2/screenshots/EV-R-05.2a-xss-e2e-thread.jpg) to [5.2h](../evidence/v2/screenshots/EV-R-05.2h-xss-admin-audit.jpg) |
| T-05.3 | Links in messages can't inject code | PASS | **PASS.** `https://a.test/"onmouseover="…` stays inside `href` (only `href`, `target`, `rel`) in a standard and an E2E message; `javascript:` is not linked | EV-R-05-browser |
| T-05.8 | Unused files are cleaned up | PASS | **PASS.** After a restart: the old unsent attachment and old stray files removed; the sent, recent and in-grace files kept. `HARNESS` back-dating undone | [EV-R-05-orphan](../evidence/v2/EV-R-05-orphan.txt), [check](../evidence/v2/EV-R-05-orphan-check.txt) |

## T-00.2 feature click-through (v1 and v2)

Security fixes can break features, so two fresh users and the seeded alice, mod and admin used every feature in the browser on both versions ([EV-00.2-v1](../evidence/EV-00.2-v1.txt), [EV-R-00.2](../evidence/v2/EV-R-00.2.txt)):
- register, sign in and sign out;
- profile and avatar;
- E2E keys;
- contact requests;
- standard and E2E messages with edit, react, pin, reply and search;
- uploads;
- groups and group roles;
- reports and moderation;
- blocking;
- admin roles and suspension.

What we saw:
- **No regressions:** nothing broke on v1 (from the hardening) or on v2 (from the fixes).
- **F-17 on v1:** each user's first E2E message was shown twice and hidden until a reload. On v2 every message was shown once.
- **A bug since v0 (a broken feature, not a security issue):** the People page's Block and Remove buttons do nothing. `views/people.ejs` has no `#modal-root`, so `confirmBox()` throws. It is the same in v0, v1 and v2. Blocking from the chat info panel works.
- **A v2 change:** opening `/register` while signed in goes back to the app (F-16).

## SAST and DAST (v1 → v2)

| Tool | v1 | v2 |
|---|---|---|
| Semgrep (same rulesets) | 7 findings: 2 true (F-13, F-14), 5 false | 5 findings, all the same false positives (cookie options, path joins) |
| ESLint security | 39 warnings, false positives | Same 39, plus one unused eslint-disable notice (not security) |
| npm audit | 0 production, 18 moderate dev-only | Same |
| gitleaks (v0, v1, v2: 30 commits) | 1 false positive (test password) | Same one; the v2 commits add nothing |
| ZAP (signed in, active, same plan) | XSS weakness in JSON (false positive), Sensitive Information in URL ×4 (F-15), comments, session, user-agent (informational) | **Sensitive Information in URL gone** (F-15). New: Absence of Anti-CSRF Tokens ×3 (Medium) on the profile forms: a false positive, because the forms now post to `/nojs`, which changes nothing (the JavaScript sends `X-CSRF-Token` to the API); v1's forms had no `method`, so ZAP didn't treat them as POST forms. The rest unchanged. [zap-v2.html](../evidence/dast/zap-v2.html) |

The two true static findings are gone, the fixes added no new warning, and the scanner no longer sees passwords in URLs. The one new ZAP alert comes from the F-15 fix itself and is a false positive.

## Still to do by hand

- **F-11 on v2 in two browsers:** the M-9 steps against http://localhost:3005, running `sec04.mjs` from the v2 checkout with `BASE` set for v2. Expected:
  - the forged message is held, not shown;
  - bob's genuine message stays 🔏;
  - Send is blocked.
- **F-12 on v2:** `./f12-race.sh http://localhost:3005`. Expected: 20 × 201, 10 × 429.
- **F-15 on v2:** turn JavaScript off and sign in. Expected: a "JavaScript required" page, with nothing in the URL.
- **F-02 on v2:** the M-5 Pitchfork attack against :3005. Expected: 429 from attempt 21, even with a new `X-Forwarded-For` each time.
