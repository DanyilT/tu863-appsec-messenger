# Test environment (v1)

Set up on 2026-11-24 for [VERIFICATION-TEST-PLAN.md](../VERIFICATION-TEST-PLAN.md). Evidence goes in [`evidence/`](../evidence), and findings in [FINDINGS.md](FINDINGS.md).

## The code under test

- The tests run on a separate checkout of [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1) at [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c) (a git worktree of [DanyilT/tu863-appsec-messenger](https://github.com/DanyilT/tu863-appsec-messenger), detached). It is used only for testing, so its data stays apart from the development copy and from v2 work later.
- `src/data/common-passwords.txt` was copied in from the AI's working copy, because v1 does not have it in git. Without it the app does not start (F-01).

## Running instances

Each one is started with the command below, from the root of the checkout under test.

| Name | URL | Purpose | Command |
|---|---|---|---|
| messenger-v1 | http://localhost:3001 | Main instance for most tests | `PORT=3001 node src/server.js` |
| messenger-v1-short | http://localhost:3002 | Session timeout tests: idle 60 s, absolute 3 min. Own DB in `data-short/`, own uploads in `uploads-short/` | `PORT=3002 SESSION_IDLE_MS=60000 SESSION_ABSOLUTE_MS=180000 DB_PATH=data-short/messenger.db DATA_DIR=data-short UPLOAD_DIR=uploads-short node src/server.js` |
| messenger-v1-limits | http://localhost:3003 | Upload quotas reachable quickly: `UPLOAD_MAX_FILES=5`, `UPLOAD_QUOTA_BYTES=300000`. Own DB in `data-limits/`, uploads in `uploads-limits/` (added 2026-11-27 for T-05.7) | `PORT=3003 UPLOAD_MAX_FILES=5 UPLOAD_QUOTA_BYTES=300000 DB_PATH=data-limits/messenger.db DATA_DIR=data-limits UPLOAD_DIR=uploads-limits node src/server.js` |
| messenger-v0 | http://localhost:3004 | v0 baseline for the before-and-after SAST and DAST: a separate checkout of [`v0`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0) at [`60493b7`](https://github.com/DanyilT/tu863-appsec-messenger/commit/60493b70243aa12acd6507197a6052251e3760ec); seed password `password123` (added 2026-11-27) | `PORT=3004 node src/server.js` (in the v0 checkout) |
| messenger-v1-https | https://localhost:8443 | Caddy in front of port 3001 (TLS, `X-Forwarded-Proto: https`), for the cookie, HSTS and proxy tests | `caddy run --config testing/Caddyfile --adapter caddyfile` |

Checked on 2026-11-24:
- Over HTTP the session cookie is `sid`.
- Over HTTPS it is `__Host-sid`, and the response carries `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- On the short instance the cookie expires 3 minutes after it is set.

Caddy signs its certificate with its own local CA. That CA is **not** added to the macOS trust store (`skip_install_trust`). Open the HTTPS site through Burp's browser, which accepts the upstream certificate, or with `curl -k`.

## Accounts

The seeded accounts are `admin` (admin), `mod` (moderator), `alice`, `bob`, `carol`, `dave`, `erin` and `troll`. All use the password `Messenger-Demo-2026`. `tester1` and `tester2` are registered by hand for the MFA and key tests.

To reset the data:
- main instance: `npm run seed -- --reset` in the v1 checkout
- short instance: the same command with `DB_PATH=data-short/messenger.db DATA_DIR=data-short UPLOAD_DIR=uploads-short` in front of it

Stop the instance before a reset, or restart it after.

## Browsers and proxies

No Chrome or Firefox is installed, so there are three browser roles:

| Role | Browser | Proxy |
|---|---|---|
| alice (the attacker-side user, traffic recorded) | Burp's built-in Chromium (Proxy, Intercept, Open browser) | Burp on 127.0.0.1:8080 |
| bob (the other user) | Safari | none |
| "new device" (T-04.5) | Safari private window | none |

Each one has its own cookies and IndexedDB, so the sessions and keys stay separate.

- **Burp Suite:**
  - Keep the default listener on `127.0.0.1:8080`.
  - In Target, Scope, add `http://localhost:3001`, `http://localhost:3002` and `https://localhost:8443`, and turn on "Show only in-scope items".
  - Save requests for evidence with right-click, Save item.
- **ZAP:**
  - Set the local proxy to port **8090** (Settings, Network, Local Servers/Proxies) so it doesn't clash with Burp.
  - Use ZAP's own browser launch (Manual Explore). It needs Chrome or Firefox, so if it can't find one, install Firefox or proxy Burp's browser through ZAP. That's for the DAST step only.
  - The CSRF Replacer rule is described in the test plan, section 5.

## Tools

The tools installed with Homebrew on 2026-11-24 were Semgrep, gitleaks, Caddy and oath-toolkit. These were already installed: exiftool, jq, sqlite3, curl and xxd.

| Tool | Version | Used for |
|---|---|---|
| Semgrep | 1.182.0 | SAST |
| gitleaks | 8.30.1 | Secrets |
| Caddy | 2.11.7 | HTTPS proxy |
| oathtool | 2.6.15 | TOTP codes: `oathtool --totp -b <base32 secret>` |
| exiftool | 13.55 | Metadata check of re-encoded images (T-05.4) |
| Burp Suite, ZAP | installed apps | Manual testing, DAST |
| Node | 26.0.0 | App runtime (the Dockerfile uses Node 22) |

## Scripts

The Node scripts (`sec01.mjs` to `sec05.mjs`, `zap-prep.mjs`) test the checkout they are run from. Run them from the root of a v1 or v2 checkout after `npm ci`: they load `better-sqlite3`, `sharp` and `socket.io-client` from it and use its `data/messenger.db`. Anywhere else they stop with an error.

```sh
cd <checkout under test>
node <this branch>/testing/scripts/sec03.mjs <log file>
```

`BASE` (default http://localhost:3001) and `HTTPS_BASE` (default https://localhost:8443) change the URLs, and `SHORT_BASE` and `LIMITS_BASE` those of the short-timeout and limits instances (3002, 3003). The state passed between phases and the generated test files go to `$TMPDIR/messenger-testing`. Each log starts with the branch and commit under test.

[`scripts/login.sh`](scripts/login.sh) logs in with curl and keeps the session for scripted tests:

```sh
cd testing/scripts
. ./login.sh alice                      # optional: password, base URL (default http://localhost:3001)
api GET /api/me
api PATCH /api/me '{"role":"admin"}'     # -> 400 Unexpected field: role
```

Don't put `CSRF=...` in front of `api` to test a bad token: in `sh`, that assignment stays set for later calls. Set it, test, then log in again.

[`scripts/f12-race.sh`](scripts/f12-race.sh) registers a fresh account and sends 30 uploads at once in one curl process (F-12): `./f12-race.sh [base url] [count]`.

[`scripts/f16-register.sh`](scripts/f16-register.sh) registers several accounts from this machine, each with a new `X-Forwarded-For`, and prints the status codes (F-16): `./f16-register.sh [base url] [count]`.

## v2 instances (added 2026-11-29)

v2 is tested from its own checkout of [`v2`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2) at [`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205) (clean `npm ci`); see [RESULTS-V2-REGRESSION.md](RESULTS-V2-REGRESSION.md) for the ports (3005 main, 3006 short, 3007 limits, 3008 behind Caddy with `TRUST_PROXY=1`, https://localhost:8444 via [Caddyfile-v2](Caddyfile-v2)). Run the scripts from the v2 checkout with `BASE=http://localhost:3005 HTTPS_BASE=https://localhost:8444`.

Cookies on `localhost` are shared between ports, so signing in on v1 (3001) signs the same browser out of v2 (3005). Use different browsers or profiles for the two versions.
