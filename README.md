# Security testing of the AI-secured messenger

This branch holds the security testing of the messenger in [DanyilT/tu863-appsec-messenger](https://github.com/DanyilT/tu863-appsec-messenger): the security user stories, the threat model, the verification test plan, the test scripts, the results, the findings and the evidence. It has no app code.

| Branch | Content |
|---|---|
| [`v0`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0) | AI-built baseline, before security hardening |
| [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1) | AI-secured version (SEC-01 to SEC-05), tested at [`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c) |
| [`v2`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2) | Fixes for findings F-01 to F-17 and their regression tests, retested at [`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205) |
| [`testing`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing) | This branch |

**Results in short:**
- **v1:**
  - SEC-01, SEC-02, SEC-04 and SEC-05 failed;
  - SEC-03 was verified with notes;
  - 17 findings in all.
- **v2:** all 53 planned tests pass; F-03 is reduced, and F-07, F-08 and trust on first use are accepted residuals.

## Running v0, v1 and v2

The local copy is a bare repository with one worktree per branch, and `testing` as the default branch:

```text
tu863-appsec-messenger/
├── .bare/      the repository (HEAD: testing)
├── testing/    this branch
├── v0/
├── v1/
└── v2/
```

Set-up, once (Node 20 or later). v1 does not have the common-password list in git ([F-01](testing/FINDINGS.md)), so the set-up copies it from v2:

```sh
git clone --bare https://github.com/DanyilT/tu863-appsec-messenger.git tu863-appsec-messenger/.bare
cd tu863-appsec-messenger
git --git-dir=.bare config remote.origin.fetch '+refs/heads/*:refs/remotes/origin/*'
git --git-dir=.bare symbolic-ref HEAD refs/heads/testing
for b in testing v0 v1 v2; do git --git-dir=.bare worktree add "$b" "$b"; done
mkdir -p v1/src/data && git --git-dir=.bare show v2:src/data/common-passwords.txt > v1/src/data/common-passwords.txt
for v in v0 v1 v2; do (cd "$v" && npm ci && npm run seed); done
```

Start each version from the `tu863-appsec-messenger` folder, each in its own terminal. The ports are those of the test environment in [`testing/README.md`](testing/README.md):

```sh
cd v0 && PORT=3004 npm start  # http://localhost:3004
```
```sh
cd v1 && PORT=3001 npm start  # http://localhost:3001
```
```sh
cd v2 && PORT=3005 npm start  # http://localhost:3005
```

The seeded accounts are `admin`, `mod`, `alice`, `bob`, `carol`, `dave`, `erin` and `troll`. Their password is `password123` in v0 and `Messenger-Demo-2026` in v1 and v2. Cookies on `localhost` are shared between ports, so each version needs its own browser or profile. Docker commands are in the README of each branch.

The test scripts run from the version under test, for example `cd v1 && node ../testing/testing/scripts/sec03.mjs sec03.log`.

## Reading order

1. [`SECURITY-USER-STORIES.md`](SECURITY-USER-STORIES.md): what the app must do.
2. [`threat_model/`](threat_model): what can go wrong.
3. [`VERIFICATION-TEST-PLAN.md`](VERIFICATION-TEST-PLAN.md): how each claim is tested, and the traceability matrix (§6).
4. The `RESULTS-*.md` files in [`testing/`](testing): what each test showed on v1.
5. [`testing/FINDINGS.md`](testing/FINDINGS.md): the weaknesses found, their root causes and fixes.
6. [`testing/RESULTS-V2-REGRESSION.md`](testing/RESULTS-V2-REGRESSION.md): the fixes retested on v2.

## Layout

```text
.
├── SECURITY-USER-STORIES.md     security user stories SEC-01 to SEC-07
├── VERIFICATION-TEST-PLAN.md    53 tests and the traceability matrix
├── threat_model/                OWASP Threat Dragon model (STRIDE) and its DFD as PNG
├── diagrams/                    architecture and use-case diagrams (draw.io and PNG)
├── testing/                     environment, results, findings
│   └── scripts/                 test scripts (Node, shell)
└── evidence/                    v1 logs, screenshots, SAST and DAST output
    ├── screenshots/
    ├── v2/                      v2 regression logs and screenshots
    ├── sast/
    └── dast/
```

## Root files

| File | Content |
|---|---|
| [`SECURITY-USER-STORIES.md`](SECURITY-USER-STORIES.md) | What the AI built without being asked (v0 baseline); the seven stories SEC-01 to SEC-07 with their acceptance criteria (SEC-06 and SEC-07 optional); traceability for each story, v1 and v2 |
| [`VERIFICATION-TEST-PLAN.md`](VERIFICATION-TEST-PLAN.md) | Scope, verdict rules and environment; test cases T-01.1 to T-05.8 with objective, steps and expected result; SAST and DAST plan; §6 traceability matrix (one row per acceptance criterion, v1 and v2 results); the tests not run |

## `threat_model/` and `diagrams/`

| File | Content |
|---|---|
| [`threat_model/messenger_threat_model.json`](threat_model/messenger_threat_model.json), PNG: [`threat_model/messenger_threat_model.png`](threat_model/messenger_threat_model.png) | OWASP Threat Dragon 2 model: the level 1 data-flow diagram and 28 STRIDE threats (TM-01 to TM-28). Each mitigation names the tests that verify it, and each status is set from the v1 and v2 results |
| [`diagrams/messenger_architecture.drawio`](diagrams/messenger_architecture.drawio), PNG: [`messenger_architecture.drawio.png`](diagrams/messenger_architecture.drawio.png) | Architecture of v1: the browser (page scripts, E2E keys in IndexedDB), the server in its Docker container (middleware, routers, Socket.IO, security libraries), the configuration and the data volume |
| [`diagrams/messenger_use_cases.drawio`](diagrams/messenger_use_cases.drawio), one PNG per page | Two pages. [Use and misuse cases](diagrams/messenger_use_cases_use_and_misuse_cases.drawio.png): use cases of guests, users, moderators and admins, the security use cases of SEC-01 to SEC-05, and the attacker's misuse cases. [Security user stories](diagrams/messenger_use_cases_security_user_stories.drawio.png): one card per story SEC-01 to SEC-05, with its acceptance criteria, use and misuse cases, references, tests and the v1 and v2 verdicts |

Open the model in [OWASP Threat Dragon](https://www.threatdragon.com) and the diagrams in [draw.io](https://app.diagrams.net).

## `testing/`

| File | Content |
|---|---|
| [`README.md`](testing/README.md) | Test environment: the instances and ports for v0, v1 and v2, accounts, browsers and Burp set-up, tools and versions, how to run the scripts |
| [`RESULTS-SEC-01.md`](testing/RESULTS-SEC-01.md) to [`RESULTS-SEC-05.md`](testing/RESULTS-SEC-05.md) | For each story SEC-01 to SEC-05: every test with its risk, what we saw and what it means; the findings; the verdict on v1 and what changed in v2 |
| [`RESULTS-MANUAL.md`](testing/RESULTS-MANUAL.md) | Manual pentest M-1 to M-9 in Burp Suite Community, Chrome and curl |
| [`RESULTS-SAST-DAST.md`](testing/RESULTS-SAST-DAST.md) | Semgrep, ESLint, npm audit, gitleaks and ZAP on v0 and v1, with a triage line for every alert |
| [`RESULTS-V2-REGRESSION.md`](testing/RESULTS-V2-REGRESSION.md) | v2: each finding retested, all 53 tests rerun, the T-00.2 feature click-through, and SAST and DAST from v1 to v2 |
| [`FINDINGS.md`](testing/FINDINGS.md) | Findings log F-01 to F-17: how each was found, root cause, evidence, and its status in v2 with a link to the fix commit |
| [`RECHECK-BY-HAND.md`](testing/RECHECK-BY-HAND.md) | Steps to repeat 6 of the script and browser results by hand in Burp, and the results: all 6 confirmed |
| [`Caddyfile`](testing/Caddyfile), [`Caddyfile-v2`](testing/Caddyfile-v2) | HTTPS proxy in front of v1 (https://localhost:8443) and v2 (https://localhost:8444), for the cookie, HSTS and proxy-header tests |

### `testing/scripts/`

| File | Content |
|---|---|
| [`common.mjs`](testing/scripts/common.mjs) | Shared helpers: HTTP client with its own cookie jar and CSRF token, Socket.IO client, TOTP codes from `oathtool`, test-database access and the result log |
| [`sec01.mjs`](testing/scripts/sec01.mjs) | SEC-01 tests: MFA, recovery codes, password hashing and policy, lock-out, username enumeration (phases `main`, `lock2`, `restart`, `pending`) |
| [`sec02.mjs`](testing/scripts/sec02.mjs) | SEC-02 tests: session timeouts, ID rotation, revocation, CSRF and Origin checks, cookie flags |
| [`sec03.mjs`](testing/scripts/sec03.mjs) | SEC-03 tests: authorisation of every route and socket event, with another user's IDs |
| [`sec04.mjs`](testing/scripts/sec04.mjs) | SEC-04 tests: a separate Node implementation of the E2E protocol plays the other user; phases that act as a malicious server (key swap, forged and tampered messages) |
| [`sec05.mjs`](testing/scripts/sec05.mjs) | SEC-05 tests: headers, upload validation, file serving, limits, clean-up, and the XSS set-up for the browser tests |
| [`zap-prep.mjs`](testing/scripts/zap-prep.mjs) | Prepares an authenticated ZAP automation plan for one instance |
| [`login.sh`](testing/scripts/login.sh) | Logs in with curl and keeps the session for quick API calls |
| [`f12-race.sh`](testing/scripts/f12-race.sh) | F-12 check: many uploads at once from one fresh account |
| [`f16-register.sh`](testing/scripts/f16-register.sh) | F-16 check: several registrations from one machine, each with a new `X-Forwarded-For` |

The Node scripts test the checkout they are run from: run them from the root of a v1 or v2 checkout, as described in [`testing/README.md`](testing/README.md#scripts).

## `evidence/`

| Path | Content |
|---|---|
| `EV-*.txt` in [`evidence/`](evidence) | v1 logs: one or more per requirement (`EV-01` to `EV-05`), static code reads (`EV-0N-static`), the baseline `npm test` (`EV-00.1`), the feature click-through (`EV-00.2`), F-01 (`EV-F01`) and the F-02 throttle rows (`EV-M-f02-throttle`) |
| [`evidence/licences-v2-production.txt`](evidence/licences-v2-production.txt) | Licence of every package in the v2 production dependency tree |
| [`evidence/screenshots/`](evidence/screenshots) | v1 screenshots: browser tests (`EV-04.*`, `EV-05.*`), the click-through (`EV-00.2*`) the manual tests (`EV-M.1` to `EV-M.9`) and the hand re-checks (`EV-RC.2` to `EV-RC.6`) |
| [`evidence/v2/`](evidence/v2) | v2 regression logs (`EV-R-*.txt`) and screenshots ([`evidence/v2/screenshots/`](evidence/v2/screenshots)) |
| [`evidence/sast/`](evidence/sast) | Semgrep (JSON, SARIF, log), ESLint security plugin, npm audit (production and all) and gitleaks (git history), for v0, v1 and v2 |
| [`evidence/dast/`](evidence/dast) | ZAP reports (HTML, JSON, and the automation plan as YAML with the cookie and token redacted) for v0, v1 and v2; v0 also has a passive-only scan |

## IDs used in the files

| ID | Meaning |
|---|---|
| SEC-NN | Security user story; SEC-NN.N is its acceptance criterion N |
| T-NN.N | Planned test N for SEC-NN; T-00.1 is the `npm test` baseline and T-00.2 the feature click-through |
| M-N | Manual test, done by hand |
| F-NN | Finding |
| TM-NN | Threat in the threat model |
| EV-… | Evidence file for a test, a finding or a manual test; EV-R-… is v2 regression evidence |
| P, N | Positive test (the control lets the right thing through), negative test (the attack is blocked) |
| S, B, M, DB | Run by a script, in a browser, by hand, or by a database read |
| HARNESS | A logged database edit that simulates a malicious server or back-dates rows; each one is undone afterwards |
