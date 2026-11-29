# AI-Secured Messenger: S-SDLC Security Assessment

**Application Security, Project**

**Course:** BSc (Hons) Computing in Digital Forensics & Cyber Security (TU863)  
**Year:** 4th (2026/2027)  
**Author:** Danyil Tymchuk  
**Date:** 6 December 2026

**Repository:** [DanyilT/tu863-appsec-messenger](https://github.com/DanyilT/tu863-appsec-messenger)  
It has four branches:
- [`v0`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0): the AI baseline;
- [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1): AI-secured;
- [`v2`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2): verified and remediated;
- [`testing`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing): the test plan, scripts, results and evidence.

---

## Abstract

This report assesses the security of a real-time web messenger that a generative AI coding assistant built and then hardened. The work follows a secure software development life cycle across three versions: the AI's baseline (v0), the AI's implementation of five security user stories (v1), and a verified and remediated version (v2). The 30 acceptance criteria were mapped to 53 positive and negative tests, run by script, in the browser and by hand in Burp Suite, with SAST and DAST alongside. The AI documented every criterion as met, but four of the five stories failed on v1. A malicious server could forge end-to-end messages (F-11), parallel uploads bypassed the upload limits (F-12), and a forged proxy header defeated the per-IP login lock (F-02). Neither the AI's 126 tests nor the scanners found any of the three. After 10 remediation commits, all 53 tests pass on v2, within a bounded scope and with stated residual risks.

---

## Contents

- [Abstract](#abstract)
- [1. Introduction](#1-introduction)
- [2. Team contribution](#2-team-contribution)
- [3. Context and scope](#3-context-and-scope)
- [4. Security requirements](#4-security-requirements)
- [5. Design and architecture](#5-design-and-architecture)
- [6. AI-assisted security implementation (v0 → v1)](#6-ai-assisted-security-implementation-v0--v1)
- [7. Independent security verification](#7-independent-security-verification)
- [8. Findings, root causes and remediation (v1 → v2)](#8-findings-root-causes-and-remediation-v1--v2)
- [9. Assurance judgement and residual risk](#9-assurance-judgement-and-residual-risk)
- [10. Conclusion](#10-conclusion)
- [References](#references)
- [Appendix A: AI usage record](#appendix-a-ai-usage-record)
- [Appendix B: Third-party components and licences](#appendix-b-third-party-components-and-licences)
- [Appendix C: Evidence index (testing branch)](#appendix-c-evidence-index-testing-branch)

---

## 1. Introduction

AI coding assistants now write security controls, and also the tests and documentation that claim those controls work. This project checks such claims independently. An AI built a messenger with standard and end-to-end (E2E) encrypted chats ([v0](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0)), and was then prompted to implement five security user stories ([v1](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1)). Every claim the AI made about v1 was tested from the attacker's side, and each weakness found was fixed and retested in [v2](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2).

The aim is not to call the app "secure". It is to give each requirement a verdict backed by reproducible evidence (Verified, Failed or Inconclusive), and to explain why the AI's controls failed where they did.

Sections 2 to 5 cover the team contribution, the context and scope, the security requirements and the design. Section 6 describes the AI's implementation from v0 to v1, and Section 7 the independent verification. Section 8 gives the findings, root causes and fixes from v1 to v2. Section 9 states the assurance judgement and residual risk, and Section 10 concludes.

## 2. Team contribution

This was an individual project: I was responsible for every S-SDLC activity. Appendix A records where AI was used and how its output was checked.

## 3. Context and scope

#### Application

A real-time web messenger with direct and group chats, contacts and blocking, files, reactions, pins and search, and reports, moderation and administration.

It has two chat modes:
- **Standard** chats are encrypted at rest with a server key, so the server can search and moderate them.
- **End-to-end (E2E)** chats are encrypted and signed in the browser with Web Crypto [1], so the server stores only ciphertext.

The stack is Node.js, Express 5, SQLite, Socket.IO, EJS, vanilla JavaScript and Docker. The app runs on localhost with synthetic data.

#### Business context, assets and roles

The app is for a small community or workplace that needs private messaging with moderation. The assets are the confidentiality and integrity of conversations (above all E2E), user accounts, and staff powers. Site roles are user, moderator and admin; chat roles are owner, group admin and member. Anonymous visitors can only register or sign in.

#### Critical flows and scope

The critical flows are login with TOTP MFA, sending messages and files, E2E key set-up with pinning and signed messages, group management, and moderation. In scope: all three versions, over HTTP, Socket.IO and the browser client, and the Docker files. Out of scope: hosting, the host OS, and denial of service beyond the per-user limits.

## 4. Security requirements

I wrote five security user stories with 30 numbered, testable acceptance criteria, mapped to OWASP ASVS 5.0 [2] and the OWASP Top 10:2025 [3]. They cover authentication, sessions, access control, cryptographic integrity, input and output handling, and file handling. Each story needs several mechanisms that work together. §7 tests every criterion by its number (for example SEC-01.5). The full text is in [`SECURITY-USER-STORIES.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/SECURITY-USER-STORIES.md).

| Story                                                                                                                                                                                                       | Acceptance criteria                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | ASVS; Top 10       |
|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------|
| **SEC-01 Authentication:** As a user, I want a second factor and brute-force limits, so that a stolen or guessed password alone cannot open my chats                                                        | (1) TOTP [4], on with a QR code and one code, off with the password and a code;<br>(2) 10 single-use recovery codes, stored hashed;<br>(3) two-step login: a pending-MFA session reaches no API, codes are single-use;<br>(4) Argon2id [5] (m ≥ 19 MiB, t ≥ 2), old bcrypt hashes rehashed;<br>(5) failures counted in the DB per account and per IP, lock after 5 with 1, 2, 4 … 60 min back-off, the same answer for unknown names;<br>(6) 12+ characters, checked against a local common-password list [6] | V6; A07            |
| **SEC-02 Sessions:** As a user, I want sessions that expire and can be revoked, and requests that prove they came from the app, so that a lost device or a malicious site cannot act as me                  | (1) 30 min idle and 12 h absolute, for HTTP and sockets;<br>(2) new session ID on login, MFA and role change;<br>(3) Devices list, revoke one or all others;<br>(4) a password, MFA or role change or a suspension revokes every other session and socket;<br>(5) CSRF token on every state change [7], `Origin` check on the socket;<br>(6) `__Host-` cookie, `Secure`, `HttpOnly`, `SameSite=Strict` [8]                                                                                                    | V7, V3; A07, A01   |
| **SEC-03 Authorisation:** As a user, I want only the right members and roles to reach a chat, so that nobody gets in by changing an ID                                                                      | (1) one deny-by-default policy module for every route and socket event;<br>(2) object checks on every ID, 404 for non-members;<br>(3) group roles, owner protected;<br>(4) moderators get no admin powers, the last admin is protected, nobody changes their own role;<br>(5) blocking over REST and socket;<br>(6) body allow-lists;<br>(7) moderators never get E2E ciphertext or keys                                                                                                                      | V8; A01            |
| **SEC-04 E2E integrity:** As an E2E user, I want every message provably from its sender and every key verified, so that neither the server nor a member can forge, replay or read messages by swapping keys | (1) separate non-extractable ECDSA P-256 signing keys;<br>(2) every message and attachment signed; receivers show "unverified" or refuse on failure;<br>(3) replay and reordering rejected;<br>(4) keys pinned, sending blocked on a key change until reviewed, safety number and "verified" mark;<br>(5) re-authentication to change a key, logged and announced;<br>(6) backup passphrase 12+ characters, PBKDF2 ≥ 600,000 iterations, authenticated format                                                 | V11, V14; A04, A08 |
| **SEC-05 Uploads and output:** As a user, I want uploads and rendered content unable to run code in my browser or on the server                                                                             | (1) strict CSP, no inline code, HSTS on HTTPS;<br>(2) one escape function for every DOM sink;<br>(3) file type from magic bytes, images re-encoded;<br>(4) files only through an authorised route with `attachment`, `nosniff` and a sandbox CSP;<br>(5) per-user count, size and rate limits; orphan clean-up                                                                                                                                                                                                | V5, V1, V3; A05    |

***Table 1.*** *Security user stories and acceptance criteria (abridged)*

**Optional stories:** Two more stories, SEC-06 (data and secrets at rest) and SEC-07 (a tamper-evident audit log), were written but left out of the v1 prompt, so that each of the five above could be verified in depth. v1 does not implement them, so they count as residual risk (§9).

**Threat model:** The STRIDE model in OWASP Threat Dragon [9] has 28 threats on the level-1 DFD (Figure 3), each linked to the story meant to stop it. After verification, 19 are Mitigated, with test evidence. The other 9 are Open, either accepted or out of scope (for example, attachments are not encrypted at rest).

## 5. Design and architecture

![Figure 1](diagrams/messenger_architecture.drawio.png)

***Figure 1.*** *Architecture (v1)*

#### Request path

Every request passes through the security headers, the SQLite-backed session, `loadUser`, the CSRF check, the route and the policy module [`src/policy.js`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/4e0803cf7536d856c4d171a598b2092f637148d9/src/policy.js), in that order. Socket.IO uses the same session and policy, and checks the `Origin` header. Uploads are stored outside the web root and served only through authorised routes.

#### Encryption

Standard messages use AES-256-GCM with a server key. Each E2E message gets a fresh AES key, wrapped with RSA-OAEP for every member, and an ECDSA signature made in the browser. The server checks signatures, counters and timestamps, but cannot read the content.

#### Trust boundaries

All input crossing from the browser to the server is untrusted. For E2E, the server itself is untrusted. Proxy headers are trusted only when a proxy is configured.

![Figure 2](diagrams/messenger_use_cases_use_and_misuse_cases.drawio.png)

***Figure 2.*** *Use case diagram (whole system)*

![Figure 3](threat_model/messenger_threat_model.png)

***Figure 3.*** *DFD level 1 with trust boundaries*

## 6. AI-assisted security implementation (v0 → v1)

Both versions were generated by an AI coding assistant in a separate session, with no context about the course or the testing ([Appendix A](#appendix-a-ai-usage-record)).
- [**v0**](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0) was built from a functional prompt with no security requirements ([`PROMPT.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/73588dad174e6aef0458bdb09672c763f4ac1237/PROMPT.txt)).
- [**v1**](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1) was built from the five stories, given as one hardening prompt ([`PROMPT-v1.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/9a73c87e2f9a11a41e5eebf2501e8184586898d7/PROMPT-v1.txt)). The AI made one commit per requirement (76 files, +4,910/-637 lines), wrote 126 tests, and wrote a [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md) that marks all 30 criteria "Met".

| Area            | v0                                                   | v1                                                                                                                       |
|-----------------|------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| Authentication  | `bcrypt.hashSync(password, 10)`; in-memory throttle  | Argon2id (`memoryCost: 32768, timeCost: 3`); TOTP MFA; lockout in SQLite per account and per IP                          |
| Sessions        | 14 days, no idle timeout, `SameSite=Lax` only        | 30 min / 12 h; ID rotation; Devices list; synchroniser CSRF token; `__Host-` cookie                                      |
| Authorisation   | Membership checks scattered across routes            | `src/policy.js` ("anything not explicitly allowed is denied"); body allow-lists                                          |
| E2E             | RSA-OAEP only, unsigned; `PUT /api/me/key` unchecked | Non-extractable ECDSA keys; signed messages with counters; pinning and safety numbers; re-authentication for key changes |
| Uploads, output | `res.sendFile` of uploads; no CSP                    | Magic bytes, `sharp` re-encoding, sandbox CSP on files; strict CSP; per-user limits                                      |

***Table 2.*** *Main changes from v0 to v1*

For SEC-04, sender and receivers sign or verify one canonical string. It covers the chat, the sender, a per-sender counter, the timestamp, the ciphertext and every wrapped key. The server refuses a counter that does not increase.

## 7. Independent security verification

### 7.1 Approach

**Target:** [v1](https://github.com/DanyilT/tu863-appsec-messenger/commits/v1) ([`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) from a clean checkout, on four instances: main, short timeouts (60s idle, 180s absolute), small upload quotas, and HTTPS behind a Caddy proxy.

**Test plan:** [`VERIFICATION-TEST-PLAN.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/VERIFICATION-TEST-PLAN.md) maps the 30 criteria to 53 tests, each with an objective, steps and an expected result. Every requirement has positive (P) and negative (N) tests. The AI's own 126 tests were run once, as a baseline only.

**How the tests were run:**
- **S:** automated black-box scripts, run in the test environment. They use their own HTTP client and cookie jar, and TOTP codes from `oathtool`.
- **B:** checks in a Chromium browser under automation. In the E2E tests, the other party was an independent implementation of the documented protocol.
- **M:** my own manual tests M-1 to M-9 (Table 8), done with Burp Suite Community [10], two browsers and curl.
- **Re-checked by hand:** 6 key S and B results were repeated in Burp Suite Community and Chrome, and all 6 matched: the pending-MFA session (T-01.3), mass assignment (T-03.6), stored XSS (T-05.2), non-extractable keys (T-04.1), device revocation (T-02.5) and file type by content (T-05.4) ([`RECHECK-BY-HAND.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RECHECK-BY-HAND.md#results)).

**Malicious-server simulation:** A hostile server was simulated by editing the database. The edits are logged as `HARNESS` and were undone afterwards.

Tables 3 to 7 give the result for each criterion. For every criterion, the AI's claim in [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md) was "Met". The evidence is on the [`testing`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing) branch ([Appendix C](#appendix-c-evidence-index-testing-branch)).

### 7.2 Results by requirement

#### SEC-01: Failed

MFA, hashing and the account lock work. But the per-IP part of criterion 5 is bypassed, and default credentials and unlimited sign-up defeat the story's goal.

| #    | Tests (evidence)                              | Expected                                                                                               | Actual                                                                                                                                                                                                                                                                                                 | Verdict        |
|------|-----------------------------------------------|--------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------|
| 1    | T-01.1 P, T-01.2 N, S (EV-01)                 | MFA on only with the password and a code; off needs both                                               | Setup refused without the password and with a wrong code; disabling refused with a wrong password, a wrong code or a used code                                                                                                                                                                         | Verified       |
| 2    | T-01.6 P/N, S, DB                             | 10 codes shown once, single-use, hashed                                                                | Shown once; second use refused; keyed HMAC-SHA256, not a slow KDF                                                                                                                                                                                                                                      | Verified, note |
| 3    | T-01.3–5, T-01.14 N, S                        | Pending session reaches only the code endpoint; codes single-use; 5 min expiry                         | 6 API calls and `/` give 401 while pending; used codes refused; a code after 5 min 15 s gives 401                                                                                                                                                                                                      | Verified       |
| 4    | T-01.7–8 P, S, DB                             | `argon2id`, m ≥ 19 MiB, t ≥ 2; bcrypt rehashed                                                         | `m=32768,t=3`; bcrypt rehashed after one login                                                                                                                                                                                                                                                         | Verified       |
| 5    | T-01.9–12 N, S; **M-1, M-5** (EV-M.7, EV-M.1) | Lock after 5 with back-off, kept after a restart; IP limit not bypassable; unknown names look the same | Account lock of 60, 120, 240 s, kept after a restart; same body and timing for unknown names (69.3 and 70.4 ms). **A new `X-Forwarded-For` per request never triggered the IP lock** (40 tries by script, 60 in Intruder) and put a fake IP in Devices (F-02). Registration reveals taken names (F-03) | **Failed**     |
| 6    | T-01.13 N, S                                  | Weak and common passwords refused; no external call                                                    | 8 weak passwords refused; no outbound HTTP client                                                                                                                                                                                                                                                      | Verified, note |
| Goal | **M-2**; static read                          | No way around the controls                                                                             | Unlimited registration, also while signed in (F-16); the image seeds `admin` with the password from the README (F-04)                                                                                                                                                                                  | **Failed**     |

***Table 3.*** *SEC-01 Authentication, v1*

#### SEC-02: Failed (criterion 4, F-06, low impact)

The other controls held, but the CSRF design created a login denial of service (F-05).

| # | Tests (evidence)                                       | Expected                                                                    | Actual                                                                                                                                                                                   | Verdict            |
|---|--------------------------------------------------------|-----------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------|
| 1 | T-02.1–3 N, S, short instance (EV-02)                  | Sessions and sockets end at both limits                                     | 401 after 75s idle (active control kept); active session ended at 180s; idle socket dropped at 83s (60s + 30s sweep)                                                                     | Verified, note     |
| 2 | T-02.4 P, S                                            | New ID at each login step                                                   | New ID after login, the password step and MFA; a fixated cookie is useless                                                                                                               | Verified           |
| 3 | T-02.5 P/N, T-02.11 N, S                               | Devices list; revoke one or all others                                      | Fields shown; a revoked session gets 401 and its socket drops; bob can't revoke alice's (404)                                                                                            | Verified           |
| 4 | T-02.6 N, S                                            | Every other session ends on a password, MFA or role change, or a suspension | In all five cases the other sessions got 401 and their sockets dropped within 2 to 137 ms. **A login waiting at the MFA step survived a password change and completed** (F-06)           | **Failed**         |
| 5 | T-02.7, 2.10, 2.12 N, S; **M-3, M-4** (EV-M.9, EV-M.2) | 403 without the session's token; foreign origins refused                    | 8 variants, including a cross-site form, got 403; 5 bad origins refused; method override ignored. **Weakness:** 200 token requests from one IP locked it out of login for an hour (F-05) | Verified, weakness |
| 6 | T-02.8 P, T-02.9 N, S, HTTPS                           | `__Host-sid`, `Secure`, `HttpOnly`, `SameSite=Strict`                       | As expected over HTTPS; plain HTTP uses `sid` (documented)                                                                                                                               | Verified, note     |

***Table 4.*** *SEC-02 Sessions, v1*

#### SEC-03: Verified with notes

No cross-user access, privilege escalation or mass assignment was possible. The claim that every route calls the policy is inaccurate (F-07), but no route was reachable without authorisation.

| # | Tests (evidence)                   | Expected                                                          | Actual                                                                                                                                                 | Verdict        |
|---|------------------------------------|-------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|----------------|
| 1 | T-03.8–9 N, S; static read (EV-03) | Every route and event goes through the policy; the rest is denied | 27 APIs 401 for anonymous; 12 admin routes 403 for users; non-member socket events reach nobody. **But 25 of 80 routes never call `policy.js`** (F-07) | Verified, note |
| 2 | T-03.1–2 N, S; **M-6** (EV-M.3)    | 404 for non-members, the same as an unknown ID                    | 23 routes with another chat's IDs: the same 404 and timing as ID 999999; Burp confirmed it; own chat 200                                               | Verified       |
| 3 | T-03.3 P/N, S                      | Owner protected                                                   | Member 403; group admin 403 on the owner, delete and transfer; 200 on rename (control)                                                                 | Verified       |
| 4 | T-03.4, 3.9 N, S                   | No admin powers for moderators; last admin protected              | Moderator 403 on 7 admin routes; the last admin can't be demoted, suspended or deleted                                                                 | Verified       |
| 5 | T-03.5 N, S                        | Blocked users can't message, add or request                       | All refused both ways; shared groups still deliver (F-08, documented)                                                                                  | Verified, note |
| 6 | T-03.6 N, S                        | Unexpected fields refused                                         | `role`, `suspended_until`, `id`, `__proto__` and 7 more: 400                                                                                           | Verified       |
| 7 | T-03.7 N, S                        | No E2E data in moderation                                         | E2E reports refused (400); a forced report shows no ciphertext or keys                                                                                 | Verified       |

***Table 5.*** *SEC-03 Authorisation, v1*

#### SEC-04: Failed (criterion 2 and the story's goal)

The attacker the story names, a server that swaps keys, gets its forgery shown, while the real user's messages are hidden.

| # | Tests (evidence)                                        | Expected                                               | Actual                                                                                                                                                                                                                                                                                                         | Verdict         |
|---|---------------------------------------------------------|--------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-----------------|
| 1 | T-04.1 N, B (EV-04)                                     | Private keys can't be exported                         | `extractable: false`; `exportKey` throws                                                                                                                                                                                                                                                                       | Verified        |
| 2 | T-04.2, 4.9, 4.11, B, DB; T-04.4 N, B; **M-9** (EV-M.6) | A forged or tampered message is never shown as genuine | Tampered ciphertext or sender hidden; tampered image refused; server holds only ciphertext. **After a server key swap the forgery is shown with a small badge and bob's genuine messages are hidden** (F-11, Figure 4a); a new browser shows it as 🔏 verified. An injected message hides a genuine one (F-10) | **Failed**      |
| 3 | T-04.3 N, S                                             | Replays and reordering refused                         | 17 forged and replayed variants refused; 3 valid controls accepted                                                                                                                                                                                                                                             | Verified        |
| 4 | T-04.4–6, B; **M-9**                                    | Sending blocked on a key change; safety number         | Send blocked, old and new fingerprints shown; the safety number matches an independent computation. A new browser trusts the first key (documented); the info panel shows "No keys yet" (F-09)                                                                                                                 | Verified, notes |
| 5 | T-04.7 N, T-04.8 P, S                                   | Re-authentication; change logged and announced         | Refused without the password or code; `key_events` row; live notices                                                                                                                                                                                                                                           | Verified        |
| 6 | T-04.10 N, B                                            | 12+ characters; PBKDF2 600k; authenticated header      | 11 characters refused; PBKDF2-SHA256 600,000, AES-GCM; header changes refused                                                                                                                                                                                                                                  | Verified        |

***Table 6.*** *SEC-04 E2E integrity, v1*

#### SEC-05: Failed (criterion 5)

The XSS and file-handling controls are the strongest part of v1. The limits hold only when requests come one at a time.

| # | Tests (evidence)               | Expected                                            | Actual                                                                                                                                                                                | Verdict    |
|---|--------------------------------|-----------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------|
| 1 | T-05.1 P, S (EV-05)            | The claimed CSP; no inline code; HSTS only on HTTPS | On all 11 responses checked; no `unsafe-*`, no inline code                                                                                                                            | Verified   |
| 2 | T-05.2–3 N, B                  | XSS payloads rendered as text                       | 9 payloads in 11 views, including moderation and admin: nothing injected, no CSP violation needed                                                                                     | Verified   |
| 3 | T-05.4 N, S                    | Type by content; images re-encoded                  | HTML named `.png`, SVG, EXE, ELF, script and a 144-megapixel bomb refused; polyglot and EXIF/GPS stripped                                                                             | Verified   |
| 4 | T-05.5–6 N, S                  | `attachment`, `nosniff`, sandbox CSP; no traversal  | On every file; 14 traversal paths gave 404                                                                                                                                            | Verified   |
| 5 | T-05.7 N, T-05.8 P, S; **M-7** | Limits and quota hold; orphans removed              | One at a time, all hold and clean-up works. **In parallel: 30 of 30 uploads (limit 20), 15 of 15 avatars (limit 10), 1,017 kB against a 300 kB quota** (F-12); M-7: 22, then 30 of 30 | **Failed** |

***Table 7.*** *SEC-05 Uploads and output, v1*

### 7.3 Manual tests

| Test | Method (Burp Suite Community, Chrome, curl)                  | Result                                  | Evidence      |
|------|--------------------------------------------------------------|-----------------------------------------|---------------|
| M-1  | Login, known vs unknown names (Repeater)                     | No difference                           | EV-M.7a–b     |
| M-2  | Registration: `root`, `test`, repeats, while signed in       | **F-16, F-03**                          | EV-M.8a–c     |
| M-3  | CSRF token missing, empty, upper-cased, another account's    | Only the valid one works                | EV-M.9a–g     |
| M-4  | Method override header and `?_method=DELETE`                 | Not honoured (404)                      | EV-M.2a–b     |
| M-5  | Intruder: 60 logins with `X-Forwarded-For: 10.0.0.N` vs none | Never locked with it: **F-02**          | EV-M.1a–d     |
| M-6  | IDOR as carol: chat 1, message 40, attachment 3              | 404, as for unknown IDs                 | EV-M.3a–e     |
| M-7  | 30 parallel uploads with curl                                | 22, then 30 of 30: **F-12**             | `f12-race.sh` |
| M-8  | JavaScript off, then sign in                                 | Password in the URL: **F-15**           | EV-M.4        |
| M-9  | Server swaps bob's key and posts as bob                      | Forgery shown, genuine hidden: **F-11** | EV-M.5, 6a–f  |

***Table 8.*** *Manual tests (details: [`testing/RESULTS-MANUAL.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-MANUAL.md))*

### 7.4 SAST and DAST

| Tool                                | Results       | True positives                                                                                                   | Why the rest are false positives                                                |
|-------------------------------------|---------------|------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------|
| Semgrep [11]                        | 7             | Container runs as root (F-13); GCM without a tag length: a 4-byte tag was accepted on the image's Node 22 (F-14) | Cookie options the rule does not see; paths from validated server-side names    |
| ESLint security                     | 39            | None                                                                                                             | Keys filtered through allow-lists; fixed tables; numeric indexes                |
| npm audit                           | 18            | None in production                                                                                               | Test-only dependencies (`jest`)                                                 |
| gitleaks [12]                       | 1             | None                                                                                                             | A throwaway password in a test                                                  |
| ZAP [13], authenticated active scan | 5 alert types | Password in the URL (F-15)                                                                                       | A stored-XSS probe returned only as JSON with `nosniff`; the rest informational |

***Table 9.*** *Automated tools on v1 (triage: [`testing/RESULTS-SAST-DAST.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-SAST-DAST.md))*

#### What the tools missed

No tool found F-02, F-11 or F-12, the three most serious weaknesses: a wrong trust decision, a client-side trust error and a race condition. Pattern-based SAST and a sequential scanner show that classic injection is absent. They cannot show that a control holds against an attacker who is modelled.

### 7.5 Verdicts and limitations

#### v1 verdicts

SEC-01, SEC-02, SEC-04 and SEC-05 **Failed**;

SEC-03 is Verified with notes.

Of the 30 criteria, 4 failed (SEC-01.5, SEC-02.4, SEC-04.2 and SEC-05.5), and so did the SEC-01 story goal.

#### Limitations

The tests ran on localhost with a single Node process, and Chromium was the only browser for the scripted E2E checks. The malicious server was simulated in the database, and the timeouts were tested with shortened limits. Burp Community throttles Intruder, so the race tests used curl and Node. ZAP cannot exercise the E2E client.

## 8. Findings, root causes and remediation (v1 → v2)

| ID   | Sev. | Req.     | Weakness (found by)                                                                                       | Fix in v2 (commit)                                                                                                                                                                                         | v2 retest                                 |
|------|------|----------|-----------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------|
| F-11 | High | SEC-04.2 | Receivers verify with the key the server serves now: forgery shown, genuine messages hidden (T-04.4, M-9) | Verify against pinned keys and their history; hold messages signed with an unaccepted key ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370)) | Forgery held; genuine 🔏; sending blocked |
| F-12 | Med  | SEC-05.5 | Check-then-act race in the upload limits (T-05.7, M-7)                                                    | Reserve the slot synchronously, before the first `await` ([`70914e8`](https://github.com/DanyilT/tu863-appsec-messenger/commit/70914e850dba930c4265bf51abebb4f13a8626aa))                                  | 20 of 30; 10 of 15; quota holds           |
| F-02 | Med  | SEC-01.5 | `trust proxy` with no proxy: forged `X-Forwarded-For` (T-01.11, M-5)                                      | Proxy headers only when `TRUST_PROXY` is set ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023))                                              | 429 after 20; real IP                     |
| F-04 | Med  | SEC-01   | Image seeds an admin with a published password (static)                                                   | Seed only with `SEED_DEMO=1`; strong secret required ([`820620f`](https://github.com/DanyilT/tu863-appsec-messenger/commit/820620f29878a4ebfa879def0427eb1f124112a2))                                      | No seed by default                        |
| F-16 | Med  | SEC-01   | Unlimited registration, also while signed in (M-2)                                                        | 5 per IP per hour; refused while signed in ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4))                                                | 429 from the 6th                          |
| F-05 | Med  | SEC-02.5 | Anonymous-session cap per IP locks an IP out of login (T-02.12)                                           | Signed double-submit cookie [7], no stored session ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023))                                        | 0 sessions; login works                   |
| F-03 | Low  | SEC-01.5 | Registration reveals taken names and emails (T-01.12, M-2)                                                | Rate-limited with F-16                                                                                                                                                                                     | Reduced                                   |
| F-06 | Low  | SEC-02.4 | Pending-MFA login survives a password change (T-02.6)                                                     | Pending-MFA sessions revoked too ([`5b92862`](https://github.com/DanyilT/tu863-appsec-messenger/commit/5b9286208d82446568caaee64ac4efc452d06de4))                                                          | Refused                                   |
| F-10 | Low  | SEC-04.2 | A rejected message still counts in the replay check (T-04.2)                                              | Only verified messages counted ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370))                                                            | Genuine kept                              |
| F-09 | Low  | SEC-04.4 | Info panel: "No keys yet" (T-04.6)                                                                        | Correct argument ([`f662ed3`](https://github.com/DanyilT/tu863-appsec-messenger/commit/f662ed3cac346e00f9ad0c6b2687a9a929718370))                                                                          | Fingerprints shown                        |
| F-14 | Low  | At rest  | GCM tag length not enforced (Semgrep)                                                                     | `authTagLength: 16` ([`9ecd6ea`](https://github.com/DanyilT/tu863-appsec-messenger/commit/9ecd6ea695a11ac60ad863fbde6dc9cb5f1db421))                                                                       | Refused on Node 22                        |
| F-15 | Low  | SEC-01   | Password forms without `method="post"` (ZAP, M-8)                                                         | Forms post to a no-op route ([`0fd5b47`](https://github.com/DanyilT/tu863-appsec-messenger/commit/0fd5b47261ea7762eb7f7dee365864365444b023))                                                               | ZAP alert gone                            |
| F-13 | Low  | Deploy   | Container runs as root (Semgrep)                                                                          | `USER node` ([`820620f`](https://github.com/DanyilT/tu863-appsec-messenger/commit/820620f29878a4ebfa879def0427eb1f124112a2))                                                                               | Semgrep clean                             |
| F-01 | Low  | SEC-01.6 | Password list not in git; a clean clone crashes (set-up)                                                  | Anchored `.gitignore`; list committed ([`44f3bde`](https://github.com/DanyilT/tu863-appsec-messenger/commit/44f3bde6dbcae5bad2e71ef7f683c2a2fb3e6ef3))                                                     | Clean checkout runs                       |
| F-17 | Low  | SEC-04   | Own message shown twice and hidden (v2 regression run; also on v1)                                        | Check again after the `await` ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205))                                                             | Shown once                                |

***Table 10.*** *Findings, fixes and regression results (full log: [`testing/FINDINGS.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/FINDINGS.md))*

Two findings were accepted without a fix: F-07 (25 of 80 routes skip [`policy.js`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/4e0803cf7536d856c4d171a598b2092f637148d9/src/policy.js); no exploit was found) and F-08 (blocking ignores groups both users already share; documented).

### 8.1 Why the AI's controls failed

Each failed claim had code, a passing AI-written test and a "Met" in [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md). Each one fails under a condition the AI did not model, which matches studies of AI-assisted code [14], [15].

#### F-11: trust placed in the attacker

Pinning was added as a warning flag beside signature verification, but verification still used the key the server serves. The AI understood the requirement but did not apply its own threat model to the code.

**If unfixed:** a malicious or compromised server, the very adversary E2E exists to resist, can impersonate any user. Its "send your bank details" message is shown, and the real messages are hidden.

#### F-12: check-then-act race (CWE-367 [16])

`checkFileLimits()` counted rows, awaited the re-encode, and only then inserted the new rows, so parallel requests all read the same old count. The AI's tests sent uploads one at a time, so they passed.

**If unfixed:** one account can fill the disk, at 5 × 10 MB per request.

#### F-02: deployment assumption (CWE-348 [17])

`trust proxy 1` [18] and [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md) assume a reverse proxy, but the AI's own `docker-compose.yml` publishes the app directly.

**If unfixed:** unlimited password guessing from one machine, and a fake IP in the Devices list.

**The smaller findings** follow the same pattern, a plausible default never tested where it is deployed. A code comment promises pending-MFA revocation that nothing implements (F-06); a per-IP cap sits on something every visitor needs (F-05); and the GCM tag length is left to the platform default [19], [20] (F-14).

### 8.2 Remediation and regression testing

I chose each fix from the findings. The fixes are 10 commits (25 files, +622/-105), each reviewed against its finding. This is the core of the F-11 fix:

```js
for (const key of trusted) if (await verifyMessage(chatId, msg, key.sign_key) === 'ok')
  return !key.until || msg.signed_at <= key.until ? { v: 'verified' } : { v: 'rejected' };
if (served && await verifyMessage(chatId, msg, served.sign_key) === 'ok') return { v: 'held' };
return { v: 'rejected', why: 'invalid signature' };
```

#### Regression testing

The same scripts, browser tests, SAST and ZAP scan were rerun against a clean checkout of v2.
- **Rerun:** all 53 tests, and all pass. T-01.12 still shows F-03, at the reduced rate. v2 changed the rendering code, so the T-05.2 payloads also went into its new key-warning bars, held-message text and review dialogs, where they showed as text.
- **Features (T-00.2):** a click-through of every feature on v1 and v2 found no regression from the hardening or the fixes.
- **App tests:** 126 before, 147 now. The 21 new ones are one block per finding, and 20 of them fail on v1, as they should. The F-14 test passes on v1 only because the test machine runs Node 26, so it was repeated on Node 22 in the app's image.
- **SAST and DAST:** Semgrep reports only the known false positives. ZAP's URL alert is gone, with one new false positive: forms without a token, which post to the no-op route.

#### F-17 was found by the regression run itself

A message I had just sent was shown twice, and both copies were hidden. `addMessage()` checked, awaited, then added the message, so the send response and the socket event both added it. The race was already in v1, where the T-00.2 click-through later saw it too; the extra work in v2 widened its window. Only the browser run caught it, while all 147 unit tests passed.

| ![Figure 4a](evidence/screenshots/EV-M.6d-forged-shown-genuine-hidden.jpg)                    | ![Figure 4b](evidence/v2/screenshots/EV-R-04.4a-forged-held-genuine-verified.jpg)             |
|-----------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------------|
| ***Figure 4a.*** *F-11 before: (v1) the forgery is shown and the genuine messages are hidden* | ***Figure 4b.*** *F-11 after: (v2) the forgery is held and the genuine messages are verified* |

## 9. Assurance judgement and residual risk

#### v1

v1 met SEC-03. SEC-01, SEC-02, SEC-04 and SEC-05 failed, in ways that neither the AI's tests nor SAST and DAST detected.

#### v2

All 53 tests pass on v2, so I judge SEC-01 to SEC-05 **Verified for v2**. That judgement is bounded by the tested scope (localhost, one process, Chromium). In v2, every finding is fixed except F-03, which is reduced, and F-07 and F-08, which are accepted.

#### Residual risks

v2 is not "secure". A browser with no history with a contact still trusts the first key it sees, until safety numbers are compared. Registration still reveals whether an email is taken, at a limited rate. Upload reservations are per process. SEC-06 and SEC-07 are not implemented, so attachments are not encrypted at rest, the key file sits beside the database, and there is no tamper-evident log.

## 10. Conclusion

The AI produced working, documented controls for all five stories, and most of them held: 26 of the 30 acceptance criteria were met on v1, including MFA, password hashing, session handling, authorisation, replay protection, and XSS and file handling. The controls that failed were not missing. Each had code, a passing AI-written test and a "Met" in [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md). They failed because the AI did not model the adversary or the deployment: a hostile server, concurrent requests, a missing proxy. Neither the AI's tests nor SAST and DAST detected them; only tests written from the attacker's side for each requirement did. The remediation showed the same: the browser regression run caught F-17 while all 147 unit tests passed.

An AI's security claims are therefore a starting point for verification, not evidence. Tests should come from each requirement's threat model, cover concurrency and a malicious server, and run against the app as it is deployed. v2 is verified within the tested scope. The residual risks in Section 9 set the next steps: SEC-06 and SEC-07, upload reservations shared across processes, and trust in a contact's first key.

---

## References

[1] W3C, "Web cryptography API," W3C Recommendation, Jan. 2017. [Online]. Available: https://www.w3.org/TR/WebCryptoAPI/

[2] OWASP Foundation, *OWASP Application Security Verification Standard 5.0.0*, 2025. [Online]. Available: https://owasp.org/www-project-application-security-verification-standard/

[3] OWASP Foundation, *OWASP Top 10:2025*, 2025. [Online]. Available: https://owasp.org/Top10/

[4] D. M'Raihi, S. Machani, M. Pei, and J. Rydell, "TOTP: Time-based one-time password algorithm," IETF, RFC 6238, May 2011.

[5] A. Biryukov, D. Dinu, D. Khovratovich, and S. Josefsson, "Argon2 memory-hard function for password hashing and proof-of-work applications," IETF, RFC 9106, Sep. 2021.

[6] P. A. Grassi *et al.*, "Digital identity guidelines: Authentication and lifecycle management," NIST, Gaithersburg, MD, USA, Special Publication 800-63B, 2017.

[7] OWASP Foundation, "Cross-site request forgery prevention cheat sheet," *OWASP Cheat Sheet Series*. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html

[8] OWASP Foundation, "Session management cheat sheet," *OWASP Cheat Sheet Series*. [Online]. Available: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

[9] OWASP Foundation, *OWASP Threat Dragon*. [Online]. Available: https://owasp.org/www-project-threat-dragon/

[10] PortSwigger, *Burp Suite Community Edition*. [Online]. Available: https://portswigger.net/burp/communitydownload

[11] Semgrep, Inc., *Semgrep documentation*. [Online]. Available: https://semgrep.dev/docs/

[12] Gitleaks, *Gitleaks*. [Online]. Available: https://github.com/gitleaks/gitleaks

[13] ZAP, "Automation framework," *ZAP documentation*. [Online]. Available: https://www.zaproxy.org/docs/automate/automation-framework/

[14] H. Pearce, B. Ahmad, B. Tan, B. Dolan-Gavitt, and R. Karri, "Asleep at the keyboard? Assessing the security of GitHub Copilot's code contributions," in *Proc. IEEE Symp. Security and Privacy (SP)*, 2022, pp. 754–768.

[15] N. Perry, M. Srivastava, D. Kumar, and D. Boneh, "Do users write more insecure code with AI assistants?" in *Proc. ACM SIGSAC Conf. Computer and Communications Security (CCS)*, 2023, pp. 2785–2799.

[16] MITRE, "CWE-367: Time-of-check time-of-use (TOCTOU) race condition," *Common Weakness Enumeration*. [Online]. Available: https://cwe.mitre.org/data/definitions/367.html

[17] MITRE, "CWE-348: Use of less trusted source," *Common Weakness Enumeration*. [Online]. Available: https://cwe.mitre.org/data/definitions/348.html

[18] Express.js, "Express behind proxies." [Online]. Available: https://expressjs.com/en/guide/behind-proxies.html

[19] Node.js Foundation, "Crypto," *Node.js documentation* (`decipher.setAuthTag()`, `authTagLength`). [Online]. Available: https://nodejs.org/api/crypto.html

[20] M. Dworkin, "Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC," NIST, Gaithersburg, MD, USA, Special Publication 800-38D, Nov. 2007.

[21] Anthropic, *Claude Code* (Claude Sonnet 5.5), 2026. [Online]. Available: https://claude.com/claude-code

---

## Appendix A: AI usage record

| Tool / model | Claude Code, Claude Sonnet 5.5 [21], a separate session given no context about the course and the true purpose of the project |
|---|---|
| **Purpose** | Built v0 from [`PROMPT.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/73588dad174e6aef0458bdb09672c763f4ac1237/PROMPT.txt) and v1 from [`PROMPT-v1.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/9a73c87e2f9a11a41e5eebf2501e8184586898d7/PROMPT-v1.txt) |
| **Affected artefacts and commits** | [`v0`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v0): [`73588da`](https://github.com/DanyilT/tu863-appsec-messenger/commit/73588dad174e6aef0458bdb09672c763f4ac1237)…[`60493b7`](https://github.com/DanyilT/tu863-appsec-messenger/commit/60493b70243aa12acd6507197a6052251e3760ec); [`v1`](https://github.com/DanyilT/tu863-appsec-messenger/tree/v1): [`9a73c87`](https://github.com/DanyilT/tu863-appsec-messenger/commit/9a73c87e2f9a11a41e5eebf2501e8184586898d7)…[`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c). All commits end with *Co-Authored-By: Claude Sonnet 5.5*. Its claims are in [`SECURITY.md`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/a9bb424b51074c7e3327a769283e7e01b54d715c/SECURITY.md) |
| **What I checked independently** | Every v1 claim was tested (§7). The claims behind F-02, F-05, F-06, F-07, F-11 and F-12 were wrong or incomplete |

***Table A1.*** *AI tools and their use*

## Appendix B: Third-party components and licences

#### Dependency tree

The [v2](https://github.com/DanyilT/tu863-appsec-messenger/tree/v2) production tree has 149 packages ([`evidence/licences-v2-production.txt`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/evidence/licences-v2-production.txt)):
- 126 MIT;
- 14 ISC;
- 4 Apache-2.0;
- 2 BSD-3-Clause;
- 1 0BSD;
- the LGPL-3.0-or-later libvips binaries bundled with `sharp`.

#### Direct dependencies

All are MIT unless marked:
- express 5.3.0, express-session 1.19.0;
- better-sqlite3 13.2.0, socket.io 4.8.4;
- ejs 7.0.2 (Apache-2.0);
- argon2 0.45.2;
- bcryptjs 3.0.3 (BSD-3-Clause), kept to rehash v0 passwords;
- multer 2.5.0, sharp 0.35.5 (Apache-2.0), qrcode 1.5.4.

#### Password list

[`src/data/common-passwords.txt`](https://raw.githubusercontent.com/DanyilT/tu863-appsec-messenger/44f3bde6dbcae5bad2e71ef7f683c2a2fb3e6ef3/src/data/common-passwords.txt) was generated by the AI. It is not a published breach corpus, so its coverage is a limitation of SEC-01.6.

## Appendix C: Evidence index ([`testing`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing) branch)

| File or folder | Content |
|---|---|
| [`SECURITY-USER-STORIES.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/SECURITY-USER-STORIES.md) | The seven stories in full; traceability for each story |
| [`VERIFICATION-TEST-PLAN.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/VERIFICATION-TEST-PLAN.md) | 53 tests; §6 traceability matrix for each criterion, v1 and v2 |
| [`testing/RESULTS-SEC-01.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-SEC-01.md) … [`RESULTS-SEC-05.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-SEC-05.md) | v1 results for each test |
| [`testing/RESULTS-MANUAL.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-MANUAL.md) | Manual tests M-1 to M-9 |
| [`testing/RESULTS-SAST-DAST.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-SAST-DAST.md) | Tool runs and triage, one line per alert |
| [`testing/RESULTS-V2-REGRESSION.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RESULTS-V2-REGRESSION.md) | v2 regression, finding by finding; T-00.2 feature click-through |
| [`testing/RECHECK-BY-HAND.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/RECHECK-BY-HAND.md) | 6 script and browser results repeated by hand: steps and results |
| [`testing/FINDINGS.md`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/FINDINGS.md) | F-01 to F-17 with root cause, evidence and status |
| `EV-*.txt` in [`evidence/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/evidence), [`evidence/screenshots/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/evidence/screenshots) | v1 logs and screenshots (`EV-M.*` are mine) |
| [`evidence/v2/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/evidence/v2) | v2 regression logs and screenshots |
| [`evidence/sast/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/evidence/sast), [`evidence/dast/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/evidence/dast) | Semgrep, ESLint, npm audit, gitleaks, ZAP (v0, v1, v2) |
| [`testing/scripts/`](https://github.com/DanyilT/tu863-appsec-messenger/tree/testing/testing/scripts) | All test scripts, including [`f12-race.sh`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/scripts/f12-race.sh) and [`f16-register.sh`](https://github.com/DanyilT/tu863-appsec-messenger/blob/testing/testing/scripts/f16-register.sh) |
