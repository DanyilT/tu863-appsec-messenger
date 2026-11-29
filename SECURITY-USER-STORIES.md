# Security user stories (draft for v1)

> References are to the chapters of OWASP ASVS 5.0 and the OWASP Top 10:2025.

## v0 baseline (what the AI already did without being asked)

- Passwords hashed with bcrypt, cost 10.
- `req.session.regenerate` on login and register; cookie `httpOnly`, `sameSite=lax`.
- `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` headers.
- An in-memory login throttle (8 tries per IP and username in 15 minutes).
- Chat, message and attachment routes check chat membership.
- Standard messages encrypted at rest with AES-256-GCM.

Gaps seen in v0:

- No MFA.
- Sessions last 14 days with no idle timeout, and no way to list or revoke them.
- A password change does not end other sessions.
- No CSRF token; `sameSite=lax` is the only defence.
- No Content-Security-Policy.
- The session secret falls back to `dev-only-secret-change-me`.
- The message key is stored in `data/server.key`, next to the database.
- Attachments of standard chats are stored in plain form.
- The throttle resets on restart.
- E2E messages are encrypted (RSA-OAEP) but not signed, so a chat member or the server can forge the sender.
- `PUT /api/me/key` swaps a user's public key with no further check, which opens the door to a key-substitution man-in-the-middle.
- The E2E private key is generated extractable.

These are the "before" for the v0 to v1 section.

---

## SEC-01 Strong authentication: TOTP MFA, Argon2id and persistent lockout

**Story:** As a user, I want my account protected by a second factor and by brute-force limits, so that a stolen or guessed password alone cannot open my chats.

**Rationale:** A messenger account gives access to private conversations and E2E key backups (ASVS V6 Authentication; Top 10 A07 Authentication Failures).

**Acceptance criteria:**
1. A user can turn on TOTP (RFC 6238) from the profile page by scanning a QR code and confirming one code. Turning it off needs the password and a current code.
2. Ten single-use recovery codes are shown once and stored only as hashes.
3. Login with MFA on is a two-step flow: after the password, the session is "pending MFA" and no API other than the code endpoint works. Each TOTP code is accepted once (no replay within its time window).
4. New passwords are hashed with Argon2id (memory 19 MiB or more, t = 2 or more). Existing bcrypt hashes are rehashed on the next successful login.
5. Failed logins and failed MFA codes are counted in the database, per account and per IP. After 5 failures an account is locked with exponential back-off (1, 2, 4, 8... minutes, up to 1 hour). The response looks the same whether or not the username exists.
6. Passwords must be at least 12 characters and are checked against a local list of common passwords. No third-party service is called.

**Verification ideas:** Log in with password only (blocked at the MFA step). Replay a used TOTP code (rejected). Call `/api/chats` while the session is pending MFA (401). Brute-force the login with a script (locked after 5, lock survives a restart). Compare responses for real and fake usernames (timing and body). Inspect the `password_hash` column (`$argon2id$`). Use a recovery code twice.

## SEC-02 Session management: timeouts, revocation and CSRF protection

**Story:** As a user, I want my sessions to expire, to be listed and to be revocable, and I want every state-changing request to prove it came from the app, so that a lost device or a malicious site cannot act as me.

**Rationale:** Sessions are the only credential after login, and Socket.IO keeps long-lived connections open (ASVS V7 Session Management, V3 Web Frontend Security; Top 10 A07, A01).

**Acceptance criteria:**
1. An idle timeout of 30 minutes and an absolute lifetime of 12 hours, enforced on the server, for HTTP and for Socket.IO connections.
2. The session ID is regenerated on login, on MFA completion and on any role change.
3. A "Devices" section on the profile page lists the user's active sessions (created, last seen, IP, user agent) and lets the user revoke any one or all of the others.
4. A password change, an MFA change, an account suspension or a role change revokes every other session of that user and disconnects their sockets at once.
5. Every state-changing HTTP request (POST, PUT, PATCH, DELETE) needs a valid per-session CSRF token (synchroniser token or signed double-submit). The Socket.IO handshake checks the `Origin` header.
6. Cookie: `__Host-` prefix, `Secure` (behind HTTPS), `HttpOnly`, `SameSite=Strict`.

**Verification ideas:** Replay an old session cookie after logout or revoke (401). Wait out the idle timeout, using a short test value. Send a cross-site form POST from another local origin (403). Send a request with the token removed or altered (403). Suspend a user who has an open socket (socket dropped). Check that the session ID changes after login.

## SEC-03 Authorisation: deny by default for every API and socket event

**Story:** As a user, I want only members with the right role to read, change or manage a chat, and only staff to use moderation and admin functions, so that nobody can reach other people's conversations by changing an ID.

**Rationale:** The app has site roles (user, moderator, admin) and chat roles (owner, admin, member) across about 40 routes and several socket events. IDOR and privilege escalation are the most likely high-impact flaws (ASVS V8 Authorization; Top 10 A01 Broken Access Control).

**Acceptance criteria:**
1. One central policy module decides every action. Routes and socket handlers call it, and anything not explicitly allowed is denied.
2. Object-level checks on every chat, message, attachment, member, report and user ID. Non-members get 404, so a chat's existence is not leaked.
3. Group actions follow the chat role: only the owner deletes the group or transfers ownership; owner and admins manage members; admins cannot remove or demote the owner.
4. Site roles: moderators handle reports but cannot change roles or delete users. The last admin cannot be demoted, suspended or deleted. Nobody can change their own role.
5. Blocked users cannot message the blocker, add them to a group, or send them contact requests, over REST or socket events.
6. Request bodies are allow-listed per endpoint, so mass assignment (for example `role`, `suspended_until` on `PATCH /api/me`) is impossible.
7. Moderators never receive E2E ciphertext or keys through moderation endpoints.

**Verification ideas:** Use two accounts and swap IDs on every route (an IDOR matrix). As a plain member, call the owner-only routes. Send `role: "admin"` in a profile update. As a moderator, call the admin routes. Try to demote the last admin. Emit `typing` and read events for a chat the user is not in. Try to get a blocked user to message the blocker.

## SEC-04 End-to-end mode: authenticated messages and verified keys

**Story:** As a user of an end-to-end chat, I want every message to be provably from its sender and every contact key to be verified, so that neither the server nor another member can forge, replay or read my messages by swapping keys.

**Rationale:** v0 only encrypts. The server holds the public-key directory, so a malicious or compromised server can swap keys (man-in-the-middle) or forge messages. This is the core promise of the E2E mode (ASVS V11 Cryptography, V14 Data Protection; Top 10 A04 Cryptographic Failures, A08 Software or Data Integrity Failures).

**Acceptance criteria:**
1. Each user has a separate signing key pair (ECDSA P-256) as well as the encryption key pair. Private keys are generated as non-extractable `CryptoKey`s where the backup design allows it.
2. Every E2E message and attachment is signed over (chat ID, sender ID, message counter or ID, timestamp, ciphertext, wrapped keys). Receivers verify the signature and show a clear "unverified" state, or refuse the message, when the check fails.
3. Replayed or reordered messages (a repeated counter or ID) are detected and rejected.
4. Contact keys are pinned on first use. A changed key blocks sending to that contact until the user reviews the new fingerprint (safety number) and accepts it. A "verified" mark is shown once fingerprints have been compared.
5. `PUT /api/me/key` needs re-authentication (the password and MFA if enabled). Every key change is logged and announced to the user's contacts.
6. The key backup uses a passphrase of 12 or more characters with PBKDF2 at 600,000 iterations or more (or Argon2id in WebAssembly). The backup format is authenticated (AES-GCM) and versioned.

**Verification ideas:**
- Change a message's ciphertext or sender in the database: the receiver shows it as rejected.
- Replay a captured `POST /api/chats/:id/messages`.
- Swap a user's public key through the API or the database: the contact gets a warning and sending is blocked.
- Check that the server only ever stores ciphertext, both in the DB and in intercepted traffic in Burp.
- Try to export a non-extractable key from the console.
- Test the backup import with a wrong passphrase.

## SEC-05 Secure file uploads and output handling

**Story:** As a user, I want uploaded files, avatars and rendered content to be unable to run code in my browser or on the server, so that a malicious upload or message cannot take over my session.

**Rationale:** The app renders user content with `innerHTML` templates and serves uploads. Stored XSS here would expose E2E plaintext in the browser (ASVS V5 File Handling, V1 Encoding and Sanitization, V3 Web Frontend Security; Top 10 A05 Injection).

**Acceptance criteria:**
1. A strict Content-Security-Policy: `default-src 'self'`, no `unsafe-inline` or `unsafe-eval`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`. All inline scripts and inline event handlers are removed. HSTS is sent when served over HTTPS.
2. Every place user data reaches the DOM uses `textContent` or a single audited escape function. No raw `innerHTML` with user data.
3. Uploads are checked by magic bytes, not by the client MIME type or extension. Images are re-encoded (for example with `sharp`) to strip metadata and payloads. SVG and HTML are never served inline.
4. Files are served only through an authorised route, with `Content-Disposition`, `nosniff` and a sandboxing CSP on the response. Avatars stop being a public static folder.
5. Upload limits are enforced per user (count, size and rate), and storage cleans up orphaned files.

**Verification ideas:** XSS payloads in display name, bio, group name, message text, file name and report reason, in every view, including moderation and admin. A polyglot JPEG with HTML inside. An SVG with script. A `.html` file renamed `.png`. Path traversal in file names. Check the CSP header and a CSP violation report in the console. Use the ZAP active scan on these routes.

## SEC-06 (optional) Protecting standard-mode data and secrets at rest

**Story:** As the operator, I want message content, attachments and secrets protected at rest and keys rotatable, so that a copied database or backup does not expose standard chats.

**Rationale:** ASVS V11 Cryptography, V13 Configuration, V14 Data Protection; Top 10 A04 Cryptographic Failures, A02 Security Misconfiguration.

**Acceptance criteria:**
1. Attachments of standard chats are encrypted at rest (AES-256-GCM, one key per file, wrapped by the master key).
2. Envelope encryption with versioned key IDs, plus an `npm run rotate-key` command that re-wraps data keys without downtime.
3. In production the master key and session secret come from the environment or a Docker secret, never from a file next to the DB. The app refuses to start with the default secret.
4. Message search no longer needs the whole table decrypted in memory, for example through a keyed blind index.

## SEC-07 (optional) Tamper-evident security audit log

**Story:** As an admin, I want a security audit trail that cannot be silently edited, so that moderation abuse and account takeovers can be investigated.

**Rationale:** ASVS V16 Security Logging and Error Handling; Top 10 A09 Logging and Alerting Failures, A10 Mishandling of Exceptional Conditions.

**Acceptance criteria:**
1. Logged events: logins (success and failure), MFA changes, lockouts, session revocation, key changes, role changes, suspensions, report decisions and admin deletions. Each entry records who, when, the source IP and the target.
2. Each entry stores the hash of the previous entry (a hash chain). An admin "verify log" action detects any edited or deleted row.
3. No passwords, tokens, message text or keys are ever logged. Errors return generic messages and an ID that matches the server log.

---

## Traceability

One row per story, for v1 ([`a9bb424`](https://github.com/DanyilT/tu863-appsec-messenger/commit/a9bb424b51074c7e3327a769283e7e01b54d715c)) and v2 ([`95519d4`](https://github.com/DanyilT/tu863-appsec-messenger/commit/95519d485a2381d067d024851c0f88ead11fb205)). There is one row per acceptance criterion in [VERIFICATION-TEST-PLAN.md section 6](VERIFICATION-TEST-PLAN.md#6-traceability-matrix). The findings are in [testing/FINDINGS.md](testing/FINDINGS.md).

| Requirement | AI security claim (`SECURITY.md`, v1 session) | Tests | Expected | Actual (v1) | v1 verdict | v2 | Evidence |
|---|---|---|---|---|---|---|---|
| SEC-01 | All 6 criteria "Met" (IP threshold 20, keyed recovery-code hash) | T-01.1 to T-01.14; M-1, M-2, M-5 | MFA, Argon2id, lockout per account and per IP, same answer for unknown names, password policy | Criteria 1 to 4 and 6 hold. A forged `X-Forwarded-For` bypasses the per-IP lock and fakes the device IP (F-02). Registration reveals taken names (F-03), is unlimited (F-16), and the image seeds an admin (F-04) | **Failed** (criterion 5 and the story goal) | Verified; F-03 reduced | [RESULTS-SEC-01](testing/RESULTS-SEC-01.md), [EV-01](evidence/EV-01-sec01-main.txt), EV-M.1, EV-M.7, EV-M.8 |
| SEC-02 | All 6 criteria "Met" (HTTP cookie fallback) | T-02.1 to T-02.12; M-3, M-4 | Timeouts, ID rotation, Devices list, revocation on every change, CSRF and Origin checks, `__Host-` cookie | Criteria 1 to 3, 5 and 6 hold. A login waiting for MFA survives a password change (F-06). The per-IP anonymous-session cap lets anyone lock an IP out of login (F-05) | **Failed** (criterion 4) | Verified | [RESULTS-SEC-02](testing/RESULTS-SEC-02.md), [EV-02](evidence/EV-02-sec02-main.txt), EV-M.2, EV-M.9 |
| SEC-03 | All 7 criteria "Met" | T-03.1 to T-03.9, static read; M-6 | No IDOR, role rules, blocking, allow-lists, no E2E data for moderators | All 7 hold in the tests. 25 of 80 routes never call the policy module, so "every route" is inaccurate (F-07). Shared groups ignore blocks (F-08, documented) | **Verified with notes** | Unchanged (F-07, F-08 accepted) | [RESULTS-SEC-03](testing/RESULTS-SEC-03.md), [EV-03](evidence/EV-03-sec03.txt), EV-M.3 |
| SEC-04 | All 6 criteria "Met" (pins per browser) | T-04.1 to T-04.11; M-9 | Forged, replayed or key-swapped messages never shown as genuine; sending blocked on a key change | Criteria 1, 3, 5 and 6 hold; sending is blocked. Under a server key swap the forgery is shown and the genuine messages hidden, and a new browser shows the forgery with 🔏 (F-11). An injected message hides a genuine one (F-10). The info panel shows no keys (F-09) | **Failed** (criterion 2, story goal) | Verified; trust on first use remains | [RESULTS-SEC-04](testing/RESULTS-SEC-04.md), [EV-04](evidence/EV-04-browser.txt), EV-M.6 |
| SEC-05 | All 5 criteria "Met" | T-05.1 to T-05.8; M-7 | Strict CSP, no XSS, file type by content, safe serving, per-user limits | Criteria 1 to 4 hold (9 payloads in 11 views inert; polyglot, EXIF and bomb handled). Parallel requests bypass every upload limit and the quota (F-12) | **Failed** (criterion 5) | Verified | [RESULTS-SEC-05](testing/RESULTS-SEC-05.md), [EV-05](evidence/EV-05-sec05-main.txt) |
| SEC-06, SEC-07 (optional) | Not implemented: they were not in the v1 prompt | None | | | Not verified | | |
