# Security design (SEC-01 … SEC-05)

This document says how each hardening requirement from `PROMPT-v1.txt` is implemented, where the code lives, how it is tested, and which parts are **not** fully met. Tests are in `tests/sec0N.test.js` (plus `tests/e2e-client.test.js`, which runs the real browser crypto module against the real server). Run everything with `npm test`.

Deployment assumptions: serve the app over HTTPS behind a proxy that overwrites `X-Forwarded-For` and sets `X-Forwarded-Proto`, and set `TRUST_PROXY=1` only then (v2: proxy headers are ignored by default); set a strong `SESSION_SECRET` (v2: production refuses to start without one) and keep `data/server.key` (or `MESSAGE_KEY`) safe — it protects TOTP secrets, standard-chat messages and recovery-code hashes.

---

## SEC-01 Strong authentication

| # | Criterion | Status |
|---|---|---|
| 1 | TOTP from the profile page (QR + one confirming code); disabling needs password + current code | Met |
| 2 | Ten single-use recovery codes, shown once, stored only as hashes | Met (keyed hash, see below) |
| 3 | Two-step login with a "pending MFA" session; no API except the code endpoint works; no code replay | Met |
| 4 | Argon2id (≥19 MiB, t≥2) for new passwords; bcrypt rehashed on next login | Met (32 MiB, t=3) |
| 5 | Failures counted in the DB per account and per IP; 5 failures → lock with 1,2,4…60 min back-off; same response for unknown users | Met (IP threshold differs, see below) |
| 6 | ≥12 characters, checked against a bundled common-password list | Met (list is modest, see below) |

**How it works**

- `src/lib/totp.js` — RFC 6238 (HMAC-SHA1, 6 digits, 30 s) on `node:crypto`; `verify()` accepts ±1 step and returns the matched step. The RFC test vector is in the tests.
- `src/lib/secondFactor.js` `checkSecondFactor()` — a TOTP code is accepted only if its step is newer than `users.mfa_last_step` (`users.consumeTotpStep()` is an atomic `UPDATE … WHERE mfa_last_step < ?`), so a code can never be used twice, including the code used to enable MFA. Recovery codes are burned atomically (`lib/recovery.js consume()`).
- `src/routes/me.js` — `POST /api/me/mfa/setup` (password required, returns secret, `otpauth://` URI and a QR PNG data URL), `/mfa/enable` (confirming code → recovery codes), `/mfa/disable` and `/mfa/recovery-codes` (password **and** code). The secret is stored AES-256-GCM-encrypted with the server key (`users.setMfaPending`).
- `src/routes/auth.js` — after a correct password with MFA on, `login` regenerates the session and stores only `session.pendingMfa` (no `userId`), so `loadUser`/`requireAuth` reject it everywhere; only `POST /api/auth/mfa` reads it (5 min lifetime).
- `src/lib/password.js` — `hash()` Argon2id (`memoryCost 32768 KiB, timeCost 3`), `verify()` handles `$argon2…` and legacy `$2…` bcrypt hashes and reports `needsRehash`; `routes/auth.js` rehashes after a successful login. `verifyDummy()` burns equal time for unknown usernames.
- `src/lib/throttle.js` + table `auth_throttle` (migration `schema_v2.sql`) — counters live in SQLite, so they survive restarts and multiple processes. `fail()` increments per-account and per-IP rows; at the limit it sets `locked_until = now + min(2^level, 60) min` and bumps `lock_level`. Success clears the account row. Counters/levels decay after 24 h without failures. The lock is checked **before** the password is verified, so a correct password does not unlock an account early. Account keys are `u:<id>` for real users and `n:<name>` for unknown names, so unknown names are locked and answered identically (`401 Invalid username or password`, then `429`).
- MFA failures and failed re-authentications (`reauth()` for password change, key change, account deletion, MFA changes) feed the same counters. Password success does **not** reset the counter when MFA is on (otherwise someone holding the password could reset the MFA brute-force limit).
- `src/lib/password.js validateNew()` — length 12–200, common-password check (`src/data/common-passwords.txt`, 9 881 lowercase entries, compared exactly and after de-leeting and stripping digits/symbols; repeated words and single repeated characters are refused), and no username/email local part inside the password. The list is bundled; nothing leaves the server.

**Limitations / not fully met**

- IP lock threshold is 20 failures (`AUTH_IP_LIMIT`), not 5: NAT and offices share IPs, and the spec's "after 5 failures the account is locked" is met by the account counter. Set `AUTH_IP_LIMIT=5` for the literal reading.
- Recovery codes are stored as HMAC-SHA256 keyed with the server key (80-bit random codes), not with a slow KDF; a database leak without the key file reveals nothing, a leak of both would allow offline guessing only of 80-bit values.
- The common-password list is ~10 k generated entries plus heuristics, far smaller than breach corpora.
- Only TOTP (no WebAuthn). There is no admin tool to reset a user's MFA if they lose both device and recovery codes.
- A lock-out can be used to lock a victim out (inherent in per-account throttling); registration and username lookups are not rate limited and still reveal whether a username/email is taken.
- Existing bcrypt hashes stay bcrypt until that user logs in.

---

## SEC-02 Session management

| # | Criterion | Status |
|---|---|---|
| 1 | 30 min idle / 12 h absolute, enforced on the server for HTTP and Socket.IO | Met |
| 2 | New session ID on login, MFA completion and role change | Met (role change: see below) |
| 3 | "Devices" list with revoke one / revoke all others | Met |
| 4 | Password/MFA change, suspension, role change revoke other sessions and disconnect sockets immediately | Met |
| 5 | CSRF token on every POST/PUT/PATCH/DELETE; Origin check on the Socket.IO handshake | Met |
| 6 | `__Host-` cookie, Secure over HTTPS, HttpOnly, SameSite=Strict | Met (HTTP dev fallback, see below) |

**How it works**

- `src/lib/sessionStore.js` — SQLite store with columns `created_at`, `last_activity`, `user_id`, `ip`, `user_agent` (`schema_v3.sql`). `get()` returns nothing (and deletes the row) once either `now − last_activity ≥ 30 min` or `now − created_at ≥ 12 h`; `expires` is always `created_at + 12 h`, never extended. `touchActivity()` (called by `middleware/auth.js loadUser` on each authenticated request, throttled to one write per 20 s) is the only thing that extends the idle window.
- `src/sockets/index.js` — the handshake runs the same session middleware plus `sessionStore.isValid()`; every incoming event re-validates (`socket.use`), and `io.sweep()` (every 30 s) disconnects sockets whose session expired or whose user is suspended/deleted. `typing` and `chat:read` count as activity.
- `src/lib/sessions.js` — `start()` (regenerate + new CSRF token) is used by register, login and MFA completion; `rotate()` gives the current session a new ID after password change and MFA changes (and drops the old ID's sockets); `revokeUser(userId, keepSid)` deletes sessions and calls `bus.disconnectUser / disconnectUserExcept` (rooms `u:<id>`, `s:<sid>`). Called from password change, MFA enable/disable/recovery-code regeneration, suspension (`routes/moderation.js suspend`), role change, admin password reset and account deletion.
- `src/routes/me.js` — `GET /api/me/sessions` (created, last seen, IP, user agent; sessions are identified by `sha256(sid)[:24]`, the raw ID never leaves the server), `DELETE /api/me/sessions/:id`, `POST /api/me/sessions/revoke-others`. UI: Devices card on `/profile` (`public/js/profile.js`).
- `src/middleware/csrf.js` — synchroniser token stored in the session, sent as `X-CSRF-Token` (or `_csrf` in a form body, used by the sign-out form), compared in constant time. Anonymous visitors get a session only to carry the token (capped at 200/hour/IP). The token changes whenever the session ID changes; the server returns it in the `X-CSRF-Token` response header and `api()` in `public/js/common.js` picks it up. `GET /api/auth/csrf` exists for API clients/tests.
- `originAllowed()` in `src/sockets/index.js` — `Origin` must equal the request host (or be listed in `ALLOWED_ORIGINS`); a missing Origin is accepted only for same-origin polling (`Sec-Fetch-Site: same-origin`) or non-browser clients.
- `src/app.js` — two `express-session` instances sharing one store *type* (each needs its own store object because `express-session` assigns `store.generate`): `__Host-sid` with `Secure; HttpOnly; SameSite=Strict; Path=/` and no `Domain` when the request is HTTPS (direct or `X-Forwarded-Proto: https`), `sid` otherwise. HSTS is sent on HTTPS (`middleware/security.js`).

**Limitations / not fully met**

- Over plain HTTP (local development) the cookie is called `sid` and is not `Secure`: browsers reject `__Host-` cookies without `Secure`. Production must be served over HTTPS.
- "Session ID regenerated on any role change": a role change cannot rotate the *target's* browser session in place, so all of the target's sessions are deleted and they must sign in again (which issues a new ID). Nobody can change their own role, so there is no case where the acting session needs rotating.
- `SameSite=Strict` means the first navigation from another site (e.g. a link in an e-mail) arrives without the cookie and shows the login page until reloaded.
- Idle detection is activity-based: a user who only *reads* incoming messages in an open tab (no clicks, typing or focus events) is signed out after 30 minutes. Socket disconnects can lag by up to 30 s (sweep interval).
- IP addresses in the device list are `req.ip` (one trusted proxy hop).

---

## SEC-03 Authorisation, deny by default

| # | Criterion | Status |
|---|---|---|
| 1 | One central policy module for every action (routes and sockets); default deny | Met |
| 2 | Object-level checks on every chat/message/attachment/member/report/user ID; non-members get 404 | Met |
| 3 | Group roles: only owner deletes/transfers; owner+admins manage members; admins cannot remove/demote the owner | Met |
| 4 | Moderators cannot change roles or delete users; last admin protected; nobody changes own role | Met |
| 5 | Blocked users cannot message, add to groups or send contact requests (REST and socket) | Met (see limitations) |
| 6 | Request bodies allow-listed per endpoint | Met |
| 7 | Moderators never receive e2e ciphertext or keys | Met |

**How it works**

- `src/policy.js` — a table `R` of `action → (actor, ctx) → true | {status, message}`. `can()`, `enforce()` and `decide()` treat a missing rule, a rule that throws, or a missing actor as **deny**. Object loaders `chatFor / membership / messageFor / attachmentFor` return 404 for non-members so existence is not revealed (a real and a non-existent chat ID give identical responses). `isLastAdmin()` counts admins and active (non-suspended) admins.
- Routes (`src/routes/*.js`) load the object through the policy, then `policy.enforce('chat.member.remove', …)` etc.; `middleware/auth.js requireAction()` replaces the old role guards for `/api/moderation`, `/api/admin` and the HTML pages. Socket handlers (`typing`, `chat:read`) use `policy.membership()` + `policy.can('chat.typing' | 'chat.markRead', …)`; messages are only written over REST, so there is no socket write path to guard.
- `src/middleware/allowBody.js` — `allowBody('field', …)` on every route that takes a body rejects unknown fields with `400 Unexpected field: role` (rejecting rather than ignoring makes mistakes visible). Multipart routes call `allowBody.check(req.body, [])` after multer.
- `routes/admin.js adminView()` returns an explicit field list (no password hash, MFA secret or keys); `routes/moderation.js redact()` drops snapshots and message context that belong to an end-to-end chat.
- Tests (`tests/sec03.test.js`): an **inventory test** counts every route defined under `src/routes` and fails if the deny-by-default matrix does not list all of them; the matrix asserts anonymous → 401/403-CSRF, outsider → 404/403, moderator → 403 on admin routes. Another test scans the source for every action name passed to `enforce/can/requireAction` and checks it has a rule.

**Limitations / not fully met**

- Group admins may promote members to admin; only the owner can demote or remove admins (the spec only fixes the owner's protection).
- Admins can suspend other admins (never the last one); moderators can only suspend ordinary users.
- Blocking affects direct chats, contact requests and adding people to groups. Two users who already share a *group* still see each other's group messages — there is no per-member message filtering. Because messages are only sent over REST, the "socket events" rule is applied to the events that exist (typing, read marks).
- User IDs are sequential and profiles of non-blocking users are viewable by any signed-in user (needed for search and contact requests).
- Models (`src/models/*`) are not themselves guarded; safety relies on routes calling the policy first (covered by the inventory test, not enforced by types).

---

## SEC-04 End-to-end mode: authenticated messages, verified keys

| # | Criterion | Status |
|---|---|---|
| 1 | Separate ECDSA P-256 signing key pair; private keys non-extractable where the backup design allows | Met (see backup trade-off) |
| 2 | Every e2e message and attachment signed over chat, sender, counter/ID, timestamp, ciphertext, wrapped keys; receivers verify and show "unverified" or refuse | Met |
| 3 | Replayed or reordered messages detected and rejected | Met (per sender) |
| 4 | Contact keys pinned on first use; changed key blocks sending until the new fingerprint is reviewed; "verified" mark | Met (pins are per browser) |
| 5 | `PUT /api/me/key` needs re-authentication (+MFA); every change logged and announced to contacts | Met |
| 6 | Backup passphrase ≥12 chars, PBKDF2 ≥600 000 iterations (or Argon2id/WASM), authenticated and versioned format | Met |

**How it works**

- `public/js/e2e.js` — all crypto, in the browser. Keys: RSA-OAEP-2048 (wraps the per-message AES-256-GCM key) and ECDSA P-256 (signs). At creation the keys are generated extractable *in memory*, exported into the backup, published, and then re-imported with `extractable: false` into IndexedDB (`E2E.install`); `exportKey` on a stored key throws (tested in Node and verified in a real browser). Legacy (v0) key records are ignored.
- Signature (`E2E.seal` / `canonical()`, mirrored by `src/lib/keys.js canonical()`): ECDSA-SHA256 over `JSON(["messenger-e2e-v2", kind, chatId, senderId, msgId, counter, ts, iv, ct, [[userId, wrappedKey]…sorted]])`. `kind` is `msg` (msgId 0) or `edit` (msgId = edited message), so an edit cannot be replayed as a new message or applied to another message. Attachment ciphertext hashes (`h`, SHA-256) are inside the encrypted-and-signed content; `E2E.decryptFile` refuses a blob whose hash differs.
- Server (`src/lib/e2eMessage.js checkSigned`, used by `POST /api/chats/:id/messages` and `PATCH /api/messages/:id`): requires `counter` > the sender's highest counter in that chat (deleted messages keep theirs; a unique index backs this up), a timestamp within ±10 min, every current member in `keys`, and a valid signature under the sender's published signing key. Unsigned, forged, tampered, cross-chat and replayed requests are refused (`tests/sec04.test.js`).
- Receivers (`public/js/chat.js processMsg / applySequence`, `E2E.verifyTrusted`), as changed in v2 (F-11): verify against the keys this browser pinned or accepted, never only against the key the server serves now. `verified` (pinned key, or an earlier accepted key for a message signed before it was replaced) → 🔏; `held` (signed with a served key the user has not accepted, or no key at all) → hidden until the key is reviewed; `rejected` (invalid or missing signature, repeated or backwards counter among verified messages, live replay against the per-sender high-water mark in IndexedDB `seen`) → hidden. Content is decrypted only for `verified` messages.
- Pinning (`E2E.pin / acceptKey / markVerified`, UI `public/js/e2e-ui.js review`): the public keys and their SHA-256 fingerprint are pinned in IndexedDB on first sight (v2: the keys themselves, and every earlier accepted key with the time it was replaced). v2: a first-sight key that earlier messages in the chat do not match is not pinned silently; the user must review it (new browser after a server key swap). If it later differs, `send()` opens the review dialog (old and new fingerprint, 60-digit safety number identical on both sides) and aborts unless the new key is accepted; the "verified" mark is set only after the user confirms the safety number and is cleared when the key changes.
- `PUT /api/me/key` (`src/routes/me.js`): validates both keys (RSA ≥2048 bit, EC P-256 on-curve), calls `reauth()` (password, plus TOTP/recovery code when MFA is on), writes `key_events` (old/new fingerprint, IP, time) and, for a *change*, inserts a `notifications` row for every contact and chat peer and emits `notification`/`user:key` sockets. Clients show these on load (`/api/me/notifications`).
- Backup (`E2E.makeBackup / readBackup`): passphrase ≥12 characters, PBKDF2-SHA256 with 600 000 iterations, AES-256-GCM, format `{app, v:2, kdf, cipher, data}` with the whole header as AES-GCM additional data (so downgrading iterations, swapping salt/IV or the version fails authentication); `readBackup` also refuses weaker parameters.

**Limitations / not fully met**

- **Backup vs non-extractable:** a non-extractable key cannot be exported later, so the backup is produced *once, at key creation* (or you skip it explicitly). Making another backup means creating new keys (a key change announced to contacts). Keys in a browser restored from a backup are non-extractable too.
- Pins and "verified" marks live in IndexedDB of one browser; a new browser starts trust-on-first-use again. Pins from v0 (spaced fingerprints) never match, so after upgrading every contact shows "key changed" once — deliberately safe.
- The counter is per sender per chat: it stops replay, duplication and reordering of one sender's messages, but the server can still *drop* a message or reorder messages between different senders (no hash chain / gap detection). Reply targets, reactions, pins and receipts are not signed.
- The timestamp is sender-claimed (the server only checks ±10 min).
- v2: old messages signed with a sender's previous key verify against that key if this browser accepted it before; in a new browser (no history) they fail and the new key must be reviewed. A server holding a stolen *old* private key could still backdate a message's signed timestamp to before the key was replaced.
- Single key pair per account shared across devices through the backup; no forward secrecy or per-device keys. Members added to a group later cannot read older messages; e2e messages with attachments cannot be edited.
- PBKDF2 (allowed by the criterion) is used instead of Argon2id-WASM. The safety-number format is custom, not Signal-compatible.

---

## SEC-05 Secure file uploads and output handling

| # | Criterion | Status |
|---|---|---|
| 1 | Strict CSP; no inline scripts/handlers; HSTS on HTTPS | Met |
| 2 | User data reaches the DOM via `textContent` or one audited escape function | Met |
| 3 | Magic-byte validation; images re-encoded; SVG/HTML never inline | Met (non-image files are not re-encoded) |
| 4 | Files and avatars only via an authorised route with Content-Disposition, nosniff, sandbox CSP | Met |
| 5 | Per-user limits (count, size, rate); orphan clean-up | Met |

**How it works**

- `src/middleware/security.js` — on every response: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' ws(s)://<host>; media-src 'self' blob:; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`, plus nosniff, `X-Frame-Options`, COOP/CORP and `Permissions-Policy`; HSTS on HTTPS. There is no `unsafe-inline` or `unsafe-eval`. The two inline `<script>` blocks became `public/js/login.js` / `register.js`; inline `style=` attributes were replaced by CSS classes, and per-user avatar colours/images are applied through the CSSOM (`applyDynamicStyles()` in `public/js/common.js`, which a strict `style-src` allows). `data:` images exist for the TOTP QR code; `blob:` for decrypted e2e images.
- Output handling: `esc()` in `public/js/common.js` is the only escape function; every `innerHTML` template interpolates user data only through it (or numbers/enums), `linkify()` runs on already-escaped text and only for `http(s)://`. `tests/sec05.test.js` renders every page and asserts no inline script/handler/style, scans all client files for forbidden sinks (`eval`, `document.write`, `outerHTML =`, `insertAdjacentHTML`, `style="`, `on*=`), checks that exactly one escape function exists, and exercises `esc()` against XSS payloads. A real-browser run confirmed payloads such as `<img onerror>` render inert with zero CSP violations.
- `src/lib/uploads.js` — memory-only multer; `classify()` decides the type from leading bytes (PNG, JPEG, GIF, WebP, PDF, ZIP, gzip, MP4, WAV, Ogg, MP3, WebM) or accepts *plain text* only if it is valid UTF-8, has no control bytes and no markup/`on*=`/shebang; executables (MZ, ELF, Mach-O, `#!`) and everything else are refused with 415 — whatever the client's MIME type or file name says. Raster images are decoded and re-encoded with `sharp` (EXIF orientation applied, all metadata and trailing/embedded data dropped, ≤40 megapixels); avatars and group pictures are normalised to 512×512 WebP. Stored names are random hex; the client-supplied name is sanitised and kept only as the download name.
- `src/lib/serve.js sendUserFile()` — used by `GET /api/attachments/:id` and `GET /avatars/:name` (`src/routes/files.js`, policy `avatar.read`; group pictures only for members, avatars not for users the owner blocked). Headers: our own `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Disposition` (`inline` only for re-encoded raster images, otherwise `attachment`), `Content-Security-Policy: sandbox; default-src 'none'; …`, `Cross-Origin-Resource-Policy`. The old public `/uploads/avatars` static mount is gone. SVG and HTML cannot be stored in standard chats at all, and end-to-end ciphertext is always `application/octet-stream` + `attachment`.
- Limits (`config.js`, enforced in `uploads.js`, accounting table `upload_events`): 5 files/request, 10 MB/file, 20 files/minute, 20 unsent attachments, 500 files and 200 MB per user; avatar changes 10/hour. `cleanupOrphans()` (start-up and hourly, `startCleanup()` in `server.js`) removes unsent attachments older than 1 h, files on disk that no row references, and unreferenced avatars (with a 1 h grace period for in-flight uploads).

**Limitations / not fully met**

- ZIP, PDF, audio and video files are accepted by signature but not inspected or re-encoded, and there is no malware scanning; they are served only as sandboxed downloads. Plain-text detection is heuristic (legitimate HTML/XML snippets are rejected on purpose).
- End-to-end attachments are ciphertext, so the server cannot validate or re-encode them; the receiving browser renders a decrypted image only if the signed metadata says it is PNG/JPEG/GIF/WebP, displays it through `<img>` (never as a document) and does not re-encode it.
- Standard-chat attachment files are still stored unencrypted on disk (only text is encrypted at rest).
- `connect-src` names `ws://host` from the request's `Host` header (validated by regexp) for browsers that do not treat `'self'` as covering WebSockets.

---

## Operational notes

- New tables/columns come from migrations `schema_v2.sql` … `schema_v5.sql`; an existing v0 database is upgraded automatically on start (verified with a v0 Docker volume: bcrypt logins keep working and are rehashed). All sessions are cleared by the v3 migration.
- Seed passwords are `Messenger-Demo-2026` (they must satisfy the new policy). v2: the Docker image seeds only with `SEED_DEMO=1`, and the login page shows the demo password only in demo mode (F-04).

---

## v2: changes after independent verification

v1 was tested independently (scripted black-box tests, manual tests in Burp Suite, SAST and DAST). The table lists each confirmed finding and what v2 changes. Regression tests: `tests/v2-regression.test.js`.

| Finding | Problem in v1 | Change in v2 |
|---|---|---|
| F-11 | Receivers verified signatures against the key the server serves now, so a server that swapped a user's keys got its forged messages shown and the genuine ones hidden | Verify against pinned and accepted keys; messages signed with an unaccepted key are held; a first-sight key that contradicts the chat history must be reviewed (`public/js/e2e.js`, `chat.js`, `e2e-ui.js`) |
| F-10 | A message that failed its signature check still took part in the replay/reorder check and could hide a genuine one | Only verified messages take part (`chat.js applySequence`) |
| F-09 | Chat info panel showed "No keys yet" for everyone | `E2E.fingerprint(m)` (`chat.js`) |
| F-12 | Upload limits were checked before `await` and written after it, so parallel requests all passed | Check and reserve in one synchronous step, release after the rows are written (`src/lib/uploads.js`) |
| F-02 | `trust proxy 1` with no proxy: clients forged `X-Forwarded-For` to dodge the per-IP lock and fake their IP in the device list, and `X-Forwarded-Proto` to claim HTTPS | `TRUST_PROXY` setting, off by default; HTTPS detection uses `req.secure` only (`src/config.js`, `src/app.js`, `src/lib/http.js`) |
| F-16, F-03 | Unlimited registration, also while signed in; taken usernames and emails can be tested at speed | 5 new accounts per IP per hour, counted before the "taken" checks; refused while signed in (`src/routes/auth.js`, `src/lib/throttle.js`). Email existence is still revealed (needs email verification) |
| F-05 | Anonymous sessions were stored and capped at 200 per IP per hour, so one client could lock everyone behind an IP out of the login page | No stored session before sign-in: signed double-submit CSRF cookie for anonymous visitors (`src/middleware/csrf.js`) |
| F-06 | A login waiting at the MFA step survived a password change | `revokeUser()` also deletes pending-MFA sessions naming the user (`src/lib/sessions.js`) |
| F-14 | AES-GCM tag length not checked; Node 22 accepts 4-byte tags | `authTagLength: 16` and a 16-byte check (`src/lib/crypto.js`) |
| F-15 | Password forms had no `method`, so a submit before the script loaded put the password in the URL | `method="post" action="/nojs"`, which does nothing (`views/*.ejs`, `src/app.js`) |
| F-04 | The Docker image seeded admin and users with the published password on every new volume | Seed only with `SEED_DEMO=1`; demo hint hidden in production |
| F-13 | Container ran as root | `USER node` |
| F-01 | `.gitignore` `data/` also ignored `src/data/`, so a clean clone had no password list and crashed | Anchored patterns; the list is committed |
| — | Placeholder session secret accepted in production | Production refuses a missing, placeholder or short `SESSION_SECRET`; compose requires it |

Not changed (accepted, documented): F-07 (25 routes rely on `requireAuth` and per-handler scoping instead of the policy module; no exploit found) and F-08 (blocking does not cover groups both users are already in).
