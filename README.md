# Messenger

A full-featured messenger web app: direct and group chats, real-time delivery, contacts, moderation and administration, and two encryption modes per chat (standard, and browser-side end-to-end).

**Stack:** Node.js + Express, SQLite (`better-sqlite3`), Socket.IO, server-rendered EJS pages with vanilla JS/CSS (no build step). Tests: Jest + Supertest. Passwords: Argon2id (`argon2`); image handling: `sharp`.

**Security hardening (branch `v1`):** TOTP MFA, Argon2id and persistent lock-out; session timeouts, device list and CSRF protection; a central deny-by-default policy; signed end-to-end messages with verified keys; strict CSP and safe uploads. See [SECURITY.md](SECURITY.md) for how each requirement (SEC-01 … SEC-05) is implemented and what is not fully met.

## Run it

```bash
npm install
npm run seed     # creates the schema (if needed) and sample data
npm start        # http://localhost:3000 (port busy? PORT=3001 npm start)
```

Or with Docker (data kept in a volume; demo accounts only with `SEED_DEMO=1`):

```bash
SESSION_SECRET=$(openssl rand -hex 32) docker compose up --build              # http://localhost:3000, no demo data
SESSION_SECRET=$(openssl rand -hex 32) SEED_DEMO=1 docker compose up --build  # with the demo accounts below
```

Other commands: `npm run migrate` (apply schema only), `node src/db/seed.js --reset` (wipe and re-seed), `npm test`.

Environment variables: `PORT` (3000), `DB_PATH`, `UPLOAD_DIR`, `DATA_DIR`, `SESSION_SECRET` (required in production: 32+ random characters), `TRUST_PROXY` (off; set `1` only behind a reverse proxy that overwrites `X-Forwarded-For`), `SEED_DEMO` (`1` seeds demo accounts in the Docker image), `REGISTER_IP_PER_HOUR` (5), `MESSAGE_KEY` (64 hex chars; the server-side at-rest key for standard chats, TOTP secrets and recovery-code hashes; if unset one is generated in `data/server.key`), `ALLOWED_ORIGINS` (extra Socket.IO origins), `SESSION_IDLE_MS` / `SESSION_ABSOLUTE_MS` (30 min / 12 h), `AUTH_ACCOUNT_LIMIT` / `AUTH_IP_LIMIT` (5 / 20), `UPLOAD_FILES_PER_MINUTE`, `UPLOAD_AVATARS_PER_HOUR`, `UPLOAD_QUOTA_BYTES`, `UPLOAD_MAX_FILES`, `UPLOAD_MAX_PENDING`.

**Use HTTPS in production** (terminate TLS at a proxy that sets `X-Forwarded-Proto: https`, and set `TRUST_PROXY=1`): the session cookie is then `__Host-sid` with `Secure`, HSTS is sent, and Web Crypto works outside localhost. Over plain HTTP (local development) the cookie is named `sid`, because browsers reject `__Host-` cookies without `Secure`.

## Seeded accounts

All passwords are `Messenger-Demo-2026`.

| Username | Role |
|---|---|
| `admin` | admin (the first seeded account) |
| `mod` | moderator |
| `alice`, `bob`, `carol`, `dave`, `erin` | user |
| `troll` | user (has an open report against them, for the moderation demo) |

Sample chats: a Alice/Bob DM (replies, reactions, a pinned message), Alice/Carol DM, a "Weekend Hikers" group, and an "Open Lounge" group. The first user to register on an empty database also becomes admin.
End-to-end chats are not seeded because keys are generated in each user's browser.

## Features

- **Accounts:** register (passwords ≥ 12 characters, common passwords refused), login/logout, sessions in SQLite, profile (display name, bio, status, avatar upload), change password, delete account, user search, public profiles, presence and last seen.
- **Security settings (profile page):** two-factor authentication with an authenticator app (QR code, 10 one-time recovery codes), a **Devices** list of your active sessions (revoke one or all others), and the end-to-end key manager. After 5 failed sign-ins an account is locked for 1, 2, 4 … 60 minutes. Sessions expire after 30 minutes idle / 12 hours total.
- **Contacts:** send / accept / decline / cancel requests, remove contacts, block / unblock. A blocked user cannot message you, send you requests, or add you to groups.
- **Chats:** direct and group chats; groups have an owner, admins and members (rename, description, picture, add/remove members, promote/demote admins, leave, transfer ownership, delete). Chat list with last message, unread count, ordered by activity.
- **Messages:** text, replies, edit/delete own, emoji reactions, file and image attachments (10 MB; inline image preview, downloads), typing indicators, delivered/read receipts, live new/edited/deleted updates, paginated history (scroll up), in-chat search, pinned messages, mute.
- **Moderation:** report a message (standard chats) or a user. Moderators get a queue, see the message with context, dismiss, delete the message, or suspend the user for a number of days (active sessions are cut off, login is refused).
- **Admin:** dashboard counts, user list/view/edit/role/suspend/unsuspend/delete, list and delete all groups, audit log.

## Encryption modes

Chosen when a chat is created; the mode is shown in the chat header, a banner and the info panel.

1. **Standard** – messages are AES-256-GCM encrypted at rest with a server-managed key. The server can read them, which enables server-side search, moderation and multi-device history.
2. **End-to-end** – done only in the browser with the Web Crypto API.
   - Each user has two key pairs generated in the browser: RSA-OAEP-2048 (wraps message keys) and ECDSA P-256 (signs messages). Public keys are published to the server (changing them needs your password, plus an MFA code if enabled, and is logged and announced to your contacts). Private keys are stored in IndexedDB as **non-extractable** keys.
   - When the keys are created you make a passphrase-protected backup (passphrase ≥ 12 characters, PBKDF2-SHA256 with 600 000 iterations, AES-GCM, versioned and authenticated) to use another browser. Because the stored keys cannot be exported afterwards, the backup is made at creation time.
   - Every message (direct or group) gets a fresh AES-256-GCM key, wrapped with RSA-OAEP for each current member, and is **signed** over (chat, sender, id, counter, timestamp, ciphertext, wrapped keys). The server verifies the signature and rejects unsigned, forged or replayed messages; receivers verify again against the sender's pinned key and show a 🔏 mark, or hide the message (v2: a message signed with a key you have not accepted is held until you review it). Attachments are encrypted with the same key and their ciphertext hash is signed.
   - Contact keys are pinned on first use. If a contact's keys change, you cannot send to them until you review the new fingerprint / safety number and accept it; marking a contact **verified** after comparing the safety number shows ✔ in the chat info panel.
   - Server-side search, message reporting and moderation are not available (the UI explains this). Search in an E2E chat only covers messages loaded and decrypted in the browser.

## Architecture

```
src/
  server.js          HTTP + Socket.IO bootstrap
  app.js             Express app, middleware, route mounting
  config.js          env-driven settings
  db/                schema.sql + schema_v2…v5.sql migrations (index.js), seed.js
  models/            data access (users, contacts, chats, messages, reports)
  policy.js          the single authorisation policy (deny by default)
  routes/            REST controllers (auth, me, users, contacts, chats, messages, moderation, admin, files, pages)
  middleware/        auth (session loading), csrf, security (CSP/headers), allowBody (body allow-lists)
  lib/               crypto (at-rest), password (Argon2id), totp, throttle, recovery, sessions + sessionStore,
                     keys + e2eMessage (signature checks), uploads + serve, helpers
  sockets/           Socket.IO server (index.js) and an emit bus used by routes (bus.js)
views/               EJS templates
public/              css/app.css and js/ (common, chat, e2e, e2e-ui, login, register, people, profile, user, moderation, admin)
tests/               Jest + Supertest tests (in-memory SQLite): sec01…sec05, e2e-client (the browser crypto module run in Node), plus feature tests
```

REST is the write path; after each change the route emits a Socket.IO event to the affected rooms (`chat:<id>`, `u:<id>`). Sockets themselves carry only typing, read marks and presence.

## Known limitations

See [SECURITY.md](SECURITY.md) for the per-requirement list. In short:

- Members added to an E2E group can only read messages sent after they joined (old messages are not re-wrapped). Editing is not supported for E2E messages that have attachments.
- A non-extractable key cannot be backed up later: make the backup when creating keys, or create new keys (which your contacts are told about). Pinned contact keys and "verified" marks are per browser.
- Standard-chat attachment files are stored unencrypted on disk (only message text is encrypted at rest). E2E attachments are ciphertext and cannot be validated by the server.
- Single-node only (presence and online state are in memory). Over plain HTTP the cookie is `sid` and not `Secure`; use HTTPS in production.
- There is no admin tool to reset another user's MFA; ZIP/PDF/audio/video uploads are accepted by signature but not scanned.
- The common-password list is a bundled ~10 k-entry list plus heuristics, not a full breach corpus.

## Tests

```bash
npm test          # 126 tests: features, SEC-01 … SEC-05, and the browser E2E module against the real server
```
