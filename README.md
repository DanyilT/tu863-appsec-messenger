# Messenger

A full-featured messenger web app: direct and group chats, real-time delivery, contacts, moderation and administration, and two encryption modes per chat (standard, and browser-side end-to-end).

**Stack:** Node.js + Express, SQLite (`better-sqlite3`), Socket.IO, server-rendered EJS pages with vanilla JS/CSS (no build step). Tests: Jest + Supertest.

## Run it

```bash
npm install
npm run seed     # creates the schema (if needed) and sample data
npm start        # http://localhost:3000 (port busy? PORT=3001 npm start)
```

Or with Docker (seeds on first start, data kept in a volume):

```bash
docker compose up --build          # http://localhost:3000
PORT=3001 docker compose up --build   # use another host port
```

Other commands: `npm run migrate` (apply schema only), `node src/db/seed.js --reset` (wipe and re-seed), `npm test`.

Environment variables: `PORT` (3000), `DB_PATH`, `UPLOAD_DIR`, `DATA_DIR`, `SESSION_SECRET` (set this in production), `MESSAGE_KEY` (64 hex chars; the server-side at-rest key for standard chats; if unset one is generated in `data/server.key`).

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

- **Accounts:** register, login/logout, sessions in SQLite, profile (display name, bio, status, avatar upload), change password, delete account, user search, public profiles, presence and last seen.
- **Contacts:** send / accept / decline / cancel requests, remove contacts, block / unblock. A blocked user cannot message you, send you requests, or add you to groups.
- **Chats:** direct and group chats; groups have an owner, admins and members (rename, description, picture, add/remove members, promote/demote admins, leave, transfer ownership, delete). Chat list with last message, unread count, ordered by activity.
- **Messages:** text, replies, edit/delete own, emoji reactions, file and image attachments (10 MB; inline image preview, downloads), typing indicators, delivered/read receipts, live new/edited/deleted updates, paginated history (scroll up), in-chat search, pinned messages, mute.
- **Moderation:** report a message (standard chats) or a user. Moderators get a queue, see the message with context, dismiss, delete the message, or suspend the user for a number of days (active sessions are cut off, login is refused).
- **Admin:** dashboard counts, user list/view/edit/role/suspend/unsuspend/delete, list and delete all groups, audit log.

## Encryption modes

Chosen when a chat is created; the mode is shown in the chat header, a banner and the info panel.

1. **Standard** – messages are AES-256-GCM encrypted at rest with a server-managed key. The server can read them, which enables server-side search, moderation and multi-device history.
2. **End-to-end** – done only in the browser with the Web Crypto API.
   - Each user has an RSA-OAEP-2048 key pair generated in the browser. The public key is published to the server; the private key stays in IndexedDB.
   - The private key can be exported to / imported from a passphrase-protected backup file (PBKDF2-SHA256, 310k iterations, AES-GCM) on the Profile page, to use another browser.
   - Every message (direct or group) gets a fresh AES-256-GCM key, wrapped with RSA-OAEP for each current member. Attachments are encrypted with the same per-message key; file names and types travel inside the encrypted payload. The server stores and relays ciphertext only and rejects messages that are not wrapped for every member.
   - Key fingerprints (SHA-256 of the public key) are shown in the chat info panel and on user profiles, for comparing out of band. Keys are pinned on first sight; if a contact's key later changes, the chat shows a warning until you trust the new key.
   - Server-side search, message reporting and moderation are not available (the UI explains this). Search in an E2E chat only covers messages loaded and decrypted in the browser.

## Architecture

```
src/
  server.js          HTTP + Socket.IO bootstrap
  app.js             Express app, middleware, route mounting
  config.js          env-driven settings
  db/                schema.sql, migration runner (index.js), seed.js
  models/            data access (users, contacts, chats, messages, reports)
  routes/            REST controllers (auth, me, users, contacts, chats, messages, moderation, admin, pages)
  middleware/auth.js session loading, role guards
  lib/               crypto (at-rest), session store, uploads, helpers
  sockets/           Socket.IO server (index.js) and an emit bus used by routes (bus.js)
views/               EJS templates
public/              css/app.css and js/ (common, chat, e2e, people, profile, user, moderation, admin)
tests/               Jest + Supertest API tests (in-memory SQLite)
```

REST is the write path; after each change the route emits a Socket.IO event to the affected rooms (`chat:<id>`, `u:<id>`). Sockets themselves carry only typing, read marks and presence.

## Known limitations

- Members added to an E2E group can only read messages sent after they joined (old messages are not re-wrapped). Editing is not supported for E2E messages that have attachments.
- If you replace your E2E key without a backup, older E2E messages are unreadable in your browser.
- Standard-chat attachment files are stored unencrypted on disk (only message text is encrypted at rest). E2E attachments are ciphertext.
- Single-node only (presence and online state are in memory). The login throttle is in memory too.
- CSRF protection relies on `SameSite=Lax` cookies and JSON/multipart APIs; there is no token. Serve over HTTPS in production (Web Crypto needs a secure context except on localhost).
