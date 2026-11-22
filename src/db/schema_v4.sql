-- SEC-04: signing keys, signed end-to-end messages, key-change log and notifications
ALTER TABLE users ADD COLUMN sign_key TEXT;            -- ECDSA P-256 public JWK
ALTER TABLE messages ADD COLUMN counter INTEGER;       -- per (chat, sender) strictly increasing (e2e only)
ALTER TABLE messages ADD COLUMN signed_at INTEGER;     -- sender-claimed timestamp covered by the signature
ALTER TABLE messages ADD COLUMN sig TEXT;              -- base64 ECDSA signature (IEEE P1363)
CREATE UNIQUE INDEX idx_messages_counter ON messages(chat_id, sender_id, counter) WHERE counter IS NOT NULL;
CREATE TABLE key_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('set','changed')),
  old_fingerprint TEXT,
  new_fingerprint TEXT NOT NULL,
  ip TEXT,
  created_at INTEGER NOT NULL
);
CREATE TABLE notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  data TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  read_at INTEGER
);
CREATE INDEX idx_notifications_user ON notifications(user_id, read_at);
