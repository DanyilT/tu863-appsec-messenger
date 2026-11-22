-- SEC-05: per-user upload accounting (rate limits)
CREATE TABLE upload_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('file','avatar')),
  bytes INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_upload_events ON upload_events(user_id, kind, created_at);
