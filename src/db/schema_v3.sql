-- SEC-02: session tracking (idle/absolute timeouts, device list, revocation)
DELETE FROM sessions; -- old sessions carry no timing metadata; everybody signs in again
ALTER TABLE sessions ADD COLUMN user_id INTEGER;
ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN last_activity INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN ip TEXT;
ALTER TABLE sessions ADD COLUMN user_agent TEXT;
CREATE INDEX idx_sessions_user ON sessions(user_id);
