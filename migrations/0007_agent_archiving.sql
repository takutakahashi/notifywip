ALTER TABLE agents ADD COLUMN archived_at TEXT;
CREATE INDEX agents_user_archive ON agents(user_id, archived_at, last_seen_at);
