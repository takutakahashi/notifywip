CREATE TABLE agents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_id TEXT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX agents_user_time ON agents(user_id, last_seen_at DESC);
INSERT INTO agents (id, user_id, token_id, name) SELECT id, user_id, id, name FROM api_tokens;
ALTER TABLE status_updates ADD COLUMN agent_id TEXT;
UPDATE status_updates SET agent_id = token_id WHERE agent_id IS NULL;
CREATE INDEX status_updates_agent_time ON status_updates(user_id, agent_id, created_at DESC);
