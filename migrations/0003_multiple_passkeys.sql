ALTER TABLE passkeys ADD COLUMN name TEXT;
ALTER TABLE passkeys ADD COLUMN wrapped_private_key TEXT;
ALTER TABLE sessions ADD COLUMN credential_id TEXT;

UPDATE passkeys
SET name = COALESCE((SELECT display_name FROM users WHERE users.id = passkeys.user_id), 'Passkey'),
    wrapped_private_key = (SELECT wrapped_private_key FROM users WHERE users.id = passkeys.user_id);

CREATE TABLE passkey_invitations (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  encrypted_private_key TEXT NOT NULL,
  challenge TEXT,
  credential_id TEXT,
  expires_at INTEGER NOT NULL,
  used_at TEXT
);
CREATE INDEX passkey_invitations_user_id ON passkey_invitations(user_id);
