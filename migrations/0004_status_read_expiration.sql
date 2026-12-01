ALTER TABLE status_updates ADD COLUMN read_at INTEGER;
ALTER TABLE status_updates ADD COLUMN delete_after INTEGER;
CREATE INDEX status_updates_expiration ON status_updates(delete_after);
