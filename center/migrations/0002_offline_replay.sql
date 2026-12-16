CREATE TABLE IF NOT EXISTS boundary_snapshots(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 asset_id TEXT NOT NULL, project TEXT NOT NULL, target TEXT NOT NULL,
 origin TEXT NOT NULL, xff TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS boundary_asset ON boundary_snapshots(asset_id,id);
CREATE TABLE IF NOT EXISTS chain_replays(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 asset_id TEXT NOT NULL, project TEXT NOT NULL, target TEXT NOT NULL,
 title TEXT NOT NULL, conclusion TEXT NOT NULL, result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS replay_asset ON chain_replays(asset_id,id);
-- Retain old delivery history without allowing unsupported destinations to send.
UPDATE notify_channels SET enabled=0 WHERE name NOT IN ('whatsapp','telegram');
UPDATE outbox SET state='disabled' WHERE state IN ('pending','sending','held')
 AND (channel IS NULL OR channel NOT IN ('whatsapp','telegram'));
PRAGMA user_version=12;
