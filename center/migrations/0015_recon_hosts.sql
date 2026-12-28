-- Lateral-information recon leads (unreviewed, never auto-authorized).
-- Same-site hostnames discovered from page links / passive Certificate
-- Transparency are stored as candidates for a human to promote to an asset;
-- they are never fetched or added to scan scope automatically.
CREATE TABLE IF NOT EXISTS recon_hosts(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project TEXT NOT NULL,
 asset_id TEXT NOT NULL DEFAULT '',
 base TEXT NOT NULL,
 host TEXT NOT NULL,
 source TEXT NOT NULL DEFAULT '',
 relation TEXT NOT NULL DEFAULT 'same_site',
 state TEXT NOT NULL DEFAULT 'unreviewed',
 evidence TEXT NOT NULL DEFAULT '',
 first_seen INTEGER NOT NULL,
 last_seen INTEGER NOT NULL,
 UNIQUE(project, asset_id, host)
);
CREATE INDEX IF NOT EXISTS recon_hosts_scope ON recon_hosts(project, asset_id, state);
