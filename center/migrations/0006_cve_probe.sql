-- Per-CVE probe payload execution records (L2 non-destructive detect probes).
CREATE TABLE IF NOT EXISTS cve_probe_runs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 cve_id TEXT NOT NULL, project TEXT NOT NULL DEFAULT '', asset_id TEXT NOT NULL DEFAULT '',
 target TEXT NOT NULL, authorization_id TEXT NOT NULL DEFAULT '',
 gate TEXT NOT NULL DEFAULT 'L2', mode TEXT NOT NULL DEFAULT 'detect',
 state TEXT NOT NULL DEFAULT 'planned', sent INTEGER NOT NULL DEFAULT 0,
 observed INTEGER NOT NULL DEFAULT 0, stop_reason TEXT NOT NULL DEFAULT '',
 plan TEXT NOT NULL DEFAULT '{}', summary TEXT NOT NULL DEFAULT '{}',
 started INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS cve_probe_run_cve ON cve_probe_runs(cve_id, ts);

CREATE TABLE IF NOT EXISTS cve_probe_requests(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, run_id INTEGER NOT NULL,
 cve_id TEXT NOT NULL, payload_id TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '',
 method TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
 path TEXT NOT NULL DEFAULT '', marker TEXT NOT NULL DEFAULT '',
 status INTEGER, elapsed_ms REAL, state TEXT NOT NULL DEFAULT '',
 matched TEXT NOT NULL DEFAULT '[]', error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS cve_probe_request_run ON cve_probe_requests(run_id);
