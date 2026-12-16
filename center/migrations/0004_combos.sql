-- One-click CVE / layer combination runs. Each run is an authorized (L2
-- active_safe) composition of non-destructive detection probes. Results are
-- candidate evidence only: per-step hits also land in scanner_findings as
-- 'suspected' and require human review before 确认漏洞.
CREATE TABLE IF NOT EXISTS combo_runs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'cve', combo_id TEXT NOT NULL, title TEXT NOT NULL,
 asset_id TEXT NOT NULL, project TEXT NOT NULL, target TEXT NOT NULL,
 authorization_id TEXT NOT NULL DEFAULT '', gate TEXT NOT NULL DEFAULT 'L2',
 state TEXT NOT NULL DEFAULT 'queued', summary TEXT NOT NULL DEFAULT '',
 reason TEXT NOT NULL DEFAULT '', conclusion TEXT NOT NULL DEFAULT '',
 planned INTEGER NOT NULL DEFAULT 0, sent INTEGER NOT NULL DEFAULT 0,
 result TEXT NOT NULL DEFAULT '{}',
 started INTEGER NOT NULL DEFAULT 0, finished INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS combo_runs_state ON combo_runs(state,id);
CREATE INDEX IF NOT EXISTS combo_runs_asset ON combo_runs(asset_id,id);
