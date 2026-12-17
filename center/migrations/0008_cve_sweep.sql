-- Project-wide one-click white-hat CVE sweep (三档 Tier 1 基础 + Tier 2 CVE 白帽).
-- Tasks are read-only L2 detect probes over APPROVED payloads only; the §5.2
-- human-review gate is unchanged. Each task carries a due timestamp so the worker
-- can spread probing evenly across a 6–72h window.
CREATE TABLE IF NOT EXISTS cve_sweeps(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 actor TEXT NOT NULL DEFAULT '',
 project TEXT NOT NULL DEFAULT '',
 window_hours INTEGER NOT NULL DEFAULT 24,
 state TEXT NOT NULL DEFAULT 'active',
 total INTEGER NOT NULL DEFAULT 0,
 done INTEGER NOT NULL DEFAULT 0,
 observed INTEGER NOT NULL DEFAULT 0,
 assets INTEGER NOT NULL DEFAULT 0,
 baseline INTEGER NOT NULL DEFAULT 0,
 summary TEXT NOT NULL DEFAULT '',
 finished INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cve_sweep_tasks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 sweep_id INTEGER NOT NULL,
 project TEXT NOT NULL DEFAULT '',
 asset_id TEXT NOT NULL DEFAULT '',
 target TEXT NOT NULL DEFAULT '',
 cve_id TEXT NOT NULL,
 due INTEGER NOT NULL DEFAULT 0,
 state TEXT NOT NULL DEFAULT 'pending',
 run_id INTEGER NOT NULL DEFAULT 0,
 observed INTEGER NOT NULL DEFAULT 0,
 error TEXT NOT NULL DEFAULT '',
 started INTEGER NOT NULL DEFAULT 0,
 finished INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS cve_sweep_tasks_due ON cve_sweep_tasks(state,due);
CREATE INDEX IF NOT EXISTS cve_sweep_tasks_sweep ON cve_sweep_tasks(sweep_id);
