-- Tier 3 deep cross-layer combination sweep (每周深度白帽组合).
-- Auto-generated cross-layer CVE combinations (2–4 OSI layers) over a project's
-- SBOM-matched, APPROVED-payload CVEs, ranked high-risk first (an AI correlation
-- hook can re-rank later). Each combination is probed by running its member
-- CVEs' approved detect payloads via cve_probe (read-only, L2, §5.2 gate intact);
-- a combination with enough observed members is a reachable candidate for human
-- review (§6). Tasks carry a due timestamp so the worker spreads them over a
-- 24–168h window.
CREATE TABLE IF NOT EXISTS combo_sweeps(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 actor TEXT NOT NULL DEFAULT '',
 project TEXT NOT NULL DEFAULT '',
 window_hours INTEGER NOT NULL DEFAULT 168,
 depth INTEGER NOT NULL DEFAULT 2,
 state TEXT NOT NULL DEFAULT 'active',
 total INTEGER NOT NULL DEFAULT 0,
 done INTEGER NOT NULL DEFAULT 0,
 observed INTEGER NOT NULL DEFAULT 0,
 assets INTEGER NOT NULL DEFAULT 0,
 candidates INTEGER NOT NULL DEFAULT 0,
 summary TEXT NOT NULL DEFAULT '',
 finished INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS combo_sweep_tasks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 sweep_id INTEGER NOT NULL,
 project TEXT NOT NULL DEFAULT '',
 asset_id TEXT NOT NULL DEFAULT '',
 target TEXT NOT NULL DEFAULT '',
 layers TEXT NOT NULL DEFAULT '',
 cve_ids TEXT NOT NULL DEFAULT '',
 members INTEGER NOT NULL DEFAULT 0,
 score INTEGER NOT NULL DEFAULT 0,
 due INTEGER NOT NULL DEFAULT 0,
 state TEXT NOT NULL DEFAULT 'pending',
 observed INTEGER NOT NULL DEFAULT 0,
 reachable INTEGER NOT NULL DEFAULT 0,
 error TEXT NOT NULL DEFAULT '',
 started INTEGER NOT NULL DEFAULT 0,
 finished INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS combo_sweep_tasks_due ON combo_sweep_tasks(state,due);
CREATE INDEX IF NOT EXISTS combo_sweep_tasks_sweep ON combo_sweep_tasks(sweep_id);
