-- Delivery acceptance v1: onboarding previews/jobs, request records, case cards,
-- dispositions, report exports, real probe runs, schedules, retention, capacity.
CREATE TABLE IF NOT EXISTS import_previews(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL, token TEXT NOT NULL UNIQUE, digest TEXT NOT NULL DEFAULT '',
 total INTEGER NOT NULL, valid INTEGER NOT NULL, invalid INTEGER NOT NULL,
 duplicate INTEGER NOT NULL, existing INTEGER NOT NULL, rows TEXT NOT NULL,
 expires INTEGER NOT NULL, consumed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS import_preview_token ON import_previews(token);

CREATE TABLE IF NOT EXISTS delivery_jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL, kind TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN
 ('queued','running','completed','partial','failed','cancelled','skipped')),
 dedupe TEXT NOT NULL DEFAULT '', total INTEGER NOT NULL DEFAULT 0,
 done INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
 skipped INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
 paused INTEGER NOT NULL DEFAULT 0, next_run_at INTEGER NOT NULL DEFAULT 0,
 asset_ids TEXT NOT NULL DEFAULT '[]', payload TEXT NOT NULL DEFAULT '{}',
 result TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '',
 updated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS delivery_jobs_scope ON delivery_jobs(project,id);
CREATE INDEX IF NOT EXISTS delivery_jobs_dedupe ON delivery_jobs(dedupe,state);

CREATE TABLE IF NOT EXISTS request_records(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
 run_id TEXT NOT NULL DEFAULT '', run_kind TEXT NOT NULL DEFAULT '',
 project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
 env TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT '',
 trigger TEXT NOT NULL DEFAULT '', check_type TEXT NOT NULL DEFAULT '',
 rule_version TEXT NOT NULL DEFAULT '', config_version TEXT NOT NULL DEFAULT '',
 rid TEXT NOT NULL DEFAULT '', layer TEXT NOT NULL DEFAULT '',
 method TEXT NOT NULL DEFAULT '', host TEXT NOT NULL DEFAULT '',
 port INTEGER NOT NULL DEFAULT 0, uri TEXT NOT NULL DEFAULT '',
 req_kind TEXT NOT NULL DEFAULT '', req_len INTEGER NOT NULL DEFAULT 0,
 status INTEGER, upstream TEXT NOT NULL DEFAULT '[]', ms REAL,
 protocol TEXT NOT NULL DEFAULT '', content_type TEXT NOT NULL DEFAULT '',
 resp_len INTEGER NOT NULL DEFAULT 0, headers TEXT NOT NULL DEFAULT '[]',
 cache TEXT NOT NULL DEFAULT '', error_stage TEXT NOT NULL DEFAULT '',
 evidence_source TEXT NOT NULL DEFAULT 'production',
 state TEXT NOT NULL DEFAULT 'completed',
 verdict TEXT NOT NULL DEFAULT 'insufficient',
 skipped_reason TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS request_records_scope ON request_records(project,asset_id,id);
CREATE INDEX IF NOT EXISTS request_records_rid ON request_records(project,rid);
CREATE INDEX IF NOT EXISTS request_records_time ON request_records(ts,id);

CREATE TABLE IF NOT EXISTS finding_links(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
 finding_key TEXT NOT NULL, request_id INTEGER,
 relation TEXT NOT NULL CHECK(relation IN ('direct','pre_existing','similar')),
 project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
 UNIQUE(finding_key,request_id,relation)
);
CREATE INDEX IF NOT EXISTS finding_links_key ON finding_links(finding_key);

CREATE TABLE IF NOT EXISTS case_cards(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL DEFAULT '', asset_id TEXT NOT NULL DEFAULT '',
 case_code TEXT NOT NULL, title TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 previous_id INTEGER REFERENCES case_cards(id), state TEXT NOT NULL DEFAULT 'active',
 body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS case_cards_scope ON case_cards(project,asset_id,case_code,version);

CREATE TABLE IF NOT EXISTS dispositions(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '',
 finding_key TEXT NOT NULL UNIQUE,
 state TEXT NOT NULL CHECK(state IN
 ('待复核','处理中','已缓解','待复测','已修复','误报','已接受风险','复发')),
 owner TEXT NOT NULL DEFAULT '', due_at INTEGER NOT NULL DEFAULT 0,
 reviewer TEXT NOT NULL DEFAULT '', reviewed_ts INTEGER NOT NULL DEFAULT 0,
 note TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL DEFAULT 0,
 history TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS dispositions_scope ON dispositions(project,state);

CREATE TABLE IF NOT EXISTS report_exports(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 kind TEXT NOT NULL, scope TEXT NOT NULL DEFAULT '', format TEXT NOT NULL,
 filters TEXT NOT NULL DEFAULT '{}', time_from INTEGER NOT NULL, time_to INTEGER NOT NULL,
 timezone TEXT NOT NULL DEFAULT 'UTC', rows INTEGER NOT NULL DEFAULT 0,
 truncated INTEGER NOT NULL DEFAULT 0, retention_days INTEGER NOT NULL DEFAULT 90,
 sha256 TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS report_exports_scope ON report_exports(kind,ts);

CREATE TABLE IF NOT EXISTS probe_runs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
 authorization_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL,
 confirm INTEGER NOT NULL DEFAULT 0, plan TEXT NOT NULL DEFAULT '{}',
 summary TEXT NOT NULL DEFAULT '{}', stop_reason TEXT NOT NULL DEFAULT '',
 started INTEGER NOT NULL, finished INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS probe_requests(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL,
 run_id INTEGER NOT NULL REFERENCES probe_runs(id) ON DELETE CASCADE,
 project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '', target TEXT NOT NULL,
 edge_ip TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '',
 method TEXT NOT NULL DEFAULT 'GET', path TEXT NOT NULL DEFAULT '/',
 header_name TEXT NOT NULL DEFAULT '', header_value TEXT NOT NULL DEFAULT '',
 status INTEGER, decision TEXT NOT NULL DEFAULT '', body_hash TEXT NOT NULL DEFAULT '',
 reflected INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
 elapsed_ms REAL NOT NULL DEFAULT 0, stop INTEGER NOT NULL DEFAULT 0,
 evidence TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS probe_requests_run ON probe_requests(run_id,id);
CREATE INDEX IF NOT EXISTS probe_requests_scope ON probe_requests(project,id);

CREATE TABLE IF NOT EXISTS delivery_schedules(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 project TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('first','manual','periodic','config_change')),
 interval INTEGER NOT NULL DEFAULT 0, next_run_at INTEGER NOT NULL DEFAULT 0,
 state TEXT NOT NULL DEFAULT 'active' CHECK(state IN ('active','paused','cancelled')),
 last_run INTEGER NOT NULL DEFAULT 0, last_state TEXT NOT NULL DEFAULT '',
 payload TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS delivery_schedule_due ON delivery_schedules(state,next_run_at);

CREATE TABLE IF NOT EXISTS retention_events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 table_name TEXT NOT NULL, deleted INTEGER NOT NULL, cutoff INTEGER NOT NULL,
 note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS retention_events_ts ON retention_events(ts,id);

CREATE TABLE IF NOT EXISTS capacity_runs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
 tier INTEGER NOT NULL, targets INTEGER NOT NULL, duration_seconds INTEGER NOT NULL,
 state TEXT NOT NULL, metrics TEXT NOT NULL, artifact TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS capacity_runs_ts ON capacity_runs(ts,id);

CREATE TABLE IF NOT EXISTS advisory_history(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, ref TEXT NOT NULL,
 action TEXT NOT NULL, before TEXT NOT NULL DEFAULT '{}', after TEXT NOT NULL DEFAULT '{}',
 actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS advisory_history_ref ON advisory_history(ref,id);

PRAGMA user_version=14;
