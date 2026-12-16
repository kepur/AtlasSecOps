PRAGMA journal_mode=WAL;
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, actor TEXT, role TEXT, expires INT);
CREATE TABLE IF NOT EXISTS attempts(ip TEXT, ts INT);
CREATE TABLE IF NOT EXISTS revisions(id INTEGER PRIMARY KEY, ts INT, actor TEXT, body TEXT);
INSERT OR IGNORE INTO revisions VALUES(1,0,'system','{}');
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INT, actor TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS observations(id TEXT PRIMARY KEY, ts INT, body TEXT);
CREATE TABLE IF NOT EXISTS samples(id TEXT, ts INT, ok INT, ms REAL, PRIMARY KEY(id, ts));
CREATE INDEX IF NOT EXISTS sample_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS conditions(id TEXT PRIMARY KEY, n INT, active INT);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INT, source TEXT, fingerprint TEXT, project TEXT, category TEXT, env TEXT, severity TEXT, target TEXT, status TEXT, summary TEXT, route TEXT);
CREATE INDEX IF NOT EXISTS dedup ON events(fingerprint, id);
CREATE TABLE IF NOT EXISTS routes(id INTEGER PRIMARY KEY, project TEXT, category TEXT, env TEXT, severity TEXT, channels TEXT, muted INT, UNIQUE(project, category, env, severity));
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, event_id INT REFERENCES events(id) ON DELETE CASCADE, channel TEXT, body TEXT, state TEXT, tries INT, due INT, live INT);
CREATE INDEX IF NOT EXISTS ready ON outbox(state,due);
CREATE TABLE IF NOT EXISTS quotas(day TEXT, channel TEXT, used INT, PRIMARY KEY(day,channel));
CREATE TABLE IF NOT EXISTS plans(id INTEGER PRIMARY KEY, event_id INT UNIQUE REFERENCES events(id), action TEXT, status TEXT, author TEXT);
CREATE TABLE IF NOT EXISTS projects(name TEXT PRIMARY KEY, interval INTEGER NOT NULL, created INT NOT NULL, actor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS site_grants(asset_id TEXT PRIMARY KEY, project TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL, ts INT NOT NULL);
CREATE TABLE IF NOT EXISTS traffic(asset_id TEXT, project TEXT, target TEXT, ts INTEGER, requests INTEGER, transactions INTEGER, connections INTEGER, visits INTEGER, bytes_in INTEGER, bytes_out INTEGER, errors INTEGER, PRIMARY KEY(asset_id,ts));
CREATE INDEX IF NOT EXISTS traffic_time ON traffic(ts,project);
CREATE TABLE IF NOT EXISTS waf_events(event_id TEXT PRIMARY KEY, asset_id TEXT, ts INT, project TEXT, target TEXT, server TEXT, path TEXT, category TEXT, severity TEXT, action TEXT, client TEXT);
CREATE INDEX IF NOT EXISTS waf_time ON waf_events(ts,project);
CREATE TABLE IF NOT EXISTS ip_records(id INTEGER PRIMARY KEY, project TEXT NOT NULL, address TEXT NOT NULL, reason TEXT, created INT, expires INT, actor TEXT, status TEXT, reviewer TEXT);
CREATE INDEX IF NOT EXISTS event_time ON events(ts,project);
CREATE TABLE IF NOT EXISTS intel(
 ref TEXT PRIMARY KEY, updated INTEGER NOT NULL,
 nvd_title TEXT, nvd_at TEXT, cvss REAL, withdrawn INTEGER DEFAULT 0,
 kev_date TEXT, kev_title TEXT, kev_action TEXT, epss REAL, epss_date TEXT,
 title TEXT, url TEXT, zero_day INTEGER DEFAULT 0, fix TEXT,
 affected_range TEXT NOT NULL DEFAULT '', fixed_version TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS exposure(
 ref TEXT NOT NULL REFERENCES intel(ref) ON UPDATE CASCADE, asset_id TEXT NOT NULL,
 component TEXT NOT NULL, project TEXT NOT NULL, target TEXT NOT NULL, status TEXT NOT NULL,
 severity TEXT NOT NULL, evidence TEXT, owner TEXT, updated INTEGER NOT NULL,
 PRIMARY KEY(ref,asset_id,component)
);
CREATE INDEX IF NOT EXISTS exposure_project ON exposure(project,ref);
CREATE INDEX IF NOT EXISTS intel_updated ON intel(updated);
CREATE TABLE IF NOT EXISTS access_traces(
 asset_id TEXT NOT NULL, project TEXT NOT NULL, origin TEXT NOT NULL, rid TEXT NOT NULL,
 target TEXT NOT NULL, ts INTEGER NOT NULL, category TEXT NOT NULL, parts TEXT NOT NULL,
 conflict INTEGER NOT NULL, client_status INTEGER, seen INTEGER NOT NULL,
 PRIMARY KEY(asset_id,project,origin,rid)
);
CREATE INDEX IF NOT EXISTS trace_time ON access_traces(ts,project);
CREATE TABLE IF NOT EXISTS intel_tags(ref TEXT REFERENCES intel(ref) ON DELETE CASCADE ON UPDATE CASCADE,tag TEXT,manual INTEGER, PRIMARY KEY(ref,tag));
CREATE INDEX IF NOT EXISTS by_tag ON intel_tags(tag,ref);
CREATE TABLE IF NOT EXISTS ip_checks(asset_id TEXT,project TEXT,target TEXT,origin TEXT,ts INTEGER,outcome TEXT,summary TEXT,n INTEGER,latest INTEGER,PRIMARY KEY(asset_id,project,origin,ts,outcome,summary));
CREATE INDEX IF NOT EXISTS ip_check_time ON ip_checks(ts,project);
CREATE TABLE IF NOT EXISTS ip_seen(id TEXT PRIMARY KEY,ts INTEGER);
CREATE INDEX IF NOT EXISTS ip_seen_ts ON ip_seen(ts);
CREATE TABLE IF NOT EXISTS trials(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,profile TEXT,asset_id TEXT,project TEXT,target TEXT,method TEXT,path TEXT,planned INTEGER,state TEXT,samples TEXT,reason TEXT);
CREATE INDEX IF NOT EXISTS exposure_asset ON exposure(asset_id,project,ref);
CREATE TABLE IF NOT EXISTS assessment_snapshots(id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE, body TEXT);
CREATE TABLE IF NOT EXISTS request_log(id INTEGER PRIMARY KEY, ts INTEGER, asset_id TEXT, project TEXT, target TEXT, method TEXT, uri TEXT, origin TEXT, result TEXT, snapshot INTEGER REFERENCES assessment_snapshots(id));
CREATE INDEX IF NOT EXISTS log_time ON request_log(ts);
CREATE INDEX IF NOT EXISTS log_asset ON request_log(asset_id,id);
CREATE INDEX IF NOT EXISTS log_project ON request_log(project,id);
CREATE INDEX IF NOT EXISTS log_snapshot ON request_log(snapshot);
CREATE TABLE IF NOT EXISTS audit_receipts(fingerprint TEXT PRIMARY KEY,ts INTEGER);
CREATE TABLE IF NOT EXISTS baseline_scans(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,asset_id TEXT,project TEXT,target TEXT,actor TEXT,layer TEXT NOT NULL DEFAULT 'all',state TEXT,summary TEXT,passed INTEGER,warn INTEGER,fail INTEGER,findings TEXT);
CREATE INDEX IF NOT EXISTS baseline_asset ON baseline_scans(asset_id,ts);
CREATE TABLE IF NOT EXISTS nginx_audits(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,actor TEXT,label TEXT,score INTEGER,fail INTEGER,warn INTEGER,passed INTEGER,findings TEXT);
CREATE TABLE IF NOT EXISTS lab_runs(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,actor TEXT,profile TEXT,asset_id TEXT,project TEXT,target TEXT,kind TEXT,state TEXT,summary TEXT,reason TEXT,planned INTEGER,sent INTEGER,findings TEXT,started INTEGER,finished INTEGER);
CREATE INDEX IF NOT EXISTS lab_run_time ON lab_runs(ts,project);
CREATE TABLE IF NOT EXISTS scanner_findings(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,engine TEXT,asset_id TEXT,project TEXT,target TEXT,fingerprint TEXT UNIQUE,rule TEXT,name TEXT,severity TEXT,raw_severity TEXT,category TEXT,location TEXT,parameter TEXT,evidence TEXT,tags TEXT,status TEXT,first_seen INTEGER,last_seen INTEGER,actor TEXT,reviewed_by TEXT,reviewed_ts INTEGER);
CREATE INDEX IF NOT EXISTS scanner_finding_asset ON scanner_findings(asset_id,project);
CREATE INDEX IF NOT EXISTS scanner_finding_status ON scanner_findings(status,last_seen);
CREATE TABLE IF NOT EXISTS xff_evidence(
 id INTEGER PRIMARY KEY AUTOINCREMENT,asset_id TEXT NOT NULL,project TEXT NOT NULL,target TEXT NOT NULL,
 env TEXT NOT NULL DEFAULT '',entry TEXT NOT NULL DEFAULT '',
 ts INTEGER NOT NULL,origin TEXT NOT NULL,rid TEXT NOT NULL,outcome TEXT NOT NULL,
 present INTEGER NOT NULL,boundary INTEGER NOT NULL,compared INTEGER NOT NULL,status INTEGER,
 recomputed_ts INTEGER NOT NULL DEFAULT 0,raw_meta TEXT NOT NULL DEFAULT '{}',detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS xff_time ON xff_evidence(ts,id);
CREATE INDEX IF NOT EXISTS xff_asset_time ON xff_evidence(asset_id,ts,id);
CREATE INDEX IF NOT EXISTS xff_project_time ON xff_evidence(project,ts,id);
CREATE TABLE IF NOT EXISTS proxy_policies(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project TEXT NOT NULL DEFAULT '',env TEXT NOT NULL DEFAULT '',entry TEXT NOT NULL DEFAULT '',
 networks TEXT NOT NULL,version INTEGER NOT NULL DEFAULT 1,active INTEGER NOT NULL DEFAULT 1,
 actor TEXT NOT NULL,ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS proxy_policy_scope ON proxy_policies(project,env,entry,active,id);
CREATE TABLE IF NOT EXISTS components(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 asset_id TEXT NOT NULL,project TEXT NOT NULL,target TEXT NOT NULL,
 name TEXT NOT NULL,version TEXT NOT NULL DEFAULT '',ecosystem TEXT NOT NULL DEFAULT '',
 patch_note TEXT NOT NULL DEFAULT '',source TEXT NOT NULL DEFAULT 'manual',
 actor TEXT NOT NULL,ts INTEGER NOT NULL,
 UNIQUE(asset_id,name,version)
);
CREATE INDEX IF NOT EXISTS comp_asset ON components(asset_id,project);
CREATE TABLE IF NOT EXISTS retests(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,kind TEXT NOT NULL,finding_key TEXT NOT NULL,
 asset_id TEXT NOT NULL,project TEXT NOT NULL,target TEXT NOT NULL,
 base_run_id INTEGER,retest_run_id INTEGER,
 old_verdict TEXT NOT NULL,new_verdict TEXT NOT NULL,outcome TEXT NOT NULL,
 env_diff TEXT NOT NULL DEFAULT '{}',evidence TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS retest_asset ON retests(asset_id,project,ts);
CREATE TABLE IF NOT EXISTS xff_recompute_runs(
 id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,actor TEXT NOT NULL,
 project TEXT NOT NULL DEFAULT '',asset TEXT NOT NULL DEFAULT '',
 env TEXT NOT NULL DEFAULT '',entry TEXT NOT NULL DEFAULT '',
 hours INTEGER NOT NULL DEFAULT 168,total INTEGER NOT NULL,updated INTEGER NOT NULL,
 unchanged INTEGER NOT NULL,requires_reimport INTEGER NOT NULL,detail TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS xff_recompute_ts ON xff_recompute_runs(ts,id);
CREATE TABLE IF NOT EXISTS cdn_nodes(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 project TEXT NOT NULL DEFAULT '',vendor TEXT NOT NULL DEFAULT 'custom',
 name TEXT NOT NULL,node_host TEXT NOT NULL DEFAULT '',connect_ip TEXT NOT NULL DEFAULT '',
 headers TEXT NOT NULL DEFAULT '[]',cidr_refs TEXT NOT NULL DEFAULT '',
 enabled INTEGER NOT NULL DEFAULT 1,actor TEXT NOT NULL,ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cdn_node_scope ON cdn_nodes(project,enabled,id);
PRAGMA user_version=10;
COMMIT;
