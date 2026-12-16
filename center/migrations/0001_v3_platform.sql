-- v3.0 platform tables (schema v11). Idempotent: safe to run on v10 databases.
-- Kept in sync with schema.sql (canonical bootstrap) and applied automatically by core/db.py.

CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY, applied INTEGER NOT NULL);

-- Authorization ledger + graded gates (L1 import / L2 authorized probe / L3 lab PoC)
CREATE TABLE IF NOT EXISTS authorizations(
 id TEXT PRIMARY KEY, project TEXT NOT NULL, targets TEXT NOT NULL,
 environment TEXT NOT NULL DEFAULT 'production', written_ref TEXT NOT NULL,
 actor TEXT NOT NULL, approved_by TEXT NOT NULL, approved_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL, notes TEXT NOT NULL DEFAULT '',
 revoked INTEGER NOT NULL DEFAULT 0, revoked_by TEXT NOT NULL DEFAULT '', revoked_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS authorization_project ON authorizations(project, revoked, expires_at);
CREATE TABLE IF NOT EXISTS l3_requests(
 id INTEGER PRIMARY KEY AUTOINCREMENT, authorization_id TEXT NOT NULL,
 target TEXT NOT NULL, action TEXT NOT NULL, requested_by TEXT NOT NULL,
 state TEXT NOT NULL, created INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS l3_request_auth ON l3_requests(authorization_id, state);
CREATE TABLE IF NOT EXISTS l3_approvals(
 request_id INTEGER NOT NULL REFERENCES l3_requests(id) ON DELETE CASCADE,
 approver TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY(request_id, approver)
);

-- Campaign orchestration (authorized full-probe plan + immutable report snapshot)
CREATE TABLE IF NOT EXISTS campaigns(
 id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT UNIQUE NOT NULL,
 project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '', target TEXT NOT NULL,
 authorization_id TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]',
 engines TEXT NOT NULL DEFAULT '[]', stop_conditions TEXT NOT NULL DEFAULT '{}',
 state TEXT NOT NULL DEFAULT 'planned', created_by TEXT NOT NULL, created INTEGER NOT NULL,
 started INTEGER, finished INTEGER, stopped_reason TEXT NOT NULL DEFAULT '',
 report TEXT NOT NULL DEFAULT '{}', reviewed_by TEXT NOT NULL DEFAULT '',
 reviewed_ts INTEGER NOT NULL DEFAULT 0, review_state TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS campaign_project ON campaigns(project, created);
CREATE TABLE IF NOT EXISTS campaign_steps(
 id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id TEXT NOT NULL,
 seq INTEGER NOT NULL, capability TEXT NOT NULL, engine TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'not_tested', allowed INTEGER NOT NULL DEFAULT 0,
 reason TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}', ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS campaign_step ON campaign_steps(campaign_id, seq);

-- Multi-level route / subdomain discovery inventory (candidates only, never auto-expanded)
CREATE TABLE IF NOT EXISTS recon_routes(
 id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '',
 target TEXT NOT NULL, path TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 1,
 kind TEXT NOT NULL DEFAULT 'candidate_route', review_state TEXT NOT NULL DEFAULT 'unreviewed',
 signature TEXT NOT NULL DEFAULT '{}', source TEXT NOT NULL DEFAULT 'catalog',
 actor TEXT NOT NULL, ts INTEGER NOT NULL, UNIQUE(project, target, path)
);
CREATE INDEX IF NOT EXISTS recon_route_review ON recon_routes(project, review_state);

-- Scanner task plans (registry + capability matrix + sandbox guard; no direct execution)
CREATE TABLE IF NOT EXISTS scanner_tasks(
 id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT UNIQUE NOT NULL,
 project TEXT NOT NULL, asset_id TEXT NOT NULL, target TEXT NOT NULL,
 capability TEXT NOT NULL, engine TEXT NOT NULL, profile TEXT NOT NULL DEFAULT '',
 gate TEXT NOT NULL DEFAULT 'L2', authorization_id TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'planned', plan TEXT NOT NULL DEFAULT '{}',
 actor TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS scanner_task_project ON scanner_tasks(project, ts);

-- CVE verification records (L2 detect / L3 lab PoC planning)
CREATE TABLE IF NOT EXISTS cve_verifications(
 id INTEGER PRIMARY KEY AUTOINCREMENT, cve_id TEXT NOT NULL, project TEXT NOT NULL DEFAULT '',
 asset_id TEXT NOT NULL DEFAULT '', target TEXT NOT NULL, mode TEXT NOT NULL,
 gate TEXT NOT NULL, allowed INTEGER NOT NULL DEFAULT 0, reasons TEXT NOT NULL DEFAULT '[]',
 state TEXT NOT NULL DEFAULT 'planned', actor TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cve_verification_cve ON cve_verifications(cve_id, ts);

-- CDN official catalog records (vendor source + fetch time + digest + expiry)
CREATE TABLE IF NOT EXISTS cdn_catalog_records(
 id INTEGER PRIMARY KEY AUTOINCREMENT, vendor TEXT NOT NULL, source_url TEXT NOT NULL,
 cidrs TEXT NOT NULL, fetched_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 digest TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '', UNIQUE(vendor, digest)
);

-- AI assist (read-only, human-reviewed, disable-able; annotations stored separately from findings)
CREATE TABLE IF NOT EXISTS ai_config(
 project TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
 provider TEXT NOT NULL DEFAULT '', base_url TEXT NOT NULL DEFAULT '',
 model TEXT NOT NULL DEFAULT '', api_key TEXT NOT NULL DEFAULT '',
 allow_external INTEGER NOT NULL DEFAULT 0, budget_tokens INTEGER NOT NULL DEFAULT 0,
 updated_by TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS ai_annotations(
 id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL, asset_id TEXT NOT NULL DEFAULT '',
 finding_key TEXT NOT NULL DEFAULT '', task TEXT NOT NULL,
 model TEXT NOT NULL DEFAULT '', template_hash TEXT NOT NULL DEFAULT '',
 input_digest TEXT NOT NULL DEFAULT '', output TEXT NOT NULL DEFAULT '{}',
 tokens INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'suggested',
 reviewer TEXT NOT NULL DEFAULT '', reviewed_ts INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_annotation_project ON ai_annotations(project, ts);

-- Config release workflow: draft -> approval -> publish snapshot -> diff -> rollback
CREATE TABLE IF NOT EXISTS config_releases(
 id INTEGER PRIMARY KEY AUTOINCREMENT, project TEXT NOT NULL DEFAULT '',
 revision INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'config',
 state TEXT NOT NULL DEFAULT 'draft', body TEXT NOT NULL DEFAULT '{}',
 diff TEXT NOT NULL DEFAULT '[]', author TEXT NOT NULL,
 approver TEXT NOT NULL DEFAULT '', approved_ts INTEGER NOT NULL DEFAULT 0,
 published_ts INTEGER NOT NULL DEFAULT 0, rolled_back_from INTEGER NOT NULL DEFAULT 0,
 note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS config_release_state ON config_releases(state, id);

-- Legacy channel configuration retained for upgrade compatibility
CREATE TABLE IF NOT EXISTS notify_channels(
 name TEXT PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 0,
 config TEXT NOT NULL DEFAULT '{}', updated_by TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL DEFAULT 0
);

PRAGMA user_version=11;
