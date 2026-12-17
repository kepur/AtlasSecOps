-- Nuclei template drafts and human-review state for per-CVE probe payloads (§5.2).
CREATE TABLE IF NOT EXISTS cve_template_drafts(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 actor TEXT NOT NULL DEFAULT '',
 source TEXT NOT NULL DEFAULT 'nuclei',
 cve_id TEXT NOT NULL,
 template_id TEXT NOT NULL DEFAULT '',
 template_path TEXT NOT NULL DEFAULT '',
 template_sha256 TEXT NOT NULL DEFAULT '',
 payload_id TEXT NOT NULL,
 payload TEXT NOT NULL DEFAULT '{}',
 severity TEXT NOT NULL DEFAULT '',
 title TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'draft',
 reviewer TEXT NOT NULL DEFAULT '',
 reviewed_ts INTEGER NOT NULL DEFAULT 0,
 review_note TEXT NOT NULL DEFAULT '',
 lab_status TEXT NOT NULL DEFAULT 'pending',
 lab_ref TEXT NOT NULL DEFAULT '',
 materialized_path TEXT NOT NULL DEFAULT '',
 UNIQUE(source, cve_id, payload_id)
);
CREATE INDEX IF NOT EXISTS cve_template_draft_state ON cve_template_drafts(state, cve_id);
CREATE INDEX IF NOT EXISTS cve_template_draft_cve ON cve_template_drafts(cve_id);
