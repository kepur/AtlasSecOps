-- Boundary × payload cross-scan (phase 1, L2 read-only).
-- combo_runs.cve_ids: optional approved CVE detect payloads to replay ONLY on
-- boundary variants that proved a bypass (same request as Host/CDN/XFF change).
-- combo_sweeps.cross_boundary: opt-in per sweep; when 1 the deep combination
-- sweep first discovers boundary bypass variants and probes member CVEs under
-- those variants (instead of only the base target).
ALTER TABLE combo_runs ADD COLUMN cve_ids TEXT NOT NULL DEFAULT '';
ALTER TABLE combo_sweeps ADD COLUMN cross_boundary INTEGER NOT NULL DEFAULT 0;
