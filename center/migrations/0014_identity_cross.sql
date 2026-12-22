-- Phase 2: active dual-identity authorization differential on boundary bypass
-- variants. identity_cfg stores ONLY environment-variable references
-- (e.g. "Authorization": "Bearer ${ATLAS_LOW_TOKEN}") plus authorized resource
-- paths — never resolved credentials. Resolved headers live in memory only and
-- are redacted from the Prober trace/scan log.
ALTER TABLE combo_runs ADD COLUMN identity_cfg TEXT NOT NULL DEFAULT '';
