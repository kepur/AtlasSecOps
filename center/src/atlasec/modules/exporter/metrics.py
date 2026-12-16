"""Standalone Prometheus text exposition for AtlasSecOps (v3 §2 #12 / exporter).

Read-only aggregation from the local SQLite store; no outbound requests.
"""

from __future__ import annotations

from atlasec.core.db import now

METRICS = (
    "atlas_scrape_timestamp_seconds",
    "atlas_authorizations_active",
    "atlas_campaigns_total",
    "atlas_scanner_tasks_total",
    "atlas_ai_annotations_total",
    "atlas_xff_evidence_total",
    "atlas_cve_verifications_total",
    "atlas_config_releases_total",
    "atlas_events_total",
    "atlas_scanner_findings_total",
)


def _label(value):
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:80]


def _group(db, sql, args=()):
    try:
        return db.execute(sql, args).fetchall()
    except Exception:  # table may not exist on partially migrated DBs
        return []


def collect(db):
    ts = now()
    out = [
        "# HELP atlas_scrape_timestamp_seconds Unix time of collection",
        "# TYPE atlas_scrape_timestamp_seconds gauge",
        f"atlas_scrape_timestamp_seconds {ts}",
    ]
    lines = []

    def add(name, help_text, samples):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        for labels, value in samples:
            suffix = "{" + ",".join(f'{k}="{_label(v)}"' for k, v in labels.items()) + "}" if labels else ""
            lines.append(f"{name}{suffix} {value}")

    active_auth = _group(db, "SELECT COUNT(*) FROM authorizations WHERE revoked=0 AND expires_at>?", (ts,))
    add("atlas_authorizations_active", "Active, unexpired authorizations", [({}, active_auth[0][0] if active_auth else 0)])
    add("atlas_campaigns_total", "Campaigns by state", [({"state": r[0]}, r[1]) for r in _group(db, "SELECT state,COUNT(*) FROM campaigns GROUP BY state")])
    add("atlas_scanner_tasks_total", "Scanner task plans by gate/state", [({"gate": r[0], "state": r[1]}, r[2]) for r in _group(db, "SELECT gate,state,COUNT(*) FROM scanner_tasks GROUP BY gate,state")])
    add("atlas_ai_annotations_total", "AI annotations by review status", [({"status": r[0]}, r[1]) for r in _group(db, "SELECT status,COUNT(*) FROM ai_annotations GROUP BY status")])
    add("atlas_xff_evidence_total", "XFF evidence rows by outcome", [({"outcome": r[0]}, r[1]) for r in _group(db, "SELECT outcome,COUNT(*) FROM xff_evidence GROUP BY outcome")])
    add("atlas_cve_verifications_total", "CVE verification plans by gate/allowed", [({"gate": r[0], "allowed": r[1]}, r[2]) for r in _group(db, "SELECT gate,allowed,COUNT(*) FROM cve_verifications GROUP BY gate,allowed")])
    add("atlas_config_releases_total", "Config releases by state", [({"state": r[0]}, r[1]) for r in _group(db, "SELECT state,COUNT(*) FROM config_releases GROUP BY state")])
    add("atlas_events_total", "Alert events by severity/status", [({"severity": r[0], "status": r[1]}, r[2]) for r in _group(db, "SELECT severity,status,COUNT(*) FROM events GROUP BY severity,status")])
    add("atlas_scanner_findings_total", "Imported scanner findings by severity/status", [({"severity": r[0], "status": r[1]}, r[2]) for r in _group(db, "SELECT severity,status,COUNT(*) FROM scanner_findings GROUP BY severity,status")])
    return "\n".join(out + lines) + "\n"


def render_metrics(db):
    return collect(db)
