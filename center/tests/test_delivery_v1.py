"""Delivery v1 tests: AT-01..AT-12, explainable CVE, requests/exports, retest loop,
capacity and real probe (CDN edges / business domain) with injected sender."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

from atlasec.core import security
from atlasec.modules.assets import projects as projects_mod
from atlasec.modules.cdn_xff import active_probe, pools
from atlasec.modules.delivery import (
    capacity,
    casebook,
    common,
    exports,
    intel_explain,
    onboarding,
    ops,
    real_probe,
    xff_special,
)


def _edges(db, count):
    nets = pools.networks(db, "cloudflare")
    return [str(net.network_address + 1) for net in nets[:count]]


class DeliveryBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(
            patch.dict(
                os.environ,
                ATLAS_LIVE="0",
                ATLAS_CHECKS="0",
                ATLAS_SITE_CHECKS="1",
                PROM_URL="",
                TRUSTED_PROXIES="",
            )
        )
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "delivery.sqlite"))
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user, role in (
                ("admin", "admin"),
                ("operator", "operator"),
                ("security_analyst", "security_analyst"),
                ("approver", "approver"),
                ("viewer", "viewer"),
            ):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, role, now() + 3600),
                )

    # --- helpers ---------------------------------------------------------
    def post(self, user, path, data=None):
        self.c.set_cookie("atlas", user)
        return self.c.post(
            "/api/" + path, json=data if data is not None else {}, headers=HEAD
        )

    def get(self, user, path):
        self.c.set_cookie("atlas", user)
        return self.c.get("/api/" + path)

    def revision(self):
        return self.get("admin", "state").json["revision"]

    def enroll(self, project, domains, authorize=True, **kw):
        data = {
            "project": project,
            "revision": self.revision(),
            "create": True,
            "domains": domains,
            "authorize": authorize,
        }
        data.update(kw)
        r = self.post("admin", "domains", data)
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def make_auth(self, auth_id="AUTH-P", project="p1", targets=None, env="production"):
        with database(True) as db:
            return security.register_authorization(
                db,
                "admin",
                {
                    "id": auth_id,
                    "project": project,
                    "targets": targets or ["shop.example.org"],
                    "environment": env,
                    "written_ref": "WO-2026-1",
                    "approved_by": "bob",
                    "expires_at": now() + 3600,
                },
            )

    def asset_ids(self, project=""):
        with database(True) as db:
            _, assets = store.config(db)
        return [
            k
            for k, a in assets.items()
            if k.startswith("a-") and (not project or a.get("project") == project)
        ]


class OnboardingTests(DeliveryBase):
    def test_at01_batch_preview_save_and_scan_jobs(self):
        self.enroll("导入测试", "old.example.org")
        lines = [
            "old.example.org",
            "bad entry",
            "https://bad.example.org/path",
            "dup.example.org",
            "dup.example.org",
        ] + [f"new{i}.example.org" for i in range(495)]
        text = "\n".join(lines)
        preview = self.post(
            "admin",
            "delivery/import-preview",
            {"project": "导入测试", "domains": text, "note": "批量"},
        )
        self.assertEqual(preview.status_code, 200, preview.data)
        body = preview.json
        self.assertEqual(body["counts"]["total"], 500)
        self.assertEqual(
            body["counts"]["valid"]
            + body["counts"]["invalid"]
            + body["counts"]["duplicate"]
            + body["counts"]["existing"],
            500,
        )
        self.assertEqual(body["counts"]["existing"], 1)
        self.assertEqual(body["counts"]["invalid"], 2)
        self.assertEqual(body["counts"]["duplicate"], 1)
        self.assertEqual(len(body["rows"]), 500)
        self.assertEqual(sum(1 for r in body["rows"] if r["status"] == "existing"), 1)
        self.assertEqual(sum(1 for r in body["rows"] if r["status"] == "duplicate"), 1)
        self.assertEqual(sum(1 for r in body["rows"] if r["status"] == "invalid"), 2)

        # Preview token is bound to the exact content.
        changed = self.post(
            "admin",
            "domains",
            {
                "project": "导入测试",
                "revision": self.revision(),
                "create": True,
                "authorize": True,
                "domains": "another.example.org",
                "start_scan": True,
                "preview_token": body["token"],
            },
        )
        self.assertEqual(changed.status_code, 400)
        self.assertIn("detail", changed.json)

        saved = self.post(
            "admin",
            "domains",
            {
                "project": "导入测试",
                "revision": self.revision(),
                "create": True,
                "authorize": True,
                "domains": text,
                "start_scan": True,
                "preview_token": body["token"],
                "layer": "all",
            },
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        result = saved.json
        self.assertEqual(result["count"], 496)
        self.assertEqual(result["importCounts"]["valid"], 496)
        self.assertEqual(result["job"]["kind"], "onboarding_scan")
        self.assertEqual(result["job"]["state"], "queued")
        self.assertEqual(len(result["tasks"]), 496)
        self.assertFalse(result["duplicate"])

        # Re-submitting the same list adds nothing and explains why.
        again = self.post(
            "admin",
            "domains",
            {
                "project": "导入测试",
                "revision": self.revision(),
                "create": True,
                "authorize": True,
                "domains": text,
                "start_scan": True,
            },
        )
        self.assertEqual(again.status_code, 400)
        self.assertEqual(again.json["detail"]["counts"]["existing"], 498)
        self.assertEqual(again.json["detail"]["counts"]["invalid"], 2)

        # Tick moves the job to completed once all scans finish.
        with database(True) as db:
            db.execute("UPDATE baseline_scans SET state='done',summary='通过'")
        with database(True) as db:
            self.assertGreaterEqual(onboarding.tick(db), 1)
        jobs = self.get("admin", "delivery/jobs?project=导入测试").json["jobs"]
        self.assertEqual(jobs[0]["state"], "completed")
        self.assertEqual(jobs[0]["progress"]["percent"], 100)

    def test_job_actions_pause_resume_cancel_retry(self):
        self.enroll("任务项目", "one.example.org")
        r = self.post(
            "admin",
            "domains",
            {
                "project": "任务项目",
                "revision": self.revision(),
                "create": True,
                "authorize": True,
                "domains": "two.example.org",
                "start_scan": True,
            },
        )
        self.assertEqual(r.status_code, 200, r.data)
        job_id = r.json["job"]["id"]
        self.assertEqual(r.json["job"]["state"], "queued")

        paused = self.post("operator", "delivery/jobs/action", {"id": job_id, "action": "pause"})
        self.assertEqual(paused.status_code, 200, paused.data)
        self.assertEqual(paused.json["job"]["paused"], 1)
        resumed = self.post("operator", "delivery/jobs/action", {"id": job_id, "action": "resume"})
        self.assertEqual(resumed.json["job"]["paused"], 0)
        cancelled = self.post("operator", "delivery/jobs/action", {"id": job_id, "action": "cancel"})
        self.assertEqual(cancelled.json["job"]["state"], "cancelled")
        with database(True) as db:
            states = {r["state"] for r in db.execute("SELECT state FROM baseline_scans")}
            self.assertIn("stopped", states)
            db.execute("UPDATE baseline_scans SET ts=ts-600")
        retried = self.post("operator", "delivery/jobs/action", {"id": job_id, "action": "retry"})
        self.assertEqual(retried.status_code, 200, retried.data)
        self.assertEqual(retried.json["job"]["state"], "queued")
        self.assertEqual(retried.json["retryOf"], job_id)
        # Terminal job cannot be paused.
        self.assertEqual(
            self.post("operator", "delivery/jobs/action", {"id": job_id, "action": "pause"}).status_code,
            400,
        )

    def test_at02_scan_selection_only_runs_selected_scope(self):
        ids = self.enroll("选择项目", "sel.example.org")["ids"]
        asset_id = ids[0]
        with database(True) as db:
            before = db.execute("SELECT COUNT(*) FROM baseline_scans").fetchone()[0]
        r = self.post(
            "admin",
            "delivery/scan-selection",
            {"id": asset_id, "items": ["xff", "components"]},
        )
        self.assertEqual(r.status_code, 200, r.data)
        body = r.json
        self.assertFalse(body["networkAccess"])
        self.assertEqual({p["type"] for p in body["executed"]}, {"xff", "components"})
        self.assertIn("baseline", [s["item"] for s in body["skipped"]])
        self.assertTrue(body["uncoveredReasons"])
        self.assertEqual(body["reportScope"]["notExecuted"], ["baseline"])
        with database(True) as db:
            after = db.execute("SELECT COUNT(*) FROM baseline_scans").fetchone()[0]
        self.assertEqual(before, after)

        r2 = self.post(
            "admin",
            "delivery/scan-selection",
            {"id": asset_id, "items": ["baseline"], "layer": "web"},
        )
        self.assertEqual(r2.status_code, 200, r2.data)
        self.assertTrue(r2.json["networkAccess"])
        self.assertEqual(r2.json["executed"][0]["type"], "baseline")
        with database(True) as db:
            scan = db.execute(
                "SELECT layer,state FROM baseline_scans WHERE asset_id=? ORDER BY id DESC LIMIT 1",
                (asset_id,),
            ).fetchone()
        self.assertEqual((scan["layer"], scan["state"]), ("web", "queued"))
        # Unauthorized asset refuses network scan.
        with database(True) as db:
            db.execute("DELETE FROM site_grants WHERE asset_id=?", (asset_id,))
        denied = self.post(
            "admin",
            "delivery/scan-selection",
            {"id": asset_id, "items": ["baseline"]},
        )
        self.assertEqual(denied.status_code, 400)


class XffSpecialTests(DeliveryBase):
    def _import(self, rows):
        r = self.post(
            "admin",
            "ip-audit/import",
            {"asset": self.asset, "text": json.dumps(rows, ensure_ascii=False), "preview": False},
        )
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def test_at03_at04_at05_report_metrics_and_combinations(self):
        self.asset = self.enroll("甲", "demo.example.org")["ids"][0]
        self.post("admin", "ip-audit/settings", {"networks": "10.0.0.0/24"})
        self.post("admin", "ip-audit/policies", {"networks": "10.0.0.0/24"})
        row = {
            "domain": "demo.example.org",
            "request_id": "ref-1",
            "realip_remote_addr": "10.0.0.3",
            "http_x_forwarded_for": "8.8.8.8, 10.0.0.2",
            "real_user_ip": "8.8.8.8",
            "client_ip": "8.8.8.8",
            "status": 200,
            "upstream_status": "502, 403",
            "request_uri": "/admin/users/12345?token=SECRET",
            "request_method": "GET",
        }
        self._import([row])
        self._import([row])  # duplicate re-import must not add events
        report = self.get("admin", "delivery/xff?hours=24").json
        metrics = report["metrics"]
        self.assertEqual(metrics["uniqueRequests"], 1)
        self.assertEqual(metrics["linkedRequests"], 1)
        self.assertGreaterEqual(metrics["xffPresent"], 1)
        self.assertGreaterEqual(metrics["boundaryDeterminable"], 1)
        self.assertTrue(metrics["boundaryRateText"].endswith("%"))
        self.assertTrue(metrics["policyConfigured"])
        self.assertFalse(metrics["noSample"])
        codes = [c["code"] for c in report["checks"]]
        self.assertEqual(codes, [f"IP-0{i}" for i in range(1, 10)])
        self.assertEqual(len(report["combos"]), 6)
        combo = {c["id"]: c for c in report["combos"]}
        self.assertTrue(all(c["forbidden"] for c in combo.values()))
        self.assertEqual(len(report["items"]), 1)
        item = report["items"][0]
        self.assertIn("expectedLayerState", item)
        self.assertIn("appState", item)
        self.assertIn("nginxState", item)
        self.assertNotIn("SECRET", json.dumps(report, ensure_ascii=False))

        # Unlinked record is listed separately, not mixed into dedupe statistics.
        with database(True) as db:
            db.execute(
                """INSERT INTO xff_evidence(asset_id,project,target,ts,origin,rid,outcome,present,boundary,compared,status,raw_meta,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    self.asset,
                    "甲",
                    "https://demo.example.org/",
                    now(),
                    "collector",
                    "",
                    "unknown",
                    1,
                    0,
                    0,
                    200,
                    "{}",
                    json.dumps({"layer": "nginx", "review": [], "gaps": []}),
                ),
            )
        report2 = self.get("admin", "delivery/xff?hours=24").json
        self.assertGreaterEqual(report2["metrics"]["unlinkedRequests"], 1)
        self.assertGreaterEqual(len(report2["unlinkedItems"]), 1)

        # No sample range: no "pass", missing fields, sources and next step present.
        empty = self.get("admin", "delivery/xff?hours=1&project=不存在").json
        self.assertTrue(empty["metrics"]["noSample"])
        self.assertEqual(empty["metrics"]["boundaryRateText"], "无样本")
        self.assertIn("missingFields", empty["metrics"])
        self.assertIn("nextStep", empty["metrics"])
        for check in empty["checks"]:
            if check["code"] in ("IP-01", "IP-02", "IP-03"):
                self.assertNotEqual(check["status"], "pass")
        # Self-check does not count as a verified domain.
        self.assertEqual(empty["metrics"]["uniqueRequests"], 0)

    def test_cache_and_app_denied_combinations(self):
        self.asset = self.enroll("甲", "demo.example.org")["ids"][0]
        self.post("admin", "ip-audit/settings", {"networks": "10.0.0.0/24"})
        self.post("admin", "ip-audit/policies", {"networks": "10.0.0.0/24"})
        rows = [
            {
                "domain": "demo.example.org",
                "request_id": "cache-1",
                "realip_remote_addr": "10.0.0.3",
                "http_x_forwarded_for": "8.8.8.8, 10.0.0.2",
                "real_user_ip": "8.8.8.8",
                "client_ip": "8.8.8.8",
                "status": 200,
                "cache": "HIT",
                "upstream_status": "-",
            },
            {
                "domain": "demo.example.org",
                "request_id": "app-1",
                "realip_remote_addr": "10.0.0.3",
                "http_x_forwarded_for": "8.8.8.8, 10.0.0.2",
                "real_user_ip": "8.8.8.8",
                "client_ip": "8.8.8.8",
                "status": 403,
                "upstream_status": "403",
            },
        ]
        self._import(rows)
        self.post(
            "admin",
            "access/import",
            {
                "records": [
                    {
                        "asset_id": self.asset,
                        "stage": "app",
                        "ts": now(),
                        "request_id": "app-1",
                        "status": 403,
                        "category": "xff",
                    }
                ]
            },
        )
        report = self.get("admin", "delivery/xff?hours=24").json
        combo = {c["id"]: c["count"] for c in report["combos"]}
        self.assertGreaterEqual(combo["cacheHit200"], 1)
        self.assertGreaterEqual(combo["appDenied403"], 1)


class IntelExplainTests(DeliveryBase):
    def test_at07_explainable_matching_priority_diff_custom_and_history(self):
        ids = self.enroll(
            "情报项目",
            "a.example.org\nb.example.org\nc.example.org\nd.example.org",
        )["ids"]
        a, b, c, d = ids
        with database(True) as db:
            ts = now()
            db.execute(
                """INSERT INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (a, "情报项目", "https://a.example.org/", "nginx", "1.24.0", "os", "", "manual", "admin", ts),
            )
            db.execute(
                """INSERT INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (b, "情报项目", "https://b.example.org/", "nginx", "1.25.0", "os", "", "manual", "admin", ts),
            )
            db.execute(
                """INSERT INTO components(asset_id,project,target,name,version,ecosystem,patch_note,source,actor,ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (c, "情报项目", "https://c.example.org/", "nginx", "", "os", "", "manual", "admin", ts),
            )
            db.execute(
                """INSERT INTO intel(ref,updated,title,cvss,affected_range,fixed_version,cvss_vector,cvss_version,cvss_source,severity,kev_date,epss,epss_date)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    "CVE-2099-0001",
                    ts,
                    "Nginx 1.24 memory corruption",
                    9.8,
                    "< 1.25.0",
                    "1.25.0",
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "3.1",
                    "NVD",
                    "critical",
                    "2099-01-01",
                    0.5,
                    "2099-01-02",
                ),
            )
            db.execute(
                "INSERT INTO intel(ref,updated,title,affected_range) VALUES(?,?,?,?)",
                ("CVE-2099-0002", ts, "Nginx unspecified issue", ""),
            )
        explain = self.get("admin", "delivery/intel/explain?project=情报项目").json
        matches = explain["matches"]
        verdicts = {m["asset_id"]: m["verdict"] for m in matches if m["ref"] == "CVE-2099-0001"}
        self.assertEqual(verdicts[a], "affected")
        self.assertEqual(verdicts[b], "excluded")
        self.assertEqual(verdicts[c], "unknown")
        # Unrated bulletin is never scored as 0 and keyword-only hits stay unknown.
        unrated = [m for m in matches if m["ref"] == "CVE-2099-0002"]
        self.assertTrue(unrated)
        self.assertTrue(all(m["cvss_detail"]["rated"] is False for m in unrated))
        self.assertEqual(unrated[0]["cvss_detail"]["display"], "未评分")
        self.assertTrue(all(m["verdict"] == "unknown" for m in unrated))
        self.assertIn("公告缺少结构化受影响版本范围", " ".join(unrated[0]["unknown_reasons"]))
        # CVSS fidelity, priority ordering and explanations.
        top = next(m for m in matches if m["ref"] == "CVE-2099-0001" and m["asset_id"] == a)
        self.assertEqual(top["cvss_detail"]["score"], 9.8)
        self.assertEqual(top["cvss_detail"]["vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(top["cvss_detail"]["source"], "NVD")
        self.assertEqual(top["priority"]["level"], "P0")
        self.assertIn("已列入 KEV", " ".join(top["priority"]["reasons"]))
        scores = [m["priority"]["score"] for m in matches]
        self.assertEqual(scores, sorted(scores, reverse=True))
        explanation = explain["explanation"]
        self.assertEqual(explanation["reasons"]["missingInventory"], 1)
        self.assertTrue(explanation["reasons"]["unrated"] >= 1)
        self.assertTrue(explanation["statements"])
        self.assertIn("禁止", explanation["neverZeroOnly"])

        # Recompute keeps snapshot and reports only changed verdicts.
        first = self.post("admin", "delivery/intel/recompute", {"project": "情报项目"}).json
        self.assertTrue(first["diff"]["firstSnapshot"])
        self.assertGreater(first["diff"]["addedCount"], 0)
        with database(True) as db:
            db.execute(
                "UPDATE components SET version='1.24.0' WHERE asset_id=? AND name='nginx'", (b,)
            )
        second = self.post("admin", "delivery/intel/recompute", {"project": "情报项目"}).json
        self.assertFalse(second["diff"]["firstSnapshot"])
        changed = [c["key"] for c in second["diff"]["changed"]]
        self.assertTrue(any(k.startswith("CVE-2099-0001|" + b) for k in changed))

        # No-CVE custom policy defect is independent from CVE bulletins.
        custom = self.post(
            "admin",
            "delivery/intel/custom",
            {
                "asset_id": a,
                "name": "弱口令策略",
                "rule": "WEAK-PASSWORD",
                "severity": "high",
                "evidence": "自定义策略命中",
            },
        )
        self.assertEqual(custom.status_code, 200, custom.data)
        self.assertTrue(custom.json["rule"].startswith("POLICY-"))
        self.assertEqual(custom.json["advisoryKind"], "CUSTOM")
        explain2 = self.get("admin", "delivery/intel/explain?project=情报项目").json
        self.assertEqual(explain2["summary"]["customPolicyFindings"], 1)
        self.assertTrue(all(m["ref"].startswith("CVE-") for m in explain2["matches"]))
        self.assertEqual(explain2["customFindings"][0]["advisoryKind"], "CUSTOM")

        with database(True) as db:
            intel_explain.record_history(
                db, "CVE-2099-0001", "corrected", {"cvss": 9.1}, {"cvss": 9.8}, "admin"
            )
        history = self.get("admin", "delivery/intel/history?ref=CVE-2099-0001").json
        self.assertEqual(history["history"][0]["action"], "corrected")
        self.assertEqual(history["history"][0]["after"]["cvss"], 9.8)


class CasebookTests(DeliveryBase):
    def test_at08_case_cards_retest_dispositions_and_coverage(self):
        asset = self.enroll("复测项目", "retest.example.org")["ids"][0]
        templates = self.get("admin", "delivery/cases").json["templates"]
        self.assertEqual([t["code"] for t in templates], [f"V-0{i}" for i in range(1, 9)])
        self.assertTrue(all("stopCondition" in t for t in templates))
        self.assertNotIn("payload", json.dumps(templates, ensure_ascii=False).lower())

        card = self.post(
            "admin",
            "delivery/cases",
            {"case_code": "V-01", "project": "复测项目", "asset_id": asset, "actualObservation": "地址链异常"},
        )
        self.assertEqual(card.status_code, 200, card.data)
        self.assertEqual(card.json["version"], 1)
        self.assertTrue(card.json["body"]["noAttackPayload"])
        card2 = self.post(
            "admin",
            "delivery/cases",
            {"case_code": "V-01", "project": "复测项目", "asset_id": asset, "actualObservation": "复核后"},
        )
        self.assertEqual(card2.json["version"], 2)
        self.assertEqual(card2.json["previous_id"], card.json["id"])
        rejected = self.post(
            "admin",
            "delivery/cases",
            {"case_code": "V-03", "project": "复测项目", "asset_id": asset, "payload": "<script>"},
        )
        self.assertEqual(rejected.status_code, 400)

        with database(True) as db:
            ts = now()
            findings = json.dumps([{"item": "XFF 信任边界", "level": "fail", "actual": "异常"}])
            base_id = db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts - 100, asset, "复测项目", "https://retest.example.org/", "admin", "all", "done", "风险 1", 0, 0, 1, findings),
            ).lastrowid
            retest_id = db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, asset, "复测项目", "https://retest.example.org/", "admin", "all", "done", "风险 0", 1, 0, 0, "[]"),
            ).lastrowid
        started = self.post(
            "security_analyst",
            "delivery/retest/from-finding",
            {
                "finding_key": f"baseline:{asset}:all",
                "base_run_id": base_id,
                "retest_run_id": retest_id,
                "evidence": "修复后复测",
                "reviewer": "alice",
            },
        )
        self.assertEqual(started.status_code, 200, started.data)
        result = started.json
        self.assertEqual(result["case"]["case_code"], "V-01")
        self.assertEqual(result["case"]["version"], 3)
        self.assertEqual(result["retest"]["outcome"], "已修复")
        self.assertEqual(result["retest"]["reviewer"], "alice")
        self.assertTrue(result["retest"]["reviewed_ts"])
        self.assertIn("assetVersion", result["context"])
        self.assertTrue(result["context"]["configVersion"])
        self.assertEqual(result["job"]["kind"], "retest")
        self.assertFalse(result["duplicate"])

        # Second retest is comparable and shows context diff.
        started2 = self.post(
            "security_analyst",
            "delivery/retest/from-finding",
            {"finding_key": f"baseline:{asset}:all", "base_run_id": base_id, "retest_run_id": retest_id, "evidence": "再次复测"},
        )
        self.assertEqual(started2.status_code, 200, started2.data)
        self.assertEqual(started2.json["case"]["version"], 4)
        self.assertTrue(started2.json["diff"]["differences"])
        self.assertIn("ruleVersion", started2.json["diff"]["changedFields"])

        # Missing evidence forces "复测不完整" and does not auto-close.
        missing = self.post(
            "security_analyst",
            "delivery/retest/from-finding",
            {
                "finding_key": f"baseline:{asset}:all",
                "base_run_id": base_id,
                "retest_run_id": retest_id,
                "evidence_missing": True,
            },
        )
        self.assertEqual(missing.json["retest"]["outcome"], "复测不完整")

        # Disposition state machine.
        key = f"baseline:{asset}:all"
        bad = self.post(
            "security_analyst",
            "delivery/dispositions",
            {"finding_key": key, "state": "已修复", "only_waf": True},
        )
        self.assertEqual(bad.status_code, 200, bad.data)
        self.assertEqual(bad.json["state"], "已缓解")
        self.assertIn("仅 WAF", bad.json["note"])
        processing = self.post(
            "security_analyst",
            "delivery/dispositions",
            {"finding_key": key, "state": "处理中"},
        )
        self.assertEqual(processing.status_code, 200, processing.data)
        exception_bad = self.post(
            "security_analyst",
            "delivery/dispositions",
            {"finding_key": key, "state": "已接受风险"},
        )
        self.assertEqual(exception_bad.status_code, 400)
        accepted = self.post(
            "security_analyst",
            "delivery/dispositions",
            {
                "finding_key": key,
                "state": "已接受风险",
                "owner": "owner1",
                "due_at": now() + 86400,
                "note": "业务接受",
            },
        )
        self.assertEqual(accepted.status_code, 200, accepted.data)
        self.assertTrue(accepted.json["isException"])
        self.assertTrue(accepted.json["reviewer"])
        illegal = self.post(
            "security_analyst",
            "delivery/dispositions",
            {"finding_key": key, "state": "误报", "owner": "owner1", "due_at": now() + 86400},
        )
        self.assertEqual(illegal.status_code, 400)
        listed = self.get("admin", f"delivery/dispositions?asset={asset}").json
        self.assertEqual(len(listed["items"]), 1)
        self.assertIn("已修复", listed["transitions"]["已接受风险"])
        self.assertEqual(listed["coverage"]["plannedApplicable"], 1)
        self.assertEqual(listed["coverage"]["incomplete"], 1)

        empty_coverage = self.get("admin", "delivery/coverage?project=无项目").json
        self.assertEqual(empty_coverage["text"], "不适用")
        self.assertIsNone(empty_coverage["rate"])


class RequestExportTests(DeliveryBase):
    def setUp(self):
        super().setUp()
        self.a1 = self.enroll("甲", "demo.example.org")["ids"][0]
        self.b1 = self.enroll("乙", "demo.example.org")["ids"][0]

    def test_at06_at10_requests_links_views_and_exports(self):
        r = self.post(
            "admin",
            "delivery/requests",
            {
                "project": "甲",
                "asset_id": self.a1,
                "rid": "r1",
                "target": "demo.example.org",
                "uri": "/orders/12345?token=SECRET",
                "status": 200,
                "upstream": [502, 403],
                "headers": [["Authorization", "Bearer secret"], ["Set-Cookie", "sid=1"], ["X-Trace", "ok"]],
                "detail": {"snapshot": {"verdict": "abnormal", "state": "completed"}},
            },
        )
        self.assertEqual(r.status_code, 200, r.data)
        rid = r.json["id"]
        self.assertEqual(r.json["httpResponse"], "200")
        self.assertEqual(r.json["uri"], "/orders/{id}")
        # DNS failure with HTTP status is rejected; without status shows no HTTP response.
        self.assertEqual(
            self.post(
                "admin",
                "delivery/requests",
                {"project": "甲", "asset_id": self.a1, "error_stage": "dns", "status": 200},
            ).status_code,
            400,
        )
        failed = self.post(
            "admin",
            "delivery/requests",
            {"project": "甲", "asset_id": self.a1, "error_stage": "dns"},
        )
        self.assertEqual(failed.json["httpResponse"], "未获得 HTTP 响应")

        runtime = self.get("admin", "delivery/requests?view=runtime&project=甲").json
        item = next(i for i in runtime["items"] if i["id"] == rid)
        self.assertEqual(item["runtime"]["verdict"], "abnormal")
        headers = {k: v for k, v in item["headers"]}
        self.assertEqual(headers["Authorization"], "***")
        self.assertEqual(headers["Set-Cookie"], "***")
        text = json.dumps(runtime, ensure_ascii=False)
        self.assertNotIn("SECRET", text)
        self.assertNotIn("Bearer", text)
        self.assertNotIn("12345", text)
        # Project isolation: 乙 cannot see 甲's requests.
        other = self.get("admin", "delivery/requests?view=runtime&project=乙").json
        self.assertEqual(other["items"], [])

        # Direct link must be same asset; cross-project link is rejected.
        direct = self.post(
            "admin",
            "delivery/findings/link",
            {"request_id": rid, "finding_key": f"baseline:{self.a1}:all", "relation": "direct"},
        )
        self.assertEqual(direct.status_code, 200, direct.data)
        cross = self.post(
            "admin",
            "delivery/findings/link",
            {"request_id": rid, "finding_key": f"baseline:{self.b1}:all", "relation": "direct"},
        )
        self.assertEqual(cross.status_code, 400)
        similar = self.post(
            "admin",
            "delivery/findings/link",
            {"request_id": rid, "finding_key": f"scanner:fp-x", "relation": "similar", "project": "甲"},
        )
        self.assertEqual(similar.status_code, 200, similar.data)

        # Disposition changes latest assessment while runtime snapshot stays as captured.
        self.assertEqual(
            self.post(
                "security_analyst",
                "delivery/dispositions",
                {"finding_key": f"baseline:{self.a1}:all", "state": "已修复"},
            ).status_code,
            200,
        )
        latest = self.get("admin", "delivery/requests?view=latest&rid=r1").json
        self.assertEqual(latest["items"][0]["runtime"]["verdict"], "abnormal")
        self.assertEqual(latest["items"][0]["latest"]["verdict"], "expected")

        # Insert retest, baseline run and scan request for run/before_after reports.
        with database(True) as db:
            ts = now()
            scan_id = db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, self.a1, "甲", "https://demo.example.org/", "admin", "web", "done", "通过 1", 1, 0, 0, json.dumps([{"item": "XFF", "level": "pass", "actual": "ok"}])),
            ).lastrowid
            db.execute(
                """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,stage,note,status,ms,level,verdict,error,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, "baseline", scan_id, 1, self.a1, "GET", "/api/orders/99999?token=SECRET", "web", "检查", 200, 12.5, "pass", "ok", "", "{}"),
            )
            db.execute(
                """INSERT INTO retests(ts,kind,finding_key,asset_id,project,target,base_run_id,retest_run_id,old_verdict,new_verdict,outcome,env_diff,evidence,actor,reviewer,reviewed_ts)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (ts, "baseline", f"baseline:{self.a1}:all", self.a1, "甲", "https://demo.example.org/", scan_id - 1, scan_id, "风险 1", "风险 0", "已修复", json.dumps({"context": {"configVersion": "1"}}), "修复", "admin", "alice", ts),
            )

        for kind, extra in (
            ("project", "project=甲"),
            ("domain", "domain=demo.example.org&project=甲"),
            ("run", f"run_kind=baseline&run_id={scan_id}"),
            ("before_after", "project=甲"),
        ):
            r = self.get("admin", f"delivery/reports/export?kind={kind}&{extra}&format=json&timezone=8")
            self.assertEqual(r.status_code, 200, r.data)
            data = r.json
            meta = data["meta"]
            self.assertEqual(meta["kind"], kind)
            self.assertEqual(meta["timezone"], "8")
            self.assertTrue(meta["timeFromText"])
            self.assertIn("retentionDays", meta)
            self.assertIn("privacy", meta)
            self.assertNotIn("SECRET", json.dumps(data, ensure_ascii=False))
            self.assertGreater(data["exportId"], 0)
            if kind == "project":
                self.assertEqual(len(data["assets"]), 1)
                self.assertTrue(data["traffic"]["connected"] is False)
                self.assertIn("trafficNote", data["summary"])
            if kind == "before_after":
                self.assertEqual(len(data["beforeAfter"]), 1)
                self.assertTrue(data["beforeAfter"][0]["comparable"])
            if kind == "run":
                self.assertEqual(data["run"]["runKind"], "baseline")
                self.assertEqual(data["requestCount"], 1)

        csv_resp = self.get("admin", "delivery/reports/export?kind=project&project=甲&format=csv")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.headers["Content-Type"])
        self.assertNotIn("SECRET", csv_resp.data.decode("utf-8-sig"))
        html_resp = self.get("admin", "delivery/reports/export?kind=project&project=甲&format=html")
        self.assertEqual(html_resp.status_code, 200)
        self.assertIn("<html", html_resp.data.decode("utf-8"))

        # Viewer may read summary JSON but not detailed JSONL or detail=1.
        viewer_json = self.get("viewer", "delivery/reports/export?kind=project&project=甲&format=json")
        self.assertEqual(viewer_json.status_code, 200)
        self.assertFalse(viewer_json.json["meta"]["detailAllowed"])
        self.assertEqual(
            self.get("viewer", "delivery/reports/export?kind=project&project=甲&format=jsonl").status_code,
            403,
        )
        self.assertEqual(
            self.get("viewer", "delivery/reports/export?kind=project&project=甲&detail=1").status_code,
            403,
        )
        self.assertEqual(
            self.get("operator", "delivery/reports/export?kind=project&project=甲&format=jsonl").status_code,
            403,
        )

        stream = self.get("admin", "delivery/reports/export?kind=project&project=甲&format=jsonl")
        self.assertEqual(stream.status_code, 200)
        lines = [json.loads(line) for line in stream.data.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(lines[0]["object"], "export_meta")
        self.assertEqual(lines[-1]["object"], "export_end")
        self.assertGreaterEqual(lines[-1]["rows"], 1)
        self.assertNotIn("SECRET", stream.data.decode("utf-8"))
        self.assertNotIn("12345", stream.data.decode("utf-8"))

        exports_list = self.get("admin", "delivery/exports").json["items"]
        self.assertTrue(exports_list)
        self.assertTrue(any(e["sha256"] for e in exports_list))
        self.assertTrue(any(e["format"] == "jsonl" for e in exports_list))
        # Every export is audited.
        with database(True) as db:
            audit_rows = db.execute(
                "SELECT COUNT(*) FROM audit WHERE action LIKE '导出%'"
            ).fetchone()[0]
        self.assertGreaterEqual(audit_rows, 5)


class OpsTests(DeliveryBase):
    def test_schedules_authorization_stop_lifecycle_limits_and_retention(self):
        ids = self.enroll("运维项目", "ops.example.org")["ids"]
        asset = ids[0]
        first = self.post(
            "security_analyst",
            "delivery/schedules",
            {"project": "运维项目", "kind": "first"},
        )
        self.assertEqual(first.status_code, 200, first.data)
        periodic = self.post(
            "security_analyst",
            "delivery/schedules",
            {"project": "运维项目", "kind": "periodic", "interval": 300, "next_run_at": now() - 1},
        )
        self.assertEqual(periodic.status_code, 200, periodic.data)
        paused = self.post(
            "security_analyst",
            "delivery/schedules/action",
            {"id": periodic.json["id"], "action": "pause"},
        )
        self.assertEqual(paused.json["state"], "paused")
        resumed = self.post(
            "security_analyst",
            "delivery/schedules/action",
            {"id": periodic.json["id"], "action": "resume"},
        )
        self.assertEqual(resumed.json["state"], "active")
        with database(True) as db:
            fired = ops.tick(db)
        self.assertGreaterEqual(fired, 2)
        with database(True) as db:
            sched = db.execute("SELECT * FROM delivery_schedules WHERE id=?", (periodic.json["id"],)).fetchone()
            jobs = db.execute("SELECT COUNT(*) FROM delivery_jobs WHERE kind='scheduled_scan'").fetchone()[0]
        self.assertEqual(sched["state"], "active")
        self.assertGreater(sched["next_run_at"], now())
        self.assertGreaterEqual(jobs, 2)

        # Revoking the site grant stops queued scans and jobs.
        with database(True) as db:
            db.execute("DELETE FROM site_grants WHERE asset_id=?", (asset,))
            stopped = ops.enforce_authorizations(db)
        self.assertGreaterEqual(stopped, 1)
        with database(True) as db:
            states = {r["state"] for r in db.execute("SELECT state FROM baseline_scans WHERE asset_id=?", (asset,))}
            self.assertIn("stopped", states)
            cancelled = db.execute(
                "SELECT COUNT(*) FROM delivery_jobs WHERE state='cancelled' AND error LIKE '%授权%'"
            ).fetchone()[0]
        self.assertGreaterEqual(cancelled, 1)
        # Schedule now finds no authorized domain and cancels itself.
        with database(True) as db:
            db.execute("UPDATE delivery_schedules SET next_run_at=? WHERE id=?", (now() - 1, periodic.json["id"]))
            ops.tick(db)
            sched = db.execute("SELECT state,last_state FROM delivery_schedules WHERE id=?", (periodic.json["id"],)).fetchone()
        self.assertEqual(sched["state"], "cancelled")
        self.assertIn("授权", sched["last_state"])

        # Notification lifecycle classification and merge.
        with database(True) as db:
            one = ops.dispatch_lifecycle(
                db,
                {"source": "manual", "fingerprint": "fp-life", "project": "运维项目", "category": "风险", "severity": "warning", "target": "ops.example.org", "status": "firing", "summary": "异常"},
                "#/reports?x=1",
                "证据完整",
            )
            dup = ops.dispatch_lifecycle(
                db,
                {"source": "manual", "fingerprint": "fp-life", "project": "运维项目", "category": "风险", "severity": "warning", "target": "ops.example.org", "status": "firing", "summary": "异常"},
                "#/reports?x=1",
                "证据完整",
            )
            esc = ops.dispatch_lifecycle(
                db,
                {"source": "manual", "fingerprint": "fp-life", "project": "运维项目", "category": "风险", "severity": "critical", "target": "ops.example.org", "status": "firing", "summary": "异常"},
            )
            rec = ops.dispatch_lifecycle(
                db,
                {"source": "manual", "fingerprint": "fp-life", "project": "运维项目", "category": "风险", "severity": "critical", "target": "ops.example.org", "status": "resolved", "summary": "恢复"},
            )
            rel = ops.dispatch_lifecycle(
                db,
                {"source": "manual", "fingerprint": "fp-life", "project": "运维项目", "category": "风险", "severity": "critical", "target": "ops.example.org", "status": "firing", "summary": "再次异常"},
            )
            summaries = [r["summary"] for r in db.execute("SELECT summary FROM events WHERE fingerprint='fp-life' ORDER BY id")]
        self.assertEqual(one["lifecycle"], "first_seen")
        self.assertTrue(one["created"])
        self.assertEqual(dup["lifecycle"], "ongoing")
        self.assertTrue(dup["merged"])
        self.assertEqual(esc["lifecycle"], "escalated")
        self.assertEqual(rec["lifecycle"], "recovered")
        self.assertEqual(rel["lifecycle"], "relapse")
        self.assertTrue(any(s.startswith("[首次发现]") for s in summaries))
        self.assertTrue(any(s.startswith("[风险升级]") for s in summaries))
        self.assertTrue(any(s.startswith("[复发]") for s in summaries))
        api_life = self.post(
            "security_analyst",
            "delivery/notify/lifecycle",
            {"fingerprint": "fp-api", "project": "运维项目", "summary": "接口生命周期", "report_link": "#/reports"},
        )
        self.assertEqual(api_life.status_code, 200, api_life.data)
        self.assertEqual(api_life.json["lifecycle"], "first_seen")

        # Limits, budget and validation.
        limits = self.get("admin", "delivery/limits").json
        self.assertIn("collect", limits["limits"])
        self.assertIn("budget", limits)
        saved = self.post(
            "admin",
            "delivery/limits",
            {"collect": {"concurrency": 4, "budget_per_minute": 2}},
        )
        self.assertEqual(saved.status_code, 200, saved.data)
        self.assertEqual(saved.json["limits"]["collect"]["concurrency"], 4)
        self.assertEqual(
            self.post("admin", "delivery/limits", {"collect": {"concurrency": 999}}).status_code,
            400,
        )
        with database(True) as db:
            self.assertTrue(common.budget_acquire(db, "collect")[0])
            self.assertTrue(common.budget_acquire(db, "collect")[0])
            self.assertFalse(common.budget_acquire(db, "collect")[0])

        # Retention config and cleanup.
        conf = self.post(
            "admin",
            "delivery/retention",
            {"config": {"request_days": 3, "risk_days": 30}},
        )
        self.assertEqual(conf.status_code, 200, conf.data)
        self.assertEqual(conf.json["config"], {"request_days": 3, "risk_days": 30})
        self.assertEqual(
            self.post("admin", "delivery/retention", {"config": {"request_days": 0}}).status_code,
            400,
        )
        with database(True) as db:
            old = now() - 10 * 86400
            db.execute(
                """INSERT INTO xff_evidence(asset_id,project,target,ts,origin,rid,outcome,present,boundary,compared,status,detail)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (asset, "运维项目", "https://ops.example.org/", old, "manual", "old-1", "consistent", 1, 1, 1, 200, "{}"),
            )
            db.execute(
                """INSERT INTO request_records(ts,project,asset_id,state,verdict)
                   VALUES(?,?,?,?,?)""",
                (now() - 400 * 86400, "运维项目", asset, "completed", "abnormal"),
            )
            db.execute(
                """INSERT INTO retests(ts,kind,finding_key,asset_id,project,target,old_verdict,new_verdict,outcome,actor)
                   VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (now() - 40 * 86400, "baseline", f"baseline:{asset}:all", asset, "运维项目", "https://ops.example.org/", "a", "b", "已修复", "admin"),
            )
        cleanup = self.post("admin", "delivery/retention", {"cleanup": True})
        self.assertEqual(cleanup.status_code, 200, cleanup.data)
        deleted = cleanup.json["deleted"]
        self.assertGreaterEqual(deleted["xff_evidence"], 1)
        self.assertGreaterEqual(deleted["request_records"], 1)
        self.assertGreaterEqual(deleted["retests"], 1)
        status = self.get("admin", "delivery/retention").json
        self.assertEqual(status["config"]["request_days"], 3)
        self.assertTrue(status["cleanupHistory"])
        self.assertIn("disk", status)
        self.assertTrue(status["tables"]["xff_evidence"]["retentionDays"] == 3)

        # Acceptance checklist exposes all AT items.
        acceptance = self.get("admin", "delivery/acceptance").json
        self.assertEqual([i["id"] for i in acceptance["items"]], [f"AT-{i:02d}" for i in range(1, 13)])
        self.assertEqual(acceptance["summary"]["total"], 12)
        self.assertTrue(any(i["result"] == "pass" for i in acceptance["items"]))


class RealProbeTests(DeliveryBase):
    def test_plan_and_execute_with_injected_sender_cdn(self):
        self.make_auth("AUTH-P", project="p1", targets=["shop.example.org"])
        with database(True) as db:
            edges = _edges(db, 2)
        denied = self.post(
            "admin",
            "delivery/real-probe/plan",
            {"project": "p1", "mode": "cdn", "target": "shop.example.org", "edge_ips": edges[:1]},
        )
        self.assertEqual(denied.status_code, 403)
        planned = self.post(
            "admin",
            "delivery/real-probe/plan",
            {
                "project": "p1",
                "mode": "cdn",
                "target": "shop.example.org",
                "authorization_id": "AUTH-P",
                "edge_ips": edges,
                "headers": ["X-Forwarded-For"],
                "limit": 2,
            },
        )
        self.assertEqual(planned.status_code, 200, planned.data)
        plan = planned.json
        self.assertEqual(plan["mode"], "cdn")
        self.assertEqual(len(plan["edges"]), 2)
        self.assertTrue(plan["confirmRequired"])
        self.assertTrue(plan["stop_rules"])
        self.assertEqual(plan["limits"]["max_requests"], 2)
        self.assertTrue(plan["plan_id"].startswith("RPROBE-"))

        no_confirm = self.post("admin", "delivery/real-probe/execute", {"run_id": plan["runId"]})
        self.assertEqual(no_confirm.status_code, 400)
        self.assertIn("confirm", no_confirm.json["error"])

        seen = []

        def sender(request):
            seen.append(request)
            return {"status": 200, "headers": {}, "body": b"ok"}

        with patch.object(active_probe, "default_sender", sender):
            ran = self.post(
                "admin",
                "delivery/real-probe/execute",
                {"run_id": plan["runId"], "confirm": True},
            )
        self.assertEqual(ran.status_code, 200, ran.data)
        summary = ran.json["summary"]
        self.assertEqual(summary["requestsSent"], 2)
        self.assertTrue(summary["countsAsRealChain"])
        self.assertEqual(summary["decision"], "no_reflection")
        self.assertFalse(summary["confirmed"])
        self.assertEqual(len(seen), 2)
        self.assertTrue(all(r["method"] if "method" in r else True for r in seen))
        self.assertEqual(seen[0]["headers"], {"X-Forwarded-For": "198.51.100.11"})
        self.assertEqual(seen[0]["host"], "shop.example.org")
        # Completed plan cannot be executed twice.
        again = self.post(
            "admin",
            "delivery/real-probe/execute",
            {"run_id": plan["runId"], "confirm": True},
        )
        self.assertEqual(again.status_code, 400)
        self.assertIn("已执行", again.json["error"])

        runs = self.get("admin", "delivery/real-probe/runs?project=p1").json["runs"]
        self.assertTrue(runs)
        self.assertEqual(runs[0]["requestCount"], 2)
        detail = self.get("admin", f"delivery/real-probe/runs/{plan['runId']}").json
        self.assertEqual(len(detail["requests"]), 2)
        self.assertEqual(detail["requests"][0]["method"], "GET")
        self.assertIn("evidence", detail["requests"][0])

    def test_internal_stop_app_observed_and_revocation_stop(self):
        self.make_auth("AUTH-P", project="p1", targets=["shop.example.org"])
        with database(True) as db:
            edges = _edges(db, 2)

        def internal_sender(request):
            return {"status": 200, "headers": {"Location": "http://10.0.0.5/admin"}, "body": b"x"}

        p1 = self.post(
            "admin",
            "delivery/real-probe/plan",
            {
                "project": "p1",
                "mode": "cdn",
                "target": "shop.example.org",
                "authorization_id": "AUTH-P",
                "edge_ips": edges,
                "headers": ["X-Forwarded-For"],
                "limit": 2,
            },
        ).json
        with database(True) as db:
            stopped = real_probe.execute(
                db,
                "admin",
                {"run_id": p1["runId"], "confirm": True},
                sender=internal_sender,
                sleep=lambda _s: None,
            )
        self.assertEqual(stopped["state"], "stopped")
        self.assertEqual(stopped["summary"]["stopReason"], "internal_boundary_reached")
        self.assertEqual(stopped["summary"]["requestsSent"], 1)
        self.assertEqual(stopped["summary"]["decision"], "stopped_internal_boundary")
        self.assertEqual(stopped["summary"]["internalBoundaryHits"], 1)
        self.assertFalse(stopped["summary"]["confirmed"])

        # Reflected + app log match => observed and confirmed, with report link.
        p2 = self.post(
            "admin",
            "delivery/real-probe/plan",
            {
                "project": "p1",
                "mode": "cdn",
                "target": "shop.example.org",
                "authorization_id": "AUTH-P",
                "edge_ips": edges[:1],
                "headers": ["X-Forwarded-For"],
            },
        ).json

        def reflected_sender(request):
            return {"status": 200, "headers": {}, "body": b"client=198.51.100.11"}

        with database(True) as db:
            observed = real_probe.execute(
                db,
                "admin",
                {
                    "run_id": p2["runId"],
                    "confirm": True,
                    "app_logs": [{"injected": "198.51.100.11", "app_client": "198.51.100.11"}],
                },
                sender=reflected_sender,
                sleep=lambda _s: None,
            )
        self.assertEqual(observed["summary"]["decision"], "observed_adopted")
        self.assertEqual(observed["summary"]["confirmedSource"], "app_log")
        self.assertTrue(observed["summary"]["confirmed"])
        self.assertEqual(observed["summary"]["appLogMatched"], 1)

        # Authorization revoked during the batch stops the remaining requests.
        p3 = self.post(
            "admin",
            "delivery/real-probe/plan",
            {
                "project": "p1",
                "mode": "cdn",
                "target": "shop.example.org",
                "authorization_id": "AUTH-P",
                "edge_ips": edges,
                "headers": ["X-Forwarded-For"],
                "limit": 2,
            },
        ).json
        calls = []

        def revoking_sender(request):
            calls.append(request)
            if len(calls) == 1:
                with database(True) as db:
                    security.revoke_authorization(db, "AUTH-P", "admin")
            return {"status": 200, "headers": {}, "body": b"ok"}

        with database(True) as db:
            revoked = real_probe.execute(
                db,
                "admin",
                {"run_id": p3["runId"], "confirm": True},
                sender=revoking_sender,
                sleep=lambda _s: None,
            )
        self.assertEqual(revoked["state"], "stopped")
        self.assertEqual(revoked["summary"]["stopReason"], "authorization_revoked")
        self.assertEqual(revoked["summary"]["requestsSent"], 1)
        self.assertEqual(len(calls), 1)

    def test_domain_mode_plan_execute(self):
        self.make_auth("AUTH-D", project="p1", targets=["shop.example.org"])
        ids = self.enroll("p1", "shop.example.org")["ids"]
        asset_id = ids[0]
        plan = self.post(
            "admin",
            "delivery/real-probe/plan",
            {
                "project": "p1",
                "asset_id": asset_id,
                "mode": "domain",
                "headers": ["X-Forwarded-For"],
            },
        )
        self.assertEqual(plan.status_code, 200, plan.data)
        body = plan.json
        self.assertEqual(body["mode"], "domain")
        self.assertEqual(body["edges"][0]["vendor"], "business-domain")
        self.assertEqual(body["edges"][0]["ip"], "shop.example.org")
        self.assertEqual(body["limits"]["max_nodes"], 1)
        self.assertEqual(body["limits"]["max_requests"], 1)
        sent = []

        def sender(request):
            sent.append(request)
            return {"status": 403, "headers": {}, "body": b"denied"}

        with database(True) as db:
            result = real_probe.execute(
                db,
                "admin",
                {"run_id": body["runId"], "confirm": True},
                sender=sender,
                sleep=lambda _s: None,
            )
        self.assertEqual(result["summary"]["requestsSent"], 1)
        self.assertEqual(result["summary"]["mode"], "domain")
        self.assertTrue(result["summary"]["countsAsRealChain"])
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["edge_ip"], "shop.example.org")


class CapacityTests(DeliveryBase):
    def test_at12_capacity_local_and_isolated(self):
        self.c.set_cookie("atlas", "admin")
        result = capacity.run_local(
            "admin",
            {"tiers": [10, 20], "duration_seconds": 0, "require_24h": True},
            client=self.c,
        )
        self.assertEqual([t["targets"] for t in result["tiers"]], [10, 20])
        self.assertIn(result["state"], ("pass", "partial"))
        self.assertEqual(result["metrics"]["missedRecords"], 0)
        self.assertEqual(result["metrics"]["duplicateRecords"], 0)
        # Highest tier without a 24-hour sustained run is explicitly unmet.
        highest = result["tiers"][-1]
        self.assertEqual(highest["result"], "unmet")
        self.assertTrue(any("24 小时" in r for r in highest["reasons"]))
        self.assertTrue(any(u["targets"] == 20 for u in result["unmet"]))
        self.assertTrue(result["artifact"])
        latest = self.get("admin", "delivery/capacity").json["latest"]
        self.assertEqual(latest["id"], result["id"])

        isolated = capacity.run_isolated(
            "admin",
            {"tiers": [5], "duration_seconds": 0, "require_24h": False},
            timeout=120,
        )
        self.assertEqual(isolated["tiers"][0]["targets"], 5)
        self.assertEqual(isolated["metrics"]["missedRecords"], 0)
        self.assertEqual(isolated["metrics"]["duplicateRecords"], 0)


if __name__ == "__main__":
    unittest.main()
