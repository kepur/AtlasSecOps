import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

import baseline_audit
import scanner_results


class RequirementsV1Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "atlas.sqlite"
        env = patch.dict(
            os.environ,
            ATLAS_INTEL="1",
            ATLAS_SITE_CHECKS="1",
            TRUSTED_PROXIES="",
            ATLAS_LIVE="0",
            PROM_URL="",
        )
        env.start()
        self.addCleanup(env.stop)
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user in ("admin", "security_analyst", "viewer"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.c.set_cookie("atlas", "admin")
        d = self.post(
            "domains",
            {
                "revision": 1,
                "project": "支付",
                "create": True,
                "authorize": True,
                "domains": "pay.example.org\napi.example.org",
            },
        )
        self.ids = d.json["ids"]
        self.asset_id = self.ids[0]

    def post(self, path, data):
        return self.c.post("/api/" + path, json=data, headers=HEAD)

    def test_scoped_proxy_policies_and_offline_recompute(self):
        # 1. Create scoped policy for project=支付, env=prd, entry=edge
        p1 = self.post(
            "ip-audit/policies",
            {"project": "支付", "env": "prd", "entry": "edge", "networks": "10.10.0.0/16"},
        )
        self.assertEqual(p1.status_code, 200, p1.data)
        self.assertEqual(p1.json["version"], 1)

        # 2. Import XFF log matching project/env/entry -> consistent under v1 policy
        log = json.dumps(
            [
                {
                    "ts": now(),
                    "env": "prd",
                    "entry": "edge",
                    "request_id": "req-1",
                    "peer": "10.10.1.5",
                    "http_x_forwarded_for": "8.8.8.8, 10.10.1.5",
                    "real_user_ip": "8.8.8.8",
                    "client_ip": "8.8.8.8",
                    "status": 200,
                }
            ]
        )
        imp = self.post("ip-audit/import", {"asset": self.asset_id, "text": log, "preview": False})
        self.assertEqual(imp.status_code, 200, imp.data)
        self.assertEqual(imp.json["consistent"], 1)

        sec = self.c.get(f"/api/security?project=支付&asset={self.asset_id}").json
        self.assertEqual(sec["addresses"]["xff"]["items"][0]["policyVersion"], 1)
        self.assertEqual(sec["addresses"]["xff"]["items"][0]["outcome"], "consistent")

        # 3. Update policy to v2 (different CIDR) -> offline recompute evaluates v2 policy cleanly
        p2 = self.post(
            "ip-audit/policies",
            {"project": "支付", "env": "prd", "entry": "edge", "networks": "10.20.0.0/16"},
        )
        self.assertEqual(p2.json["version"], 2)
        rc1 = self.post("ip-audit/recompute", {"project": "支付", "asset": self.asset_id, "hours": 168})
        self.assertEqual(rc1.status_code, 200, rc1.data)
        self.assertEqual(rc1.json["updated"], 1)
        sec2 = self.c.get(f"/api/security?project=支付&asset={self.asset_id}").json
        self.assertTrue(sec2["addresses"]["xff"]["items"][0]["offlineRecomputed"])
        self.assertEqual(sec2["addresses"]["xff"]["items"][0]["policyVersion"], 2)

        # 4. Revoke v2 policy (no active policy left) -> offline recompute downgrades -> unknown
        self.assertEqual(
            self.post("ip-audit/policies", {"revoke": p2.json["id"]}).status_code, 200
        )
        rc2 = self.post("ip-audit/recompute", {"project": "支付", "asset": self.asset_id, "hours": 168})
        self.assertEqual(rc2.status_code, 200, rc2.data)
        self.assertEqual(rc2.json["updated"], 1)
        sec3 = self.c.get(f"/api/security?project=支付&asset={self.asset_id}").json
        self.assertEqual(sec3["addresses"]["xff"]["items"][0]["outcome"], "unknown")
        self.assertEqual(sec3["addresses"]["xff"]["items"][0]["prior"]["outcome"], "consistent")

    def test_sbom_explainable_cve_matching(self):
        # Register CVE with explicit affected range & fixed version
        self.assertEqual(
            self.post(
                "intel",
                {
                    "cve": "CVE-2026-9001",
                    "title": "spring-boot remote validation issue",
                    "url": "https://example.org/cve-9001",
                    "affected_range": "< 2.7.12",
                    "fixed_version": "2.7.12",
                },
            ).status_code,
            200,
        )
        # Register CVE without version range (keyword-only must remain unknown)
        self.assertEqual(
            self.post(
                "intel",
                {
                    "cve": "CVE-2026-9002",
                    "title": "nginx advisory without explicit range",
                    "url": "https://example.org/cve-9002",
                },
            ).status_code,
            200,
        )
        # Import SBOM: affected spring-boot, patched log4j/spring-boot, unknown-version nginx
        res = self.post(
            "sbom",
            {
                "asset_id": self.asset_id,
                "text": "spring-boot@2.6.1\nnginx\n",
            },
        )
        self.assertEqual(res.status_code, 200, res.data)
        self.assertEqual(res.json["saved"], 2)

        intel = self.c.get("/api/intel?project=支付").json
        sm = intel["sbom"]["summary"]
        self.assertEqual(sm["missingInventoryAssets"], 1)  # 2nd asset has no SBOM
        self.assertEqual(sm["affectedCount"], 1)
        self.assertEqual(sm["unknownCount"], 1)

        by_ref = {m["ref"]: m for m in intel["sbom"]["matches"]}
        self.assertEqual(by_ref["CVE-2026-9001"]["verdict"], "affected")
        self.assertEqual(by_ref["CVE-2026-9001"]["actual_version"], "2.6.1")
        self.assertEqual(by_ref["CVE-2026-9002"]["verdict"], "unknown")

        # Upgrade spring-boot to 2.7.15 -> verdict becomes excluded (explainable)
        self.post("sbom", {"asset_id": self.asset_id, "name": "spring-boot", "version": "2.7.15"})
        intel2 = self.c.get("/api/intel?project=支付").json
        m_upgraded = [m for m in intel2["sbom"]["matches"] if m["ref"] == "CVE-2026-9001" and m["actual_version"] == "2.7.15"][0]
        self.assertEqual(m_upgraded["verdict"], "excluded")
        self.assertTrue(m_upgraded["excluded_reasons"])

    def test_comparable_retests_and_relapse(self):
        # 1. Baseline retest: fail -> fixed -> relapse
        with database(True) as db:
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,'web','done','fail 1',5,0,1,?)""",
                (
                    now() - 100,
                    self.asset_id,
                    "支付",
                    "https://pay.example.org/",
                    "admin",
                    json.dumps([{"layer": "web", "item": "TRACE /", "level": "fail"}]),
                ),
            )
            r1_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            # Incomplete second run -> 复测不完整
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,'web','error','timeout',0,0,0,'[]')""",
                (now() - 50, self.asset_id, "支付", "https://pay.example.org/", "admin"),
            )
            r_err_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]

        rt_inc = self.post("retest", {"kind": "baseline", "base_run_id": r1_id, "retest_run_id": r_err_id})
        self.assertEqual(rt_inc.status_code, 200, rt_inc.data)
        self.assertEqual(rt_inc.json["outcome"], "复测不完整")

        # Fixed run -> 已修复
        with database(True) as db:
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,'web','done','pass',6,0,0,?)""",
                (
                    now() - 10,
                    self.asset_id,
                    "支付",
                    "https://pay.example.org/",
                    "admin",
                    json.dumps([{"layer": "web", "item": "TRACE /", "level": "pass"}]),
                ),
            )
            r_ok_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        rt_ok = self.post("retest", {"kind": "baseline", "base_run_id": r1_id, "retest_run_id": r_ok_id})
        self.assertEqual(rt_ok.json["outcome"], "已修复")

        # Subsequent failing run -> 复发 + re-opens alert event
        with database(True) as db:
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,layer,state,summary,passed,warn,fail,findings)
                   VALUES(?,?,?,?,?,'web','done','relapse',5,0,1,?)""",
                (
                    now(),
                    self.asset_id,
                    "支付",
                    "https://pay.example.org/",
                    "admin",
                    json.dumps([{"layer": "web", "item": "TRACE /", "level": "fail"}]),
                ),
            )
            r_rel_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        rt_rel = self.post("retest", {"kind": "baseline", "base_run_id": r_ok_id, "retest_run_id": r_rel_id})
        self.assertEqual(rt_rel.json["outcome"], "复发")
        events = self.c.get("/api/state").json["events"]
        self.assertTrue(any(e["category"] == "复测复发" and e["status"] == "firing" for e in events))

        # 2. Scanner finding retest
        with database(True) as db:
            scanner_results.ingest(
                db,
                "admin",
                "nuclei",
                json.dumps(
                    [
                        {
                            "template-id": "exposed-env",
                            "info": {"name": ".env exposed", "severity": "high"},
                            "matched-at": "https://pay.example.org/.env",
                        }
                    ]
                ),
            )
            fid = db.execute("SELECT id FROM scanner_findings LIMIT 1").fetchone()[0]
        self.post("scanner-review", {"id": fid, "status": "dismissed"})
        rt_scan = self.post("retest", {"kind": "scanner", "finding_id": fid, "old_verdict": "suspected"})
        self.assertEqual(rt_scan.json["outcome"], "已修复")
        retests = self.c.get(f"/api/security?project=支付&asset={self.asset_id}").json["retests"]
        self.assertEqual(len(retests), 4)

    def test_frontend_php_python_manifests_and_scoped_sbom(self):
        # 1. package.json (Vue 3) + composer.json (Laravel) + requirements.txt (Django) + scoped @vue/runtime-core
        self.assertEqual(
            self.post(
                "sbom",
                {
                    "asset_id": self.asset_id,
                    "text": json.dumps({"dependencies": {"vue": "3.4.0", "vite": "5.0.2"}}),
                },
            ).json["saved"],
            2,
        )
        self.assertEqual(
            self.post(
                "sbom",
                {
                    "asset_id": self.asset_id,
                    "text": json.dumps({"require": {"laravel/framework": "10.0.1"}}),
                },
            ).json["saved"],
            1,
        )
        self.assertEqual(
            self.post(
                "sbom",
                {
                    "asset_id": self.asset_id,
                    "text": "@vue/runtime-core@3.4.0\ndjango==4.2.1\n",
                },
            ).json["saved"],
            2,
        )
        # Seed advisories for Vue, Laravel, Django
        for cve, title, arange, fixv in [
            ("CVE-2026-8101", "Vue template compiler XSS", "< 3.4.21", "3.4.21"),
            ("CVE-2026-8102", "Laravel PHP request validation bypass", "< 10.10.0", "10.10.0"),
            ("CVE-2026-8103", "Django Python SQL injection vulnerability", "< 4.2.11", "4.2.11"),
        ]:
            self.post(
                "intel",
                {
                    "cve": cve,
                    "title": title,
                    "url": f"https://example.org/{cve.lower()}",
                    "affected_range": arange,
                    "fixed_version": fixv,
                },
            )
        sbom = self.c.get("/api/intel?project=支付").json["sbom"]
        by_ref_comp = {(m["ref"], m["component"]): m for m in sbom["matches"]}
        self.assertEqual(by_ref_comp[("CVE-2026-8101", "vue")]["verdict"], "affected")
        self.assertEqual(by_ref_comp[("CVE-2026-8101", "@vue/runtime-core")]["verdict"], "affected")
        self.assertEqual(by_ref_comp[("CVE-2026-8102", "laravel/framework")]["verdict"], "affected")
        self.assertEqual(by_ref_comp[("CVE-2026-8103", "django")]["verdict"], "affected")
        eco = sbom["summary"]["ecosystemBreakdown"]
        self.assertGreaterEqual(eco.get("npm", 0), 3)
        self.assertGreaterEqual(eco.get("packagist", 0), 1)
        self.assertGreaterEqual(eco.get("pypi", 0), 1)
