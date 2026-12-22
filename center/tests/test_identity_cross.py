"""Phase 2: active dual-identity authorization differential × boundary bypass tests."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import app, database, now, store

import combos
import scanner_results as scanners
from atlasec.core import security
from atlasec.modules.web_audit import cross as cross_mod
from atlasec.modules.web_audit import identity_cross, lab


def valid_config(resources=None):
    return {
        "low": {
            "label": "低权限",
            "headers": {"Authorization": "Bearer ${ATLAS_TEST_LOW_TOKEN}"},
        },
        "high": {
            "label": "高权限",
            "headers": {"Authorization": "Bearer ${ATLAS_TEST_HIGH_TOKEN}"},
        },
        "resources": resources or ["/api/admin/users", "/api/profile"],
        "same_tenant": True,
    }


class IdentityPureTests(unittest.TestCase):
    def test_validate_config_accepts_only_env_references(self):
        cfg = identity_cross.validate_config(valid_config())
        self.assertEqual(cfg["low"]["headers"]["Authorization"], "Bearer ${ATLAS_TEST_LOW_TOKEN}")
        self.assertEqual(cfg["resources"], ["/api/admin/users", "/api/profile"])
        self.assertTrue(cfg["same_tenant"])
        self.assertIsNone(identity_cross.validate_config(None))

    def test_validate_config_rejects_literals_traversal_and_empty(self):
        bad = valid_config()
        bad["low"] = {"headers": {"Authorization": "Bearer literal-secret"}}
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(bad)
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(valid_config(["/api/../admin"]))
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(valid_config(["api/admin"]))
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(valid_config(["/api/x?next=1"]))
        empty = valid_config()
        empty["resources"] = []
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(empty)
        same = valid_config()
        same["high"] = same["low"]
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(same)
        host = valid_config()
        host["low"]["headers"] = {"Host": "${ATLAS_TEST_LOW_TOKEN}"}
        with self.assertRaises(identity_cross.IdentityConfigError):
            identity_cross.validate_config(host)

    def test_resolve_headers_missing_env_is_needs_evidence_not_a_crash(self):
        cfg = identity_cross.validate_config(valid_config())
        with self.assertRaises(identity_cross.IdentityConfigError) as ctx:
            identity_cross.resolve_headers(cfg["low"], environ={})
        self.assertIn("ATLAS_TEST_LOW_TOKEN", str(ctx.exception))
        resolved = identity_cross.resolve_headers(
            cfg["low"], environ={"ATLAS_TEST_LOW_TOKEN": "resolved-secret"}
        )
        self.assertEqual(resolved, {"Authorization": "Bearer resolved-secret"})
        profile = {"target": "https://www.shop.example.org", "params": []}
        with patch.dict(os.environ, {}, clear=True):
            prober = lab.Prober.__new__(lab.Prober)  # no network; never sends here
            prober.sent = 0
            result = identity_cross.probe_identity_cross(
                prober, profile, [{"label": "Host api.abc.com", "kind": "vhost"}], cfg
            )
        self.assertEqual(result["state"], "needs_evidence")
        self.assertIn("ATLAS_TEST_LOW_TOKEN", result["reason"])
        self.assertEqual(result["findings"], [])

    def test_judge_boundary_identity_flip_and_parity(self):
        denied = {"status": 403, "body": "denied"}
        admin = {"status": 200, "body": "admin data"}
        item = identity_cross.judge_boundary_identity(
            denied,
            admin,
            admin,
            admin,
            "/api/admin/users",
            "X-Forwarded-For: 127.0.0.1",
            same_tenant=True,
        )
        self.assertEqual(item["conclusion"], "observed_differential")
        self.assertEqual(item["candidate"], "boundary_identity_bypass")
        self.assertTrue(item["needs_review"])
        self.assertTrue(item["comparison"]["boundary_flip"])
        self.assertTrue(item["comparison"]["parity_with_high"])
        self.assertNotIn("body", item["comparison"]["low_variant"])

        not_flipped = identity_cross.judge_boundary_identity(
            admin, admin, admin, admin, "/api/me", "Host api.abc.com"
        )
        self.assertFalse(not_flipped["needs_review"])
        self.assertFalse(not_flipped["comparison"]["boundary_flip"])

    def test_plan_identity_budget(self):
        cfg = identity_cross.validate_config(valid_config())
        self.assertEqual(identity_cross.plan_identity(cfg, 1), 2 * (2 + 2))
        self.assertEqual(identity_cross.plan_identity(None), 0)
        profile = {
            "target": "https://www.shop.example.org",
            "params": [("query.id", "query", ["id"])] * 5,
        }
        plan = cross_mod.plan_cross(profile, [], identity_config=cfg)
        self.assertLessEqual(plan, lab.MAX_PLANNED)
        self.assertEqual(plan, 1 + 43 + 51 + 8)  # boundary + 1 bypass × injection + identity


class IdentityFakeProber(lab.Prober):
    """Only X-Forwarded-For: 127.0.0.1 opens the boundary; identities then differ."""

    instances = []

    def __init__(self, profile, before=None):
        super().__init__(profile, interval=0, before=before)
        self.seen = []
        IdentityFakeProber.instances.append(self)

    def raw_request(self, req):
        self.seen.append(req)
        headers = req.get("headers") or {}
        auth = headers.get("Authorization", "")
        xff = headers.get("X-Forwarded-For", "")
        if xff == "127.0.0.1":
            if auth in ("Bearer low-token", "Bearer high-token"):
                return {"status": 200, "body": "admin data", "headers": {"content-type": "text/html"}}
            return {"status": 200, "body": "public page", "headers": {"content-type": "text/html"}}
        if auth == "Bearer high-token":
            return {"status": 200, "body": "admin data", "headers": {"content-type": "text/html"}}
        return {"status": 403, "body": "denied", "headers": {"content-type": "text/html"}}


class IdentityOrchestrationTests(unittest.TestCase):
    def _profile(self):
        return {
            "asset_id": "a-1",
            "project": "p1",
            "target": "https://www.shop.example.org",
            "name": "双身份交叉",
            "method": "GET",
            "path": "/",
            "query": {"id": "1"},
            "form": None,
            "json": None,
            "headers": {},
            "login": None,
            "ip": lab._ip_spec({"enabled": False}),
            "params": [("query.id", "query", ["id"])],
            "profile": "test-identity",
        }

    def test_bypass_replays_dual_identity_and_never_leaks_tokens(self):
        cfg = identity_cross.validate_config(valid_config())
        IdentityFakeProber.instances = []
        prober = IdentityFakeProber(self._profile())
        with patch.dict(
            os.environ,
            {"ATLAS_TEST_LOW_TOKEN": "low-token", "ATLAS_TEST_HIGH_TOKEN": "high-token"},
        ):
            result = cross_mod.execute_cross(
                prober,
                self._profile(),
                db_nodes=[],
                opts={
                    "max_vhosts": 1,
                    "max_nodes": 0,
                    "max_bypass_variants": 2,
                    "include_internal": True,
                },
                identity_config=cfg,
            )
        self.assertEqual(
            [v["label"] for v in result["boundary"]["bypass_variants"]],
            ["X-Forwarded-For: 127.0.0.1 (loopback 127.0.0.0/8)"],
        )
        identity = result["identity"]
        self.assertEqual(identity["state"], "observed")
        self.assertEqual(len(identity["candidates"]), 2)
        self.assertEqual(identity["checked"], 8)
        identity_findings = [
            f for f in result["findings"] if f.get("technique") == "cross_identity"
        ]
        self.assertEqual(len(identity_findings), 2)
        self.assertEqual(identity_findings[0]["category"], "边界 × 双身份越权")
        self.assertIn("127.0.0.1", identity_findings[0]["variant"])
        self.assertNotIn("low-token", json.dumps(result))
        self.assertNotIn("high-token", json.dumps(result))
        self.assertNotIn("low-token", json.dumps(identity_findings))

        # low identity base is blocked, and the same identity on the bypass variant
        # carries BOTH its Authorization header and the forged XFF in one request
        low_variant_requests = [
            r
            for r in prober.seen
            if (r.get("headers") or {}).get("Authorization") == "Bearer low-token"
            and (r.get("headers") or {}).get("X-Forwarded-For") == "127.0.0.1"
        ]
        self.assertTrue(low_variant_requests)
        low_base_requests = [
            r
            for r in prober.seen
            if (r.get("headers") or {}).get("Authorization") == "Bearer low-token"
            and not (r.get("headers") or {}).get("X-Forwarded-For")
        ]
        self.assertTrue(low_base_requests)

    def test_no_bypass_means_no_identity_requests(self):
        class AlwaysBlocked(lab.Prober):
            def __init__(self, profile, before=None):
                super().__init__(profile, interval=0, before=before)
                self.seen = []

            def raw_request(self, req):
                self.seen.append(req)
                return {"status": 403, "body": "denied", "headers": {}}

        cfg = identity_cross.validate_config(valid_config())
        prober = AlwaysBlocked(self._profile())
        with patch.dict(
            os.environ,
            {"ATLAS_TEST_LOW_TOKEN": "low-token", "ATLAS_TEST_HIGH_TOKEN": "high-token"},
        ):
            result = cross_mod.execute_cross(
                prober,
                self._profile(),
                db_nodes=[],
                opts={"max_vhosts": 2, "max_nodes": 0, "max_bypass_variants": 1},
                identity_config=cfg,
            )
        self.assertEqual(result["identity"]["state"], "not_tested")
        self.assertFalse(any("Authorization" in (r.get("headers") or {}) for r in prober.seen))


class IdentityComboTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store.STATE = Path(tmp.name)
        store.DB = store.STATE / "atlas.sqlite"
        env = patch.dict(
            os.environ,
            ATLAS_SITE_CHECKS="1",
            ATLAS_LIVE="0",
            TRUSTED_PROXIES="",
            PROM_URL="",
        )
        env.start()
        self.addCleanup(env.stop)
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)",
                (store.digest("admin"), "admin", "admin", now() + 300),
            )
        self.c.set_cookie("atlas", "admin")
        r = self.c.post(
            "/api/domains",
            json={
                "revision": 1,
                "project": "甲",
                "create": True,
                "authorize": True,
                "domains": "www.shop.example.org",
            },
            headers={"X-Atlas": "1"},
        )
        self.assertEqual(r.status_code, 200, r.data)
        self.asset_id = r.json["ids"][0]
        with database(True) as db:
            security.register_authorization(
                db,
                "admin",
                {
                    "id": "AUTH-CROSS",
                    "project": "甲",
                    "targets": ["www.shop.example.org"],
                    "written_ref": "TICKET-CROSS",
                    "approved_by": "lead",
                    "expires_at": now() + 86400,
                },
            )

    def test_submit_rejects_plaintext_credentials(self):
        bad = valid_config()
        bad["low"]["headers"] = {"Authorization": "Bearer literal-secret"}
        with database(True) as db:
            with self.assertRaises(Exception):
                combos.submit(
                    db,
                    "admin",
                    {
                        "kind": "cross",
                        "combo_id": "boundary",
                        "asset_id": self.asset_id,
                        "confirmed": True,
                        "identity_test": bad,
                    },
                )

    def test_cross_combo_runs_active_dual_identity_differential(self):
        with database(True) as db:
            res = combos.submit(
                db,
                "admin",
                {
                    "kind": "cross",
                    "combo_id": "boundary",
                    "asset_id": self.asset_id,
                    "confirmed": True,
                    "identity_test": valid_config(),
                },
            )
            self.assertLessEqual(res["planned"], lab.MAX_PLANNED)
            task = combos.claim(db)
            row = db.execute(
                "SELECT identity_cfg FROM combo_runs WHERE id=?", (res["id"],)
            ).fetchone()
        self.assertIn("${ATLAS_TEST_LOW_TOKEN}", row["identity_cfg"])
        self.assertNotIn("low-token", row["identity_cfg"])
        IdentityFakeProber.instances = []
        with patch.object(combos.lab, "Prober", IdentityFakeProber), patch.dict(
            os.environ,
            {"ATLAS_TEST_LOW_TOKEN": "low-token", "ATLAS_TEST_HIGH_TOKEN": "high-token"},
        ):
            combos.execute(task)
        with database() as db:
            item = combos.detail(db, res["id"])
            findings = scanners.history(db)
            log_rows = db.execute(
                "SELECT * FROM scan_requests WHERE kind='combo' AND scan_id=?",
                (res["id"],),
            ).fetchall()
        self.assertEqual(item["state"], "done", item.get("reason"))
        self.assertEqual(item["conclusion"], "observed")
        self.assertTrue(item["result"]["reachable_candidate"])
        identity = item["result"]["identity"]
        self.assertEqual(identity["state"], "observed")
        self.assertEqual(len(identity["candidates"]), 2)
        steps = {s["ref"]: s for s in item["result"]["steps"]}
        self.assertEqual(steps["identity:1"]["state"], "observed")
        self.assertEqual(steps["identity:1"]["candidate_count"], 2)
        blob = json.dumps(item["result"])
        self.assertNotIn("low-token", blob)
        self.assertNotIn("high-token", blob)
        log_blob = json.dumps([dict(r) for r in log_rows])
        self.assertNotIn("low-token", log_blob)
        self.assertNotIn("high-token", log_blob)
        found = [
            f
            for f in findings
            if f["engine"] == "atlas-combo"
            and "边界 × 双身份越权" in (f.get("category") or "")
        ]
        self.assertTrue(found)
        self.assertTrue(all(f["status"] == "suspected" for f in found))
        seen = IdentityFakeProber.instances[-1].seen
        self.assertTrue(
            any(
                (r.get("headers") or {}).get("Authorization") == "Bearer low-token"
                and (r.get("headers") or {}).get("X-Forwarded-For") == "127.0.0.1"
                for r in seen
            )
        )


if __name__ == "__main__":
    unittest.main()
