"""项目级一键白帽探测编排（cve_sweep）：候选过滤、分布调度、claim/run、聚合、停止。

外部解析器（项目授权资产、资产配置、cve_probe 执行）被 monkeypatch 隔离，专注验证
编排逻辑本身；命中告警在 test_notify_policy 覆盖，payload 门禁在 test_cve_probe_payloads。
"""

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import store
from atlasec.core import security
from atlasec.scanners import cve_sweep
from store import database, now

APPROVED_CVE = "CVE-2021-41773"  # 库内已核准 payload
NO_PAYLOAD_CVE = "CVE-2099-9999"  # 情报里有、但无可探测 payload
TARGET = "shop.example.org"
ASSETS = {"a-1": {"target": TARGET, "project": "p1", "enabled": True}}


class CveSweep(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "sweep.sqlite"))
        store.init()
        with database(True) as db:
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-S",
                    "project": "p1",
                    "targets": [TARGET],
                    "environment": "production",
                    "written_ref": "WO-9",
                    "approved_by": "bob",
                    "expires_at": int(time.time()) + 3600,
                },
            )
            for ref in (APPROVED_CVE, NO_PAYLOAD_CVE):
                db.execute("INSERT INTO intel(ref,updated) VALUES(?,?)", (ref, now()))
                db.execute(
                    """INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,updated)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (ref, "a-1", "comp", "p1", TARGET, "exposed", "high", now()),
                )
        # 隔离外部解析器
        self.enterContext(
            patch.object(cve_sweep.delivery_ops, "_project_authorized_assets", lambda db, p, a=None: ["a-1"])
        )
        self.enterContext(patch.object(cve_sweep, "config", lambda db: (1, ASSETS)))

    def test_enrolled_project_skips_component_list(self):
        with database(True) as db:
            db.execute("DELETE FROM exposure")
            cve_sweep.enroll(db, "alice", "p1")
        with patch.object(cve_sweep.catalog, "approved_cve_ids", lambda: [APPROVED_CVE]):
            with database() as db:
                _assets, tasks = cve_sweep.candidates(db, "p1")
        self.assertEqual([t["cve_id"] for t in tasks], [APPROVED_CVE])

    def test_without_enroll_or_components_schedules_nothing(self):
        with database(True) as db:
            db.execute("DELETE FROM exposure")
            _assets, tasks = cve_sweep.candidates(db, "p1")
        self.assertEqual(tasks, [])

    def test_candidates_only_approved(self):
        with database() as db:
            assets, tasks = cve_sweep.candidates(db, "p1")
        self.assertEqual(assets, ["a-1"])
        cves = {t["cve_id"] for t in tasks}
        self.assertIn(APPROVED_CVE, cves)
        self.assertNotIn(NO_PAYLOAD_CVE, cves)  # 无已核准 payload → 不排程

    def test_start_schedules_tasks_and_window(self):
        with database(True) as db:
            res = cve_sweep.start(db, "admin", {"project": "p1", "window_hours": 12})
        self.assertEqual(res["state"], "active")
        self.assertEqual(res["tasks"], 1)
        self.assertEqual(res["window_hours"], 12)
        with database() as db:
            rows = db.execute("SELECT cve_id,state,due FROM cve_sweep_tasks").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cve_id"], APPROVED_CVE)
        self.assertEqual(rows[0]["state"], "pending")

    def test_window_clamped(self):
        with database(True) as db:
            self.assertEqual(cve_sweep.start(db, "admin", {"project": "p1", "window_hours": 999})["window_hours"], 72)

    def test_one_active_per_project(self):
        with database(True) as db:
            cve_sweep.start(db, "admin", {"project": "p1"})
            with self.assertRaises(ValueError):
                cve_sweep.start(db, "admin", {"project": "p1"})

    def test_claim_run_aggregates(self):
        with database(True) as db:
            sid = cve_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
        with patch.object(
            cve_sweep.cve_probe, "execute", lambda db, actor, b, **k: {"observed": 2, "state": "observed"}
        ):
            with database(True) as db:
                task = cve_sweep.claim(db, now())
            self.assertIsNotNone(task)
            self.assertEqual(task["cve_id"], APPROVED_CVE)
            cve_sweep.run(task)
        with database() as db:
            t = db.execute("SELECT state,observed FROM cve_sweep_tasks WHERE id=?", (task["id"],)).fetchone()
            s = db.execute("SELECT state,done,observed FROM cve_sweeps WHERE id=?", (sid,)).fetchone()
        self.assertEqual(t["state"], "done")
        self.assertEqual(t["observed"], 2)
        self.assertEqual(s["state"], "done")  # 唯一任务完成 → 批次完成
        self.assertEqual(s["observed"], 2)

    def test_enrolled_project_authorizes_its_domains(self):
        calls = []
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-S'")
            cve_sweep.enroll(db, "alice", "p1")
            cve_sweep.start(db, "admin", {"project": "p1"})
            task = cve_sweep.claim(db, now())
            with patch.object(security, "_project_hosts", lambda db, project: {TARGET} if project == "p1" else set()):
                decision = security.authorize_action(db, "project:p1", "https://" + TARGET + "/", "detect", gate="L2")
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["reason"], "project_authorized")
        with patch.object(
            cve_sweep.cve_probe,
            "execute",
            lambda db, actor, b, **k: calls.append(b) or {"observed": 0, "state": "not_observed"},
        ):
            cve_sweep.run(task)
        self.assertEqual(calls[0]["authorization_id"], "project:p1")

    def test_combo_submit_uses_project_enrollment(self):
        from atlasec.modules.web_audit import combos

        asset = {
            "target": "https://" + TARGET + "/",
            "project": "p1",
            "managed": True,
            "enabled": True,
        }
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-S'")
            cve_sweep.enroll(db, "alice", "p1")
            with (
                patch.object(combos, "_asset", lambda db, asset_id: asset),
                patch.object(cve_sweep, "config", lambda db: (1, {"a-1": asset})),
                patch.object(security, "_project_hosts", lambda db, project: {TARGET} if project == "p1" else set()),
                patch.object(combos.lab, "_planned", lambda profile, kind: 1),
            ):
                res = combos.submit(
                    db,
                    "alice",
                    {"kind": "layer", "combo_id": "network", "asset_id": "a-1", "confirmed": True},
                )
            row = db.execute(
                "SELECT authorization_id,state FROM combo_runs WHERE id=?", (res["id"],)
            ).fetchone()
        self.assertEqual(row["authorization_id"], "project:p1")
        self.assertEqual(row["state"], "queued")

    def test_run_skips_without_authorization(self):
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-S'")
            sid = cve_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
            task = cve_sweep.claim(db, now())
        cve_sweep.run(task)  # 无有效授权 → skipped，不会调用 execute
        with database() as db:
            t = db.execute("SELECT state,error FROM cve_sweep_tasks WHERE id=?", (task["id"],)).fetchone()
        self.assertEqual(t["state"], "skipped")

    def test_stop_cancels_pending(self):
        with database(True) as db:
            sid = cve_sweep.start(db, "admin", {"project": "p1"})["sweep_id"]
            cve_sweep.stop(db, "admin", sid)
            self.assertIsNone(cve_sweep.claim(db, now()))  # 停止后无可领取
            s = db.execute("SELECT state FROM cve_sweeps WHERE id=?", (sid,)).fetchone()
        self.assertEqual(s["state"], "stopped")


class BatchApprove(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "a.sqlite"))
        store.init()

    def test_requires_note(self):
        from atlasec.cve_poc.payloads import importer

        with database(True) as db:
            with self.assertRaises(ValueError):  # 批量核准必须填写复核说明
                importer.approve_all(db, "admin", "")

    def test_no_drafts_is_zero(self):
        from atlasec.cve_poc.payloads import importer

        with database(True) as db:
            res = importer.approve_all(db, "admin", "只读检测模板，无利用动作，靶场回归不适用")
        self.assertEqual(res, {"approved": 0, "failed": 0, "total": 0})


if __name__ == "__main__":
    unittest.main()
