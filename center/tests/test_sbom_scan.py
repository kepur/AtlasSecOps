"""SBOM 扫描自动发现（sbom.components_from_scan / discover）：

基线扫描指纹出的组件清单/版本头 → 解析组件 → 匹配情报 → 对高置信（affected）写
exposure 的 suspected 候选（§6：机器只产候选，人工复核为 confirmed，不被回退）。
资产解析（merged）被 monkeypatch 隔离。
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import store
from atlasec.modules.intel_sbom import sbom
from store import database, now

ASSET = {"id": "a-1", "project": "p1", "target": "https://shop.example.org/"}


class ComponentsFromScan(unittest.TestCase):
    def test_parses_manifests_and_banners(self):
        comps = sbom.components_from_scan(
            [
                {"path": "/composer.json", "body": '{"require":{"laravel/framework":"8.5.0","ext-json":"*"}}'},
                {"path": "/package.json", "body": '{"dependencies":{"vue":"3.2.0"}}'},
                {"path": "/requirements.txt", "body": "Django==2.2.0\nrequests>=2.0\n# comment"},
                {"path": "/vendor/composer/installed.json", "body": '{"packages":[{"name":"monolog/monolog","version":"1.0.0"}]}'},
            ],
            {"server": "nginx/1.18.0", "powered": "PHP/7.4.3"},
        )
        by = {c["name"]: c for c in comps}
        self.assertEqual(by["laravel/framework"]["version"], "8.5.0")
        self.assertNotIn("ext-json", by)  # 跳过 PHP 扩展伪包
        self.assertEqual(by["vue"]["ecosystem"], "npm")
        self.assertEqual(by["Django"]["version"], "2.2.0")
        self.assertEqual(by["monolog/monolog"]["version"], "1.0.0")
        self.assertEqual(by["nginx"]["version"], "1.18.0")
        self.assertEqual(by["php"]["version"], "7.4.3")

    def test_bad_body_is_skipped_not_raised(self):
        comps = sbom.components_from_scan([{"path": "/composer.json", "body": "<<<not json>>>"}], {})
        self.assertEqual(comps, [])


class DiscoverExposure(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "s.sqlite"))
        store.init()
        with database(True) as db:
            db.execute(
                "INSERT INTO intel(ref,updated,cvss,title) VALUES(?,?,?,?)",
                ("CVE-2099-5001", now(), 9.8, "laravel framework 远程命令执行漏洞，fixed in 8.6.0"),
            )
        self.enterContext(patch.object(sbom, "merged", lambda db: [ASSET]))

    def _components(self, version="8.5.0"):
        return [{"name": "laravel/framework", "version": version, "ecosystem": "packagist", "source": "scan:/composer.json"}]

    def test_writes_components_and_suspected_candidate(self):
        with database(True) as db:
            res = sbom.discover(db, "p1", "a-1", self._components("8.5.0"))
            comp = db.execute("SELECT name,version,source FROM components WHERE asset_id='a-1'").fetchone()
            exp = db.execute(
                "SELECT status,severity FROM exposure WHERE ref='CVE-2099-5001' AND asset_id='a-1'"
            ).fetchone()
        self.assertEqual(res["components"], 1)
        self.assertEqual(res["candidates"], 1)  # 8.5.0 < 修复 8.6.0 → affected
        self.assertEqual(comp["name"], "laravel/framework")
        self.assertTrue(comp["source"].startswith("scan"))
        self.assertIsNotNone(exp)
        self.assertEqual(exp["status"], "suspected")  # 候选，非 confirmed
        self.assertEqual(exp["severity"], "critical")

    def test_patched_version_not_candidate(self):
        with database(True) as db:
            res = sbom.discover(db, "p1", "a-1", self._components("9.0.0"))  # >= 修复版本
            exp = db.execute("SELECT 1 FROM exposure WHERE ref='CVE-2099-5001' AND asset_id='a-1'").fetchone()
        self.assertEqual(res["candidates"], 0)
        self.assertIsNone(exp)  # 已修复版本不写候选

    def test_confirmed_not_downgraded(self):
        with database(True) as db:
            db.execute(
                """INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,evidence,owner,updated)
                   VALUES('CVE-2099-5001','a-1','laravel/framework','p1','https://shop.example.org/','confirmed','critical','人工确认',' ',?)""",
                (now(),),
            )
            sbom.discover(db, "p1", "a-1", self._components("8.5.0"))
            exp = db.execute(
                "SELECT status FROM exposure WHERE ref='CVE-2099-5001' AND asset_id='a-1'"
            ).fetchone()
        self.assertEqual(exp["status"], "confirmed")  # 人工判定不被扫描回退

    def test_empty_components_noop(self):
        with database(True) as db:
            self.assertEqual(sbom.discover(db, "p1", "a-1", []), {"components": 0, "candidates": 0})


if __name__ == "__main__":
    unittest.main()
