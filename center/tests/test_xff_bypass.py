"""XFF 内网注入越权差分探测（baseline._xff_bypass_probe / _alert_xff_bypass）。

默认受限（401/403）的端点，注入内网段伪造来源 IP 后若变 2xx，即信任边界被绕过；
命中逐头定位被信任的头，并发高危告警给运维。
"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import store
from atlasec.modules.exposure import baseline
from store import database


def _fetch_factory(trusted_header=None, trusted_ip="127.0.0.1"):
    def fetch(stage, method, path, note, extra_headers=None):
        eh = extra_headers or {}
        if trusted_header and eh.get(trusted_header) == trusted_ip:
            return (200, {}, "", "")
        return (403, {}, "", "")
    return fetch


class XffBypassProbe(unittest.TestCase):
    def test_detects_bypass_and_pinpoints_header(self):
        hit = baseline._xff_bypass_probe(_fetch_factory("X-Forwarded-For"), "/admin")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["ip"], "127.0.0.1")
        self.assertEqual(hit["headers"], ["X-Forwarded-For"])
        self.assertEqual(hit["status"], 200)

    def test_cf_connecting_ip_trusted(self):
        hit = baseline._xff_bypass_probe(_fetch_factory("CF-Connecting-IP"), "/actuator")
        self.assertEqual(hit["headers"], ["CF-Connecting-IP"])

    def test_no_bypass_when_all_denied(self):
        self.assertIsNone(baseline._xff_bypass_probe(_fetch_factory(None), "/admin"))

    def test_request_error_is_skipped(self):
        def fetch(stage, method, path, note, extra_headers=None):
            raise baseline.REQUEST_ERRORS[0]("boom")
        self.assertIsNone(baseline._xff_bypass_probe(fetch, "/admin"))


class XffBypassAlert(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "s.sqlite"))
        store.init()

    def _result(self, with_hit=True):
        findings = [{"layer": "network", "tag": "port", "item": "/", "level": "pass", "actual": "200", "detail": ""}]
        if with_hit:
            findings.append({
                "layer": "platform", "tag": "xff-bypass", "category": "IP 伪造信任越权",
                "item": "/admin", "level": "fail", "actual": "默认 403 → 注入内网 XFF 127.0.0.1 后 200",
                "detail": "...", "baseline_status": 403, "xff_ip": "127.0.0.1", "xff_headers": ["X-Forwarded-For"],
            })
        return {"state": "done", "findings": findings, "fail": 1 if with_hit else 0}

    def test_emits_critical_event_on_bypass(self):
        scan = {"asset_id": "a-1", "project": "uat", "target": "https://t.example.org/"}
        with database(True) as db:
            baseline._alert_xff_bypass(db, scan, self._result(True))
            ev = db.execute(
                "SELECT category,severity,summary FROM events WHERE source='baseline' AND category='XFF 伪造越权' ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(ev)
        self.assertEqual(ev["severity"], "critical")
        self.assertIn("127.0.0.1", ev["summary"])
        self.assertIn("越权", ev["summary"])

    def test_no_event_without_bypass(self):
        scan = {"asset_id": "a-1", "project": "uat", "target": "https://t.example.org/"}
        with database(True) as db:
            baseline._alert_xff_bypass(db, scan, self._result(False))
            n = db.execute("SELECT COUNT(*) c FROM events WHERE category='XFF 伪造越权'").fetchone()["c"]
        self.assertEqual(n, 0)


if __name__ == "__main__":
    unittest.main()
