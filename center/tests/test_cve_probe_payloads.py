"""Per-CVE probe payload tests: catalog, safety validation, planning, execution."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

from atlasec.core import security
from atlasec.cve_poc.payloads import catalog
from atlasec.scanners import cve_probe, cve_verifier


def _minimal_cve(root, cve_id, payloads=None):
    directory = Path(root) / cve_id
    for sub in ("detect", "payloads", "poc"):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    files = {
        "meta.yml": f"id: {cve_id}\nverification:\n  level: detect\npoc_available: false\n",
        "fingerprint.yml": "component: test\nmatch: []\n",
        "detect/probe.yml": "verification:\n  level: detect\nsteps: []\n",
        "detect/signatures.yml": "signatures: []\n",
        "expected.yml": "vulnerable: []\nfixed: []\n",
        "chain.yml": f"id: CHAIN-{cve_id}\nsteps: []\n",
        "remediation.yml": "fix: test\n",
    }
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    if payloads is not None:
        import yaml

        (directory / "payloads" / "detect.yml").write_text(
            yaml.safe_dump({"schema": 1, "cve": cve_id, "payloads": payloads}, allow_unicode=True),
            encoding="utf-8",
        )
    return directory


def _http_payload(pid, path="/probe", **extra):
    payload = {
        "id": pid,
        "kind": "http_probe",
        "gate": "L2",
        "mode": "detect",
        "safe": True,
        "description": "只读探测",
        "marker": "atlasec-{{token}}",
        "request": {
            "method": "GET",
            "path": path,
            "headers": {"X-Atlas-Marker": "{{marker}}"},
            "query": {},
            "body": "",
            "timeout_seconds": 5,
        },
        "signatures": [
            {
                "id": "marker-hit",
                "match": {"status_in": [200], "body_contains": "ATLAS-HIT"},
                "state": "observed",
                "evidence": "命中测试特征（仅观测候选）",
            }
        ],
    }
    payload.update(extra)
    return payload


class PayloadCatalogTests(unittest.TestCase):
    def test_every_library_cve_has_valid_probe_payload(self):
        report = cve_verifier.integrity_report()
        self.assertTrue(report["ok"], report["errors"])
        rows = catalog.summary()
        cve_ids = [item["id"] for item in cve_verifier.list_cves()]
        self.assertEqual([row["cve"] for row in rows], cve_ids)
        for row in rows:
            self.assertGreaterEqual(row["total"], 1, row)
            self.assertEqual(row["valid"], row["total"], row)
            self.assertGreaterEqual(row["detect"], 1, row)
        tls = catalog.payloads_for_cve("CVE-2016-2183")
        self.assertTrue(any(p["kind"] == "tls_probe" and p["gate"] == "L2" for p in tls))
        self.assertIn("atlasec-", tls[0]["marker"])
        self.assertEqual(tls[0]["request"]["method"], "TLS_CLIENT_HELLO")
        http = catalog.payloads_for_cve("CVE-2021-41773")
        self.assertTrue(any(p["kind"] == "http_probe" and p["request"]["method"] == "GET" for p in http))
        sig = http[0]["signatures"][0]
        self.assertEqual(sig["match"]["body_contains"], "root:x:0:0:")
        self.assertIn("%2e", http[0]["request"]["path"])

    def test_render_payload_replaces_marker_and_target(self):
        raw = catalog.payloads_for_cve("CVE-2021-41773")[0]
        rendered = catalog.render_payload(raw, token="abc123", target="shop.example.org")
        self.assertEqual(rendered["marker"], "atlasec-abc123")
        self.assertEqual(rendered["request"]["headers"]["X-Atlas-Marker"], "atlasec-abc123")
        self.assertIn("AtlasSecOps-Detect/abc123", rendered["request"]["headers"]["User-Agent"])
        self.assertNotIn("{{", str(rendered["request"]))
        tls = catalog.render_payload(catalog.payloads_for_cve("CVE-2016-2183")[0], token="t1", target="shop.example.org")
        self.assertEqual(tls["request"]["sni"], "shop.example.org")

    def test_validation_rejects_unsafe_payloads(self):
        base = catalog.payloads_for_cve("CVE-2021-41773")[0]
        bad = dict(base, marker="no-marker")
        self.assertIn("payload_missing_marker", catalog.validate_payload(bad)["errors"])
        bad = dict(base, request=dict(base["request"], path="/?q=http://evil.example.org/oob"))
        self.assertIn("payload_external_oob", catalog.validate_payload(bad)["errors"])
        bad = dict(base, request=dict(base["request"], path="/?cmd=rm -rf /"))
        self.assertTrue(any(e.startswith("payload_forbidden") for e in catalog.validate_payload(bad)["errors"]))
        bad = dict(base, request=dict(base["request"], method="POST"))
        self.assertIn("payload_method_not_allowed", catalog.validate_payload(bad)["errors"])
        bad = dict(base, request=dict(base["request"], headers={"Cookie": "sid=1"}))
        self.assertIn("payload_sensitive_header", catalog.validate_payload(bad)["errors"])
        bad = dict(base, safe=False)
        self.assertIn("payload_l2_must_be_safe", catalog.validate_payload(bad)["errors"])
        self.assertTrue(catalog.validate_payload(base)["ok"])

    def test_synthesizes_payload_for_cve_without_yaml(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        directory = _minimal_cve(root, "CVE-2099-0001")
        (directory / "detect" / "probe.yml").write_text(
            "verification:\n  level: detect\nsteps:\n"
            "  - id: http-check\n    method: GET\n    path: /status\n    timeout_seconds: 3\n"
            "  - id: tls-check\n    method: TLS_CLIENT_HELLO\n    timeout_seconds: 4\n",
            encoding="utf-8",
        )
        (directory / "fingerprint.yml").write_text(
            "component: tls\nmatch:\n  - type: tls_cipher\n    weak_ciphers: [TLS_RSA_WITH_3DES_EDE_CBC_SHA]\n",
            encoding="utf-8",
        )
        items = catalog.load_payloads("CVE-2099-0001", root)
        self.assertEqual(len(items), 2)
        kinds = {p["kind"] for p in items}
        self.assertEqual(kinds, {"http_probe", "tls_probe"})
        for item in items:
            self.assertTrue(item["validation"]["ok"], item["validation"])
            self.assertEqual(item["source"], "synthesized:detect/probe.yml")
            self.assertIn("atlasec-", item["marker"])
        tls = next(p for p in items if p["kind"] == "tls_probe")
        self.assertTrue(any("cipher_in" in s["match"] for s in tls["signatures"]))

    def test_integrity_reports_invalid_payload_definition(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        _minimal_cve(root, "CVE-2099-0002", payloads=[_http_payload("bad-detect", path="/?x=rm -rf /")])
        (root / "_index.yml").write_text("schema: 1\ncves:\n  - id: CVE-2099-0002\n", encoding="utf-8")
        with patch.dict(os.environ, {"ATLAS_CVE_POC": str(root)}):
            report = cve_verifier.integrity_report()
        self.assertFalse(report["ok"])
        self.assertTrue(any("payload_forbidden" in e for e in report["errors"]), report["errors"])


class CveProbeApiTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES=""))
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "probe.sqlite"))
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user, role in (
                ("admin", "admin"),
                ("viewer", "viewer"),
                ("security_analyst", "security_analyst"),
            ):
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (store.digest(user), user, role, now() + 3600))
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-P",
                    "project": "p1",
                    "targets": ["shop.example.org"],
                    "environment": "production",
                    "written_ref": "WO-1",
                    "approved_by": "bob",
                    "expires_at": int(time.time()) + 3600,
                },
            )

    def call(self, user, method, path, data=None):
        self.c.set_cookie("atlas", user)
        if method == "GET":
            return self.c.get("/api/" + path)
        return self.c.post("/api/" + path, json=data if data is not None else {}, headers=HEAD)

    def test_payload_catalog_and_plan_api(self):
        r = self.call("viewer", "GET", "cve-poc/payloads")
        self.assertEqual(r.status_code, 200, r.data)
        data = r.json
        self.assertGreaterEqual(len(data["payloads"]), 2)
        self.assertTrue(all(p["validation"]["ok"] for p in data["payloads"]))
        cves = {row["cve"] for row in data["summary"]}
        self.assertIn("CVE-2016-2183", cves)
        self.assertIn("CVE-2021-41773", cves)
        one = self.call("viewer", "GET", "cve-poc/payloads?cve_id=CVE-2016-2183")
        self.assertEqual(one.status_code, 200)
        self.assertTrue(all(p["cve"] == "CVE-2016-2183" for p in one.json["payloads"]))
        self.assertEqual(self.call("viewer", "GET", "cve-poc/payloads?cve_id=../etc").status_code, 400)
        listing = self.call("viewer", "GET", "cve-poc").json
        self.assertTrue(listing["integrity"]["ok"])
        self.assertTrue(all(item["payload_count"] >= 1 for item in listing["cves"]))
        self.assertEqual(self.call("viewer", "POST", "cve-poc/probe/plan", {}).status_code, 403)
        denied = self.call(
            "security_analyst",
            "POST",
            "cve-poc/probe/plan",
            {"cve_id": "CVE-2016-2183", "target": "shop.example.org", "mode": "detect"},
        )
        self.assertEqual(denied.status_code, 200)
        self.assertFalse(denied.json["allowed"])
        self.assertEqual(denied.json["reasons"], ["missing_authorization"])
        self.assertGreaterEqual(denied.json["payload_count"], 1)
        allowed = self.call(
            "security_analyst",
            "POST",
            "cve-poc/probe/plan",
            {
                "cve_id": "CVE-2016-2183",
                "project": "p1",
                "target": "shop.example.org",
                "mode": "detect",
                "authorization_id": "AUTH-P",
            },
        )
        self.assertEqual(allowed.status_code, 200, allowed.data)
        plan = allowed.json
        self.assertTrue(plan["allowed"])
        self.assertEqual(plan["gate"], "L2")
        self.assertGreaterEqual(plan["payload_count"], 1)
        marker = plan["payloads"][0]["marker"]
        self.assertTrue(marker.startswith("atlasec-"))
        self.assertEqual(marker, "atlasec-" + plan["token"])

    def test_execute_api_guards(self):
        base = {
            "cve_id": "CVE-2016-2183",
            "project": "p1",
            "target": "shop.example.org",
            "authorization_id": "AUTH-P",
            "mode": "detect",
        }
        self.assertEqual(self.call("viewer", "POST", "cve-poc/probe/execute", {**base, "confirm": True}).status_code, 403)
        r = self.call("security_analyst", "POST", "cve-poc/probe/execute", base)
        self.assertEqual(r.status_code, 400)
        self.assertIn("confirm", r.json["error"])
        r = self.call("security_analyst", "POST", "cve-poc/probe/execute", {**base, "confirm": True, "mode": "poc"})
        self.assertEqual(r.status_code, 400)
        r = self.call(
            "security_analyst",
            "POST",
            "cve-poc/probe/execute",
            {"cve_id": "CVE-2016-2183", "target": "other.example.org", "authorization_id": "AUTH-P", "confirm": True},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("target_out_of_scope", r.json["error"])


class CveProbeExecuteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES=""))
        self.enterContext(patch.object(store, "STATE", self.tmp))
        self.enterContext(patch.object(store, "DB", self.tmp / "probe.sqlite"))
        store.init()
        with database(True) as db:
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-P",
                    "project": "p1",
                    "targets": ["shop.example.org"],
                    "environment": "production",
                    "written_ref": "WO-1",
                    "approved_by": "bob",
                    "expires_at": int(time.time()) + 3600,
                },
            )

    def _execute(self, db, b, sender):
        return cve_probe.execute(
            db,
            "security_analyst",
            {"project": "p1", "target": "shop.example.org", "authorization_id": "AUTH-P", "confirm": True, **b},
            sender=sender,
            sleep=lambda _s: None,
        )

    def test_http_probe_payload_sends_marker_and_observes(self):
        calls = []

        def sender(request):
            calls.append(request)
            return {"status": 200, "headers": {"Server": "Apache/2.4.49"}, "body": b"root:x:0:0:root:/root:/bin/bash"}

        with database(True) as db:
            result = self._execute(db, {"cve_id": "CVE-2021-41773"}, sender)
            self.assertEqual(result["state"], "observed")
            self.assertEqual(result["sent"], 1)
            self.assertEqual(result["observed"], 1)
            self.assertEqual(len(calls), 1)
            request = calls[0]
            self.assertEqual(request["method"], "GET")
            self.assertIn("%2e", request["path"])
            self.assertTrue(request["marker"].startswith("atlasec-"))
            self.assertEqual(request["headers"]["X-Atlas-Marker"], request["marker"])
            self.assertEqual(request["host"], "shop.example.org")
            run = cve_probe.run_detail(db, result["run_id"])
            self.assertEqual(run["state"], "observed")
            self.assertEqual(len(run["requests"]), 1)
            self.assertEqual(run["requests"][0]["marker"], request["marker"])
            self.assertEqual(run["requests"][0]["state"], "observed")
            self.assertEqual(run["requests"][0]["matched"][0]["signature_id"], "passwd-content-disclosed")
            self.assertNotIn("root:x:0:0:", str(run["requests"][0]["matched"]))
            self.assertEqual(len(cve_probe.runs(db, "CVE-2021-41773")), 1)
            row = db.execute("SELECT state,allowed FROM cve_verifications ORDER BY id DESC LIMIT 1").fetchone()
            self.assertEqual(row["state"], "observed")
            self.assertEqual(row["allowed"], 1)

    def test_scan_log_records_cve_reason_and_payload_file(self):
        def sender(request):
            return {"status": 404, "headers": {}, "body": b"no"}

        note, purpose = cve_probe.describe_probe(
            "CVE-2021-41773",
            {"id": "path-traversal", "description": "路径穿越只读检测", "source": "file:apache.yml"},
            {"name": "深度跨层组合", "layers_label": "网络 × Web", "cve_ids": ["CVE-2021-41773", "CVE-2020-11022"]},
        )
        self.assertIn("交叉层次 网络 × Web", note)
        self.assertIn("搭配 CVE-2021-41773、CVE-2020-11022", note)
        self.assertEqual(purpose["payload_file"], "cve_poc/CVE-2021-41773/payloads/apache.yml")

        with database(True) as db:
            self._execute(
                db,
                {
                    "cve_id": "CVE-2021-41773",
                    "asset_id": "a1",
                    "log_kind": "whitehat",
                    "log_scan_id": 7,
                },
                sender,
            )
            row = db.execute(
                "SELECT note, detail FROM scan_requests WHERE kind='whitehat' AND scan_id=7"
            ).fetchone()
        self.assertIn("CVE-2021-41773", row["note"])
        self.assertIn("cve_poc/CVE-2021-41773/payloads/", row["note"])
        detail = json.loads(row["detail"])
        self.assertTrue(detail["purpose"]["why"])
        self.assertTrue(detail["purpose"]["payload_id"])
        self.assertIn("payloads/", detail["purpose"]["payload_file"])

    def test_http_probe_fixed_is_not_observed(self):
        def sender(request):
            return {"status": 404, "headers": {"Server": "Apache/2.4.50"}, "body": b"Not Found"}

        with database(True) as db:
            result = self._execute(db, {"cve_id": "CVE-2021-41773"}, sender)
        self.assertEqual(result["state"], "not_observed")
        self.assertEqual(result["observed"], 0)
        self.assertEqual(result["results"][0]["state"], "not_observed")

    def test_tls_probe_weak_cipher_observed_and_aead_not_observed(self):
        seen = []

        def weak(request):
            seen.append(request)
            return {
                "status": 0,
                "headers": {},
                "body": "",
                "tls": {"cipher_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "protocol": "TLSv1.2"},
            }

        def strong(request):
            return {
                "status": 0,
                "headers": {},
                "body": "",
                "tls": {"cipher_suite": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3"},
            }

        with database(True) as db:
            result = self._execute(db, {"cve_id": "CVE-2016-2183"}, weak)
            self.assertEqual(result["state"], "observed")
            self.assertEqual(seen[0]["kind"], "tls_probe")
            self.assertEqual(seen[0]["method"], "TLS_CLIENT_HELLO")
            self.assertEqual(seen[0]["sni"], "shop.example.org")
            self.assertEqual(seen[0]["marker"], result["marker"])
            self.assertEqual(result["results"][0]["matched"][0]["signature_id"], "weak-3des-negotiated")
            fixed = self._execute(db, {"cve_id": "CVE-2016-2183"}, strong)
            self.assertEqual(fixed["state"], "not_observed")

    def test_sender_error_is_recorded_and_bounded(self):
        def failing(request):
            raise TimeoutError("simulated")

        with database(True) as db:
            result = self._execute(db, {"cve_id": "CVE-2016-2183"}, failing)
        self.assertEqual(result["state"], "error")
        self.assertEqual(result["results"][0]["error"], "TimeoutError")
        self.assertEqual(result["sent"], 1)

    def test_payload_filter_and_unknown_payload(self):
        with database(True) as db:
            with self.assertRaises(cve_probe.ProbeError):
                self._execute(db, {"cve_id": "CVE-2016-2183", "payload_id": "nope"}, lambda r: {})
            result = self._execute(
                db,
                {"cve_id": "CVE-2016-2183", "payload_id": "CVE-2016-2183-tls-weak-cipher-enum"},
                lambda r: {"status": 0, "headers": {}, "body": "", "tls": {"cipher_suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
            )
        self.assertEqual(result["sent"], 1)
        self.assertEqual(result["state"], "observed")

    def test_multiple_payloads_respect_max_requests_and_revocation(self):
        root = self.tmp / "poc"
        root.mkdir()
        _minimal_cve(
            root,
            "CVE-2099-0003",
            payloads=[_http_payload("p-one", "/one"), _http_payload("p-two", "/two")],
        )
        (root / "_index.yml").write_text("schema: 1\ncves:\n  - id: CVE-2099-0003\n", encoding="utf-8")
        with patch.dict(os.environ, {"ATLAS_CVE_POC": str(root)}), database(True) as db:
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-T",
                    "project": "p1",
                    "targets": ["shop.example.org"],
                    "environment": "production",
                    "written_ref": "WO-T",
                    "approved_by": "bob",
                    "expires_at": int(time.time()) + 3600,
                },
            )
            calls = []

            def sender(request):
                calls.append(request)
                return {"status": 200, "headers": {}, "body": "ATLAS-HIT"}

            limited = cve_probe.execute(
                db,
                "security_analyst",
                {
                    "project": "p1",
                    "target": "shop.example.org",
                    "authorization_id": "AUTH-T",
                    "cve_id": "CVE-2099-0003",
                    "confirm": True,
                    "max_requests": 1,
                },
                sender=sender,
                sleep=lambda _s: None,
            )
            self.assertEqual(limited["sent"], 1)
            self.assertEqual(limited["stop_reason"], "max_requests")

            def revoking_sender(request):
                calls.append(request)
                db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-T'")
                return {"status": 200, "headers": {}, "body": "ATLAS-HIT"}

            calls.clear()
            stopped = cve_probe.execute(
                db,
                "security_analyst",
                {
                    "project": "p1",
                    "target": "shop.example.org",
                    "authorization_id": "AUTH-T",
                    "cve_id": "CVE-2099-0003",
                    "confirm": True,
                },
                sender=revoking_sender,
                sleep=lambda _s: None,
            )
            self.assertEqual(stopped["sent"], 1)
            self.assertEqual(stopped["stop_reason"], "authorization_revoked")
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
