"""Nuclei template reuse, human review gate and CVE coverage tests (§5.2)."""

import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from test_center import HEAD, app, database, now, store

from atlasec.core import security
from atlasec.cve_poc.payloads import catalog, importer, nuclei
from atlasec.scanners import cve_probe, cve_verifier

CENTER = Path(__file__).resolve().parents[1]

SAFE_RAW = """id: CVE-2099-1001
info:
  name: Acme Widget 1.0 - Read Only Check
  author: test
  severity: high
  tags: cve,cve2099,acme
  classification:
    cve-id: CVE-2099-1001
    cvss-score: 7.5
  metadata:
    verified: true
    vendor: acme
    product: widget
http:
  - raw:
      - |
        @timeout: 10s
        GET /status?check=1 HTTP/1.1
        Host: {{Hostname}}
        Accept: */*
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "ACME-LEAK"
          - "version"
        condition: and
      - type: status
        status:
          - 200
"""

SAFE_DSL = """id: CVE-2099-1002
info:
  name: Acme Widget 2.0 - DSL Check
  classification:
    cve-id: CVE-2099-1002
  metadata:
    verified: false
    vendor: acme
    product: widget
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/ping"
    matchers-condition: and
    matchers:
      - type: dsl
        dsl:
          - "status_code == 200 && contains(body, 'pong-marker')"
      - type: word
        part: content_type
        words:
          - "application/json"
"""

UNSAFE_POST = """id: CVE-2099-1003
info:
  name: Post exploit
  classification:
    cve-id: CVE-2099-1003
http:
  - raw:
      - |
        POST /exec HTTP/1.1
        Host: {{Hostname}}

        cmd=id
    matchers:
      - type: status
        status: [200]
"""

UNSAFE_OOB = """id: CVE-2099-1004
info:
  name: OOB callback
  classification:
    cve-id: CVE-2099-1004
http:
  - method: GET
    path:
      - "{{BaseURL}}/{{interactsh-url}}"
    matchers:
      - type: status
        status: [200]
"""


def _write_template(root, name, text):
    path = Path(root) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class NucleiTranslateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_translates_readonly_raw_and_dsl_templates(self):
        _write_template(self.root, "2026/CVE-2099-1001.yaml", SAFE_RAW)
        _write_template(self.root, "2026/CVE-2099-1002.yaml", SAFE_DSL)
        first = nuclei.translate_template(self.root / "2026/CVE-2099-1001.yaml", root=self.root)
        payload = first["payloads"][0]
        self.assertEqual(first["cves"], ["CVE-2099-1001"])
        self.assertEqual(payload["kind"], "http_probe")
        self.assertEqual(payload["gate"], "L2")
        self.assertEqual(payload["mode"], "detect")
        self.assertTrue(payload["safe"])
        self.assertEqual(payload["marker"], "atlasec-{{token}}")
        self.assertEqual(payload["request"]["method"], "GET")
        self.assertEqual(payload["request"]["path"], "/status?check=1")
        self.assertEqual(payload["request"]["headers"]["X-Atlas-Marker"], "{{marker}}")
        self.assertTrue(payload["request"]["headers"]["User-Agent"].startswith("AtlasSecOps-Detect/"))
        self.assertNotIn("Host", payload["request"]["headers"])
        match = payload["signatures"][0]["match"]
        self.assertEqual(match["all"][0]["body_contains_all"], ["ACME-LEAK", "version"])
        self.assertEqual(match["all"][1]["status_in"], [200])
        self.assertEqual(payload["review"]["status"], "draft")
        self.assertEqual(payload["lab_regression"]["status"], "pending")
        self.assertEqual(payload["origin"]["type"], "nuclei")
        self.assertEqual(payload["origin"]["template_id"], "CVE-2099-1001")
        self.assertEqual(len(payload["origin"]["template_sha256"]), 64)
        self.assertTrue(catalog.validate_payload(payload)["ok"])

        second = nuclei.translate_template(self.root / "2026/CVE-2099-1002.yaml", root=self.root)
        dsl_payload = second["payloads"][0]
        self.assertEqual(dsl_payload["request"]["path"], "/api/ping")
        match = dsl_payload["signatures"][0]["match"]
        self.assertEqual(match["all"][0]["all"][0], {"status_in": [200]})
        self.assertEqual(match["all"][0]["all"][1], {"body_contains": ["pong-marker"]})
        self.assertEqual(match["all"][1]["header_contains_any"], {"Content-Type": ["application/json"]})
        self.assertEqual(dsl_payload["origin"]["component"], "acme/widget")

    def test_rejects_non_readonly_and_unsafe_templates(self):
        _write_template(self.root, "post.yaml", UNSAFE_POST)
        _write_template(self.root, "oob.yaml", UNSAFE_OOB)
        cases = [
            ("post.yaml", "method_POST"),
            ("oob.yaml", "interactsh_oob"),
        ]
        flow = """id: CVE-2099-1010
info: {name: flow, classification: {cve-id: CVE-2099-1010}}
flow: http(1) && http(2)
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
    matchers: [{type: status, status: [200]}]
"""
        body = """id: CVE-2099-1011
info: {name: body, classification: {cve-id: CVE-2099-1011}}
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
    body: "x=1"
    matchers: [{type: status, status: [200]}]
"""
        attack = """id: CVE-2099-1012
info: {name: attack, classification: {cve-id: CVE-2099-1012}}
payloads:
  injection:
    - "' OR 1=1 --"
http:
  - method: GET
    path: ["{{BaseURL}}/a?q={{injection}}"]
    matchers: [{type: status, status: [200]}]
"""
        sensitive = """id: CVE-2099-1013
info: {name: auth, classification: {cve-id: CVE-2099-1013}}
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
    headers:
      Cookie: "sid=1"
    matchers: [{type: status, status: [200]}]
"""
        hardcoded = """id: CVE-2099-1014
info: {name: host, classification: {cve-id: CVE-2099-1014}}
http:
  - method: GET
    path: ["https://evil.example.org/a"]
    matchers: [{type: status, status: [200]}]
"""
        variable = """id: CVE-2099-1015
info: {name: var, classification: {cve-id: CVE-2099-1015}}
http:
  - method: GET
    path: ["{{BaseURL}}/a?q={{randstr}}"]
    matchers: [{type: status, status: [200]}]
"""
        dsl = """id: CVE-2099-1016
info: {name: dsl, classification: {cve-id: CVE-2099-1016}}
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
    matchers:
      - type: dsl
        dsl: ["duration >= 5 && status_code == 200"]
"""
        destructive = """id: CVE-2099-1017
info: {name: rm, classification: {cve-id: CVE-2099-1017}}
http:
  - method: GET
    path: ["{{BaseURL}}/?x=rm -rf /"]
    matchers: [{type: status, status: [200]}]
"""
        negative = """id: CVE-2099-1018
info: {name: neg, classification: {cve-id: CVE-2099-1018}}
http:
  - method: GET
    path: ["{{BaseURL}}/a"]
    matchers: [{type: word, negative: true, words: ["nope"]}]
"""
        for name, text in (
            ("flow.yaml", flow),
            ("body.yaml", body),
            ("attack.yaml", attack),
            ("sensitive.yaml", sensitive),
            ("hardcoded.yaml", hardcoded),
            ("variable.yaml", variable),
            ("dsl.yaml", dsl),
            ("destructive.yaml", destructive),
            ("negative.yaml", negative),
        ):
            _write_template(self.root, name, text)
        expected = {
            "flow.yaml": "flow_unsupported",
            "body.yaml": "request_body",
            "attack.yaml": "attack_payloads",
            "sensitive.yaml": "sensitive_header",
            "hardcoded.yaml": "hardcoded_host",
            "variable.yaml": "template_variable",
            "dsl.yaml": "dsl_unsupported",
            "destructive.yaml": "validation:payload_forbidden",
            "negative.yaml": "negative_matcher",
        }
        expected.update(dict(cases))
        for name, reason in expected.items():
            with self.subTest(name=name):
                with self.assertRaises(nuclei.NucleiSkip) as ctx:
                    nuclei.translate_template(self.root / name, root=self.root)
                self.assertEqual(str(ctx.exception.reason).split(":", 1)[0], reason.split(":", 1)[0])

    def test_composite_matcher_semantics(self):
        response = {"status": 200, "headers": {"Content-Type": "application/json; charset=utf-8"}, "body": "ACME-LEAK version 2"}
        match = {
            "all": [
                {"body_contains_all": ["ACME-LEAK", "version"]},
                {"status_in": [200]},
                {"header_contains_any": {"Content-Type": ["application/json"]}},
            ]
        }
        sigs = [{"id": "s1", "match": match, "state": "observed", "evidence": "e"}]
        self.assertEqual(len(cve_probe.match_signatures(sigs, response, "atlasec-t")), 1)
        miss = {"status": 404, "headers": {}, "body": "ACME-LEAK version 2"}
        self.assertEqual(cve_probe.match_signatures(sigs, miss, "atlasec-t"), [])
        any_match = {"any": [{"body_regex_any": ["LEAK\\s+version"]}, {"status_in": [500]}]}
        sigs = [{"id": "s2", "match": any_match, "state": "observed", "evidence": "e"}]
        self.assertEqual(len(cve_probe.match_signatures(sigs, response, "atlasec-t")), 1)
        ignore = [{"id": "s3", "match": {"body_contains": ["acme-leak"], "ignore_case": True}, "state": "observed", "evidence": "e"}]
        self.assertEqual(len(cve_probe.match_signatures(ignore, response, "atlasec-t")), 1)
        header_all = [{"id": "s4", "match": {"header_contains_all": {"Content-Type": ["json", "charset"]}}, "state": "observed", "evidence": "e"}]
        self.assertEqual(len(cve_probe.match_signatures(header_all, response, "atlasec-t")), 1)


class NucleiImportReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.poc_root = self.tmp / "cve_poc"
        shutil.copytree(CENTER / "cve_poc", self.poc_root)
        self.source = self.tmp / "nuclei" / "http" / "cves"
        _write_template(self.source, "2026/CVE-2099-1001.yaml", SAFE_RAW)
        _write_template(self.source, "2026/CVE-2099-1002.yaml", SAFE_DSL)
        _write_template(self.source, "2026/CVE-2099-1003.yaml", UNSAFE_POST)
        _write_template(self.source, "2026/CVE-2099-1004.yaml", UNSAFE_OOB)
        self.enterContext(
            patch.dict(
                os.environ,
                {"ATLAS_LIVE": "0", "PROM_URL": "", "TRUSTED_PROXIES": "", "ATLAS_CVE_POC": str(self.poc_root)},
            )
        )
        self.enterContext(patch.object(store, "STATE", self.tmp / "state"))
        self.enterContext(patch.object(store, "DB", self.tmp / "state" / "import.sqlite"))
        store.init()
        with database(True) as db:
            for user, role in (
                ("admin", "admin"),
                ("viewer", "viewer"),
                ("security_analyst", "security_analyst"),
                ("approver", "approver"),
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

    def _import(self, **kwargs):
        with database(True) as db:
            return importer.import_nuclei(db, "security_analyst", str(self.source), **kwargs)

    def test_import_creates_drafts_and_deduplicates(self):
        result = self._import()
        self.assertEqual(result["scanned"], 4)
        self.assertEqual(result["eligible_templates"], 2)
        self.assertEqual(result["imported"], 2)
        self.assertEqual(result["skipped"].get("method_POST"), 1)
        self.assertEqual(result["skipped"].get("interactsh_oob"), 1)
        with database() as db:
            listing = importer.list_drafts(db, state="draft")
        self.assertEqual(listing["counts"].get("draft"), 2)
        cves = {row["cve_id"] for row in listing["drafts"]}
        self.assertEqual(cves, {"CVE-2099-1001", "CVE-2099-1002"})
        self.assertTrue(all(row["payload"]["review"]["status"] == "draft" for row in listing["drafts"]))
        self.assertTrue(all(row["template_sha256"] for row in listing["drafts"]))
        # drafts are not in the library and have no directory yet
        library_ids = {item["id"] for item in cve_verifier.list_cves()}
        self.assertNotIn("CVE-2099-1001", library_ids)
        self.assertFalse((self.poc_root / "CVE-2099-1001").exists())
        again = self._import()
        self.assertEqual(again["imported"], 0)
        self.assertEqual(again["duplicates"], 2)

    def test_dry_run_and_cve_filter(self):
        dry = self._import(dry_run=True)
        self.assertEqual(dry["imported"], 2)
        self.assertEqual(dry["sample"][0]["template_path"], "2026/CVE-2099-1001.yaml")
        with database() as db:
            self.assertEqual(importer.list_drafts(db)["counts"], {})
        filtered = self._import(cve_ids=["CVE-2099-1002"])
        self.assertEqual(filtered["imported"], 1)
        self.assertEqual(filtered["filtered"], 1)

    def test_review_gate_materializes_and_enables_probe(self):
        self._import()
        with database() as db:
            draft = importer.list_drafts(db, state="draft", cve_id="CVE-2099-1001")["drafts"][0]
        with self.assertRaises(ValueError):
            with database(True) as db:
                importer.review_drafts(db, "approver", [draft["id"]], "approve", lab_status="pending")
        with self.assertRaises(ValueError):
            with database(True) as db:
                importer.review_drafts(db, "approver", [draft["id"]], "approve", lab_status="not_applicable", note="")
        with database(True) as db:
            result = importer.review_drafts(
                db, "approver", [draft["id"]], "approve", lab_status="passed", lab_ref="LAB-1", note="lab ok"
            )
        self.assertEqual(result["approved"], 1)
        self.assertTrue(result["results"][0]["ok"], result)
        self.assertTrue((self.poc_root / "CVE-2099-1001" / "payloads" / (draft["payload_id"] + ".yml")).is_file())
        index = cve_verifier.load_index()
        entry = next(c for c in index["cves"] if c["id"] == "CVE-2099-1001")
        self.assertEqual(entry["source"], "nuclei")
        self.assertEqual(entry["gate"], "L2")
        item = next(c for c in cve_verifier.list_cves() if c["id"] == "CVE-2099-1001")
        self.assertTrue(item["complete"], item["missing"])
        self.assertTrue(cve_verifier.integrity_report()["ok"], cve_verifier.integrity_report()["errors"])
        payloads = catalog.payloads_for_cve("CVE-2099-1001")
        self.assertEqual(len(payloads), 1)
        self.assertEqual(payloads[0]["review"]["status"], "approved")
        self.assertEqual(payloads[0]["review"]["reviewer"], "approver")
        self.assertEqual(payloads[0]["lab_regression"]["status"], "passed")
        self.assertEqual(payloads[0]["lab_regression"]["ref"], "LAB-1")
        self.assertEqual(payloads[0]["origin"]["template_sha256"], draft["template_sha256"])
        with database() as db:
            plan = cve_probe.plan(db, "CVE-2099-1001", "AUTH-P", "shop.example.org", "detect")
        self.assertTrue(plan["allowed"], plan)
        self.assertEqual(plan["payload_count"], 1)
        self.assertIn("atlasec-", plan["payloads"][0]["marker"])
        with database() as db:
            rerun = importer.review_drafts(db, "approver", [draft["id"]], "approve", lab_status="passed")
        self.assertFalse(rerun["results"][0]["ok"])
        self.assertEqual(rerun["results"][0]["error"], "not_pending")
        # executing the materialized payload with an injected sender observes the hit
        with database(True) as db:
            run = cve_probe.execute(
                db,
                "security_analyst",
                {
                    "project": "p1",
                    "target": "shop.example.org",
                    "authorization_id": "AUTH-P",
                    "confirm": True,
                    "cve_id": "CVE-2099-1001",
                },
                sender=lambda req: {"status": 200, "headers": {"Content-Type": "text/plain"}, "body": "ACME-LEAK version 9"},
                sleep=lambda _s: None,
            )
        self.assertEqual(run["state"], "observed")
        self.assertEqual(run["observed"], 1)
        self.assertEqual(run["sent"], 1)

    def test_review_reject_and_draft_payload_not_executable(self):
        self._import()
        with database() as db:
            draft = importer.list_drafts(db, state="draft", cve_id="CVE-2099-1002")["drafts"][0]
        with database(True) as db:
            result = importer.review_drafts(db, "security_analyst", [draft["id"]], "reject", note="签名易误报")
        self.assertEqual(result["rejected"], 1)
        self.assertFalse((self.poc_root / "CVE-2099-1002").exists())
        with database() as db:
            row = importer.list_drafts(db, state="rejected")["drafts"][0]
        self.assertEqual(row["state"], "rejected")
        self.assertEqual(row["review_note"], "签名易误报")
        # a manually dropped draft payload file is never executable
        directory = self.poc_root / "CVE-2099-1002"
        for sub in ("detect", "payloads", "poc"):
            (directory / sub).mkdir(parents=True, exist_ok=True)
        for name, text in {
            "meta.yml": "id: CVE-2099-1002\nverification:\n  level: detect\npoc_available: false\n",
            "fingerprint.yml": "component: test\nmatch: []\n",
            "detect/probe.yml": "verification:\n  level: detect\nsteps: []\n",
            "detect/signatures.yml": "signatures: []\n",
            "expected.yml": "vulnerable: []\nfixed: []\n",
            "chain.yml": "id: CHAIN-CVE-2099-1002\nsteps: []\n",
            "remediation.yml": "fix: test\n",
        }.items():
            (directory / name).write_text(text, encoding="utf-8")
        payload = draft["payload"]
        (directory / "payloads" / "draft.yml").write_text(
            yaml.safe_dump({"payloads": [payload]}, allow_unicode=True), encoding="utf-8"
        )
        index = cve_verifier.load_index()
        index["cves"].append({"id": "CVE-2099-1002", "title": "draft", "gate": "L2", "poc_available": False})
        (self.poc_root / "_index.yml").write_text(yaml.safe_dump(index, allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.assertEqual(catalog.payloads_for_cve("CVE-2099-1002"), [])
        self.assertEqual(len(catalog.payloads_for_cve("CVE-2099-1002", approved_only=False)), 1)
        with database() as db:
            plan = cve_verifier.verification_plan("CVE-2099-1002", db, "AUTH-P", "shop.example.org", "detect")
        self.assertFalse(plan["allowed"])
        self.assertIn("no_detect_payload", plan["reasons"])

    def test_coverage_prioritises_exposed_kev_epss_and_api(self):
        self._import()
        with database(True) as db:
            draft = importer.list_drafts(db, state="draft", cve_id="CVE-2099-1001")["drafts"][0]
            importer.review_drafts(db, "approver", [draft["id"]], "approve", lab_status="passed", lab_ref="LAB-2")
            rows = [
                ("CVE-2099-1001", "", 0.01, 5.0),
                ("CVE-2099-2001", "", 0.2, 8.0),
                ("CVE-2099-2002", "2026-01-01", 0.05, 7.0),
                ("CVE-2099-2003", "", 0.55, 6.0),
                ("CVE-2099-2004", "", 0.01, 3.0),
            ]
            for ref, kev_date, epss, cvss in rows:
                db.execute(
                    "INSERT INTO intel(ref,updated,title,kev_date,epss,cvss,severity) VALUES(?,?,?,?,?,?,?)",
                    (ref, now(), ref + " title", kev_date, epss, cvss, "high"),
                )
            db.execute(
                "INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,evidence,owner,updated) VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("CVE-2099-2001", "a1", "comp", "p1", "shop.example.org", "open", "high", "sbom", "", now()),
            )
        with database() as db:
            cov = importer.coverage(db, gap_limit=10)
        self.assertEqual(cov["intel"]["total"], 5)
        self.assertEqual(cov["intel"]["with_approved_payload"], 1)
        self.assertEqual(cov["intel"]["exposed"], 1)
        self.assertEqual(cov["intel"]["kev"], 1)
        self.assertEqual(cov["intel"]["epss_high"], 2)
        self.assertEqual(cov["gap_total"], 4)
        order = [gap["cve"] for gap in cov["gaps"]]
        self.assertEqual(order, ["CVE-2099-2001", "CVE-2099-2002", "CVE-2099-2003", "CVE-2099-2004"])
        self.assertEqual([gap["priority"] for gap in cov["gaps"]], ["exposed", "kev", "epss_high", "other"])
        self.assertTrue(cov["gaps"][0]["exposed"])
        self.assertFalse(cov["gaps"][2]["draft_pending"])
        self.assertFalse(cov["gaps"][2]["in_library"])
        self.assertGreaterEqual(cov["drafts"]["pending_cves"], 1)

        client = app.test_client()

        def call(user, method, path, data=None):
            client.set_cookie("atlas", user)
            if method == "GET":
                return client.get("/api/" + path)
            return client.post("/api/" + path, json=data if data is not None else {}, headers=HEAD)

        self.assertEqual(call("viewer", "GET", "cve-poc/coverage").status_code, 200)
        self.assertEqual(call("viewer", "GET", "cve-poc/import/drafts").status_code, 200)
        self.assertEqual(call("viewer", "POST", "cve-poc/import/nuclei", {}).status_code, 403)
        self.assertEqual(call("viewer", "POST", "cve-poc/import/review", {}).status_code, 403)
        preview = call("security_analyst", "POST", "cve-poc/import/nuclei", {"source_dir": str(self.source), "dry_run": True})
        self.assertEqual(preview.status_code, 200, preview.data)
        self.assertEqual(preview.json["imported"], 0)
        self.assertEqual(preview.json["duplicates"], 2)
        bad = call("security_analyst", "POST", "cve-poc/import/nuclei", {"source_dir": str(self.tmp / "missing")})
        self.assertEqual(bad.status_code, 400)
        drafts = call("approver", "GET", "cve-poc/import/drafts?state=draft").json["drafts"]
        self.assertEqual(len(drafts), 1)
        denied = call(
            "approver",
            "POST",
            "cve-poc/import/review",
            {"ids": [drafts[0]["id"]], "decision": "approve", "lab_status": "pending"},
        )
        self.assertEqual(denied.status_code, 400)
        approved = call(
            "approver",
            "POST",
            "cve-poc/import/review",
            {"ids": [drafts[0]["id"]], "decision": "approve", "lab_status": "passed", "lab_ref": "LAB-3", "note": "ok"},
        )
        self.assertEqual(approved.status_code, 200, approved.data)
        self.assertEqual(approved.json["approved"], 1)
        listing = call("viewer", "GET", "cve-poc").json
        entry = next(c for c in listing["cves"] if c["id"] == "CVE-2099-1002")
        self.assertGreaterEqual(entry["payload_approved"], 1)
        plan = call(
            "security_analyst",
            "POST",
            "cve-poc/probe/plan",
            {"cve_id": "CVE-2099-1002", "target": "shop.example.org", "authorization_id": "AUTH-P", "mode": "detect"},
        )
        self.assertEqual(plan.status_code, 200, plan.data)
        self.assertTrue(plan.json["allowed"], plan.json)
        self.assertEqual(plan.json["payload_count"], 1)


if __name__ == "__main__":
    unittest.main()
