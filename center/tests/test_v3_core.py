"""v3 core tests: auth/RBAC, graded gates, registry, contracts, CVE library, chains, scheduler."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import database, now

from atlasec.core import scheduler, security
from atlasec.modules.auth import connectors, rbac
from atlasec.modules.web_audit import chain_engine
from atlasec.scanners import contracts, cve_verifier, normalizer, registry, sandbox_runner


def digest_ok(seed="a"):
    return "sha256:" + (seed * 64)[:64]


VERIFIED_REGISTRY = {
    "by_id": {
        "nuclei": {
            "id": "nuclei",
            "name": "Nuclei",
            "execution_mode": "sandboxed_active",
            "effective_mode": "sandboxed_active",
            "gate": "L2",
            "allowed_profiles": ["baseline", "cve-detect"],
            "verification_issues": [],
            "version_pin": "3.3.0",
            "source_digest": digest_ok("b"),
        }
    },
    "tools": [],
}
VERIFIED_MATRIX = {
    "cve_candidates": {"gate": "L2", "profiles": ["cve-detect"], "engines": ["nuclei"]},
    "lab_poc": {"gate": "L3", "profiles": ["lab-poc"], "engines": ["nuclei"]},
}


class AuthRbacTests(unittest.TestCase):
    def test_roles_and_permissions(self):
        self.assertEqual(rbac.role_for_groups(["atlas-security"]), "security_analyst")
        self.assertEqual(rbac.role_for_groups(["unknown-group"]), "viewer")
        self.assertEqual(rbac.role_for_groups(["atlas-viewers", "atlas-admins"]), "admin")
        self.assertTrue(rbac.can("admin", "anything"))
        self.assertTrue(rbac.can("security_analyst", "campaign:create"))
        self.assertFalse(rbac.can("viewer", "campaign:create"))
        self.assertFalse(rbac.can("unknown", "auth:read"))
        self.assertFalse(rbac.can("operator", ""))

    def test_connectors(self):
        ident = connectors.oidc_identity(
            {"iss": "https://idp.example", "aud": ["atlas"], "sub": "u-1", "email": "a@example.org", "groups": ["atlas-security"]},
            allowed_issuer="https://idp.example",
            allowed_audience="atlas",
        )
        self.assertEqual(ident.role, "security_analyst")
        self.assertEqual(ident.username, "a@example.org")
        with self.assertRaises(connectors.AuthError):
            connectors.oidc_identity({"iss": "https://evil", "sub": "u"}, allowed_issuer="https://idp.example")
        with self.assertRaises(connectors.AuthError):
            connectors.oidc_identity({"iss": "https://idp.example", "aud": "other", "sub": "u"}, allowed_audience="atlas")
        ldap = connectors.ldap_identity(
            "cn=alice,ou=users,dc=example,dc=org",
            "alice",
            ["cn=atlas-operators,ou=groups,dc=example,dc=org", "cn=other,ou=groups,dc=elsewhere,dc=org"],
            "dc=example,dc=org",
        )
        self.assertEqual(ldap.role, "operator")
        self.assertEqual(ldap.groups, ["atlas-operators"])
        with self.assertRaises(connectors.AuthError):
            connectors.ldap_identity("cn=x,dc=other", "x", [], "dc=example,dc=org")
        saml = connectors.saml_identity({"uid": "bob", "roles": "atlas-approvers"}, name_id="bob")
        self.assertEqual(saml.role, "approver")
        self.assertEqual(connectors.saml_identity({"uid": "eve", "groups": ["root"]}).role, "viewer")


class GateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(security, "now", side_effect=lambda: 1_800_000_000))
        self.db = __import__("sqlite3").connect(":memory:")
        self.db.row_factory = __import__("sqlite3").Row
        security.ensure_schema(self.db)
        self.ts = 1_800_000_000

    def auth(self, auth_id="AUTH-1", env="production", targets=None, actor="alice", approved="bob"):
        return security.register_authorization(
            self.db,
            actor,
            {
                "id": auth_id,
                "project": "p1",
                "targets": targets or ["shop.example.org"],
                "environment": env,
                "written_ref": "WO-2026-001",
                "approved_by": approved,
                "expires_at": self.ts + 3600,
            },
        )

    def test_register_validation(self):
        with self.assertRaises(security.ScopeError):
            self.auth(approved="alice")
        # 私网/回环目标随台账配置直接登记：信任边界＝授权范围。
        priv = self.auth("AUTH-PRIV", targets=["10.0.0.1"])
        self.assertEqual(priv["targets"], ["10.0.0.1"])
        self.assertEqual(
            self.auth("AUTH-STG", env="staging", targets=["127.0.0.1"])["environment"], "staging"
        )
        lab = self.auth("AUTH-LAB", env="lab", targets=["127.0.0.1", "*.lab.example.org"])
        self.assertEqual(lab["environment"], "lab")
        self.assertEqual(self.auth()["id"], "AUTH-1")

    def test_authorize_action_fail_closed(self):
        self.auth()
        allow = security.authorize_action(self.db, "AUTH-1", "shop.example.org", "recon", gate="L2")
        self.assertTrue(allow["allowed"])
        self.assertEqual(allow["reason"], "authorized_non_destructive")
        self.assertFalse(security.authorize_action(self.db, "", "shop.example.org", "recon")["allowed"])
        self.assertFalse(security.authorize_action(self.db, "AUTH-1", "other.example.org", "recon")["allowed"])
        self.assertEqual(security.authorize_action(self.db, "AUTH-1", "shop.example.org", "recon")["reason"], "authorized_non_destructive")
        self.assertEqual(security.authorize_action(self.db, "AUTH-1", "shop.example.org", "unknown")["reason"], "unknown_action")
        self.assertEqual(security.authorize_action(self.db, "AUTH-1", "shop.example.org", "recon", gate="L3")["reason"], "gate_mismatch")
        self.assertTrue(security.authorize_action(self.db, "", "x", "import")["allowed"])
        poc = security.authorize_action(self.db, "AUTH-1", "shop.example.org", "poc", gate="L3")
        self.assertTrue(poc["allowed"])
        self.assertEqual(poc["reason"], "l3_direct_pass")
        for action in ("chain_reproduce", "exploit"):
            deep = security.authorize_action(self.db, "AUTH-1", "shop.example.org", action, gate="L3")
            self.assertTrue(deep["allowed"])
            self.assertEqual(deep["reason"], "l3_direct_pass")
        self.auth("AUTH-PRIV", targets=["10.0.0.1"])
        inner = security.authorize_action(self.db, "AUTH-PRIV", "10.0.0.1", "recon", gate="L2")
        self.assertTrue(inner["allowed"])
        self.assertEqual(inner["reason"], "authorized_non_destructive")
        security.revoke_authorization(self.db, "AUTH-1", "carol")
        self.assertEqual(security.authorize_action(self.db, "AUTH-1", "shop.example.org", "recon")["reason"], "authorization_revoked")

    def test_l3_direct_pass_and_manual_ledger(self):
        self.auth("AUTH-LAB", env="lab", targets=["127.0.0.1"])
        for action in ("poc", "chain_reproduce", "exploit"):
            decision = security.authorize_action(self.db, "AUTH-LAB", "127.0.0.1", action, gate="L3")
            self.assertTrue(decision["allowed"])
            self.assertEqual(decision["reason"], "l3_direct_pass")
        # 审批台账仅作手工/历史记录：双人确认与自批限制仍在。
        rid = security.request_l3(self.db, "alice", "AUTH-LAB", "127.0.0.1", "exploit")
        with self.assertRaises(security.ScopeError):
            security.decide_l3(self.db, rid, "alice", True)
        security.decide_l3(self.db, rid, "bob", True)
        security.decide_l3(self.db, rid, "carol", True)
        req = security.get_l3_request(self.db, rid)
        self.assertEqual(req["state"], "approved")
        self.assertEqual(len(req["approvers"]), 2)
        with self.assertRaises(security.ScopeError):
            security.request_l3(self.db, "alice", "AUTH-LAB", "10.9.9.9", "exploit")
        with self.assertRaises(security.ScopeError):
            security.request_l3(self.db, "alice", "AUTH-LAB", "127.0.0.1", "recon")

    def test_redaction_helpers(self):
        self.assertEqual(security.mask_ip("203.0.113.42"), "203.0.113.0/24")
        self.assertEqual(security.mask_ip("2001:db8:1234:5678::1"), "2001:db8:1234::/48")
        text = security.redact_text("Authorization: Bearer abc123 ip 198.51.100.7 /x?token=1")
        self.assertNotIn("abc123", text)
        self.assertNotIn("198.51.100.7", text)
        self.assertNotIn("token=1", text)
        out = security.redact_structure({"cookie": "s=1", "nested": {"password": "p", "path": "/a?b=1", "ip": "198.51.100.7"}})
        self.assertEqual(out["cookie"], "***")
        self.assertEqual(out["nested"]["password"], "***")
        self.assertNotIn("198.51.100.7", out["nested"]["ip"])


class RegistryTests(unittest.TestCase):
    def test_registry_fail_closed_and_matrix(self):
        reg = registry.load_registry()
        self.assertEqual(len(reg["tools"]), 22)
        by_id = reg["by_id"]
        self.assertEqual(by_id["metasploit"]["gate"], "L3")
        self.assertEqual(by_id["metasploit"]["execution_mode"], "lab_only")
        # Unverified placeholder pins must never stay sandboxed_active.
        for tool in reg["tools"]:
            if tool["execution_mode"] in ("sandboxed_active", "api_import", "lab_only"):
                self.assertNotEqual(tool["effective_mode"], tool["execution_mode"], tool["id"])
                self.assertIn(tool["effective_mode"], ("report_import", "disabled"))
        matrix = registry.load_matrix()
        audit_info = registry.startup_audit(reg, matrix)
        self.assertEqual(audit_info["tools"], 22)
        self.assertEqual(audit_info["invalid_capabilities"], [])
        self.assertEqual(audit_info["verified"], [])
        self.assertEqual(registry.select_engines("nope", registry=reg, matrix=matrix), [])
        selected = registry.select_engines("sqli", profile="readonly-check", gate="L2", registry=reg, matrix=matrix)
        self.assertEqual([s["id"] for s in selected], ["sqlmap"])
        self.assertEqual(selected[0]["effective_mode"], "report_import")
        self.assertEqual(registry.select_engines("sqli", profile="wrong", registry=reg, matrix=matrix), [])
        # 任务门禁可高于能力档：L3 任务可选 L2 引擎；低于能力档才拒绝。
        self.assertEqual(
            [s["id"] for s in registry.select_engines("sqli", gate="L3", registry=reg, matrix=matrix)],
            ["sqlmap"],
        )
        self.assertEqual(registry.select_engines("auxiliary_scan", gate="L2", registry=reg, matrix=matrix), [])

    def test_verified_registry_evaluation(self):
        tool = {
            "id": "nuclei",
            "execution_mode": "sandboxed_active",
            "modes": ["sandboxed_active"],
            "version_pin": "3.3.0",
            "source_digest": digest_ok("c"),
            "license_review": "approved",
            "gate": "L2",
        }
        evaluated = registry.evaluate(tool)
        self.assertEqual(evaluated["effective_mode"], "sandboxed_active")
        self.assertEqual(evaluated["verification_issues"], [])
        bad = registry.evaluate(dict(tool, license_review="unknown"))
        self.assertNotEqual(bad["effective_mode"], "sandboxed_active")
        lab_bad = registry.evaluate(dict(tool, execution_mode="lab_only", modes=["lab_only"], gate="L2"))
        self.assertEqual(lab_bad["effective_mode"], "disabled")
        self.assertIn("lab_only_requires_l3", lab_bad["verification_issues"])
        l3 = registry.evaluate(dict(tool, gate="L3"))
        self.assertEqual(l3["effective_mode"], "sandboxed_active")


class ContractsNormalizerTests(unittest.TestCase):
    def test_task_validation(self):
        base = dict(
            task_id="T-1",
            project="p",
            asset_id="a-1",
            target="https://shop.example.org",
            capability="cve_candidates",
            engine="nuclei",
            gate="L2",
            authorization_id="AUTH-1",
        )
        contracts.ScanTask(**base).validate()
        with self.assertRaises(contracts.ContractError):
            contracts.ScanTask(**dict(base, authorization_id="")).validate()
        contracts.ScanTask(**dict(base, gate="L3", parameters={})).validate()
        contracts.ScanTask(**dict(base, gate="L3", parameters={"sandbox": True})).validate()
        with self.assertRaises(contracts.ContractError):
            contracts.ScanTask(**dict(base, parameters={"cookie": "x"})).validate()
        with self.assertRaises(contracts.ContractError):
            contracts.ScanTask(**dict(base, gate="L9")).validate()

    def test_normalizer_and_fingerprint(self):
        ctx = {"project": "p", "asset_id": "a-1", "engine": "nuclei", "target": "https://shop.example.org", "version": "3.3.0", "digest": digest_ok("d"), "gate": "L2"}
        raw = {
            "rule_id": "sqli-1",
            "path": "/orders/1?id=1",
            "param": "id",
            "name": "SQL Injection in id",
            "severity": "high",
            "cwe": "CWE-89",
            "cookie": "session=secret",
            "raw_body": "secret-body",
            "evidence": "Authorization: Bearer abc 198.51.100.9",
            "cves": ["CVE-2016-2183", "bad"],
        }
        first = normalizer.normalize_finding(dict(raw), ctx)
        self.assertEqual(first["severity"], "critical")
        self.assertEqual(first["cwe"], "CWE-89")
        self.assertEqual(first["verification_state"], "suspected")
        self.assertNotIn("secret", str(first))
        self.assertNotIn("198.51.100.9", str(first))
        self.assertEqual(first["fingerprint"], normalizer.fingerprint("p", "a-1", "nuclei", "sqli-1", "/orders/1", "id"))
        self.assertEqual(first["cve_refs"][0]["id"], "CVE-2016-2183")
        self.assertEqual(len(first["cve_refs"]), 1)
        confirmed = normalizer.normalize_finding(dict(raw, verification_state="confirmed"), ctx)
        self.assertEqual(confirmed["verification_state"], "suspected")
        with_ref = normalizer.normalize_finding(dict(raw, verification_state="confirmed"), dict(ctx, evidence_refs=["lab:1"]))
        self.assertEqual(with_ref["verification_state"], "confirmed")
        merged = normalizer.merge_duplicates([first, with_ref])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["verification_state"], "confirmed")
        with self.assertRaises(contracts.ContractError):
            normalizer.normalize_finding({"name": "no rule"}, ctx)

    def test_finding_confirmed_requires_evidence(self):
        record = contracts.FindingRecord(
            project="p",
            asset_id="a-1",
            engine="zap",
            rule_id="r1",
            normalized_path="/",
            fingerprint="f" * 64,
            verification_state="confirmed",
            evidence_refs=["inference:abc"],
        )
        with self.assertRaises(contracts.ContractError):
            record.validate()
        record.evidence_refs = ["lab:1"]
        record.validate()


class SandboxRunnerTests(unittest.TestCase):
    def setUp(self):
        import sqlite3

        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        security.ensure_schema(self.db)
        with patch.object(security, "now", return_value=1_800_000_000):
            security.register_authorization(
                self.db,
                "alice",
                {
                    "id": "AUTH-1",
                    "project": "p",
                    "targets": ["shop.example.org"],
                    "environment": "production",
                    "written_ref": "WO-1",
                    "approved_by": "bob",
                    "expires_at": 1_800_003_600,
                },
            )

    def task(self, **kw):
        base = dict(
            task_id="T-1",
            project="p",
            asset_id="a-1",
            target="https://shop.example.org",
            capability="cve_candidates",
            engine="nuclei",
            profile="cve-detect",
            gate="L2",
            authorization_id="AUTH-1",
        )
        base.update(kw)
        return contracts.ScanTask(**base)

    def test_fail_closed_on_unverified_registry(self):
        with patch.object(security, "now", return_value=1_800_000_000):
            plan = sandbox_runner.plan_task(self.task(), db=self.db)
        self.assertFalse(plan["allowed"])
        self.assertIn("engine_not_active:report_import", plan["reasons"])
        self.assertIn("engine_artifact_unverified", plan["reasons"])

    def test_allowed_plan_and_executor_guard(self):
        with patch.object(security, "now", return_value=1_800_000_000):
            plan = sandbox_runner.plan_task(
                self.task(), db=self.db, registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX
            )
            self.assertTrue(plan["allowed"], plan["reasons"])
            self.assertEqual(plan["argv"][0], "nuclei")
            with self.assertRaises(RuntimeError):
                sandbox_runner.execute_task(
                    self.task(), self.db, None, registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX
                )
            result = sandbox_runner.execute_task(
                self.task(), self.db, lambda p: {"ok": True, "argv": p["argv"]},
                registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX,
            )
            self.assertTrue(result["ok"])
            denied = sandbox_runner.plan_task(
                self.task(authorization_id="AUTH-X"), db=self.db,
                registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX,
            )
            self.assertFalse(denied["allowed"])
            self.assertIn("authorization_not_found", denied["reasons"])
            with self.assertRaises(contracts.ContractError):
                sandbox_runner.plan_task(
                    self.task(parameters={"limits": {"memory_mb": 999999}}), db=self.db,
                    registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX,
                )
        with self.assertRaises(contracts.ContractError):
            sandbox_runner.plan_task(
                self.task(parameters={"limits": {"privileged": True}}), db=self.db,
                registry=VERIFIED_REGISTRY, matrix=VERIFIED_MATRIX,
            )
        self.assertEqual(sandbox_runner.sandbox_environment_ok(["/nonexistent/atlasec-test.sock"]), [])


class CveLibraryTests(unittest.TestCase):
    def setUp(self):
        import sqlite3

        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        security.ensure_schema(self.db)
        with patch.object(security, "now", return_value=1_800_000_000):
            security.register_authorization(
                self.db,
                "alice",
                {
                    "id": "AUTH-P",
                    "project": "p",
                    "targets": ["shop.example.org"],
                    "environment": "production",
                    "written_ref": "WO-1",
                    "approved_by": "bob",
                    "expires_at": 1_800_003_600,
                },
            )
            security.register_authorization(
                self.db,
                "alice",
                {
                    "id": "AUTH-LAB",
                    "project": "p",
                    "targets": ["127.0.0.1"],
                    "environment": "lab",
                    "written_ref": "WO-LAB",
                    "approved_by": "bob",
                    "expires_at": 1_800_003_600,
                },
            )

    def test_library_integrity_and_planning(self):
        report = cve_verifier.integrity_report()
        self.assertTrue(report["ok"], report["errors"])
        cves = cve_verifier.list_cves()
        self.assertEqual(cves[0]["id"], "CVE-2016-2183")
        self.assertTrue(cves[0]["complete"])
        with self.assertRaises(ValueError):
            cve_verifier.load_cve("../etc/passwd")
        with self.assertRaises(ValueError):
            cve_verifier.load_cve("CVE-2099-99999")
        with patch.object(security, "now", return_value=1_800_000_000):
            denied = cve_verifier.verification_plan("CVE-2016-2183", self.db, "", "shop.example.org", "detect")
            self.assertFalse(denied["allowed"])
            self.assertEqual(denied["reasons"], ["missing_authorization"])
            allowed = cve_verifier.verification_plan("CVE-2016-2183", self.db, "AUTH-P", "shop.example.org", "detect")
            self.assertTrue(allowed["allowed"])
            self.assertEqual(allowed["gate"], "L2")
            no_poc = cve_verifier.verification_plan("CVE-2016-2183", self.db, "AUTH-LAB", "127.0.0.1", "poc")
            self.assertFalse(no_poc["allowed"])
            self.assertEqual(no_poc["reasons"], ["poc_not_available"])
        with self.assertRaises(ValueError):
            cve_verifier.verification_plan("CVE-2016-2183", self.db, "AUTH-P", "shop.example.org", "exploit")

    def test_payload_safety_check_detects_bad_marker(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "CVE-2099-0001" / "payloads").mkdir(parents=True)
        (root / "_index.yml").write_text("schema: 1\ncves:\n  - id: CVE-2099-0001\n", encoding="utf-8")
        (root / "CVE-2099-0001" / "payloads" / "bad.txt").write_text("no marker http://evil.example.org/oob", encoding="utf-8")
        with patch.dict(os.environ, {"ATLAS_CVE_POC": str(root)}):
            report = cve_verifier.integrity_report()
        self.assertFalse(report["ok"])
        self.assertTrue(any("missing_marker" in e for e in report["errors"]))
        self.assertTrue(any("external_oob" in e for e in report["errors"]))


class ChainTests(unittest.TestCase):
    def test_chain_evaluation_never_overclaims(self):
        chains = chain_engine.list_chains()
        self.assertTrue(chains)
        chain = chain_engine.load_chain(chains[0]["id"])
        self.assertTrue(chain_engine.validate_chain(chain)["valid"])
        refs = [s["ref"] for s in chain["steps"]]
        result = chain_engine.evaluate_chain(chain, {ref: {"state": "observed", "evidence_refs": ["lab:1"]} for ref in refs})
        self.assertEqual(result["conclusion"], "observed")
        self.assertTrue(result["reachable_candidate"])
        self.assertFalse(result["auto_executed"])
        self.assertEqual(result["sandbox_reproduction"], "requires_l3")
        # confirmed without real evidence degrades to inferred
        weak = chain_engine.evaluate_chain(chain, {ref: {"state": "confirmed", "evidence_refs": ["inference:x"]} for ref in refs})
        self.assertEqual(weak["conclusion"], "inferred")
        self.assertFalse(weak["reachable_candidate"])
        stopped = chain_engine.evaluate_chain(chain, {refs[0]: {"state": "needs_authorization"}})
        self.assertEqual(stopped["conclusion"], "needs_authorization")
        self.assertIn("未测试", chain_engine.evaluate_chain(chain, {})["statement"])
        self.assertEqual(chain_engine.evaluate_chain(chain, {ref: "observed" for ref in refs})["conclusion"], "observed")
        graph = chain_engine.graph(chain, result)
        self.assertEqual(len(graph["nodes"]), len(refs))
        self.assertEqual(len(graph["edges"]), max(0, len(refs) - 1))
        with self.assertRaises(ValueError):
            chain_engine.evaluate_chain({"id": "x"}, {})
        with self.assertRaises(ValueError):
            chain_engine.load_chain("nope")


class SchedulerTests(unittest.TestCase):
    def test_priority_backoff_and_breaker(self):
        q = scheduler.TaskQueue(base_backoff=2, max_backoff=10, breaker_threshold=2, breaker_cooldown=30)
        q.submit("low", priority=5, now_ts=0)
        q.submit("high", priority=1, now_ts=0)
        with self.assertRaises(ValueError):
            q.submit("low", now_ts=0)
        first = q.lease("w1", now_ts=0)
        self.assertEqual(first["id"], "high")
        self.assertEqual(q.fail("high", "boom", now_ts=0), "queued")
        self.assertEqual(q.lease("w1", now_ts=0)["id"], "low")
        self.assertIsNone(q.lease("w2", now_ts=0))
        self.assertEqual(q.lease("w1", now_ts=2)["id"], "high")
        q.ack("high")
        self.assertEqual(q.counts(), {"done": 1, "leased": 1})
        # lease expiry requeues
        self.assertEqual(q.lease("w2", now_ts=61)["id"], "low")
        # breaker opens after threshold
        q.breaker_failure("nuclei", now_ts=0)
        q.breaker_failure("nuclei", now_ts=0)
        self.assertTrue(q.breaker_state("nuclei", now_ts=1)["open"])
        q.breaker_success("nuclei")
        self.assertFalse(q.breaker_state("nuclei", now_ts=1)["open"])
        q.submit("dead", priority=1, max_retries=1, now_ts=0)
        q.lease("w1", now_ts=0)
        self.assertEqual(q.fail("dead", "x", now_ts=0), "dead")


if __name__ == "__main__":
    unittest.main()
