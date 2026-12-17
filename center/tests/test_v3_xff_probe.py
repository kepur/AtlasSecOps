"""Active XFF/CDN probe tests: authorization gates, edge validation, batch limits, stop rules."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store

from atlasec.core import security
from atlasec.core.db import asset_id, get as get_setting
from atlasec.modules.cdn_xff import active_probe, batch_verify, pools


def _cloudflare_edges(db, count):
    nets = pools.networks(db, "cloudflare")
    return [str(net.network_address + 1) for net in nets[:count]]


class ActiveProbeBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES=""))
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "xffprobe.sqlite"))
        store.init()
        self.c = app.test_client()
        with database(True) as db:
            for user, role in (
                ("admin", "admin"),
                ("viewer", "viewer"),
                ("security_analyst", "security_analyst"),
                ("approver", "approver"),
            ):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, role, now() + 3600),
                )

    def make_auth(self, auth_id="AUTH-P", env="production", targets=None, project="p1"):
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

    def call(self, user, method, path, data=None):
        self.c.set_cookie("atlas", user)
        if method == "GET":
            return self.c.get("/api/" + path)
        return self.c.post("/api/" + path, json=data if data is not None else {}, headers=HEAD)


class ActiveProbeGateTests(ActiveProbeBase):
    def test_plan_requires_active_authorization_and_scope(self):
        with database(True) as db:
            edges = _cloudflare_edges(db, 1)
            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.build_plan(
                    db,
                    "analyst",
                    {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": edges},
                )
            self.assertEqual(ctx.exception.decision["reason"], "authorization_not_found")
            self.assertFalse(ctx.exception.decision["allowed"])

        self.make_auth()
        with database(True) as db:
            edges = _cloudflare_edges(db, 1)
            plan = active_probe.build_plan(
                db,
                "analyst",
                {"authorization_id": "AUTH-P", "target": "https://shop.example.org", "edge_ips": edges},
            )
            self.assertTrue(plan["gate"]["allowed"])
            self.assertEqual(plan["gate"]["gate"], "L2")
            self.assertEqual(plan["gate"]["reason"], "authorized_non_destructive")
            self.assertEqual(plan["target"], "shop.example.org")

            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.build_plan(
                    db,
                    "analyst",
                    {"authorization_id": "AUTH-P", "target": "other.example.org", "edge_ips": edges},
                )
            self.assertEqual(ctx.exception.decision["reason"], "target_out_of_scope")

            security.revoke_authorization(db, "AUTH-P", "admin")
            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.build_plan(
                    db,
                    "analyst",
                    {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": edges},
                )
            self.assertEqual(ctx.exception.decision["reason"], "authorization_revoked")

    def test_expired_authorization_is_rejected(self):
        self.make_auth("AUTH-E")
        with database(True) as db:
            db.execute("UPDATE authorizations SET expires_at=? WHERE id=?", (now() - 10, "AUTH-E"))
            edges = _cloudflare_edges(db, 1)
            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.build_plan(
                    db,
                    "analyst",
                    {"authorization_id": "AUTH-E", "target": "shop.example.org", "edge_ips": edges},
                )
            self.assertEqual(ctx.exception.decision["reason"], "authorization_expired")


class ActiveProbePlanTests(ActiveProbeBase):
    def test_edges_must_belong_to_official_cdn_pools(self):
        self.make_auth()
        with database(True) as db:
            for bad in (["8.8.8.8"], ["10.0.0.1"], ["127.0.0.1"], ["not-an-ip"]):
                with self.assertRaises(active_probe.ProbeError):
                    active_probe.build_plan(
                        db,
                        "analyst",
                        {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": bad},
                    )
            plan = active_probe.build_plan(
                db,
                "analyst",
                {"authorization_id": "AUTH-P", "target": "shop.example.org", "vendors": ["cloudflare"], "limit": 3},
            )
            self.assertEqual(len(plan["edges"]), 3)
            self.assertTrue(all(e["vendor"] == "cloudflare" for e in plan["edges"]))
            for edge in plan["edges"]:
                self.assertEqual(pools.locate(db, edge["ip"])[0], "cloudflare")
                self.assertEqual(edge["ip_masked"], security.mask_ip(edge["ip"]))
                self.assertIn(edge["network"], json.dumps(plan))
            with self.assertRaises(active_probe.ProbeError):
                active_probe.build_plan(
                    db,
                    "analyst",
                    {"authorization_id": "AUTH-P", "target": "shop.example.org", "vendors": ["nope"]},
                )
            # explicit duplicate is deduplicated and batch size is capped
            many = _cloudflare_edges(db, 12)
            capped = active_probe.build_plan(
                db,
                "analyst",
                {
                    "authorization_id": "AUTH-P",
                    "target": "shop.example.org",
                    "edge_ips": many + many[:2],
                    "limit": 99,
                },
            )
            self.assertLessEqual(len(capped["edges"]), active_probe.MAX_NODES)
            self.assertEqual(len({e["ip"] for e in capped["edges"]}), len(capped["edges"]))

    def test_asset_dns_answers_supply_edges(self):
        self.make_auth()
        with database(True) as db:
            edge = _cloudflare_edges(db, 1)[0]
            db.execute(
                "INSERT INTO observations VALUES(?,?,?)",
                ("a-1", now(), json.dumps({"dnsAnswers": ["8.8.8.8", edge], "cdn": "cloudflare"})),
            )
            plan = active_probe.build_plan(
                db,
                "analyst",
                {"authorization_id": "AUTH-P", "target": "shop.example.org", "asset_id": "a-1"},
            )
            self.assertEqual([e["ip"] for e in plan["edges"]], [edge])

    def test_plan_shape_and_option_validation(self):
        self.make_auth()
        with database(True) as db:
            edges = _cloudflare_edges(db, 1)
            plan = active_probe.build_plan(
                db,
                "analyst",
                {
                    "authorization_id": "AUTH-P",
                    "target": "shop.example.org",
                    "edge_ips": edges,
                    "headers": ["X-Forwarded-For", "Forwarded"],
                    "interval_ms": 100,
                },
            )
            self.assertTrue(plan["plan_id"].startswith("XFFP-"))
            self.assertEqual(plan["method"], "GET")
            self.assertEqual(plan["path"], "/")
            self.assertTrue(plan["dry_run"])
            self.assertEqual(plan["headers"], ["X-Forwarded-For", "Forwarded"])
            self.assertEqual(len(plan["cases"]), 2)
            self.assertEqual(plan["limits"]["interval_ms"], 100)
            self.assertEqual(plan["limits"]["max_requests"], 2)
            self.assertTrue(plan["stop_rules"])
            self.assertIn("198.51.100.0/24", json.dumps(plan["cases"]))
            for bad in (
                {"scheme": "ftp"},
                {"path": "/a?b=1"},
                {"path": "/../secret"},
                {"path": "relative"},
                {"port": 70000},
                {"headers": ["X-Evil"]},
                {"headers": []},
            ):
                payload = {
                    "authorization_id": "AUTH-P",
                    "target": "shop.example.org",
                    "edge_ips": edges,
                    **bad,
                }
                with self.assertRaises(active_probe.ProbeError, msg=str(bad)):
                    active_probe.build_plan(db, "analyst", payload)


class ActiveProbeExecuteTests(ActiveProbeBase):
    def _plan(self, db, **extra):
        edges = _cloudflare_edges(db, extra.pop("node_count", 1))
        return active_probe.build_plan(
            db,
            "analyst",
            {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": edges, **extra},
        )

    def test_requires_confirm_and_rechecks_gate_at_execution(self):
        self.make_auth()
        calls = []

        def sender(request):
            calls.append(request)
            return {"status": 200, "headers": {}, "body": "ok"}

        with database(True) as db:
            plan = self._plan(db)
            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.execute_plan(db, "analyst", {"plan": plan}, sender=sender)
            self.assertIn("confirm", str(ctx.exception))
            self.assertEqual(calls, [])

            security.revoke_authorization(db, "AUTH-P", "admin")
            with self.assertRaises(active_probe.ProbeError) as ctx:
                active_probe.execute_plan(db, "analyst", {"plan": plan, "confirm": True}, sender=sender)
            self.assertEqual(ctx.exception.decision["reason"], "authorization_revoked")
            self.assertEqual(calls, [])

            # tampered plan target / edge is rejected even with a fresh authorization
            self.make_auth("AUTH-P2", targets=["shop.example.org"])
            for tampered in (
                {**plan, "authorization_id": "AUTH-P2", "target": "other.example.org"},
                {**plan, "authorization_id": "AUTH-P2", "edges": [{"ip": "8.8.8.8"}]},
                {**plan, "authorization_id": "AUTH-P2", "edges": []},
            ):
                with self.assertRaises(active_probe.ProbeError):
                    active_probe.execute_plan(db, "analyst", {"plan": tampered, "confirm": True}, sender=sender)
            self.assertEqual(calls, [])

    def test_batch_headers_host_binding_and_rate_limit(self):
        self.make_auth()
        calls = []
        sleeps = []

        def sender(request):
            calls.append(request)
            return {"status": 200, "headers": {"Server": "cloudflare"}, "body": "hello"}

        with database(True) as db:
            plan = self._plan(db, node_count=2, headers=["X-Forwarded-For", "CF-Connecting-IP"], interval_ms=250)
            result = active_probe.execute_plan(
                db,
                "analyst",
                {"plan": plan, "confirm": True},
                sender=sender,
                sleep=sleeps.append,
            )
            self.assertEqual(result["requests_sent"], 4)
            self.assertEqual(len(calls), 4)
            self.assertEqual(len(sleeps), 3)
            self.assertAlmostEqual(sleeps[0], 0.25)
            seen_headers = set()
            for request in calls:
                self.assertEqual(request["host"], "shop.example.org")
                self.assertEqual(request["scheme"], "https")
                self.assertEqual(request["port"], 443)
                self.assertEqual(request["path"], "/")
                self.assertEqual(len(request["headers"]), 1)
                seen_headers.update(request["headers"])
            self.assertEqual(seen_headers, {"X-Forwarded-For", "CF-Connecting-IP"})
            self.assertEqual({r["edge"]["vendor"] for r in result["results"]}, {"cloudflare"})
            self.assertEqual(result["conclusion"], "needs_evidence")
            self.assertFalse(result["stop"])
            self.assertTrue(result["sanitized"])
            for edge in plan["edges"]:
                self.assertNotIn(edge["ip"], json.dumps(result))

    def test_reflection_is_inferred_not_confirmed_and_app_log_confirms(self):
        self.make_auth()

        def reflected(request):
            value = list(request["headers"].values())[0]
            return {"status": 200, "headers": {}, "body": f"client ip: {value}"}

        with database(True) as db:
            plan = self._plan(db, headers=["X-Forwarded-For"])
            inferred = active_probe.execute_plan(
                db,
                "analyst",
                {"plan": plan, "confirm": True},
                sender=reflected,
                sleep=lambda _: None,
            )
            self.assertEqual(inferred["conclusion"], "xff_reflection_candidate")
            self.assertEqual(inferred["confidence"], "inferred")
            self.assertFalse(inferred["stop"])
            self.assertEqual(inferred["reflected_count"], 1)

            confirmed = active_probe.execute_plan(
                db,
                "analyst",
                {
                    "plan": plan,
                    "confirm": True,
                    "app_logs": [{"injected": "198.51.100.11", "app_client": "198.51.100.11"}],
                },
                sender=reflected,
                sleep=lambda _: None,
            )
            self.assertEqual(confirmed["conclusion"], "xff_spoofable")
            self.assertEqual(confirmed["confidence"], "observed")
            self.assertEqual(confirmed["app_log_matched"], 1)

            rejected = active_probe.execute_plan(
                db,
                "analyst",
                {
                    "plan": plan,
                    "confirm": True,
                    "app_logs": [{"injected": "198.51.100.11", "app_client": "203.0.113.9"}],
                },
                sender=lambda request: {"status": 200, "headers": {}, "body": "ok"},
                sleep=lambda _: None,
            )
            self.assertEqual(rejected["conclusion"], "not_spoofable")
            self.assertEqual(rejected["confidence"], "inferred")

    def test_internal_address_stops_batch_and_masks_evidence(self):
        self.make_auth()

        def sender(request):
            return {"status": 302, "headers": {"Location": "http://10.20.30.40/internal"}, "body": ""}

        with database(True) as db:
            plan = self._plan(db, node_count=2)
            result = active_probe.execute_plan(
                db,
                "analyst",
                {"plan": plan, "confirm": True},
                sender=sender,
                sleep=lambda _: None,
            )
            self.assertTrue(result["stop"])
            self.assertEqual(result["stop_reason"], "internal_boundary_reached")
            self.assertEqual(result["conclusion"], "needs_authorization")
            self.assertEqual(result["requests_sent"], 1)
            self.assertEqual(result["internal_addresses_masked"], ["10.20.30.0/24"])
            self.assertNotIn("10.20.30.40", json.dumps(result))
            self.assertNotIn("10.20.30.40", json.dumps(result["results"]))

            metadata = active_probe.execute_plan(
                db,
                "analyst",
                {"plan": self._plan(db, headers=["X-Forwarded-For"]), "confirm": True},
                sender=lambda request: {"status": 200, "headers": {}, "body": "fetch http://169.254.169.254/latest"},
                sleep=lambda _: None,
            )
            self.assertTrue(metadata["stop"])
            self.assertIn("169.254.169.0/24", metadata["internal_addresses_masked"])
            self.assertNotIn("169.254.169.254", json.dumps(metadata))

    def test_transport_errors_are_recorded_and_never_raise(self):
        self.make_auth()

        def broken(request):
            raise OSError("connection refused")

        with database(True) as db:
            plan = self._plan(db, headers=["X-Forwarded-For"])
            result = active_probe.execute_plan(
                db, "analyst", {"plan": plan, "confirm": True}, sender=broken, sleep=lambda _: None
            )
            self.assertEqual(result["requests_sent"], 1)
            self.assertEqual(result["results"][0]["error"], "OSError")
            self.assertEqual(result["conclusion"], "not_tested")
            self.assertFalse(result["stop"])


class ActiveProbeApiTests(ActiveProbeBase):
    def _make_auth(self):
        r = self.call(
            "admin",
            "POST",
            "authorizations",
            {
                "id": "AUTH-P",
                "project": "p1",
                "targets": ["shop.example.org"],
                "environment": "production",
                "written_ref": "WO-2026-1",
                "approved_by": "bob",
                "expires_at": now() + 3600,
            },
        )
        self.assertEqual(r.status_code, 200, r.data)

    def test_api_rbac_gate_and_execute_with_injected_sender(self):
        with database() as db:
            edge = _cloudflare_edges(db, 1)[0]
        self.assertEqual(
            self.call(
                "viewer",
                "POST",
                "cdn-xff/probe/plan",
                {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": [edge]},
            ).status_code,
            403,
        )
        denied = self.call(
            "security_analyst",
            "POST",
            "cdn-xff/probe/plan",
            {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": [edge]},
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json["decision"]["reason"], "authorization_not_found")
        self._make_auth()
        planned = self.call(
            "security_analyst",
            "POST",
            "cdn-xff/probe/plan",
            {"authorization_id": "AUTH-P", "target": "shop.example.org", "edge_ips": [edge], "headers": ["X-Forwarded-For"]},
        )
        self.assertEqual(planned.status_code, 200, planned.data)
        plan = planned.json
        self.assertTrue(plan["plan_id"].startswith("XFFP-"))
        no_confirm = self.call("security_analyst", "POST", "cdn-xff/probe/execute", {"plan": plan})
        self.assertEqual(no_confirm.status_code, 400)
        self.assertIn("confirm", no_confirm.json["error"])
        self.assertEqual(self.call("viewer", "POST", "cdn-xff/probe/execute", {"plan": plan, "confirm": True}).status_code, 403)

        def fake_sender(request):
            return {"status": 200, "headers": {"Server": "edge"}, "body": "ok"}

        with patch.object(active_probe, "default_sender", fake_sender):
            done = self.call("security_analyst", "POST", "cdn-xff/probe/execute", {"plan": plan, "confirm": True})
        self.assertEqual(done.status_code, 200, done.data)
        self.assertEqual(done.json["requests_sent"], 1)
        self.assertEqual(done.json["conclusion"], "needs_evidence")
        with database() as db:
            actions = [r[0] for r in db.execute("SELECT action FROM audit WHERE action LIKE '%XFF 伪造探测%'")]
            self.assertTrue(actions)
            self.assertIn("shop.example.org", actions[-1])


class BatchVerifyTests(ActiveProbeBase):
    def _asset(self, project, target, **extra):
        item = {
            "project": project,
            "target": target,
            "kind": "http",
            "managed": True,
            "enabled": True,
            "interval": 300,
            "name": target,
            "category": "",
            "env": "",
            "idc": "",
            "job": "",
            "company": "",
        }
        item.update(extra)
        return item

    def _seed(self, assets, observations=None):
        with database(True) as db:
            db.execute("DELETE FROM revisions")
            db.execute(
                "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
                (now(), "t", json.dumps({asset_id(a): a for a in assets})),
            )
            db.execute("DELETE FROM observations")
            for key, obs in (observations or {}).items():
                db.execute(
                    "INSERT INTO observations VALUES(?,?,?)", (key, now(), json.dumps(obs))
                )

    def _project_assets(self):
        shop = self._asset("p1", "https://shop.example.org/", name="shop")
        api = self._asset("p1", "https://api.example.org/", name="api")
        nocdn = self._asset("p1", "https://nocdn.example.org/", name="nocdn")
        nodns = self._asset("p1", "https://nodns.example.org/", name="nodns")
        other = self._asset("p1", "https://other.example.net/", name="other")
        p2 = self._asset("p2", "https://shop.example.org/", name="p2shop")
        assets = [shop, api, nocdn, nodns, other, p2]
        obs = {
            asset_id(shop): {"dnsAnswers": ["173.245.48.10"], "dnsCanonical": "edge.cdn.cloudflare.net", "cdn": "cloudflare"},
            asset_id(api): {"dnsAnswers": ["173.245.48.11"], "dnsCanonical": "edge.cdn.cloudflare.net", "cdn": "cloudflare"},
            asset_id(nocdn): {"dnsAnswers": ["8.8.8.8"], "dnsCanonical": "origin.example.net"},
            asset_id(nodns): {},
            asset_id(other): {"dnsAnswers": ["173.245.48.12"], "dnsCanonical": "edge.cdn.cloudflare.net"},
            asset_id(p2): {"dnsAnswers": ["173.245.48.13"], "dnsCanonical": "edge.cdn.cloudflare.net"},
        }
        return assets, obs

    def _sender(self, calls):
        def sender(request):
            calls.append(request)
            host = request["host"]
            if host == "shop.example.org":
                if request["headers"]:
                    value = list(request["headers"].values())[0]
                    return {"status": 200, "headers": {}, "body": f"client={value}"}
                return {"status": 403, "headers": {}, "body": "denied"}
            if host == "api.example.org":
                if not request["headers"]:
                    return {"status": 403, "headers": {}, "body": "denied"}
                return {"status": 200, "headers": {}, "body": "ok"}
            return {"status": 200, "headers": {}, "body": "ok"}

        return sender

    def test_batch_four_statuses_passive_excluded_and_decision_evidence(self):
        assets, obs = self._project_assets()
        self._seed(assets, obs)
        with database(True) as db:
            security.register_authorization(
                db,
                "admin",
                {
                    "id": "AUTH-P",
                    "project": "p1",
                    "targets": ["*.example.org"],
                    "environment": "production",
                    "written_ref": "WO-2026-1",
                    "approved_by": "bob",
                    "expires_at": now() + 3600,
                },
            )
        calls = []
        with database(True) as db:
            result = batch_verify.verify_project(
                db,
                "analyst",
                {
                    "project": "p1",
                    "confirm": True,
                    "headers": ["X-Forwarded-For"],
                    "edges_per_domain": 1,
                    "app_logs": {
                        "shop.example.org": [
                            {"injected": "198.51.100.11", "app_client": "198.51.100.11"}
                        ]
                    },
                    "decision_evidence": {
                        "shop.example.org": [
                            {
                                "injected": "198.51.100.11",
                                "policy_expected": "deny",
                                "decision": "allow",
                                "decision_source": "gateway",
                            }
                        ]
                    },
                },
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(result["mode"], "real_cdn_host_binding")
            self.assertEqual(
                result["excluded_passive_sources"],
                ["dns_attribution", "historical_logs", "offline_replay"],
            )
            summary = result["summary"]
            self.assertEqual(summary["total"], 5)
            self.assertEqual(summary["verified"], 1)
            self.assertEqual(summary["insufficient"], 1)
            self.assertEqual(summary["not_covered"], 2)
            self.assertEqual(summary["skipped"], 1)
            self.assertEqual(summary["spoofable_confirmed"], 1)
            self.assertEqual(summary["access_decision_confirmed"], 1)
            self.assertEqual(summary["passive_only_excluded"], 3)
            by_domain = {item["domain"]: item for item in result["items"]}
            self.assertNotIn("p2", {i["project"] for i in result["items"]})
            shop = by_domain["shop.example.org"]
            self.assertEqual(shop["status"], "verified")
            self.assertEqual(shop["reason"], "spoofable_confirmed")
            self.assertEqual(shop["cname"], "edge.cdn.cloudflare.net")
            self.assertTrue(shop["cname_matched"])
            self.assertEqual(shop["cdn_vendor"], "cloudflare")
            self.assertTrue(shop["host_binding"])
            self.assertTrue(shop["counts_as_real_chain"])
            self.assertEqual(shop["conclusion"], "xff_spoofable")
            self.assertTrue(shop["spoofable"])
            self.assertTrue(shop["app_adopted"])
            self.assertTrue(shop["access_decision"]["affected"])
            self.assertTrue(shop["access_decision"]["control_failure_confirmed"])
            self.assertEqual(shop["access_decision"]["signal"], "confirmed_policy_failure")
            self.assertEqual(shop["requests_sent"], 2)
            api = by_domain["api.example.org"]
            self.assertEqual(api["status"], "insufficient")
            self.assertEqual(api["reason"], "no_app_evidence")
            self.assertTrue(api["counts_as_real_chain"])
            self.assertIsNone(api["spoofable"])
            self.assertIsNone(api["app_adopted"])
            self.assertTrue(api["baseline_diff"])
            self.assertTrue(api["access_decision"]["suspected"])
            self.assertIsNone(api["access_decision"]["affected"])
            nocdn = by_domain["nocdn.example.org"]
            self.assertEqual(nocdn["status"], "not_covered")
            self.assertEqual(nocdn["reason"], "no_cdn_edge")
            self.assertFalse(nocdn["counts_as_real_chain"])
            self.assertFalse(nocdn["real_chain_probe_executed"])
            self.assertEqual(nocdn["requests_sent"], 0)
            nodns = by_domain["nodns.example.org"]
            self.assertEqual(nodns["status"], "not_covered")
            self.assertEqual(nodns["reason"], "no_dns_observation")
            other = by_domain["other.example.net"]
            self.assertEqual(other["status"], "skipped")
            self.assertEqual(other["reason"], "target_out_of_scope")
            # masked output and persisted latest run
            raw = json.dumps(result)
            self.assertNotIn("173.245.48.10", raw)
            self.assertNotIn("198.51.100.11", raw)
            latest = batch_verify.latest_run(db, "p1")
            self.assertEqual(latest["batch_id"], result["batch_id"])
            self.assertEqual(latest["summary"]["verified"], 1)
            stored = get_setting(db, "xff_batch_latest", {})
            self.assertIn("p1", stored)
            audit_actions = [
                r[0]
                for r in db.execute("SELECT action FROM audit WHERE action LIKE 'XFF 批量真实链路核验%'")
            ]
            self.assertTrue(audit_actions)
            # passive-only data never promotes a domain to verified
            self.assertEqual(
                [i["domain"] for i in result["items"] if i["status"] == "verified"],
                ["shop.example.org"],
            )

    def test_dry_run_limits_revocation_env_and_budget(self):
        assets, obs = self._project_assets()
        self._seed(assets, obs)
        with database(True) as db:
            with self.assertRaises(batch_verify.BatchError):
                batch_verify.verify_project(db, "analyst", {"project": "p1"})
            security.register_authorization(
                db,
                "admin",
                {
                    "id": "AUTH-P",
                    "project": "p1",
                    "targets": ["*.example.org"],
                    "environment": "production",
                    "written_ref": "WO-2026-1",
                    "approved_by": "bob",
                    "expires_at": now() + 3600,
                },
            )
        calls = []
        with database(True) as db:
            preview = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p1", "dry_run": True, "headers": ["X-Forwarded-For"], "limit": 2},
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(calls, [])
            self.assertTrue(preview["dry_run"])
            self.assertEqual(preview["summary"]["requests_sent"], 0)
            self.assertEqual(
                preview["summary"]["skipped"] + preview["summary"]["not_covered"],
                preview["summary"]["total"],
            )
            planned = [i for i in preview["items"] if i["reason"] == "dry_run_not_executed"]
            self.assertEqual(len(planned), 1)
            self.assertTrue(all(i["plan_id"].startswith("XFFP-") for i in planned))
            self.assertTrue(any(i["reason"] == "batch_limit" for i in preview["items"]))
            self.assertIsNone(batch_verify.latest_run(db, "p1"))

        # budget too small for one domain (1 spoof + 1 baseline)
        with database(True) as db:
            budget = batch_verify.verify_project(
                db,
                "analyst",
                {
                    "project": "p1",
                    "confirm": True,
                    "headers": ["X-Forwarded-For"],
                    "max_total_requests": 1,
                },
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(calls, [])
            budget_reasons = {i["domain"]: i["reason"] for i in budget["items"]}
            self.assertEqual(budget_reasons["api.example.org"], "batch_request_budget")
            self.assertEqual(budget_reasons["shop.example.org"], "batch_request_budget")

            # no authorization in project p2
            no_auth = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p2", "confirm": True, "headers": ["X-Forwarded-For"]},
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(no_auth["items"][0]["status"], "skipped")
            self.assertEqual(no_auth["items"][0]["reason"], "no_authorization")

        # environment mismatch
        staging = self._asset("p1", "https://shop.example.org/", env="staging")
        with database(True) as db:
            db.execute("DELETE FROM revisions")
            db.execute(
                "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
                (now(), "t", json.dumps({asset_id(staging): staging})),
            )
            env_mismatch = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p1", "confirm": True, "headers": ["X-Forwarded-For"]},
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(env_mismatch["items"][0]["reason"], "environment_mismatch")

        # revoked / expired authorizations are skipped, never probed
        self._seed(assets, obs)
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-P'")
        with database(True) as db:
            revoked = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p1", "confirm": True, "headers": ["X-Forwarded-For"]},
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(
                {i["reason"] for i in revoked["items"] if i["domain"] == "shop.example.org"},
                {"authorization_revoked"},
            )
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=0, expires_at=? WHERE id='AUTH-P'", (now() - 5,))
        with database(True) as db:
            expired = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p1", "confirm": True, "headers": ["X-Forwarded-For"]},
                sender=self._sender(calls),
                sleep=lambda _: None,
            )
            self.assertEqual(
                {i["reason"] for i in expired["items"] if i["domain"] == "shop.example.org"},
                {"authorization_expired"},
            )
        self.assertEqual(calls, [])

    def test_internal_boundary_stops_domain_and_masks(self):
        assets, obs = self._project_assets()
        self._seed(assets, obs)
        self.make_auth("AUTH-P", targets=["*.example.org"])

        def sender(request):
            return {"status": 302, "headers": {"Location": "http://10.9.8.7/admin"}, "body": ""}

        with database(True) as db:
            result = batch_verify.verify_project(
                db,
                "analyst",
                {"project": "p1", "confirm": True, "headers": ["X-Forwarded-For"], "asset_ids": [asset_id(assets[0])]},
                sender=sender,
                sleep=lambda _: None,
            )
            item = result["items"][0]
            self.assertEqual(item["status"], "insufficient")
            self.assertEqual(item["reason"], "internal_boundary_reached")
            self.assertTrue(item["stop"])
            self.assertTrue(item["counts_as_real_chain"])
            self.assertEqual(item["requests_sent"], 1)
            self.assertEqual(item["internal_addresses_masked"], ["10.9.8.0/24"])
            self.assertEqual(item["access_decision"]["signal"], "not_assessed")
            self.assertNotIn("10.9.8.7", json.dumps(result))


class BatchVerifyApiTests(ActiveProbeBase):
    def test_api_batch_verify_rbac_flow_and_overview(self):
        shop = {
            "project": "p1",
            "target": "https://shop.example.org/",
            "kind": "http",
            "managed": True,
            "enabled": True,
            "interval": 300,
            "name": "shop",
            "category": "",
            "env": "",
            "idc": "",
            "job": "",
            "company": "",
        }
        key = asset_id(shop)
        with database(True) as db:
            db.execute("DELETE FROM revisions")
            db.execute(
                "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
                (now(), "t", json.dumps({key: shop})),
            )
            db.execute("DELETE FROM observations")
            db.execute(
                "INSERT INTO observations VALUES(?,?,?)",
                (
                    key,
                    now(),
                    json.dumps({"dnsAnswers": ["173.245.48.10"], "dnsCanonical": "edge.cdn.cloudflare.net"}),
                ),
            )
        auth = {
            "id": "AUTH-P",
            "project": "p1",
            "targets": ["shop.example.org"],
            "environment": "production",
            "written_ref": "WO-2026-1",
            "approved_by": "bob",
            "expires_at": now() + 3600,
        }
        self.assertEqual(self.call("admin", "POST", "authorizations", auth).status_code, 200)
        payload = {"project": "p1", "confirm": True, "headers": ["X-Forwarded-For"]}
        self.assertEqual(self.call("viewer", "POST", "cdn-xff/batch-verify", payload).status_code, 403)
        self.assertEqual(self.call("security_analyst", "POST", "cdn-xff/batch-verify", {"project": "p1"}).status_code, 400)
        preview = self.call(
            "security_analyst",
            "POST",
            "cdn-xff/batch-verify",
            {"project": "p1", "dry_run": True, "headers": ["X-Forwarded-For"]},
        )
        self.assertEqual(preview.status_code, 200, preview.data)
        self.assertEqual(preview.json["items"][0]["reason"], "dry_run_not_executed")

        def fake_sender(request):
            if request["headers"]:
                value = list(request["headers"].values())[0]
                return {"status": 200, "headers": {}, "body": f"echo {value}"}
            return {"status": 200, "headers": {}, "body": "ok"}

        with patch.object(active_probe, "default_sender", fake_sender):
            done = self.call("security_analyst", "POST", "cdn-xff/batch-verify", payload)
        self.assertEqual(done.status_code, 200, done.data)
        data = done.json
        self.assertEqual(data["summary"]["total"], 1)
        self.assertEqual(data["items"][0]["status"], "insufficient")
        self.assertEqual(data["items"][0]["reason"], "reflection_needs_app_log")
        self.assertEqual(data["items"][0]["conclusion"], "xff_reflection_candidate")
        self.assertEqual(data["items"][0]["cdn_vendor"], "cloudflare")
        latest = self.call("viewer", "GET", "cdn-xff/batch-verify?project=p1")
        self.assertEqual(latest.status_code, 200)
        self.assertEqual(latest.json["run"]["batch_id"], data["batch_id"])
        overview = self.call("viewer", "GET", "v3/overview").json
        self.assertEqual(overview["xff_batch"]["batch_id"], data["batch_id"])


if __name__ == "__main__":
    unittest.main()
