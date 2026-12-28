"""Boundary × payload cross-scan (phase 1) tests — offline, fake senders only."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import app, database, now, store

import combos
import scanner_results as scanners
from atlasec.core import security
from atlasec.modules.cdn_xff import boundary as bv
from atlasec.modules.web_audit import cross as cross_mod
from atlasec.modules.web_audit import lab
from atlasec.scanners import combo_sweep, cve_probe

APPROVED_CVE = "CVE-2021-41773"


class BoundaryPureTests(unittest.TestCase):
    def test_vhost_dictionary_and_cap(self):
        hosts = [h["host"] for h in bv.vhost_hosts("www.abc.com", 32)]
        for name in ("api.abc.com", "h5.abc.com", "m.abc.com", "admin.abc.com"):
            self.assertIn(name, hosts)
        self.assertNotIn("www.abc.com", hosts)
        self.assertEqual(len(hosts), 32)
        bare = [h["host"] for h in bv.vhost_hosts("abc.com", 4)]
        self.assertEqual(bare[0], "www.abc.com")
        self.assertEqual(len(bare), 4)

    def test_internal_xff_segments_are_representatives(self):
        ips = [p["ip"] for p in bv.internal_xff_values()]
        self.assertIn("127.0.0.1", ips)
        self.assertTrue(any(ip.startswith("10.") for ip in ips))
        self.assertTrue(any(ip.startswith("172.16.") for ip in ips))
        self.assertTrue(any(ip.startswith("192.168.") for ip in ips))
        segments = {p["segment"] for p in bv.internal_xff_values()}
        self.assertEqual(len(segments), 4)

    def test_variants_cover_vhost_xff_and_public_nodes_only(self):
        nodes = [
            {
                "name": "edge",
                "host": "edge.cdn.example.net",
                "connect_ip": "93.184.216.34",
                "headers": ["CF-Connecting-IP"],
            },
            {
                "name": "private",
                "host": "private.cdn.example.net",
                "connect_ip": "10.0.0.5",
                "headers": ["X-Forwarded-For"],
            },
        ]
        variants = bv.generate_boundary_variants(
            "https://www.abc.com", nodes, max_vhosts=4, max_nodes=2
        )
        kinds = {v["kind"] for v in variants}
        self.assertTrue({"vhost", "xff_internal", "node", "node_xff"} <= kinds)
        self.assertFalse(any(v["connect_ip"] == "10.0.0.5" for v in variants))
        node_control = [v for v in variants if v["kind"] == "node"]
        self.assertEqual(len(node_control), 1)
        self.assertEqual(node_control[0]["connect_ip"], "93.184.216.34")
        node_xff = [v for v in variants if v["kind"] == "node_xff"]
        self.assertTrue(node_xff)
        self.assertEqual(node_xff[0]["headers"], {"CF-Connecting-IP": node_xff[0]["xff_ip"]})
        # no duplicate variant rows
        keys = [
            (v["host"], v["connect_ip"], tuple(sorted(v["headers"].items())))
            for v in variants
        ]
        self.assertEqual(len(keys), len(set(keys)))

    def test_boundary_verdict_is_fail_closed(self):
        blocked = {"status": 403, "body": "denied", "headers": {}}
        opened = {"status": 200, "body": "welcome", "headers": {}}
        variant = {"label": "Host api.abc.com", "kind": "vhost", "xff_ip": ""}
        state, _evidence, bypass = bv.boundary_verdict(blocked, opened, variant)
        self.assertEqual((state, bypass), ("risk", True))
        # 403 on both: normal blocking, never a finding or a bypass
        self.assertEqual(bv.boundary_verdict(blocked, blocked, variant), (None, "", False))
        # echo of the forged internal address is a bypass even with same status
        echoed = {"status": 403, "body": "client 127.0.0.1", "headers": {}}
        echo_variant = {"label": "XFF 127.0.0.1", "kind": "xff_internal", "xff_ip": "127.0.0.1"}
        state, _evidence, bypass = bv.boundary_verdict(blocked, echoed, echo_variant)
        self.assertEqual((state, bypass), ("risk", True))
        # 403 → 302 without echo is still a review candidate, not an automatic bypass
        redirect = {"status": 302, "body": "", "headers": {}}
        state, _evidence, bypass = bv.boundary_verdict(blocked, redirect, variant)
        self.assertEqual((state, bypass), ("risk", True))
        review = {"status": 200, "body": "x" * 50, "headers": {}}
        base_open = {"status": 200, "body": "ok", "headers": {}}
        state, _evidence, bypass = bv.boundary_verdict(base_open, review, variant)
        self.assertEqual((state, bypass), ("review", False))

    def test_apply_to_spec_keeps_boundary_on_same_request(self):
        spec = {"headers": {"Accept": "*/*"}, "query": {"id": "1"}}
        variant = {
            "host": "api.abc.com",
            "connect_ip": "93.184.216.34",
            "headers": {"X-Forwarded-For": "127.0.0.1"},
        }
        out = bv.apply_to_spec(spec, variant)
        self.assertEqual(out["host"], "api.abc.com")
        self.assertEqual(out["connect_ip"], "93.184.216.34")
        self.assertEqual(out["headers"]["X-Forwarded-For"], "127.0.0.1")
        self.assertEqual(out["headers"]["Accept"], "*/*")
        self.assertEqual(out["query"], {"id": "1"})
        self.assertNotIn("host", spec)  # no mutation of the base spec

    def test_internal_xff_probe_value_is_visible_in_request_detail(self):
        from atlasec.modules.monitors import exchange

        self.assertEqual(
            exchange.redact_header("X-Forwarded-For", "127.0.0.1"), "127.0.0.1"
        )
        self.assertEqual(
            exchange.redact_header("CF-Connecting-IP", "192.168.0.1"), "192.168.0.1"
        )
        self.assertEqual(exchange.redact_header("X-Forwarded-For", "8.8.8.8"), "已隐藏（7 字符）")


class BoundaryFakeProber(lab.Prober):
    """403 by default; Host api.shop.example.org or XFF 127.0.0.1 opens it."""

    def __init__(self, profile, before=None):
        super().__init__(profile, interval=0, before=before)
        self.seen = []

    def raw_request(self, req):
        self.seen.append(req)
        host = req.get("host") or ""
        headers = req.get("headers") or {}
        path = req.get("path", "")
        xff = headers.get("X-Forwarded-For", "")
        bypass = xff == "127.0.0.1" or host == "api.shop.example.org"
        if not bypass:
            return {"status": 403, "body": "denied", "headers": {"content-type": "text/html"}}
        if xff == "127.0.0.1" and "id=1%27" in path:
            return {
                "status": 200,
                "body": "You have an error in your SQL syntax",
                "headers": {"content-type": "text/html"},
                "ms": 5.0,
                "set_cookie": [],
            }
        return {
            "status": 200,
            "body": "welcome",
            "headers": {"content-type": "text/html"},
            "ms": 5.0,
            "set_cookie": [],
        }


class CrossOrchestrationTests(unittest.TestCase):
    def _profile(self):
        return {
            "asset_id": "a-1",
            "project": "p1",
            "target": "https://www.shop.example.org",
            "name": "边界交叉",
            "method": "GET",
            "path": "/",
            "query": {"id": "1"},
            "form": None,
            "json": None,
            "headers": {},
            "login": None,
            "ip": lab._ip_spec({"enabled": False}),
            "params": [("query.id", "query", ["id"])],
            "profile": "test-cross",
        }

    def test_bypass_then_payload_only_on_promoted_variants_same_request(self):
        profile = self._profile()
        prober = BoundaryFakeProber(profile)
        result = cross_mod.execute_cross(
            prober,
            profile,
            db_nodes=[],
            opts={
                "max_vhosts": 3,
                "max_nodes": 0,
                "max_bypass_variants": 2,
                "include_vhost": True,
                "include_internal": True,
            },
        )
        boundary = result["boundary"]
        self.assertEqual(boundary["base"]["status"], 403)
        labels = [v["label"] for v in boundary["bypass_variants"]]
        self.assertTrue(any("api.shop.example.org" in label for label in labels))
        self.assertTrue(any("127.0.0.1" in label for label in labels))
        self.assertEqual(len(labels), 2)
        self.assertEqual(result["promoted"], 2)
        self.assertEqual(len(result["variant_runs"]), 2)

        sqli_hits = [
            f
            for f in result["findings"]
            if f.get("technique") == "sqli_error" and f.get("state") == "risk"
        ]
        self.assertTrue(sqli_hits)
        self.assertTrue(all(f.get("cross") for f in sqli_hits))
        self.assertTrue(any("127.0.0.1" in f.get("variant", "") for f in sqli_hits))

        # the injected quote and the forged XFF / Host were in the SAME request
        paid = [r for r in prober.seen if "id=1%27" in r.get("path", "")]
        self.assertTrue(paid)
        for req in paid:
            headers = req.get("headers") or {}
            self.assertTrue(
                headers.get("X-Forwarded-For") == "127.0.0.1"
                or req.get("host") == "api.shop.example.org",
                req,
            )
        # the closed baseline never carried a payload
        self.assertFalse(
            any(
                r.get("host") == "www.shop.example.org" and "id=1%27" in r.get("path", "")
                for r in prober.seen
            )
        )

    def test_no_bypass_means_no_payload_replay(self):
        profile = self._profile()

        class AlwaysBlocked(lab.Prober):
            def __init__(self, profile, before=None):
                super().__init__(profile, interval=0, before=before)
                self.seen = []

            def raw_request(self, req):
                self.seen.append(req)
                return {"status": 403, "body": "denied", "headers": {}}

        prober = AlwaysBlocked(profile)
        result = cross_mod.execute_cross(
            prober,
            profile,
            db_nodes=[],
            opts={"max_vhosts": 2, "max_nodes": 0, "max_bypass_variants": 2},
        )
        self.assertEqual(result["boundary"]["bypass_variants"], [])
        self.assertEqual(result["promoted"], 0)
        self.assertEqual(result["variant_runs"], [])
        self.assertFalse(any("id=1%27" in r.get("path", "") for r in prober.seen))
        self.assertFalse(result["findings"])

    def test_probe_notes_not_contaminated_by_time_payload_suffix(self):
        profile = self._profile()
        notes = []

        class OkProber(lab.Prober):
            def __init__(self, profile, before=None):
                super().__init__(profile, interval=0, before=before)

            def raw_request(self, req):
                return {"status": 200, "body": "ok", "headers": {}, "ms": 1.0}

        prober = OkProber(profile)
        prober.observer = lambda item: notes.append(item.get("note", ""))
        lab.probe_input(prober, profile)
        self.assertTrue(any("命令输出标记" in n for n in notes))
        self.assertFalse(any("pg_sleep(2)--" in n for n in notes))


class CrossComboTests(unittest.TestCase):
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

    def test_catalog_exposes_cross_combo(self):
        cat = combos.catalog()
        self.assertEqual([c["id"] for c in cat["cross"]], ["boundary"])
        self.assertEqual(combos.resolve_combo("cross", "boundary")["kind"], "cross")

    def test_whitehat_one_click_queues_cross_boundary_combo(self):
        with database(True) as db:
            res = combos.start_whitehat(
                db, "admin", {"project": "甲", "confirmed": True}
            )
            rows = db.execute(
                "SELECT kind,combo_id,state FROM combo_runs ORDER BY id"
            ).fetchall()
        self.assertEqual(res["queued"], 6)
        kinds = [r["kind"] for r in rows]
        self.assertEqual(kinds.count("layer"), 4)
        self.assertEqual(kinds.count("cross"), 1)
        self.assertEqual(kinds.count("recon"), 1)
        self.assertEqual(
            [r["combo_id"] for r in rows if r["kind"] == "cross"], ["boundary"]
        )
        self.assertEqual(
            [r["combo_id"] for r in rows if r["kind"] == "recon"], ["surface"]
        )
        self.assertTrue(all(r["state"] == "queued" for r in rows))

    def test_official_cdn_edges_feed_node_variants(self):
        from atlasec.modules.cdn_xff import active_probe

        fake_edges = [
            {"ip": "104.16.132.229", "vendor": "cloudflare", "label": "Cloudflare"}
        ]
        with patch.object(
            active_probe, "select_edges", lambda *a, **k: fake_edges
        ):
            with database() as db:
                nodes = cross_mod.official_edge_nodes(
                    db, "https://www.shop.example.org", self.asset_id, limit=2
                )
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["connect_ip"], "104.16.132.229")
        self.assertEqual(nodes[0]["headers"], ["CF-Connecting-IP"])
        variants = cross_mod.build_variants(
            {"target": "https://www.shop.example.org", "params": []},
            nodes,
            opts={"max_vhosts": 1, "max_nodes": 2},
        )
        node_rows = [v for v in variants if v["kind"] == "node"]
        self.assertTrue(node_rows)
        self.assertEqual(node_rows[0]["connect_ip"], "104.16.132.229")
        self.assertEqual(node_rows[0]["host"], "")
        self.assertTrue(any(v["kind"] == "node_xff" for v in variants))

    def test_submit_rejects_unapproved_cve(self):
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
                        "cve_ids": ["CVE-1999-0001"],
                    },
                )

    def test_cross_combo_bypass_injection_and_cve_payload_same_request(self):
        with database(True) as db:
            res = combos.submit(
                db,
                "admin",
                {
                    "kind": "cross",
                    "combo_id": "boundary",
                    "asset_id": self.asset_id,
                    "confirmed": True,
                    "cve_ids": [APPROVED_CVE],
                },
            )
            task = combos.claim(db)
        calls = []

        def fake_exec(db, actor, b, **kwargs):
            calls.append(b)
            return {"observed": 1, "state": "observed", "run_id": 777}

        with patch.object(combos.lab, "Prober", BoundaryFakeProber), patch.object(
            combos.cve_probe, "execute", fake_exec
        ):
            combos.execute(task)
        with database() as db:
            item = combos.detail(db, res["id"])
            findings = scanners.history(db)
        self.assertEqual(item["state"], "done", item.get("reason"))
        self.assertEqual(item["conclusion"], "observed")
        self.assertTrue(item["result"]["reachable_candidate"])
        self.assertEqual(item["result"]["cve_ids"], [APPROVED_CVE])
        self.assertTrue(item["result"]["boundary"]["bypass_variants"])
        self.assertTrue(item["result"]["cve_attempts"])
        self.assertEqual(item["result"]["cve_attempts"][0]["observed"], 1)
        self.assertIn(APPROVED_CVE, item["result"]["cve_hit_variants"])
        steps = {s["ref"]: s for s in item["result"]["steps"]}
        self.assertEqual(steps["boundary:1"]["state"], "observed")
        self.assertEqual(steps["cve:1"]["state"], "observed")
        # CVE detect payload was replayed only with a proven bypass variant attached
        self.assertTrue(calls)
        for body in calls:
            boundary = body.get("boundary") or {}
            self.assertTrue(
                boundary.get("host") == "api.shop.example.org"
                or (boundary.get("headers") or {}).get("X-Forwarded-For") == "127.0.0.1",
                boundary,
            )
        candidates = [f for f in findings if f["engine"] == "atlas-combo"]
        self.assertTrue(candidates)
        self.assertTrue(all(f["status"] == "suspected" for f in candidates))
        self.assertTrue(
            any("边界 × CVE 只读检测" in (f.get("category") or "") for f in candidates)
        )

    def test_cve_probe_boundary_is_same_request_and_rejects_private_connect(self):
        seen = []

        def sender(request):
            seen.append(request)
            return {"status": 404, "headers": {}, "body": "not found"}

        boundary = {
            "host": "api.stage.example.org",
            "connect_ip": "93.184.216.34",
            "headers": {"X-Forwarded-For": "127.0.0.1"},
            "kind": "vhost",
            "label": "Host api.stage.example.org",
        }
        with database(True) as db:
            result = cve_probe.execute(
                db,
                "admin",
                {
                    "confirm": True,
                    "mode": "detect",
                    "cve_id": APPROVED_CVE,
                    "target": "www.shop.example.org",
                    "authorization_id": "AUTH-CROSS",
                    "project": "甲",
                    "asset_id": self.asset_id,
                    "max_requests": 1,
                    "boundary": boundary,
                },
                sender=sender,
            )
        self.assertEqual(result["sent"], 1)
        self.assertEqual(result["boundary"]["host"], "api.stage.example.org")
        req = seen[0]
        self.assertEqual(req["host"], "93.184.216.34")
        self.assertEqual(req["host_header"], "api.stage.example.org")
        self.assertEqual(req["headers"]["X-Forwarded-For"], "127.0.0.1")
        self.assertTrue(req.get("path") or req.get("query"))

        with database(True) as db:
            before = db.execute("SELECT COUNT(*) FROM cve_probe_runs").fetchone()[0]
            with self.assertRaises(cve_probe.ProbeError):
                cve_probe.execute(
                    db,
                    "admin",
                    {
                        "confirm": True,
                        "mode": "detect",
                        "cve_id": APPROVED_CVE,
                        "target": "www.shop.example.org",
                        "authorization_id": "AUTH-CROSS",
                        "project": "甲",
                        "asset_id": self.asset_id,
                        "boundary": {"connect_ip": "10.0.0.5"},
                    },
                    sender=sender,
                )
            after = db.execute("SELECT COUNT(*) FROM cve_probe_runs").fetchone()[0]
        self.assertEqual(before, after)


class BoundarySweepTests(unittest.TestCase):
    NET_CVE = "CVE-2016-2183"
    WEB_CVE = "CVE-2021-41773"
    TARGET = "shop.example.org"
    ASSETS = {"a-1": {"target": TARGET, "project": "p1", "enabled": True}}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "combo.sqlite"))
        store.init()
        with database(True) as db:
            security.register_authorization(
                db,
                "alice",
                {
                    "id": "AUTH-C",
                    "project": "p1",
                    "targets": [self.TARGET],
                    "environment": "production",
                    "written_ref": "WO-9",
                    "approved_by": "bob",
                    "expires_at": now() + 3600,
                },
            )
            for ref, tag, sev in (
                (self.NET_CVE, "tls", "high"),
                (self.WEB_CVE, "traversal", "critical"),
            ):
                db.execute(
                    "INSERT INTO intel(ref,updated,severity) VALUES(?,?,?)", (ref, now(), sev)
                )
                db.execute("INSERT INTO intel_tags(ref,tag,manual) VALUES(?,?,0)", (ref, tag))
                db.execute(
                    """INSERT INTO exposure(ref,asset_id,component,project,target,status,severity,updated)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (ref, "a-1", "comp", "p1", self.TARGET, "exposed", sev, now()),
                )
        self.enterContext(
            patch.object(
                combo_sweep.delivery_ops,
                "_project_authorized_assets",
                lambda db, p, a=None: ["a-1"],
            )
        )
        self.enterContext(patch.object(combo_sweep, "config", lambda db: (1, self.ASSETS)))

    def test_cross_boundary_sweep_replays_cves_only_on_bypass_variant(self):
        variant = {
            "label": "Host api.shop.example.org",
            "kind": "vhost",
            "host": "api.shop.example.org",
            "connect_ip": "",
            "connect_host": "",
            "headers": {},
            "segment": "",
            "xff_ip": "",
        }
        calls = []

        def fake_exec(db, actor, b, **kwargs):
            calls.append(b)
            return {"observed": 1, "state": "observed"}

        with database(True) as db:
            res = combo_sweep.start(
                db,
                "admin",
                {"project": "p1", "depth": 2, "window_hours": 48, "cross_boundary": True},
            )
            self.assertTrue(res["cross_boundary"])
            row = db.execute("SELECT cross_boundary FROM combo_sweeps WHERE id=?", (res["sweep_id"],)).fetchone()
            self.assertEqual(row[0], 1)
            task = combo_sweep.claim(db, now())
        with patch.object(combo_sweep, "_discover_boundary", lambda db, task: [variant]), patch.object(
            combo_sweep.cve_probe, "execute", fake_exec
        ):
            combo_sweep.run(task)
        with database() as db:
            row = db.execute(
                "SELECT state,observed,reachable FROM combo_sweep_tasks WHERE id=?",
                (task["id"],),
            ).fetchone()
            findings = scanners.history(db)
        self.assertEqual(row["state"], "done")
        self.assertEqual(row["observed"], 2)
        self.assertEqual(row["reachable"], 1)
        self.assertEqual(len(calls), 2)
        for body in calls:
            self.assertEqual(body["boundary"]["host"], "api.shop.example.org")
        found = [f for f in findings if f["engine"] == "atlas-combo"]
        self.assertTrue(found)
        self.assertTrue(any("边界绕过变体上" in (f.get("name") or "") for f in found))
        self.assertTrue(any("Host api.shop.example.org" in (f.get("evidence") or "") for f in found))

    def test_default_sweep_does_not_discover_boundary(self):
        with database(True) as db:
            res = combo_sweep.start(db, "admin", {"project": "p1"})
            self.assertFalse(res["cross_boundary"])
            task = combo_sweep.claim(db, now())
        with patch.object(
            combo_sweep,
            "_discover_boundary",
            side_effect=AssertionError("should not run unless opted in"),
        ), patch.object(
            combo_sweep.cve_probe,
            "execute",
            lambda db, actor, b, **k: {"observed": 1, "state": "observed"},
        ):
            combo_sweep.run(task)
        with database() as db:
            row = db.execute(
                "SELECT state,observed,reachable FROM combo_sweep_tasks WHERE id=?",
                (task["id"],),
            ).fetchone()
        self.assertEqual(row["state"], "done")
        self.assertEqual(row["observed"], 2)


if __name__ == "__main__":
    unittest.main()
