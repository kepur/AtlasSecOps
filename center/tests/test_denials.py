"""Who returned a 403: every verdict must follow from the records of that request."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import app, database, now, store

from atlasec.core.db import dump
from atlasec.modules.exposure import ip_audit
from atlasec.modules.monitors import access_audit
from atlasec.modules.waf_nginx import denials

EDGE, CLIENT = "10.0.0.9", "203.0.113.7"


class DenialTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ATLAS_LIVE="0", PROM_URL="", TRUSTED_PROXIES="10.0.0.0/8"))
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "denials.sqlite"))
        store.init()
        with database(True) as db:
            _rev, assets = store.config(db)
            for key, host, project in (("a-one", "one.example.org", "p1"), ("a-two", "two.example.org", "p2")):
                assets[key] = {
                    "target": f"https://{host}/", "project": project, "service": "web", "env": "uat",
                    "enabled": True, "managed": True, "health_path": "/",
                }
            db.execute("INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)", (now(), "admin", json.dumps(assets)))
            db.execute(
                "INSERT INTO sessions VALUES(?,?,?,?)", (store.digest("viewer"), "viewer", "viewer", now() + 3600)
            )

    def trace(self, stage, rid, status=None, asset="a-one", **extra):
        record = {"asset_id": asset, "request_id": rid, "ts": now() - 60, **extra}
        if status is not None:
            record["status"] = status
        with database(True) as db:
            access_audit.ingest(db, [record], stage=stage)

    def proxy(self, rid="", asset="a-one", status="403", **fields):
        record = {
            "ts": now() - 60, "peer": EDGE, "http_x_forwarded_for": CLIENT, "status": status, **fields
        }
        if rid:
            record["request_id"] = rid
        with database(True) as db:
            result = ip_audit.import_text(
                db, {"asset": asset, "preview": False, "text": json.dumps([record])}, "admin"
            )
        self.assertEqual(result["rejected"], 0, result)

    def report(self, **scope):
        with database() as db:
            return denials.report(db, now() - 604800, now(), **scope)

    def only(self):
        data = self.report()
        self.assertEqual(len(data["groups"]), 1, data)
        return data["groups"][0]

    def test_nothing_recorded_gives_nothing_to_show(self):
        data = self.report()
        self.assertEqual((data["total"], data["groups"], data["outside"]), (0, [], []))

    def test_one_403_is_never_a_conclusion(self):
        self.trace("app", "r1", 403)
        group = self.only()
        self.assertEqual((group["verdict"], group["layer"]), ("single", ""))
        self.assertEqual(group["examples"][0]["layer"], "app")

    def test_application_log_names_the_application(self):
        for rid in ("r1", "r2"):
            self.trace("edge", rid, 403, cache="miss")
            self.trace("gateway", rid, 403, upstream_status=403)
            self.trace("app", rid, 403)
        group = self.only()
        self.assertEqual((group["verdict"], group["layer"], group["step"]), ("clear", "app", ""))

    def test_missing_application_log_is_a_gap_not_a_blocked_request(self):
        for rid in ("r1", "r2"):
            self.trace("gateway", rid, 403, upstream_status=403)
        group = self.only()
        self.assertEqual((group["layer"], group["step"]), ("upstream", "app"))
        self.assertFalse(group["examples"][0]["seen"])
        self.assertFalse(group["examples"][0]["notForwarded"])

    def test_edge_403_without_gateway_log_stays_undecided(self):
        for rid in ("r1", "r2"):
            self.trace("edge", rid, 403, cache="miss")
        group = self.only()
        self.assertEqual((group["verdict"], group["layer"], group["step"]), ("insufficient", "", "gateway"))

    def test_edge_is_named_when_the_gateway_answered_otherwise_or_cache_replied(self):
        self.trace("edge", "r1", 403, cache="miss")
        self.trace("gateway", "r1", 200, upstream_status=200)
        self.trace("edge", "r2", 403, cache="hit")
        group = self.only()
        self.assertEqual((group["verdict"], group["layer"]), ("clear", "cdn"))
        self.assertEqual({e["reason"] for e in group["examples"]}, {"gateway_differs", "cached"})

    def test_client_record_alone_names_nobody(self):
        self.trace("client", "r1", 403)
        self.trace("client", "r2", 403)
        self.assertEqual((self.only()["verdict"], self.only()["step"]), ("insufficient", "edge"))

    def test_gateway_without_upstream_status_stays_undecided(self):
        self.trace("gateway", "r1", 403)
        self.trace("gateway", "r2", 403)
        group = self.only()
        self.assertEqual((group["verdict"], group["step"]), ("insufficient", "upstream"))

    def test_empty_upstream_counts_only_where_the_column_is_collected(self):
        self.proxy("r1", upstream_status="-")
        self.proxy("r2", upstream_status="")
        self.assertEqual((self.only()["verdict"], self.only()["step"]), ("insufficient", "upstream"))
        self.proxy("r3", status="200", upstream_status="200")
        group = self.only()
        self.assertEqual((group["verdict"], group["layer"], group["total"]), ("clear", "gateway", 2))
        self.assertTrue(all(e["notForwarded"] for e in group["examples"]))

    def test_absent_upstream_column_never_means_not_forwarded(self):
        self.proxy("r0", status="200", upstream_status="200")
        self.proxy("r1")
        self.proxy("r2")
        self.assertEqual((self.only()["verdict"], self.only()["step"]), ("insufficient", "upstream"))

    def test_last_upstream_attempt_decides(self):
        self.proxy("r1", upstream_status="502, 403")
        self.proxy("r2", upstream_status="403, 200")
        layers = {e["rid"]: e["layer"] for e in self.only()["examples"]}
        self.assertEqual(layers, {"r1": "upstream", "r2": "gateway"})

    def test_disagreeing_records_are_not_settled(self):
        self.trace("gateway", "r1", 403, upstream_status=200)
        self.trace("app", "r1", 403)
        self.trace("edge", "r2", 403, cache="hit")
        self.trace("app", "r2", 403)
        self.trace("gateway", "r3", 403, upstream_status=403)
        self.trace("app", "r3", 200)
        group = self.only()
        self.assertEqual((group["verdict"], group["step"], group["gaps"]), ("insufficient", "conflict", {"conflict": 3}))

    def test_application_record_contradicts_an_empty_upstream(self):
        with database(True) as db:
            access_audit.ingest(
                db, [{"asset_id": "a-one", "request_id": "r1", "ts": now() - 60, "stage": "app"}], actor="admin"
            )
        self.proxy("r0", status="200", upstream_status="200")
        self.proxy("r1", upstream_status="-")
        self.assertEqual(self.only()["examples"][0]["reason"], "conflict")

    def test_lines_without_a_request_id_are_never_joined(self):
        self.proxy(upstream_status="403", request_uri="/a")
        self.proxy(upstream_status="403", request_uri="/b", request_method="POST")
        group = self.only()
        self.assertEqual((group["total"], group["verdict"], group["step"]), (2, "insufficient", "rid"))

    def test_mixed_and_partial_evidence(self):
        for rid in ("r1", "r2"):
            self.trace("app", rid, 403)
        self.trace("edge", "r3", 403, cache="miss")
        self.assertEqual((self.only()["verdict"], self.only()["layer"]), ("partial", "app"))
        self.trace("edge", "r4", 403, cache="hit")
        self.assertEqual((self.only()["verdict"], self.only()["layer"]), ("mixed", ""))

    def test_client_identity_comes_from_the_same_request(self):
        self.proxy("r1", upstream_status="403", client_ip=CLIENT)
        self.proxy("r2", upstream_status="403", client_ip="198.51.100.4")
        self.proxy("r3", upstream_status="403")
        group = self.only()
        self.assertEqual(group["identity"], {"match": 1, "mismatch": 1, "unknown": 1})
        self.assertEqual(group["identityStep"], "app")
        self.assertNotIn(CLIENT, dump(group))

    def test_identity_needs_a_trusted_proxy_setting(self):
        with patch.dict(os.environ, TRUSTED_PROXIES=""):
            self.proxy("r1", upstream_status="403", client_ip=CLIENT)
        self.assertEqual(self.only()["identityStep"], "policy")

    def test_projects_and_sources_are_kept_apart(self):
        self.trace("app", "same", 403)
        self.trace("app", "same", 403, asset="a-two")
        self.assertEqual(self.report()["sites"], 2)
        self.assertEqual([g["project"] for g in self.report(project="p2")["groups"]], ["p2"])
        self.assertEqual([g["asset_id"] for g in self.report(asset="a-one")["groups"]], ["a-one"])

    def test_other_statuses_are_left_out(self):
        self.trace("gateway", "r1", 404, upstream_status=404)
        self.trace("gateway", "r2", 200, upstream_status=403)
        self.assertEqual(self.report()["total"], 0)

    def test_own_checks_give_hints_and_no_verdict(self):
        cases = (
            {"cf-ray": "x", "via": "1.1 google"}, {"cf-ray": "x"}, {"cf-ray": "x", "cf-mitigated": "challenge"},
            {"x-amz-cf-id": "x", "via": "1.1 abc.cloudfront.net (CloudFront)"}, {},
        )
        with database(True) as db:
            for seq, headers in enumerate(cases):
                db.execute(
                    """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,status,detail)
                    VALUES(?,'baseline',1,?,'a-one','GET',?,403,?)""",
                    (now() - 5, seq, "/" if seq == 1 else "/.env",
                     dump({"response": {"headers": [[k, v] for k, v in headers.items()]}})),
                )
        data = self.report()
        self.assertEqual((data["total"], data["groups"]), (0, []))
        hint = data["outside"][0]
        self.assertEqual(
            [hint[k] for k in ("total", "home", "behind", "cdn_only", "cdn", "unknown")], [5, 1, 1, 2, 1, 1]
        )
        self.assertEqual(self.report(project="p2")["outside"], [])

    def test_api_is_read_only_and_needs_a_session(self):
        client = app.test_client()
        self.assertEqual(client.get("/api/denials").status_code, 401)
        client.set_cookie("atlas", "viewer")
        self.assertEqual(client.get("/api/denials?hours=5").status_code, 400)
        response = client.get("/api/denials?project=p1")
        self.assertEqual((response.status_code, response.json["project"]), (200, "p1"))


if __name__ == "__main__":
    unittest.main()
