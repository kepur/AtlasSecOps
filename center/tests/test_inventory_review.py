"""Read-only batch review using synthetic monitor snapshots and redacted log fixtures."""
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_cdn_pools import Base
from atlasec.core import db as store, security
from atlasec.core.db import asset_id, database, dump, now
from atlasec.modules.cdn_xff import review
from atlasec.modules.exposure import ip_audit
from atlasec.modules.monitors import checks


class ReviewTests(Base):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(store, "STATE", Path(tmp)))
        self.enterContext(patch.object(store, "DB", Path(tmp) / "review.sqlite"))
        super().setUp()

    def grant(self, name="AUTH-A", env="production", target="*.example.org"):
        with database(True) as db:
            security.register_authorization(db, "admin", dict(
                id=name, project="甲", targets=[target], environment=env, written_ref="WO-1",
                approved_by="owner", expires_at=now() + 3600,
            ))

    def test_canonical_and_dual_stack_reuse_the_existing_dns_check(self):
        answers = [(2, 1, 6, "Node.CloudFront.Net.", ("104.16.1.1", 80)),
                   (10, 1, 6, "", ("2606:4700::1", 80, 0, 0))]
        with (patch.object(checks, "authorized", return_value={"dns shop.example.org"}),
              patch.object(socket, "getaddrinfo", return_value=answers + answers) as dns,
              patch.object(socket, "socket", side_effect=AssertionError)):
            snap = checks.check(dict(kind="dns", target="shop.example.org"))
            self.assertEqual(dns.call_count, 1)
            self.assertEqual(dns.call_args.kwargs["flags"], socket.AI_CANONNAME)
            self.assertEqual(snap["dnsCount"], 2)
            self.assertEqual(snap["dnsCanonical"], "node.cloudfront.net")
            self.seen(**snap)
            dns.reset_mock()
            with database(True) as db:
                db.execute("INSERT INTO cdn_pools(vendor,cidrs,fetched,digest) VALUES(?,?,?,?)",
                           ("cloudflare", dump(["104.16.0.0/13", "2606:4700::/32"]), now(), "test-v6"))
            row = self.get("cdn-xff/review")["items"][0]
            self.assertEqual(row["state"], "unknown")
            self.assertEqual(row["edge"]["matched"], 2)
            self.assertEqual(row["edge"]["aliases"], ["AWS CloudFront"])
            self.assertFalse(row["edge"]["peer"])
            dns.assert_not_called()
            with database() as db:
                self.assertFalse(ip_audit.resolve_policy(db, "甲", "", "", self.key)[0])

    def test_private_dns_results_are_not_published(self):
        with (patch.object(checks, "authorized", return_value={"dns shop.example.org"}),
              patch.object(socket, "getaddrinfo", return_value=[(2, 1, 6, "internal", ("10.0.0.2", 80))])):
            snap = checks.check(dict(kind="dns", target="shop.example.org"))
            self.assertNotIn("dnsAnswers", snap)
            self.assertNotIn("dnsCanonical", snap)

    def test_custom_catalog_scoping_and_suffix(self):
        self.seen(dnsAnswers=["8.8.8.8"], dnsCanonical="notcloudfront.net")
        with database(True) as db:
            for project, name, enabled in [("甲", "mine", 1), ("乙", "other", 1), ("甲", "off", 0)]:
                db.execute("""INSERT INTO cdn_nodes(project,name,connect_ip,actor,ts,enabled)
                              VALUES(?,?,?,?,?,?)""", (project, name, "8.8.8.8", "owner", now(), enabled))
        edge = self.get("cdn-xff/review")["items"][0]["edge"]
        self.assertEqual(edge["vendors"], ["登记节点 · mine"])
        self.assertFalse(edge["aliases"])

    def test_ledger_scope_and_expiry(self):
        self.grant()
        other = dict(self.asset, project="乙")
        wrong = dict(self.asset, env="stg")
        with database(True) as db:
            db.execute("INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
                       (now(), "t", dump({asset_id(a): a for a in [self.asset, other, wrong]})))
        query = "cdn-xff/review?chain=CHAIN-ORIGIN-RCE-001"
        items = self.get(query)["items"]
        self.assertEqual([r["state"] for r in items], ["unknown", "skipped", "skipped"])
        self.assertEqual(items[0]["auth"], "AUTH-A")
        self.assertEqual(len(items[0]["steps"]), 3)
        self.assertTrue(all(not r["steps"] for r in items[1:]))
        with database(True) as db:
            db.execute("UPDATE authorizations SET expires_at=?", (now() - 1,))
        self.grant("AUTH-B", target="shop.example.org:8443")
        self.grant("AUTH-C", env="lab", target="shop.example.org")
        self.grant("AUTH-D", target="shop.example.org:443")
        with database(True) as db:
            db.execute("UPDATE authorizations SET revoked=1 WHERE id='AUTH-D'")
        result = self.get(query + "&asset=" + self.key)
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["items"][0]["state"], "skipped")
        with database() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM lab_checks").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM scanner_tasks").fetchone()[0], 0)

    def test_unspecified_environment_is_not_guessed_across_scopes(self):
        self.grant()
        self.grant("AUTH-S", env="staging")
        result = self.get("cdn-xff/review?cve=CVE-2016-2183")
        self.assertEqual(result["items"][0]["state"], "skipped")
        self.assertIn("多个授权环境", result["items"][0]["scope"])

    def test_log_conflict_and_consistency(self):
        self.seen(cdn="cloudflare")
        record = dict(asset_id=self.key, peer="104.16.1.1", xff="8.8.8.8", client_ip="8.8.8.8",
                      request_id="r1", ts=now())
        with database(True) as db:
            ip_audit.collect(db, [record])
        self.assertEqual(self.get("cdn-xff/review")["items"][0]["state"], "consistent")
        with database(True) as db:
            ip_audit.collect(db, [dict(record, request_id="r2", xff="1.1.1.1, 8.8.8.8",
                                       client_ip="1.1.1.1", policy_expected="deny",
                                       auth_decision="allow", decision_source="gateway")])
            result = review.run(db)
            self.assertNotIn("1.1.1.1", dump(result))
            row = result["items"][0]
            self.assertEqual(row["state"], "review")
            for field in ("adopted", "mismatches", "conflicts", "failures"):
                self.assertEqual(row["log"][field], 1, field)
            db.execute("UPDATE xff_evidence SET ts=?", (now() - 8 * 86400,))
            self.assertEqual(review.run(db)["items"][0]["state"], "unknown")

    def test_input_and_roles(self):
        for query in ("target=other", "chain=bad", "cve=bad", "chain=bad&cve=bad"):
            self.assertEqual(self.c.get("/api/cdn-xff/review?" + query).status_code, 400)
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.c.get("/api/cdn-xff/review?cve=CVE-2016-2183").status_code, 403)
        self.assertEqual(self.c.get("/api/cdn-xff/review").status_code, 200)
