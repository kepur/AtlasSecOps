"""Lateral-information recon track: pure HTML/CT analysis + bounded active flow."""

import json
import unittest
from unittest.mock import patch

from test_center import database, now  # noqa: F401 - sets up test env
import test_boundary_cross as _boundary_tests

import combos
import scanner_results as scanners
from atlasec.modules.recon import collect as recon
from atlasec.modules.web_audit import lab


HTML = """<html><head><title>Portal</title>
<meta name="generator" content="Vue 3"></head><body>
<a href="/api/v1/users?page=1">users</a>
<a href="https://admin.shop.example.org/login">admin</a>
<a href="https://evil.example.net/shop">external</a>
<form action="/api/search" method="POST"><input name="q"><input name="page"></form>
<script src="/static/app.js"></script>
<script>fetch("/api/v1/orders"); const u="https://api.shop.example.org/v2";</script>
</body></html>"""

JS = """const API = "/api/v1/users"; fetch("/api/v1/orders"); 
const other = "https://files.shop.example.org/upload";"""

CT_ROWS = json.dumps(
    [
        {"name_value": "api.shop.example.org\n*.app.shop.example.org"},
        {"common_name": "www.shop.example.org"},
        {"name_value": "evil.example.net"},
    ]
)


class ReconPureTests(unittest.TestCase):
    def test_analyze_html_extracts_endpoints_forms_and_same_site_hosts(self):
        page = recon.analyze_html(HTML, "https://www.shop.example.org/")
        self.assertEqual(page["title"], "Portal")
        self.assertEqual(page["generator"], "Vue 3")
        self.assertTrue({"/api/v1/users", "/api/search", "/api/v1/orders"} <= set(page["endpoints"]))
        self.assertNotIn("/api/v1/users?page=1", page["endpoints"])
        self.assertNotIn("evil.example.net", page["related_hosts"])
        self.assertIn("admin.shop.example.org", page["related_hosts"])
        self.assertIn("api.shop.example.org", page["related_hosts"])
        self.assertIn("/static/app.js", page["js_paths"])
        form = [f for f in page["forms"] if f["action"] == "/api/search"][0]
        self.assertEqual(form["params"], ["q", "page"])
        self.assertEqual(page["endpoint_sources"]["/api/v1/orders"], ["inline_js"])

    def test_normalize_endpoint_rejects_traversal_and_queries(self):
        self.assertEqual(recon.normalize_endpoint("/api/x?token=1#x"), "/api/x")
        self.assertEqual(recon.normalize_endpoint("/../etc/passwd"), "")
        self.assertEqual(recon.normalize_endpoint("api/relative"), "")
        self.assertEqual(recon.normalize_endpoint("/a//b"), "")
        self.assertEqual(recon.normalize_endpoint("/has space"), "")

    def test_ct_lookup_filters_same_site_and_wildcards(self):
        out = recon.ct_lookup("www.shop.example.org", fetcher=lambda url: CT_ROWS)
        self.assertEqual(out["state"], "observed")
        names = set(out["domains"])
        self.assertIn("api.shop.example.org", names)
        self.assertIn("app.shop.example.org", names)
        self.assertNotIn("evil.example.net", names)
        self.assertIn("www.shop.example.org", names)  # collect filters base host itself

    def test_ct_lookup_failure_is_optional(self):
        def boom(url):
            raise RuntimeError("ct down")

        out = recon.ct_lookup("shop.example.org", fetcher=boom)
        self.assertEqual(out["state"], "not_available")
        self.assertEqual(out["domains"], [])

    def test_detect_tech_from_headers(self):
        tech = recon.detect_tech({"server": "cloudflare", "x-powered-by": "PHP/8.2", "cf-ray": "abc"})
        names = {t["name"] for t in tech}
        self.assertIn("cloudflare", names)
        self.assertIn("php", names)


class ReconFakeProber(lab.Prober):
    def __init__(self, profile, before=None):
        super().__init__(profile, interval=0, before=before)
        self.seen = []

    def raw_request(self, req):
        self.seen.append(req)
        path = (req.get("path") or "/").split("?", 1)[0]
        if path == "/static/app.js":
            return {"status": 200, "body": JS, "headers": {"content-type": "application/javascript"}}
        if path == "/":
            return {
                "status": 200,
                "body": HTML,
                "headers": {"server": "cloudflare", "content-type": "text/html; charset=utf-8"},
            }
        return {"status": 404, "body": "not found", "headers": {}}


class ReconComboTests(unittest.TestCase):
    setUp = _boundary_tests.CrossComboTests.setUp

    def test_catalog_exposes_recon(self):
        cat = combos.catalog()
        self.assertEqual([c["id"] for c in cat["recon"]], ["surface"])

    def test_submit_execute_recon_persists_unreviewed_leads_and_info_finding(self):
        with patch.object(combos.recon_collect, "ct_crt_sh", lambda url: CT_ROWS):
            with database(True) as db:
                res = combos.submit(
                    db,
                    "admin",
                    {
                        "kind": "recon",
                        "combo_id": "surface",
                        "asset_id": self.asset_id,
                        "confirmed": True,
                    },
                )
                task = combos.claim(db)
            with patch.object(combos.lab, "Prober", ReconFakeProber):
                combos.execute(task)
            with database() as db:
                item = combos.detail(db, res["id"])
                findings = scanners.history(db)
                routes = db.execute(
                    "SELECT path,kind,review_state FROM recon_routes WHERE project='甲'"
                ).fetchall()
                hosts = db.execute(
                    "SELECT host,state FROM recon_hosts WHERE project='甲'"
                ).fetchall()
        self.assertEqual(item["state"], "done", item.get("reason"))
        self.assertEqual(item["conclusion"], "observed")
        info = item["result"]["info"]
        self.assertIn("/api/v1/users", info["endpoints"])
        self.assertIn("/api/v1/orders", info["endpoints"])
        self.assertTrue(any(t["name"] == "cloudflare" for t in info["tech"]))
        host_names = {h["host"] for h in info["related_hosts"]}
        self.assertIn("api.shop.example.org", host_names)
        self.assertIn("admin.shop.example.org", host_names)
        self.assertNotIn("evil.example.net", host_names)
        self.assertEqual(info["ct"]["state"], "observed")
        self.assertTrue(routes)
        self.assertTrue(all(r["review_state"] == "unreviewed" for r in routes))
        self.assertEqual({r["kind"] for r in routes}, {"candidate_route"})
        self.assertTrue(hosts)
        self.assertTrue(all(h["state"] == "unreviewed" for h in hosts))
        recon_findings = [
            f for f in findings if f["engine"] == "atlas-combo" and "横向信息" in (f.get("category") or "")
        ]
        self.assertTrue(recon_findings)
        self.assertTrue(all(f["status"] == "suspected" for f in recon_findings))
        self.assertTrue(all(f["severity"] == "info" for f in recon_findings))

    def test_recon_never_requests_discovered_hosts(self):
        with patch.object(combos.recon_collect, "ct_crt_sh", lambda url: CT_ROWS):
            with database(True) as db:
                combos.submit(
                    db,
                    "admin",
                    {
                        "kind": "recon",
                        "combo_id": "surface",
                        "asset_id": self.asset_id,
                        "confirmed": True,
                    },
                )
                task = combos.claim(db)
            created = []

            class Tracked(ReconFakeProber):
                def __init__(self, profile, before=None):
                    super().__init__(profile, before)
                    created.append(self)

            with patch.object(combos.lab, "Prober", Tracked):
                combos.execute(task)
        self.assertTrue(created)
        for req in created[-1].seen:
            self.assertNotEqual(req.get("host"), "api.shop.example.org")
            self.assertNotEqual(req.get("host"), "admin.shop.example.org")
            self.assertFalse(req.get("connect_ip"))
            self.assertIn((req.get("path") or "/").split("?", 1)[0], ("/", "/static/app.js"))


if __name__ == "__main__":
    unittest.main()
