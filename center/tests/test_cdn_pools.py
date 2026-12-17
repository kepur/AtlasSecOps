"""Vendor address pools, automatic trust of the CDN in use, and what the request log keeps."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("ATLAS_STATE", TMP.name)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import requests

import atlasec.modules.exposure.baseline as baseline
import atlasec.modules.exposure.ip_audit as ip_audit
import atlasec.modules.monitors.journal as journal
from atlasec.core.db import asset_id, config, database, digest, dump, init, now, put, rows
from atlasec.modules.assets.projects import InputError
from atlasec.modules.cdn_xff import cdn_catalog, pools

import app as webapp

CF4 = b"173.245.48.0/20\n104.16.0.0/13\n"
CF6 = b"2606:4700::/32"


class Base(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, TRUSTED_PROXIES="", ATLAS_CDN_POOLS="1"))
        init()
        a = {
            "project": "甲", "target": "https://shop.example.org/", "kind": "http", "managed": True,
            "enabled": True, "interval": 300, "name": "主站", "category": "", "env": "", "idc": "",
            "job": "", "company": "",
        }
        self.key, self.asset = asset_id(a), a
        with database(True) as db:
            for table in ("cdn_pools", "request_log", "observations", "samples", "events",
                          "baseline_scans", "scan_requests", "proxy_policies", "sessions"):
                db.execute(f"DELETE FROM {table}")
            db.execute("DELETE FROM settings WHERE k IN ('request_log','cdn_pools_auto','ip_proxies')")
            db.execute(
                "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
                (now(), "t", dump({self.key: a})),
            )
            for role in ("admin", "operator", "viewer"):
                db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (digest(role), role, role, now() + 900))
        self.c = webapp.app.test_client()
        self.c.set_cookie("atlas", "admin")

    def seen(self, **row):
        with database(True) as db:
            db.execute(
                "INSERT OR REPLACE INTO observations VALUES(?,?,?)",
                (self.key, now(), dump({"ts": now(), "ok": 1, "status": 200, **row})),
            )

    def post(self, path, data):
        return self.c.post("/api/" + path, json=data, headers={"X-Atlas": "1"})

    def get(self, path):
        return self.c.get("/api/" + path).json


class PoolTests(Base):
    def sync(self, vendor, *answers):
        with database(True) as db:
            db.execute("INSERT OR IGNORE INTO cdn_pools(vendor) VALUES(?)", (vendor,))
        with patch.object(pools, "download", side_effect=list(answers)) as call:
            pools.run(vendor)
        with database() as db:
            return call, dict(db.execute("SELECT * FROM cdn_pools WHERE vendor=?", (vendor,)).fetchone())

    def test_every_published_layout_is_understood(self):
        for raw, expected in (
            (b"173.245.48.0/20\n2606:4700::/32\n", 2),
            (b'{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e40::/32"]}', 2),
            (b'{"CLOUDFRONT_GLOBAL_IP_LIST":["18.160.0.0/15"],"CLOUDFRONT_REGIONAL_EDGE_IP_LIST":["13.113.196.64/26"]}', 2),
            (b'["89.187.188.227","89.187.188.228"]', 2),
            (b'{"updated_at":"2026-11-05","prefixes":[{"prefix":"156.146.38.0/26"}]}', 1),
            # Private, reserved and absurdly wide ranges never enter a trusted pool.
            (b"10.0.0.0/8 127.0.0.1 0.0.0.0/0 16.0.0.0/4 2000::/3 104.16.0.0/13", 1),
            (b"<html>maintenance</html>", 0),
            # What a retired vendor list answers today: trusting it would trust everyone.
            (b"# [DEPRECATION NOTICE] stopped serving on 2026-07-31\n0.0.0.0/0\n::/0\n", 0),
        ):
            self.assertEqual(len(pools.parse(raw)), expected, raw)

    def test_sources_are_official_public_and_need_no_credentials(self):
        self.assertGreaterEqual(len(cdn_catalog.OFFICIAL_SOURCES), 10)
        for vendor in cdn_catalog.OFFICIAL_SOURCES:
            self.assertIn(vendor, pools.PRESETS_BY_VENDOR)
            for url in cdn_catalog.source_urls(vendor):
                self.assertEqual(cdn_catalog.validate_source_url(vendor, url), url)
        sent = {}

        class Reply:
            status_code = 200

            def __enter__(self): return self
            def __exit__(self, *a): return False
            def iter_content(self, size): return iter([CF4])

        def fake(session, url, **kw):
            sent.update(kw, url=url, env=session.trust_env)
            return Reply()

        with patch.object(requests.Session, "get", fake):
            pools.download("https://www.cloudflare.com/ips-v4")
        self.assertEqual(set(sent["headers"]), {"User-Agent", "Accept-Encoding"})
        self.assertNotIn("atlas", json.dumps(sent["headers"]).lower())
        self.assertFalse(sent["allow_redirects"] or sent["env"])

    def test_worker_claims_every_vendor_once_then_waits(self):
        ts, claimed = now(), []
        while True:
            with database(True) as db:
                vendor = pools.claim(db, ts)
            if not vendor:
                break
            claimed.append(vendor)
            self.assertLess(len(claimed), 40)
        feeds = [p["vendor"] for p in pools.CDN_PRESETS if cdn_catalog.source_urls(p["vendor"])]
        self.assertEqual(claimed, feeds)
        self.assertNotIn("edgeone", claimed)
        _, row = self.sync("cloudflare", CF4, CF6)
        self.assertEqual((row["v4"], row["v6"], row["running"], row["error"]), (2, 1, 0, ""))
        with database(True) as db:
            self.assertEqual(pools.claim(db, ts + pools.LEASE + 1), feeds[1])
            put(db, "cdn_pools_auto", False)
            self.assertIsNone(pools.claim(db, ts + 10**6))
        self.assertEqual(self.post("cdn-pools", {"refresh": "fastly"}).status_code, 200)
        with database(True) as db:
            self.assertEqual(pools.claim(db, ts + 10**6), "fastly")
        with patch.dict(os.environ, {"ATLAS_CDN_POOLS": "0"}), database(True) as db:
            self.assertIsNone(pools.claim(db, ts + 10**7))

    def test_failure_keeps_the_last_good_pool(self):
        self.sync("cloudflare", CF4, CF6)
        for problem in (requests.ConnectionError(), b"<html>", InputError("官方接口返回 HTTP 503")):
            _, row = self.sync("cloudflare", problem, CF6)
            self.assertEqual((row["v4"], row["v6"]), (2, 1))
            self.assertTrue(row["error"])
            self.assertGreater(row["next"], now())
        self.assertEqual(row["errors"], 3)
        _, row = self.sync("cloudflare", CF4 + b"108.162.192.0/18", CF6)
        self.assertEqual((row["errors"], row["added"], row["removed"]), (0, 1, 0))

    def test_truncated_list_is_refused_unless_asked_for(self):
        many = " ".join(f"151.101.{i}.0/24" for i in range(40)).encode()
        self.sync("fastly", many)
        _, row = self.sync("fastly", b"151.101.1.0/24")
        self.assertEqual(row["v4"], 40)
        self.assertIn("骤减", row["error"])
        self.post("cdn-pools", {"refresh": "fastly"})
        _, row = self.sync("fastly", b"151.101.1.0/24")
        self.assertEqual((row["v4"], row["error"]), (1, ""))

    def test_lookup_roles_and_listing(self):
        self.sync("cloudflare", CF4, CF6)
        self.seen(cdn="cloudflare")
        hit = self.get("cdn-pools?ip=104.16.8.8")
        self.assertEqual((hit["vendor"], hit["network"]), ("cloudflare", "104.16.0.0/13"))
        self.assertEqual(self.get("cdn-pools?ip=8.8.8.8")["vendor"], "")
        self.assertEqual(self.c.get("/api/cdn-pools?ip=nope").status_code, 400)
        self.assertEqual(len(self.get("cdn-pools?vendor=cloudflare")["cidrs"]), 3)
        items = {i["vendor"]: i for i in self.get("security")["cdnPools"]["items"]}
        self.assertEqual(items["cloudflare"]["assets"], [self.key])
        # No token-free list: said plainly instead of pretending to update it.
        for vendor in ("aliyun", "huawei", "wangsu", "azure"):
            self.assertFalse(items[vendor]["sources"])
            self.assertTrue(items[vendor]["note"])
            self.assertEqual(self.post("cdn-pools", {"refresh": vendor}).status_code, 400)
        self.c.set_cookie("atlas", "operator")
        self.assertEqual(self.post("cdn-pools", {"refresh": "all"}).status_code, 200)
        self.assertEqual(self.post("cdn-pools", {"auto": False}).status_code, 403)
        self.assertEqual(
            self.post("cdn-pools", {"vendor": "cloudflare", "trust": False}).status_code, 403
        )
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("cdn-pools", {"refresh": "all"}).status_code, 403)

    def test_edge_of_the_cdn_in_use_is_trusted_automatically(self):
        self.sync("cloudflare", CF4, CF6)
        record = {
            "asset_id": self.key, "peer": "104.16.1.1", "xff": "8.8.8.8",
            "client_ip": "8.8.8.8", "request_id": "r1", "ts": now(),
        }

        def verdict(rid):
            with database(True) as db:
                ip_audit.collect(db, [dict(record, request_id=rid)])
                return rows(db, "SELECT outcome FROM xff_evidence WHERE rid=?", (rid,))[0]["outcome"]

        self.seen()
        self.assertEqual(verdict("before"), "unknown")
        self.seen(cdn="cloudflare")
        self.assertEqual(verdict("after"), "consistent")
        # Another vendor's edge is not this domain's proxy.
        with database() as db:
            nets, meta = ip_audit.resolve_policy(db, "甲", "", "", self.key)
            self.assertEqual(meta["pool"]["vendor"], "cloudflare")
            self.assertFalse(any("151.101.0.0/16" == str(n) for n in nets))
            found = {f["item"]: f for f in baseline._cdn_ip_audit_findings(
                db, {"project": "甲", "asset_id": self.key})}
        self.assertEqual(found["CDN 接入识别"]["actual"], "Cloudflare")
        self.assertEqual(found["可信代理策略边界"]["level"], "pass")
        self.post("cdn-pools", {"vendor": "cloudflare", "trust": False})
        self.assertEqual(verdict("optout"), "unknown")


class RequestLogTests(Base):
    def setUp(self):
        super().setUp()
        self.base = now()

    def check(self, origin="scheduled", at=0, **result):
        with database(True) as db:
            journal.observe(
                db, self.key, config(db)[1][self.key], {"ts": self.base + at, **result}, origin
            )

    def items(self, view="issues", extra=""):
        return self.get(f"requests?view={view}{extra}")["items"]

    def test_only_failures_and_one_row_per_outage(self):
        for i in range(5):
            self.check(ok=1, status=200, at=-900 + i)
        self.assertFalse(self.items("all"))
        for i in range(6):
            self.check(ok=0, status=503, ms=i, at=-600 + i * 60)
        row, = self.items("all")
        self.assertEqual((row["n"], row["closed"], row["result"]["ms"]), (6, 0, 5))
        self.assertEqual(row["last"] - row["ts"], 300)
        # A different failure is a different entry, a success ends the outage.
        self.check(ok=0, error="连接或读取超时", at=-200)
        self.check(ok=1, status=200, at=-100)
        self.check(ok=0, status=503, at=-50)
        found = self.items()
        self.assertEqual([r["n"] for r in found], [1, 1, 6])
        self.assertEqual([r["closed"] > 0 for r in found], [False, True, False])
        groups = self.get("report?hours=24")["failures"]
        self.assertEqual({(g["status"], g["n"]) for g in groups}, {(503, 7), (None, 1)})

    def test_long_outage_starts_a_new_row_every_day(self):
        self.check(ok=0, status=503, at=-90000)
        self.check(ok=0, status=503)
        self.assertEqual([r["n"] for r in self.items()], [1, 1])

    def test_debug_keeps_everything_and_ends_by_itself(self):
        self.assertEqual(self.get("state")["requestLog"]["mode"], "issues")
        self.assertEqual(
            self.post("requests/settings", {"mode": "debug", "hours": 1}).json["mode"], "debug"
        )
        for _ in range(3):
            self.check(ok=1, status=200)
            self.check(ok=0, status=503)
        self.assertEqual(len(self.items("all")), 6)
        self.assertEqual(len(self.items()), 3)
        with database(True) as db:
            put(db, "request_log", {"mode": "debug", "until": now() - 1})
        self.check(ok=1, status=200)
        self.assertEqual(len(self.items("all")), 6)
        self.assertEqual(self.get("state")["requestLog"], {"mode": "issues", "until": 0})

    def test_health_404_in_debug_and_manual_history(self):
        self.post("requests/settings", {"mode": "debug", "hours": 1})
        self.check(ok=1, status=404)
        self.assertFalse(self.items())
        self.check("manual", ok=1, status=404)
        self.assertEqual(len(self.items("all")), 2)
        self.assertFalse(self.get("report?hours=24")["failures"])
        self.check("trial", status=404)
        self.assertEqual(self.get("report?hours=24")["failures"][0]["n"], 1)

    def test_manual_check_is_always_kept(self):
        self.check("manual", ok=1, status=200)
        self.assertFalse(self.items())
        self.assertEqual(self.items("all")[0]["origin"], "manual")

    def test_settings_are_for_admins_and_validated(self):
        self.assertEqual(self.post("requests/settings", {"mode": "debug", "hours": 5}).status_code, 400)
        self.assertEqual(self.post("requests/settings", {"mode": "all"}).status_code, 400)
        for role in ("operator", "viewer"):
            self.c.set_cookie("atlas", role)
            self.assertEqual(self.post("requests/settings", {"mode": "debug"}).status_code, 403)

    def test_scan_requests_share_the_log(self):
        with database(True) as db:
            for seq, level in enumerate(("pass", "fail", "pass"), 1):
                db.execute(
                    """INSERT INTO scan_requests(ts,kind,scan_id,seq,asset_id,method,path,status,level)
                    VALUES(?,'baseline',7,?,?,'GET','/.env',404,?)""",
                    (now(), seq, self.key, level),
                )
        found = self.items("scan")
        self.assertEqual([r["seq"] for r in found], [3, 2, 1])
        self.assertEqual(found[0]["target"], self.asset["target"])
        self.assertEqual([r["seq"] for r in self.items("scan", "&problems=1")], [2])
        self.assertFalse(self.items("scan", "&project=乙"))
        self.assertEqual(self.c.get("/api/requests?view=other").status_code, 400)

    def test_old_database_gains_the_new_columns(self):
        with database(True) as db:
            for column in ("n", "last", "closed"):
                db.execute(f"ALTER TABLE request_log DROP COLUMN {column}")
        init()
        self.check(ok=0, status=500)
        self.assertEqual(self.items()[0]["n"], 1)


class OverviewTests(Base):
    def test_one_report_links_a_domain_to_everything_known_about_it(self):
        self.seen(cdn="cloudflare")
        with database(True) as db:
            for i in range(10):
                db.execute("INSERT INTO samples VALUES(?,?,?,?)", (self.key, now() - i * 300, i != 3, 20))
            for state, fail in (("done", 2), ("done", 1), ("stopped", 9)):
                db.execute(
                    """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,state,summary,passed,warn,fail,findings)
                    VALUES(?,?,?,?,?,?,'',3,1,?,'[]')""",
                    (now(), self.key, "甲", self.asset["target"], "t", state, fail),
                )
            for fp, status, source in (
                ("a", "firing", "atlas"), ("a", "resolved", "atlas"), ("b", "firing", "atlas"),
                ("c", "firing", "inventory"),
            ):
                db.execute(
                    """INSERT INTO events(ts,source,fingerprint,project,category,env,severity,target,status,summary,route)
                    VALUES(?,?,?,'甲','可用性','','warning',?,?,'x','')""",
                    (now(), source, fp, self.asset["target"], status),
                )
        d = self.get("report?hours=24&project=甲")
        self.assertEqual(d["posture"][self.key]["fail"], 1)
        self.assertEqual([a["source"] for a in d["alerts"]], ["atlas"])
        self.assertEqual(d["assets"][0]["cdn"], "cloudflare")
        cells = d["strip"]["rows"][self.key]
        self.assertEqual(sum(c[1] for c in cells), 10)
        self.assertEqual(sum(c[2] for c in cells), 9)
        self.assertLess(max(c[0] for c in cells), d["strip"]["size"])
        self.assertFalse(self.get("report?hours=24&project=乙")["alerts"])
        one = self.get("related/" + self.key)
        self.assertEqual((one["posture"]["fail"], len(one["alerts"]), one["cdn"]), (1, 1, "Cloudflare"))
        self.assertEqual(self.c.get("/api/related/a-missing").status_code, 404)
        self.assertEqual(webapp.app.test_client().get("/api/related/" + self.key).status_code, 401)

    def test_optional_inputs_report_whether_anything_arrived(self):
        with database(True) as db:
            db.execute("DELETE FROM traffic")
        self.assertFalse(self.get("state")["feeds"]["traffic"])
        with database(True) as db:
            db.execute("INSERT INTO traffic(asset_id,project,target,ts) VALUES('x','甲','t',1)")
        self.assertTrue(self.get("state")["feeds"]["traffic"])
        with database(True) as db:
            db.execute("DELETE FROM traffic")


if __name__ == "__main__":
    unittest.main()
