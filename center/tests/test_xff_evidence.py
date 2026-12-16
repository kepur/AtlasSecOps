import json
import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from test_center import HEAD, app, database, now, store


class XffEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(
            patch.dict(
                os.environ,
                TRUSTED_PROXIES="",
                EDGE_TOKEN="edge-mock",
                ATLAS_LIVE="0",
                PROM_URL="",
            )
        )
        self.enterContext(patch.object(store, "STATE", Path(tmp.name)))
        self.enterContext(patch.object(store, "DB", Path(tmp.name) / "logs.sqlite"))
        store.init()
        self.c = app.test_client()
        self.c.set_cookie("atlas", "admin")
        with database(True) as db:
            for user in ("admin", "viewer", "security_analyst"):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.keys = []
        for rev, name in enumerate(("甲", "乙"), 1):
            result = self.post(
                "domains",
                {
                    "project": name,
                    "create": True,
                    "revision": rev,
                    "domains": "demo.example.org",
                },
            )
            self.keys.append(result.json["ids"][0])
        self.row = {
            "domain": "demo.example.org",
            "request_method": "GET",
            "request_uri": "/orders/12345?private=SECRET",
            "status": 403,
            "http_x_forwarded_for": "127.0.0.1, 192.0.2.99",
            "real_user_ip": "127.0.0.1",
            "upstream_status": "-",
        }

    def post(self, path, data):
        return self.c.post("/api/" + path, json=data, headers=HEAD)

    def upload(self, text, preview=False, **kw):
        r = self.post(
            "ip-audit/import",
            dict(text=text, asset=self.keys[0], preview=preview, **kw),
        )
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def evidence(self, index=0):
        return self.c.get("/api/security?asset=" + self.keys[index]).json["addresses"][
            "xff"
        ]

    def test_large_csv(self):
        csv = (
            "domain,request_id,http_x_forwarded_for,real_user_ip,status,upstream_status,request_uri,request_method\n"
            + "".join(
                f'demo.example.org,ref-{i},"127.0.0.1, 192.0.2.99",127.0.0.1,403,-,/orders/{i}?secret=SECRET,GET\n'
                for i in range(1948)
            )
        )
        self.assertEqual(self.upload(csv, True)["saved"], 1948)
        self.assertEqual(self.evidence()["total"], 0)
        self.assertEqual(self.upload(csv)["review"], 1948)
        self.assertEqual(self.upload(csv)["duplicates"], 1948)
        x = self.evidence()
        self.assertEqual(
            (x["total"], x["boundary"], x["compared"], x["review200"]), (1948, 0, 0, 0)
        )
        self.assertEqual(len(x["items"]), 60)
        self.assertEqual(self.evidence(1)["total"], 0)
        self.assertEqual(x["items"][0]["seen"], None)
        self.assertEqual(x["items"][0]["upstream"], "")
        self.assertTrue(x["items"][0]["first"])
        export = self.c.get("/api/report?format=csv").data.decode()
        self.assertIn("1948", export)
        data = self.c.get("/api/ip-audit/export?asset=" + self.keys[0]).data.decode()
        self.assertEqual(len(data.splitlines()), 1948)
        self.assertNotIn("SECRET", data)
        self.assertEqual(self.c.get("/api/ip-audit/export?project=乙").data, b"")
        for text in (export, str(x)):
            self.assertNotIn("SECRET", text)
            self.assertNotIn("127.0.0.1", text)
            self.assertIn("回环", text)

    def test_elastic_formats_errors_and_duplicate(self):
        row = dict(self.row, **{"@timestamp": datetime.now(UTC).isoformat()})
        lines = [
            {"_source": row, "_id": "doc-1"},
            {"fields": {k: [v] for k, v in row.items()}, "_id": "doc-2"},
            dict(row, domain="other.example.org"),
            dict(row, project="乙"),
        ]
        text = "\n".join(json.dumps(r) for r in lines) + "\n{"
        r = self.upload(text)
        self.assertEqual([r["total"], r["saved"], r["rejected"]], [5, 2, 3])
        self.assertEqual([e["line"] for e in r["errors"]], [3, 4, 5])
        self.assertEqual(
            self.upload(json.dumps({"hits": {"hits": lines[:2]}}))["duplicates"], 2
        )
        self.assertEqual(self.evidence()["unlinked"], 2)
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(
            self.post(
                "ip-audit/import",
                {"asset": self.keys[0], "text": text, "preview": False},
            ).status_code,
            403,
        )

    def test_evidence_separation(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        row = dict(
            self.row,
            request_id="log01",
            realip_remote_addr="10.0.0.3",
            http_x_forwarded_for="8.8.8.8, 10.0.0.2",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
            upstream_status="502, 403",
        )
        self.assertEqual(self.upload(json.dumps(row))["consistent"], 1)
        self.post(
            "access/import",
            {
                "records": [
                    {
                        "asset_id": self.keys[0],
                        "stage": "app",
                        "ts": now(),
                        "request_id": "log01",
                        "status": 403,
                        "category": "xff",
                    }
                ]
            },
        )
        item = self.evidence()["items"][0]
        self.assertEqual(
            (item["app"], item["seen"], item["upstream"]), ("一致", 1, "502, 403")
        )
        r = self.c.post(
            "/ingest/edge",
            headers={"Authorization": "Bearer edge-mock"},
            json={
                "records": [
                    dict(
                        row, asset_id=self.keys[0], real_user_ip="127.0.0.1", status=200
                    )
                ]
            },
        )
        self.assertEqual(r.status_code, 200)
        x = self.evidence()
        self.assertEqual((x["compared"], x["boundary"], x["review200"]), (2, 2, 1))
        self.assertIsNone(
            next(it for it in x["items"] if it["origin"] == "edge")["seen"]
        )

    def test_missing_and_invalid(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        r = self.upload(
            json.dumps(
                [
                    dict(self.row, remote_addr="10.0.0.1"),
                    {"peer": "10.0.0.1", "xff": "invalid"},
                    dict(self.row, ts=now() - 700000),
                    {"peer": "10.0.0.4", "xff": "8.8.8.8"},
                ]
            )
        )
        self.assertEqual((r["review"], r["unknown"], r["rejected"]), (2, 1, 1))
        self.assertEqual(self.evidence()["boundary"], 1)
        self.assertEqual(self.evidence()["compared"], 0)
        self.assertFalse(self.c.get("/api/state").json["events"])

    def policy(self, **kw):
        r = self.post("ip-audit/policies", kw)
        self.assertEqual(r.status_code, 200, r.data)
        return r.json

    def test_scoped_policy_version_conflict_and_revoke(self):
        # project-scoped policy only applies to matching project/env/entry
        first = self.policy(project="甲", env="prd", entry="ingress", networks="10.0.0.0/24")
        self.assertEqual((first["version"], first["scopeLabel"]), (1, "项目=甲 / 环境=prd / 入口=ingress"))
        second = self.policy(project="甲", env="prd", entry="ingress", networks="10.0.0.0/25")
        self.assertEqual(second["version"], 2)
        self.assertTrue(any("将替换同范围" in x for x in second["conflicts"]))
        row = dict(
            self.row,
            request_id="scope-1",
            env="prd",
            entry="ingress",
            peer="10.0.0.3",
            realip_remote_addr="10.0.0.3",
            http_x_forwarded_for="8.8.8.8",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
        )
        self.assertEqual(self.upload(json.dumps(row))["consistent"], 1)
        # same project but another env is not covered by the scoped policy
        other = dict(row, request_id="scope-2", env="stg")
        self.assertEqual(self.upload(json.dumps(other))["unknown"], 1)
        # preview does not create a version
        pre = self.policy(project="乙", env="", entry="", networks="10.1.0.0/16", preview=True)
        self.assertFalse(pre["ok"])
        self.assertTrue(pre["preview"])
        # same-specificity overlapping policies raise a conflict hint
        self.policy(project="乙", networks="10.1.0.0/16")
        overlap = self.policy(env="prd", networks="10.2.0.0/16")
        self.assertTrue(any("同优先级重叠" in x for x in overlap["conflicts"]))
        # narrower policy shadow hint when saving a broader policy afterwards
        broader = self.policy(project="甲", networks="10.0.0.0/8")
        self.assertTrue(any("更窄范围策略" in x for x in broader["conflicts"]))
        eff = self.evidence()["effective"]
        self.assertEqual(eff["scopeLabel"], "项目=甲 / 环境=* / 入口=*")
        self.assertEqual(eff["networks"], ["10.0.0.0/8"])
        # a record matching several scopes records the override hint on the evidence
        shadow = dict(row, request_id="scope-3", env="prd", entry="ingress")
        self.assertEqual(self.upload(json.dumps(shadow))["consistent"], 1)
        self.assertTrue(self.evidence()["items"][0]["policyConflict"])
        # revoke falls back to the next applicable scope
        revoked = self.policy(revoke=second["id"])
        self.assertTrue(revoked["ok"])
        self.assertIn("回退", revoked["conflicts"][0])
        # non-admin cannot modify policies
        self.c.set_cookie("atlas", "security_analyst")
        self.assertEqual(
            self.post("ip-audit/policies", {"project": "甲", "networks": "10.9.0.0/16"}).status_code,
            403,
        )
        self.c.set_cookie("atlas", "admin")

    def test_five_conclusions_and_section_4_4(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        base = dict(
            self.row,
            request_id="c-1",
            peer="10.0.0.3",
            http_x_forwarded_for="8.8.8.8",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
            gateway_client_ip="8.8.8.8",
            status=200,
            upstream_status="502, 403",
            cache="miss",
            auth_decision="deny",
            policy_expected="deny",
            decision_source="gateway",
            business_result="blocked",
        )
        self.assertEqual(self.upload(json.dumps(base))["consistent"], 1)
        item = self.evidence()["items"][0]
        c = item["conclusions"]
        self.assertEqual(c["response"]["text"], "200 成功")
        self.assertEqual(c["upstream"]["text"], "502、403")
        self.assertEqual(c["upstream"]["values"], ["502", "403"])
        self.assertEqual(c["app"]["text"], "未知（缺应用日志）")
        self.assertIn("拒绝", c["auth"]["text"])
        self.assertEqual(c["business"]["text"], "业务未执行")
        # app receipt is an independent conclusion from the access log join
        self.post(
            "access/import",
            {
                "records": [
                    {
                        "asset_id": self.keys[0],
                        "stage": "app",
                        "ts": now(),
                        "request_id": "c-1",
                        "status": 403,
                        "category": "xff",
                    }
                ]
            },
        )
        c = self.evidence()["items"][0]["conclusions"]
        self.assertEqual(c["app"]["value"], "已接收")
        self.assertEqual(c["app"]["status"], 403)
        # case 1: screenshot-like row, missing peer/policy/app -> cannot confirm forgery
        shot = self.upload(
            json.dumps(
                [
                    {
                        "request_id": "shot-1",
                        "http_x_forwarded_for": "127.0.0.1, 192.0.2.99",
                        "real_user_ip": "127.0.0.1",
                        "status": 403,
                        "upstream_status": "-",
                        "request_method": "GET",
                    }
                ]
            )
        )
        self.assertEqual(shot["review"], 1)
        s = self.evidence()["items"][0]
        self.assertEqual(s["outcome"], "review")
        self.assertEqual(s["conclusions"]["response"]["text"], "403 拒绝")
        self.assertEqual(s["conclusions"]["upstream"]["text"], "无上游状态记录")
        self.assertEqual(s["conclusions"]["app"]["text"], "未知（缺应用日志）")
        self.assertEqual(s["controlFailure"], "")
        # case 2: 200 with explicit CDN cache hit stays a cache response
        cached = dict(
            base,
            request_id="c-2",
            status=200,
            cache="hit",
            auth_decision="",
            policy_expected="",
            business_result="",
        )
        self.assertEqual(self.upload(json.dumps(cached))["consistent"], 1)
        self.assertEqual(self.evidence()["items"][0]["conclusions"]["response"]["text"], "200 · 缓存响应")
        # case 4: address mismatch without authorization decision -> impact unconfirmed
        mismatch = dict(
            base,
            request_id="c-3",
            client_ip="192.0.2.7",
            auth_decision="",
            policy_expected="",
            business_result="",
            decision_source="",
        )
        self.assertEqual(self.upload(json.dumps(mismatch))["review"], 1)
        m = self.evidence()["items"][0]
        self.assertEqual(m["app"], "不一致")
        self.assertEqual(m["controlFailure"], "")
        # case 5: explicit deny policy + trusted allow decision + wrong address -> control failure
        failure = dict(
            base,
            request_id="c-4",
            client_ip="192.0.2.8",
            auth_decision="allow",
            policy_expected="deny",
            decision_source="gateway",
        )
        self.assertEqual(self.upload(json.dumps(failure))["review"], 1)
        f = self.evidence()["items"][0]
        self.assertEqual(f["controlFailure"], "confirmed")
        self.assertIn("控制失效已确认", f["conclusions"]["auth"]["text"])
        self.assertIn("授权决策放行与策略预期拒绝冲突", f["review"])
        # case 6: legitimate proxy chain with internal hop is consistent
        legit = dict(
            base,
            request_id="c-5",
            peer="10.0.0.3",
            http_x_forwarded_for="8.8.8.8, 10.0.0.2",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
            gateway_client_ip="8.8.8.8",
            auth_decision="",
            policy_expected="",
            decision_source="",
            business_result="",
        )
        self.assertEqual(self.upload(json.dumps(legit))["consistent"], 1)
        self.assertEqual(self.evidence()["items"][0]["outcome"], "consistent")

    def test_conflict_retention_unlinked_and_filters(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        first = dict(
            self.row,
            request_id="dup-1",
            peer="10.0.0.3",
            http_x_forwarded_for="8.8.8.8",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
            status=403,
        )
        self.assertEqual(self.upload(json.dumps(first))["saved"], 1)
        second = dict(first, status=200)
        r = self.upload(json.dumps(second))
        self.assertEqual((r["saved"], r["conflicts"], r["duplicates"]), (1, 1, 0))
        # identical third copy is a duplicate
        r = self.upload(json.dumps(second))
        self.assertEqual((r["saved"], r["duplicates"]), (0, 1))
        x = self.evidence()
        self.assertEqual(x["total"], 2)
        self.assertTrue(all(i["evidenceConflict"] for i in x["items"]))
        self.assertTrue(any("同编号证据冲突" in i["review"] for i in x["items"]))
        # unlinked events are listed separately and counted independently
        self.upload(
            json.dumps(
                [
                    {"http_x_forwarded_for": "127.0.0.1", "real_user_ip": "127.0.0.1", "status": 403},
                    {"http_x_forwarded_for": "127.0.0.1", "real_user_ip": "127.0.0.1", "status": 403, "method": "POST"},
                ]
            )
        )
        x = self.evidence()
        self.assertEqual(x["unlinked"], 2)
        self.assertEqual(len(x["unlinkedItems"]), 2)
        self.assertEqual(len(x["byOrigin"]), 1)
        self.assertEqual(x["byOrigin"][0]["origin"], "manual")
        # edge ingest keeps its own origin and is counted separately
        resp = self.c.post(
            "/ingest/edge",
            headers={"Authorization": "Bearer edge-mock"},
            json={
                "records": [
                    dict(
                        first,
                        asset_id=self.keys[0],
                        request_id="edge-1",
                        status=403,
                    )
                ]
            },
        )
        self.assertEqual(resp.status_code, 200)
        x = self.evidence()
        origins = {r["origin"]: r for r in x["byOrigin"]}
        self.assertEqual((origins["manual"]["total"], origins["edge"]["total"]), (4, 1))
        # filter + pagination through the backend API
        url = "/api/security?asset=" + self.keys[0] + "&xff_outcome=review&xff_origin=manual&xff_unlinked=1&xff_size=1&xff_page=2"
        page = self.c.get(url).json["addresses"]["xff"]
        self.assertEqual((page["filtered"], page["pages"], page["page"], len(page["items"])), (2, 2, 2, 1))
        conflict = self.c.get(
            "/api/security?asset=" + self.keys[0] + "&xff_conflict=1"
        ).json["addresses"]["xff"]
        self.assertEqual(conflict["filtered"], 2)
        self.assertEqual(self.c.get("/api/security?xff_page=0").status_code, 400)

    def test_field_mapping_preview(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        text = (
            "src_ip,forwarded,observed_ip,http_status\n"
            "10.0.0.3,\"8.8.8.8, 10.0.0.2\",8.8.8.8,200\n"
        )
        mapping = {"peer": "src_ip", "xff": "forwarded", "nginx": "observed_ip", "status": "http_status"}
        r = self.upload(text, True, mapping=mapping)
        self.assertEqual(r["mapping"]["peer"], "src_ip")
        self.assertEqual(r["mapping"]["nginx"], "observed_ip")
        self.assertEqual(r["mapping"]["status"], "http_status")
        self.assertEqual(r["unknown"], 1)
        self.assertEqual(self.upload(text, mapping=mapping)["saved"], 1)
        self.assertEqual(self.evidence()["items"][0]["status"], 200)
        bad = self.post(
            "ip-audit/import",
            {"asset": self.keys[0], "text": text, "preview": True, "mapping": {"nope": "x"}},
        )
        self.assertEqual(bad.status_code, 400)

    def test_offline_recompute_preserves_prior_and_requires_reimport(self):
        self.post("ip-audit/settings", {"networks": "10.0.0.0/24"})
        row = dict(
            self.row,
            request_id="re-1",
            peer="10.0.0.5",
            http_x_forwarded_for="8.8.8.8",
            real_user_ip="8.8.8.8",
            client_ip="8.8.8.8",
            gateway_client_ip="8.8.8.8",
            status=200,
        )
        self.assertEqual(self.upload(json.dumps(row))["consistent"], 1)
        # change policy: peer 10.0.0.5 is no longer trusted -> review, prior preserved
        self.post("ip-audit/settings", {"networks": "192.168.0.0/16"})
        res = self.post("ip-audit/recompute", {"asset": self.keys[0], "hours": 168}).json
        self.assertEqual((res["total"], res["updated"], res["changed"], res["requires_reimport"]), (1, 1, 1, 0))
        item = self.evidence()["items"][0]
        self.assertEqual(item["outcome"], "review")
        self.assertTrue(item["offlineRecomputed"])
        self.assertEqual(item["prior"]["outcome"], "consistent")
        self.assertIn("非可信直连携带转发头", item["review"])
        # recompute again with unchanged policy -> unchanged
        again = self.post("ip-audit/recompute", {"asset": self.keys[0], "hours": 168}).json
        self.assertEqual((again["unchanged"], again["updated"]), (1, 0))
        # narrower CIDR than the stored /24 bucket cannot be decided offline
        self.post("ip-audit/settings", {"networks": "10.0.0.5/32"})
        narrow = self.post("ip-audit/recompute", {"asset": self.keys[0], "hours": 168}).json
        self.assertEqual(narrow["requires_reimport"], 1)
        self.assertIn(self.evidence()["items"][0]["id"], narrow["needs_reimport_ids"])
        self.assertEqual(self.evidence()["items"][0]["outcome"], "review")
        # legacy rows without v2 desensitized facts keep their old result
        with database(True) as db:
            db.execute("UPDATE xff_evidence SET raw_meta='{}' WHERE id=?", (self.evidence()["items"][0]["id"],))
        legacy = self.post("ip-audit/recompute", {"asset": self.keys[0], "hours": 168}).json
        self.assertEqual(legacy["requires_reimport"], 1)
        self.assertEqual(self.evidence()["legacy"], 1)
        # scoped policy change can be recomputed without re-import
        self.post("ip-audit/settings", {"networks": ""})
        self.assertEqual(self.upload(json.dumps(dict(row, request_id="re-2")))["unknown"], 1)
        self.policy(project="甲", networks="10.0.0.0/24")
        scoped = self.post("ip-audit/recompute", {"asset": self.keys[0], "hours": 168}).json
        self.assertGreaterEqual(scoped["changed"], 1)
        latest = self.evidence()["items"][0]
        self.assertEqual(latest["outcome"], "consistent")
        self.assertEqual(latest["prior"]["outcome"], "unknown")
        runs = self.evidence()
        self.assertIsNotNone(runs["total"])
        # permissions and run history
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("ip-audit/recompute", {"asset": self.keys[0]}).status_code, 403)
        self.c.set_cookie("atlas", "security_analyst")
        self.assertEqual(self.post("ip-audit/recompute", {"asset": self.keys[0]}).status_code, 200)
        self.c.set_cookie("atlas", "admin")
        data = self.c.get("/api/security?asset=" + self.keys[0]).json["addresses"]
        self.assertTrue(data["recomputeRuns"])
        # stored evidence never contains raw addresses; aliases differ across projects
        with database() as db:
            stored = " ".join(
                str(r[0]) for r in db.execute("SELECT raw_meta || detail FROM xff_evidence")
            )
        self.assertNotIn("10.0.0.5", stored)
        self.assertNotIn("8.8.8.8", stored)
        self.assertIn("10.0.0.0/24", stored)
        self.assertEqual(self.c.get("/api/security?project=乙").json["addresses"]["xff"]["total"], 0)
