import json
import socket
import sqlite3
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import test_lab
import test_security
from test_center import database, now

import baseline_audit
import endpoint_trials as trials
import journal
import lab_probes as lab
from atlasec.modules.monitors import checks, exchange, scan_log

SECRETS = ("super-secret-session", "hunter2", "token-in-query", "user@example.org", "nonce-value")


class Site(BaseHTTPRequestHandler):
    """Loopback stand-in for an authorized site. Answers with things that must not be kept."""

    protocol_version = "HTTP/1.1"
    hook = None

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "sid=super-secret-session; Path=/; HttpOnly")
        self.send_header("X-User", "user@example.org")
        self.send_header("X-Powered-By", "PHP/8.1.2")
        self.send_header("Content-Security-Policy", "script-src 'nonce-nonce-value'")
        for item in headers:
            self.send_header(*item)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if Site.hook:
            Site.hook(self.path)
        if self.path == "/.env":
            self.reply(200, b"DB_PASSWORD=hunter2\n", [("Content-Type", "text/plain")])
        elif self.path == "/":
            self.reply(
                200,
                b"<html>ok</html>",
                [("Content-Type", "text/html"), ("Location", "https://a.example/?code=token-in-query")],
            )
        else:
            self.reply(404)

    do_OPTIONS = do_TRACE = lambda self: self.reply(405)


class ScanProgressTests(unittest.TestCase):
    post = test_security.SecurityTests.post
    get = test_security.SecurityTests.get

    def setUp(self):
        test_security.SecurityTests.setUp(self)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        Site.hook = None
        self.addCleanup(setattr, Site, "hook", None)
        address = (socket.AF_INET, socket.SOCK_STREAM, 6, "", self.server.server_address)
        mock = patch.object(baseline_audit, "_resolve_public", return_value=address)
        mock.start()
        self.addCleanup(mock.stop)

    def start(self, layer="platform"):
        self.assertEqual(self.post("baseline-scan", {"id": self.key, "layer": layer}).status_code, 200)
        with database(True) as db:
            scan = baseline_audit.claim(db)
        return dict(scan, target="http://stage.example.org")

    def progress(self, **args):
        return self.get("scan-progress?" + "&".join(f"{k}={v}" for k, v in args.items()))

    def test_live_progress_and_full_requests(self):
        scan = self.start("all")
        seen = []

        def hook(path):
            if path == "/.env":
                seen.append(self.progress(kind="baseline", id=scan["id"]))

        Site.hook = hook
        result = baseline_audit.execute(scan)
        live = seen[0]
        item = live["active"][0]
        self.assertEqual((item["state"], item["kind"], item["ahead"]), ("running", "baseline", 0))
        self.assertEqual(item["progress"]["step"], "GET /.env")
        self.assertGreater(item["progress"]["total"], item["progress"]["done"])
        self.assertGreater(item["progress"]["done"], 0)
        self.assertEqual(len(live["requests"]), item["progress"]["done"])
        # No source map reference on this homepage: the planned stage is dropped.
        stage = next(s for s in item["progress"]["stages"] if s["key"] == "sourcemap")
        self.assertEqual(stage["total"], 0)
        with database(True) as db:
            baseline_audit.finish(db, scan, result)
        self.assertEqual(self.progress()["active"], [])
        done = self.progress(kind="baseline", id=scan["id"], after=3)["scan"]
        self.assertEqual(done["state"], "done")
        self.assertEqual(done["progress"]["done"], done["progress"]["total"])
        self.assertTrue(done["progress"]["finished"])

        rows = self.get(f"scan-requests?kind=baseline&id={scan['id']}")["items"]
        self.assertEqual(len(rows), done["progress"]["total"])
        self.assertEqual([r["seq"] for r in rows], list(range(1, len(rows) + 1)))
        leak = next(r for r in rows if r["path"] == "/.env")
        self.assertEqual((leak["status"], leak["level"], leak["type"], leak["bytes"]), (200, "fail", "text/plain", 20))
        self.assertNotIn("detail", leak)
        history = self.get()["baselineScans"][0]
        self.assertEqual(history["requests"], len(rows))
        finding = next(f for f in history["findings"] if f["item"] == "/.env")
        self.assertEqual(finding["seq"], leak["seq"])

        full = self.get(f"scan-requests?kind=baseline&id={scan['id']}&seq={leak['seq']}")["detail"]
        self.assertEqual(full["peer"]["ip"], "127.0.0.1")
        req_headers = dict(full["request"]["headers"])
        # 白帽探测：浏览器样式 UA，但始终带可溯源的白帽指纹 + 专用标识头
        self.assertIn("AtlasSecOps-WhiteHat", req_headers["User-Agent"])
        self.assertIn("Mozilla/5.0", req_headers["User-Agent"])
        self.assertIn("X-AtlasSecOps-Probe", req_headers)
        headers = dict(full["response"]["headers"])
        self.assertEqual(headers["Set-Cookie"], "sid=***; Path=/; HttpOnly")
        self.assertEqual(headers["X-Powered-By"], "PHP/8.1.2")
        self.assertEqual(headers["X-User"], "已隐藏（16 字符）")
        self.assertLessEqual({"connect", "ttfb", "download", "total"}, set(full["timing"]))

        export = self.c.get(f"/api/scan-requests?kind=baseline&id={scan['id']}&format=jsonl").data.decode()
        self.assertEqual(len(export.splitlines()), len(rows))
        with database() as db:
            stored = "\n".join(
                json.dumps([dict(r) for r in db.execute(f"SELECT * FROM {t}")], ensure_ascii=False)
                for t in ("scan_requests", "baseline_scans")
            )
        for secret in SECRETS:
            self.assertNotIn(secret, stored + export)
        with database(True) as db:
            scan_log.cleanup(db, now() + scan_log.RETENTION + 1)
        self.assertEqual(self.get(f"scan-requests?kind=baseline&id={scan['id']}")["items"], [])

    def test_stop(self):
        queued = self.post("baseline-scan", {"id": self.ids[1]}).json["id"]
        self.assertEqual(self.post("baseline-scan", {"cancel": queued}).status_code, 200)
        with database(True) as db:
            self.assertIsNone(baseline_audit.claim(db))
        self.assertEqual(self.post("baseline-scan", {"cancel": queued}).status_code, 400)

        scan = self.start()
        count = []

        def hook(path):
            count.append(path)
            if path == "/.env":
                self.assertEqual(self.post("baseline-scan", {"cancel": scan["id"]}).status_code, 200)

        Site.hook = hook
        result = baseline_audit.execute(scan)
        self.assertEqual(result["state"], "stopped")
        self.assertEqual(count[-1], "/.env")
        with database(True) as db:
            baseline_audit.finish(db, scan, result)
        row = self.get()["baselineScans"][0]
        self.assertEqual((row["state"], row["fail"]), ("stopped", 1))
        self.assertIn("已手动停止", row["summary"])
        self.assertEqual(row["requests"], len(count))
        # A stopped scan is incomplete: it neither raises nor clears an alert.
        self.assertFalse(self.get("state")["events"])

    def test_recover_after_restart(self):
        scan = self.start()
        self.assertEqual(self.post("baseline-scan", {"id": self.key}).status_code, 400)
        with database(True) as db:
            self.assertEqual(baseline_audit.recover(db), 1)
            db.execute("UPDATE baseline_scans SET ts=ts-60 WHERE id=?", (scan["id"],))
        row = self.get()["baselineScans"][0]
        self.assertEqual(row["state"], "error")
        self.assertIn("重新发起", row["summary"])
        self.assertEqual(self.post("baseline-scan", {"id": self.key}).status_code, 200)

    def test_batch_reports_refusals(self):
        self.assertEqual(self.post("baseline-scan", {"id": self.key}).status_code, 200)
        r = self.post("baseline-scan", {"ids": [*self.ids, "a-missing"], "layer": "web"}).json
        self.assertEqual([x["asset_id"] for x in r["accepted"]], [self.ids[1]])
        self.assertEqual({x["asset_id"] for x in r["rejected"]}, {self.key, "a-missing"})
        self.assertEqual([x["ahead"] for x in self.progress()["active"]], [0, 1])
        self.assertEqual(len(self.progress(asset=self.key)["active"]), 1)
        self.assertEqual(self.post("baseline-scan", {"ids": []}).status_code, 400)
        self.assertEqual(self.post("baseline-scan", {"ids": ["a-missing"]}).status_code, 400)

    def test_roles_and_input(self):
        self.c.set_cookie("atlas", "viewer")
        self.assertEqual(self.post("baseline-scan", {"cancel": 1}).status_code, 403)
        self.assertEqual(self.progress()["active"], [])
        self.assertEqual(self.c.get("/api/scan-requests?kind=other&id=1").status_code, 400)
        self.assertEqual(self.c.get("/api/scan-requests?kind=lab&id=1&seq=1").status_code, 404)
        self.c.delete_cookie("atlas")
        for path in ("scan-progress", "scan-requests?kind=lab&id=1"):
            self.assertEqual(self.c.get("/api/" + path).status_code, 401)

    def test_unreachable_and_busy_storage(self):
        scan = self.start()
        with patch.object(baseline_audit, "_resolve_public", side_effect=socket.gaierror(8, "x")):
            result = baseline_audit.execute(scan)
        self.assertEqual(result["state"], "error")
        self.assertIn("DNS 解析失败", result["summary"])
        with patch.object(baseline_audit, "database", side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(baseline_audit.execute(scan)["state"], "done")

    def test_probe_status(self):
        with database(True) as db:
            db.execute(
                "INSERT INTO observations VALUES(?,?,?)",
                (self.key, 123, json.dumps({"ok": 1, "status": 200, "ms": 3.5})),
            )
        seen = self.progress(probe=self.key + ",a-none")["observed"]
        self.assertEqual(seen, {self.key: {"ts": 123, "ok": 1, "status": 200, "ms": 3.5, "error": None}})

    def test_trial_sends_a_real_request(self):
        """Goes through the network layer: the sampler once failed on every single call."""

        class Secured(socket.socket):
            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

            def getpeercert(self):
                return {}

        class Context:
            def wrap_socket(self, sock, server_hostname):
                wrapped = Secured(fileno=sock.detach())
                wrapped.settimeout(3)
                return wrapped

        address = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", self.server.server_address)]
        with (
            patch.object(trials.socket, "getaddrinfo", return_value=address),
            patch.object(trials, "public_ip", return_value=True),
            patch.object(trials.ssl, "create_default_context", return_value=Context()),
        ):
            sample = trials.measure(
                {"method": "GET", "path": "/", "target": "https://shop.example.org/", "body": None}
            )
        self.assertEqual((sample["status"], sample["tls"], sample["http"]), (200, "TLSv1.3", "1.1"))
        self.assertNotIn("error", sample["exchange"])
        self.assertIn(["Content-Length", "15"], sample["exchange"]["response"]["headers"])
        self.assertIn(["Host", "shop.example.org"], sample["exchange"]["request"]["headers"])

    def test_trial_requests(self):
        profile = self.get()["routes"][0]["profile"]
        task_id = self.post("trials", {"profile": profile, "count": 5, "confirmed": True}).json["id"]
        with database(True) as db:
            task = trials.claim(db)
        sample = {
            "status": 200,
            "headers": {},
            "ms": 8,
            "exchange": {"method": "GET", "response": {"status": 200, "headers": [["Content-Type", "a/b"]]}},
        }
        with patch.object(trials, "measure", side_effect=[dict(sample), dict(sample, status=500)]), patch(
            "time.sleep"
        ):
            trials.run(task)
        rows = self.get(f"scan-requests?kind=trial&id={task_id}")["items"]
        self.assertEqual([(r["seq"], r["status"], r["level"]) for r in rows], [(1, 200, "pass"), (2, 500, "warn")])
        self.assertEqual(rows[0]["type"], "a/b")
        scan = self.progress(kind="trial", id=task_id)["scan"]
        self.assertEqual((scan["state"], scan["progress"]["done"]), ("stopped", 2))
        with database() as db:
            self.assertNotIn("exchange", db.execute("SELECT samples FROM trials").fetchone()[0])
        self.assertIn("exchange", self.get("requests")["items"][0]["result"])


class LabProgressTests(unittest.TestCase):
    post = test_lab.LabTests.post
    get = test_lab.LabTests.get
    write = test_lab.LabTests.write
    profile = test_lab.LabTests.profile

    def setUp(self):
        test_lab.LabTests.setUp(self)

    def test_lab_requests(self):
        self.post("lab-probes", {"profile": self.get()["labProfiles"][0]["profile"], "kind": "ip", "confirmed": True})
        with database(True) as db:
            task = lab.claim(db)
        live = []

        def handler(req):
            live.append(self.get("scan-progress")["active"][0])
            return test_lab.response(
                200, "client=" + req["headers"].get("X-Forwarded-For", ""), cookies=["sid=cookie-secret"]
            )

        fake = test_lab.FakeProber(self.profile(), handler)
        with patch.object(lab, "Prober", lambda profile, before=None: fake), patch.dict(
            "os.environ", ATLAS_LAB_TOKEN="token-1", ATLAS_LAB_PASSWORD="pw-1"
        ):
            lab.run(task)
        self.assertEqual([x["progress"]["done"] for x in live[:3]], [0, 1, 2])
        rows = self.get(f"scan-requests?kind=lab&id={task['id']}")["items"]
        self.assertEqual(len(rows), fake.sent)
        self.assertEqual(rows[0]["note"], "建立测试登录态")
        forged = next(r for r in rows if "X-Forwarded-For" in r["note"])
        self.assertEqual(forged["level"], "fail")
        self.assertIn("203.0.113.10", forged["note"])
        self.assertTrue(all("shirt" not in r["path"] for r in rows))
        with database() as db:
            stored = json.dumps([dict(r) for r in db.execute("SELECT * FROM scan_requests")])
        for secret in ("token-1", "pw-1", "cookie-secret"):
            self.assertNotIn(secret, stored)


class ExchangeTests(unittest.TestCase):
    def test_redaction(self):
        self.assertEqual(exchange.redact_path("/a?x=1&ip=203.0.113.9&flag#f"), "/a?x=***&ip=203.0.113.9&flag")
        self.assertEqual(exchange.redact_header("Authorization", "Bearer abcdef"), "已隐藏（13 字符）")
        self.assertEqual(exchange.redact_header("X-Forwarded-For", "203.0.113.10"), "203.0.113.10")
        self.assertEqual(exchange.redact_header("X-Forwarded-For", "8.8.8.8"), "已隐藏（7 字符）")
        self.assertEqual(exchange.redact_header("Location", "https://u:p@a.b/?t=1"), "https://***@a.b/?t=***")
        self.assertNotIn("eyJ", exchange.scrub("realm eyJhbGciOi.eyJzdWIi.c2ln"))
        self.assertEqual(len(exchange.redact_headers([("A", "b")] * 100)), exchange.MAX_HEADERS + 1)

    def test_homepage_check_carries_exchange(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        target = f"http://127.0.0.1:{port}"
        with patch.object(checks, "authorized", return_value={"http " + target}), patch.object(
            checks, "public_ip", return_value=True
        ):
            row = checks.check({"kind": "http", "target": target})
        self.assertEqual(row["status"], 200)
        data = row["exchange"]
        self.assertEqual(data["response"]["status"], 200)
        self.assertLessEqual({"dns", "connect", "ttfb", "total"}, set(data["timing"]))
        for secret in SECRETS:
            self.assertNotIn(secret, json.dumps(data))
        self.assertIsNotNone(journal.headers)


if __name__ == "__main__":
    unittest.main()
