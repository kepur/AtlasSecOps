"""告警消息：格式、恢复、持续时间、同类合并，以及重复扫描只算一条告警。"""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import notifications
import store
from store import database

from atlasec.modules.exposure import alert_rules
from atlasec.modules.monitors.checks import event

T0 = 1_797_407_620  # 2026-12-16 15:53:40 UTC+8


class AlertMessages(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        store.STATE = Path(self.tmp.name)
        store.DB = store.STATE / "test.sqlite"
        store.init()
        self.clock = T0
        for name in ("now",):
            p = patch.object(notifications, name, lambda: self.clock)
            p.start()
            self.addCleanup(p.stop)

    def push(self, *events):
        with database(True) as db:
            notifications.enqueue(db, list(events))

    def bodies(self):
        with database() as db:
            return [r["body"] for r in db.execute("SELECT body FROM outbox ORDER BY id")]

    def http(self, host, status="firing", **kw):
        text = "连接或读取超时" if status == "firing" else "连续两次检测恢复正常"
        a = {"project": "pc5-wms", "target": f"https://{host}", "env": ""}
        return dict(event(a, "可用性", text, host + "/availability", status), **kw)

    def test_firing_and_recovery_text(self):
        self.push(self.http("a.example", severity="critical"))
        self.assertEqual(
            self.bodies()[0],
            "[❌] 告警通知\n项目：pc5-wms\n监控类别：告警  级别：critical\n规则：可用性\n"
            "描述：连接或读取超时\n开始时间：2026-12-16 15:53:40\n\n请及时修复\n\n"
            "实例数：1\nhttps://a.example",
        )
        self.clock += 150
        self.push(self.http("a.example", "resolved"))
        self.assertEqual(
            self.bodies()[1],
            "[✅] 告警通知\n项目：pc5-wms\n监控类别：恢复  级别：critical\n规则：可用性\n"
            "描述：连接或读取超时\n恢复说明：连续两次检测恢复正常\n"
            "开始时间：2026-12-16 15:53:40\n结束时间：2026-12-16 15:56:10\n持续时间：2m 30s\n\n"
            "实例数：1\nhttps://a.example",
        )
        self.push(self.http("a.example", "resolved"))
        self.assertEqual(len(self.bodies()), 2)

    def test_same_fault_shares_one_message(self):
        self.push(self.http("a.example"))
        self.clock += 10
        self.push(self.http("b.example"))
        self.push(self.http("c.example", summary="TLS 握手失败"))
        one, other = self.bodies()
        self.assertIn("实例数：2\nhttps://a.example\nhttps://b.example", one)
        self.assertIn("开始时间：2026-12-16 15:53:40", one)
        self.assertIn("实例数：1\nhttps://c.example", other)
        self.clock += 60  # the waiting time is over, so the message is no longer edited
        self.push(self.http("d.example"))
        self.assertEqual(len(self.bodies()), 3)
        with database() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 4)

    def test_merge_never_grows_past_the_limit(self):
        for i in range(60):
            self.push(self.http(f"host-{i:02}.example"))
        bodies = self.bodies()
        self.assertGreater(len(bodies), 1)
        self.assertTrue(all(len(b) <= 800 for b in bodies))
        hosts = [line for b in bodies for line in b.split("\n") if line.startswith("https://")]
        self.assertEqual(len(set(hosts)), 60)
        self.assertEqual(len(hosts), 60)

    def test_repeat_says_how_long(self):
        self.push(self.http("a.example"))
        self.clock += 7500
        self.push(self.http("a.example"))
        self.assertIn("持续时间：2h 5m 0s", self.bodies()[1])

    def test_no_recovery_when_nobody_was_told(self):
        self.push(self.http("a.example", "resolved"))
        with database(True) as db:
            store.put(db, "suppression", {"push_min_severity": "critical"})
        self.push(self.http("b.example", severity="low"))
        self.push(self.http("b.example", "resolved"))
        self.assertEqual(self.bodies(), [])

    def test_report_link_keeps_its_own_line(self):
        self.push(dict(self.http("a.example"), report_link="#/reports", evidence_status="已脱敏"))
        self.assertIn("报告链接：#/reports\n证据状态：已脱敏\n实例数：1\nhttps://a.example", self.bodies()[0])

    # --- repeated baseline scans ---

    def scan(self, number, answers, kind="baseline"):
        with database(True) as db:
            for seq, (path, status) in enumerate(answers.items(), 1):
                db.execute(
                    """INSERT INTO scan_requests(ts,kind,scan_id,seq,method,path,status,detail)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (self.clock, kind, number, seq, "GET", path, status, '{"response":{"bytes":480}}'),
                )
            alert_rules.notify(db, kind, number, "甲", "https://a.example")
        self.clock += 3600

    def states(self):
        with database() as db:
            return [r[0] for r in db.execute("SELECT status FROM events ORDER BY id")]

    def test_hourly_scans_are_one_alert(self):
        for number in range(1, 11):
            self.scan(number, {"/": 200, "/.env": 403})
        self.assertEqual(self.states(), ["firing"] * 3)
        self.scan(11, {"/": 403, "/.env": 403})
        self.assertEqual(self.states()[-1], "resolved")
        self.assertIn("监控类别：恢复  级别：high", self.bodies()[-1])
        self.assertIn("持续时间：10h 0m 0s", self.bodies()[-1])
        self.assertIn("请及时复核", self.bodies()[0])

    def test_unanswered_or_skipped_path_is_not_recovery(self):
        self.scan(1, {"/": 200, "/.env": 403})
        self.scan(2, {"/": None, "/.env": 403})
        self.scan(3, {"/.env": 403})
        self.scan(4, {})
        self.assertEqual(self.states(), ["firing"])

    def test_missing_earlier_records_need_a_complete_scan(self):
        self.scan(1, {"/": 200})
        with database(True) as db:
            db.execute("DELETE FROM scan_requests")
        self.scan(2, {"/": 403, "/x": None})
        self.assertEqual(self.states(), ["firing"])
        self.scan(3, {"/": 403, "/x": 403})
        self.assertEqual(self.states(), ["firing", "resolved"])

    def test_new_path_alerts_at_once(self):
        for number in range(1, 5):
            self.scan(number, {"/": 200, "/.env": 403})
        self.assertEqual(len(self.states()), 3)
        self.scan(5, {"/": 200, "/.env": 200})
        self.assertEqual(len(self.states()), 4)
        self.assertIn("新增 1 个：GET /.env", self.bodies()[-1])

    def test_partial_scans_do_not_repeat_or_close_the_alert(self):
        full = {"/": 200, "/a": 200, "/b": 200}
        self.scan(1, full)
        for number in range(2, 8, 2):
            self.scan(number, {"/a": 200})
            self.scan(number + 1, {"/": 200, "/b": 200})
        self.assertFalse([b for b in self.bodies() if "新增" in b])
        self.scan(8, {"/a": 403})
        self.assertNotIn("resolved", self.states())
        self.scan(9, dict.fromkeys(full, 403))
        self.assertEqual(self.states()[-1], "resolved")

    def test_changed_rule_closes_without_claiming_recovery(self):
        self.scan(1, {"/": 200})
        with database(True) as db:
            alert_rules.save(db, "t", {"baseline": {"rules": [{"field": "status", "op": "eq", "value": "500"}]}})
        self.scan(2, {"/": 200})
        self.assertIn("[➖] 告警通知", self.bodies()[-1])
        self.assertIn("监控类别：已关闭", self.bodies()[-1])
        self.assertNotIn("恢复", self.bodies()[-1])

    def test_other_scans_stay_separate(self):
        self.scan(1, {"/a": 200}, "combo")
        self.scan(2, {"/b": 200}, "combo")
        self.scan(3, {"/a": 403}, "combo")
        self.assertEqual(self.states(), ["firing", "firing"])


if __name__ == "__main__":
    unittest.main()
