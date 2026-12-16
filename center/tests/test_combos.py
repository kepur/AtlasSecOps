import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_center import app, database, now, store

import combos
import scanner_results as scanners
from atlasec.core import security


class FakeProber(combos.lab.Prober):
    """Deterministic prober: returns an /etc/passwd body only for the LFI payload."""

    def __init__(self, profile, before=None):
        super().__init__(profile, interval=0, before=before)

    def raw_request(self, req):
        path = req.get("path", "")
        body = "root:x:0:0:root:/root:/bin/bash\n" if "passwd" in path else "ok"
        return {
            "status": 200,
            "body": body,
            "headers": {"content-type": "text/html"},
            "ms": 10.0,
            "set_cookie": [],
        }


class ComboTests(unittest.TestCase):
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
            for user in ("admin",):
                db.execute(
                    "INSERT INTO sessions VALUES(?,?,?,?)",
                    (store.digest(user), user, user, now() + 300),
                )
        self.c.set_cookie("atlas", "admin")
        r = self.c.post(
            "/api/domains",
            json={"revision": 1, "project": "甲", "create": True, "authorize": True, "domains": "stage.example.org"},
            headers={"X-Atlas": "1"},
        )
        self.assertEqual(r.status_code, 200, r.data)
        self.asset_id = r.json["ids"][0]
        with database(True) as db:
            security.register_authorization(
                db,
                "admin",
                {
                    "id": "AUTH-1",
                    "project": "甲",
                    "targets": ["stage.example.org"],
                    "written_ref": "TICKET-1",
                    "approved_by": "lead",
                    "expires_at": now() + 86400,
                },
            )

    def _run(self, kind, combo_id):
        with database(True) as db:
            res = combos.submit(
                db, "admin", {"kind": kind, "combo_id": combo_id, "asset_id": self.asset_id, "confirmed": True}
            )
            task = combos.claim(db)
        with patch.object(combos.lab, "Prober", FakeProber):
            combos.execute(task)
        with database() as db:
            return res, combos.detail(db, res["id"])

    def test_catalog_lists_cve_and_layer_combos(self):
        cat = combos.catalog()
        self.assertTrue(any(c["id"] == "cve_2022_0001" for c in cat["cve"]))
        self.assertEqual({c["id"] for c in cat["layers"]}, {"network", "platform", "runtime", "web"})

    def test_layer_combo_funnels_candidate_and_review_confirms(self):
        res, item = self._run("layer", "platform")
        self.assertEqual(item["state"], "done", item.get("reason"))
        # The single LFI step saw evidence → reachable candidate, not auto-confirmed.
        self.assertEqual(item["conclusion"], "observed")
        self.assertTrue(item["result"]["needs_review"])
        # The hit landed in the shared review queue as a suspected candidate.
        with database() as db:
            rows = scanners.history(db)
            summary = scanners.review_summary(db)
        combo_findings = [r for r in rows if r["engine"] == "atlas-combo"]
        self.assertTrue(combo_findings)
        self.assertTrue(all(r["status"] == "suspected" for r in combo_findings))
        self.assertEqual(summary["suspected"], len(combo_findings))
        self.assertEqual(summary["confirmed"], 0)
        # Human review is required before 确认漏洞.
        with database(True) as db:
            scanners.review(db, "analyst", combo_findings[0]["id"], "confirmed")
            summary2 = scanners.review_summary(db)
        self.assertEqual(summary2["confirmed"], 1)

    def test_combo_requires_authorization(self):
        with database(True) as db:
            security.revoke_authorization(db, "AUTH-1", "admin")
        with database(True) as db:
            with self.assertRaises(Exception):
                combos.submit(
                    db,
                    "admin",
                    {"kind": "layer", "combo_id": "web", "asset_id": self.asset_id, "confirmed": True},
                )

    def test_combo_rejects_unconfirmed(self):
        with database(True) as db:
            with self.assertRaises(Exception):
                combos.submit(
                    db,
                    "admin",
                    {"kind": "cve", "combo_id": "cve_2022_0001", "asset_id": self.asset_id, "confirmed": False},
                )


if __name__ == "__main__":
    unittest.main()
