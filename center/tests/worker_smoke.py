import os
import sqlite3
import subprocess
import sys
import tempfile
import time

with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(ATLAS_STATE=tmp, ATLAS_CHECKS="0", ATLAS_LIVE="0", PROM_URL="")
    import notifications
    import store

    store.init()
    os.environ["PROM_CONFIG_ROOT"] = tmp
    from pathlib import Path

    Path(tmp, "prometheus.yml").write_text("- targets: ['worker.example.org:443']")
    import sources

    with store.database(True) as db:
        store.put(db, "test", "backup")
        options = sources.validate(
            {
                "mode": "hybrid",
                "url": "",
                "method": "file",
                "auto": True,
                "file": "prometheus.yml",
            }
        )
        store.put(db, "source_config", dict(options, version=1))
        notifications.enqueue(
            db,
            [
                {
                    "source": "test",
                    "fingerprint": "test",
                    "status": "firing",
                    "project": "P",
                    "category": "ABC",
                    "env": "test",
                    "severity": "info",
                    "target": "example.org",
                    "summary": "test",
                }
            ],
        )
    p = subprocess.Popen([sys.executable, "worker.py"])
    try:
        time.sleep(1.5)
        with store.database() as db:
            assert (
                store.get(db, "ack") == 1 and store.get(db, "worker") > store.now() - 5
            )
            assert store.get(db, "source_ack") == 1
            assert store.get(db, "discovery")["added"] == 1
            assert len(store.merged(db)) == 0
            assert db.execute("SELECT state FROM outbox").fetchone()[0] == "mock"
        p2 = subprocess.run(
            [sys.executable, "worker.py"], check=False, capture_output=True, timeout=5
        )
        assert p2.returncode != 0 and b"BlockingIOError" in p2.stderr
        print("Single worker / revision / mock delivery OK")
        path = subprocess.check_output(
            [sys.executable, "manage.py", "backup"], text=True
        ).strip()
        subprocess.run(
            [sys.executable, "manage.py", "restore", path],
            check=True,
            env={**os.environ, "ATLAS_STATE": tmp + "/restored"},
        )
        with sqlite3.connect(tmp + "/restored/atlas.sqlite") as db:
            assert store.get(db, "test") == "backup"
        print("Online backup + restore OK")
    finally:
        p.terminate()
        p.wait()
