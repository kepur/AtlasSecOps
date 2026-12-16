"""Offline synthetic vector benchmark. Run with PYTHONPATH=. python3 tests/benchmark.py."""

import resource
import statistics
import time

from test_center import app, database, now, prometheus, store, vector, worker

with database(True) as db:
    db.execute(
        "INSERT INTO sessions VALUES(?,?,?,?)",
        (store.digest("bench"), "bench", "viewer", now() + 300),
    )
client = app.test_client()
client.set_cookie("atlas", "bench")
for size in (100, 300, 500):
    samples = []
    for i in range(10):
        start = time.perf_counter()
        worker.sync(lambda n=size: prometheus.collect(vector(n)))
        synced = time.perf_counter()
        response = client.get("/api/state")
        end = time.perf_counter()
        assert response.status_code == 200 and len(response.json["assets"]) == size + 1
        samples.append(((synced - start) * 1000, (end - synced) * 1000))
    print(
        size,
        "median sync / GET ms",
        *[round(statistics.median(s), 2) for s in zip(*samples)],
        "max ms",
        *[round(max(s), 2) for s in zip(*samples)],
        "bytes",
        len(response.data),
        "peak RSS MiB on macOS",
        round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20, 1),
    )
