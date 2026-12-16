"""Fake one hour of data in the jsdom integration test's temporary database only."""

from math import sin

import store
import worker


def populate(client):
    with store.database(True) as db:
        assets = [a for a in store.merged(db) if a["project"] == "项目甲"]
        assert len(assets) == 3
        end = store.now()
        store.put(db, "worker", end)
        traffic = []
        for index, asset in enumerate(assets):
            key = asset["id"]
            for j in range(60):
                n = round(
                    (
                        36
                        + 12 * sin(j / 5)
                        + 10 * sin(j / 2.7)
                        + ((j + index * 2) % 7) * 3
                    )
                    * (index + 1)
                )
                traffic.append(
                    {
                        "asset_id": key,
                        "ts": end // 60 * 60 - j * 60,
                        "requests": n * 60,
                        "transactions": n * 32,
                        "connections": round(n * (9 + 2 * sin(j))),
                        "visits": n,
                        "errors": j % 7,
                        "bytes_in": n * 56000,
                        "bytes_out": n * 342000,
                    }
                )
            for j in range(11, -1, -1):
                ok = int(index != 1 or j != 8)
                worker.record(
                    db,
                    key,
                    {
                        "ts": end - 300 * j,
                        "ok": ok,
                        "health_path": asset.get("health_path", "/"),
                        "status": 503 if not ok else (404 if asset.get("health_path") == "/version.txt" else 200),
                        "ms": round(38 + index * 16 + 10 * sin(j) + j * 2, 1),
                    },
                )
    categories = [
        "访问频率异常",
        "请求格式异常",
        "访问频率异常",
        "访问策略命中",
        "请求格式异常",
        "跨站请求告警",
        "访问频率异常",
        "代理链异常",
        "证书告警",
    ]
    events = []
    for i in range(36):
        events.append(
            {
                "asset_id": assets[i % 3]["id"],
                "ts": end - i * 91,
                "id": f"event-{i}",
                "category": categories[i % 9],
                "action": ["block", "observe", "challenge", "block"][i % 4],
                "severity": ["medium", "high", "low", "medium", "low", "low"][i % 6],
                "server_ip": f"192.0.2.{i % 3 + 1}",
                "client_ip": f"198.51.100.{i % 5 + 1}",
                "path": ["/", "/help", "/status"][i % 3],
            }
        )
    res = client.post(
        "/ingest/telemetry",
        json={"traffic": traffic, "events": events},
        headers={"Authorization": "Bearer mock-telemetry"},
    )
    assert res.status_code == 200 and res.json["newEvents"] == 36
    # Synthetic log summaries. No network traffic or raw requests.
    cases = [
        ("normal", 200, 200, "miss", 200, 200, 200),
        ("cdn", 200, 200, "hit", None, None, None),
        ("host", 403, 403, "miss", 403, 403, 403),
        ("uri_ip", 403, 403, "bypass", None, None, None),
        ("xff", 200, 200, "miss", 200, 200, None),
        ("other", 502, 502, "miss", 502, None, 503),
    ]
    for i, (
        category,
        client_code,
        edge_code,
        cache,
        gateway,
        upstream,
        app_code,
    ) in enumerate(cases):
        base = {
            "asset_id": assets[i % 3]["id"],
            "request_id": f"sample-{i + 1:02}",
            "ts": end - 60 * (i + 1),
            "category": category,
        }
        for stage, code in (
            ("client", client_code),
            ("edge", edge_code),
            ("gateway", gateway),
            ("app", app_code),
        ):
            if code is None:
                continue
            record = {**base, "status": code}
            if stage == "edge":
                record["cache"] = cache
            if stage == "gateway" and upstream is not None:
                record["upstream_status"] = upstream
            result = client.post(
                "/ingest/access/" + stage,
                json={"records": [record]},
                headers={"Authorization": "Bearer mock-" + stage},
            )
            assert result.status_code == 200
