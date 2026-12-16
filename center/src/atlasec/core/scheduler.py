"""Single-instance lease friendly priority scheduler with backoff and circuit breaker.

Pure in-memory plumbing used by the worker pools and tests. No network I/O.
"""

from __future__ import annotations

import heapq
import time


class TaskQueue:
    def __init__(self, base_backoff=2.0, max_backoff=300.0, breaker_threshold=3, breaker_cooldown=60):
        self.base_backoff = base_backoff
        self.max_backoff = max_backoff
        self.breaker_threshold = breaker_threshold
        self.breaker_cooldown = breaker_cooldown
        self._tasks = {}
        self._heap = []
        self._seq = 0
        self._breaker = {}

    def submit(self, task_id, priority=5, payload=None, max_retries=3, now_ts=None):
        if task_id in self._tasks:
            raise ValueError("task_id 已存在")
        ts = time.time() if now_ts is None else float(now_ts)
        self._seq += 1
        self._tasks[task_id] = {
            "id": task_id,
            "priority": int(priority),
            "payload": payload or {},
            "max_retries": int(max_retries),
            "attempts": 0,
            "due": ts,
            "state": "queued",
            "worker": None,
            "lease_until": 0.0,
            "last_error": "",
        }
        heapq.heappush(self._heap, (self._tasks[task_id]["priority"], self._seq, task_id))
        return task_id

    def _breaker_open(self, key, ts):
        item = self._breaker.get(key)
        return bool(item and item["open_until"] > ts)

    def lease(self, worker_id, now_ts=None, lease_seconds=60, key_of=None):
        ts = time.time() if now_ts is None else float(now_ts)
        for task_id in self._recover_and_due(ts):
            task = self._tasks[task_id]
            if task["state"] == "dead":
                continue
            key = key_of(task) if key_of else None
            if key is not None and self._breaker_open(key, ts):
                continue
            task["state"] = "leased"
            task["worker"] = worker_id
            task["lease_until"] = ts + lease_seconds
            task["attempts"] += 1
            return task
        return None

    def _recover_and_due(self, ts):
        # expired leases become retryable
        for task in self._tasks.values():
            if task["state"] == "leased" and task["lease_until"] <= ts:
                task["state"] = "queued"
                task["due"] = ts
        due = [
            (t["priority"], t["due"], tid)
            for tid, t in self._tasks.items()
            if t["state"] == "queued" and t["due"] <= ts
        ]
        due.sort()
        return [tid for _, _, tid in due]

    def ack(self, task_id, key=None):
        task = self._tasks[task_id]
        task["state"] = "done"
        if key is not None:
            self.breaker_success(key)

    def fail(self, task_id, error="", now_ts=None, key=None):
        ts = time.time() if now_ts is None else float(now_ts)
        task = self._tasks[task_id]
        task["last_error"] = str(error)[:300]
        if key is not None:
            self.breaker_failure(key, ts)
        if task["attempts"] >= task["max_retries"]:
            task["state"] = "dead"
        else:
            delay = min(self.max_backoff, self.base_backoff ** task["attempts"])
            task["state"] = "queued"
            task["due"] = ts + delay
        return task["state"]

    def breaker_failure(self, key, now_ts=None):
        ts = time.time() if now_ts is None else float(now_ts)
        item = self._breaker.setdefault(key, {"failures": 0, "open_until": 0.0})
        item["failures"] += 1
        if item["failures"] >= self.breaker_threshold:
            item["open_until"] = ts + self.breaker_cooldown
        return item

    def breaker_success(self, key):
        self._breaker.pop(key, None)

    def breaker_state(self, key, now_ts=None):
        ts = time.time() if now_ts is None else float(now_ts)
        item = self._breaker.get(key)
        return {
            "failures": item["failures"] if item else 0,
            "open": bool(item and item["open_until"] > ts),
        }

    def counts(self):
        out = {}
        for task in self._tasks.values():
            out[task["state"]] = out.get(task["state"], 0) + 1
        return out
