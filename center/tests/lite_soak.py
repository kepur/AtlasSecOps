"""Linux resource test of the real Web and Worker processes under a memory limit.

Run from center/, with the image already built (docker compose build):
    python3 tests/lite_soak.py --memory 512m --targets 50 --hours 24 --out soak-512-50
    python3 tests/lite_soak.py --memory 512m --targets 500 --minutes 1 --out quick

The host part starts one isolated container without a network: 1 vCPU, no swap,
read-only source, its own temporary database. Inside, a stub answers HTTPS for
simulated domains on the loopback address. Everything else is the product code:
gunicorn, the worker, scheduling, TLS checks and SQLite.

Memory counted against the limit includes the stub and the load generator, so
the service itself needs less. The kernel is shared with the host, so this does
not measure a complete 512 MiB machine. A result is an acceptance result only
when it ran for 24 hours; shorter runs say so.
"""

import argparse
import csv
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = "sim.example.org"
MIB = 2**20
FULL_SECONDS = 24 * 3600
TEMPLATE = """id: CVE-2099-NNNN
info:
  name: Soak Widget - Version Exposure NNNN
  severity: high
  classification:
    cve-id: CVE-2099-NNNN
http:
  - method: GET
    path:
      - "{{BaseURL}}/version-NNNN"
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "SOAK-NNNN"
          - "version"
        condition: and
      - type: status
        status:
          - 200
"""


# --- host -------------------------------------------------------------------

def host(a):
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    name = f"atlas-soak-{os.getpid()}"
    mounts = ["src", "migrations", "static", "tests", "schema.sql", "app.py", "worker.py", "manage.py"]
    cmd = [
        "docker", "run", "--name", name, "--network", "none", "--cpus", "1",
        "--memory", a.memory, "--memory-swap", a.memory, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        # An anonymous Linux volume, as in production. A tmpfs database would be charged
        # as memory, and a macOS folder does not give SQLite reliable locks.
        "--tmpfs", "/tmp:size=16m,mode=1777", "-v", "/var/lib/atlas",
    ]
    for item in mounts:
        cmd += ["-v", f"{ROOT / item}:/opt/atlas/{item}:ro"]
    cmd += ["-e", "PYTHONDONTWRITEBYTECODE=1", a.image, "python", "tests/lite_soak.py", "--inside",
            "--memory", a.memory, "--targets", str(a.targets), "--interval", str(a.interval),
            "--templates", str(a.templates), "--minutes", str(a.minutes + a.hours * 60), "--out", "/var/lib/atlas/out"]
    try:
        return subprocess.run(cmd, check=False).returncode
    finally:
        # Also after a failure or Ctrl-C: keep the samples, then remove the test container and its volume.
        subprocess.run(["docker", "stop", "-t", "2", name], check=False, capture_output=True)
        subprocess.run(["docker", "cp", f"{name}:/var/lib/atlas/out/.", str(out)], check=False, capture_output=True)
        subprocess.run(["docker", "rm", "-f", "-v", name], check=False, capture_output=True)


# --- processes inside the container ------------------------------------------

def stub(folder):
    """Answers every simulated domain. One in 25 requests fails, one in 10 is slow."""
    import ssl
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    count = iter(range(1, 2**60))

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            n = next(count)
            if n % 10 == 0:
                time.sleep(0.4)
            data = b"<html>ok</html>"
            self.send_response(503 if n % 25 == 0 else 200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder / "site.pem", folder / "site.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


def simulated_worker():
    """The real worker. Only name resolution of the simulated domains is replaced."""
    sys.path.insert(0, str(ROOT / "src"))
    import socket

    from atlasec import worker
    from atlasec.modules.monitors import checks

    real = socket.getaddrinfo

    def lookup(name, port, *args, **kw):
        if str(name).endswith("." + DOMAIN):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, name, ("127.0.0.1", port))]
        return real(name, port, *args, **kw)

    socket.getaddrinfo = lookup
    checks.public_ip = lambda ip: ip.is_loopback
    worker.run()


def certificates(folder):
    def run(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=folder)

    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "60",
        "-subj", "/CN=Atlas soak CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "site.key", "-out", "site.csr", "-subj", "/CN=" + DOMAIN)
    (folder / "ext").write_text(f"subjectAltName=DNS:*.{DOMAIN}\nauthorityKeyIdentifier=keyid\n")
    run("x509", "-req", "-in", "site.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "site.pem", "-days", "60", "-extfile", "ext")


def seed(targets, interval):
    """Authorized targets, one stored baseline each and one day of samples."""
    sys.path.insert(0, str(ROOT / "src"))
    from atlasec.core import db as store
    from atlasec.modules.assets import projects

    store.init()
    now = store.now()
    with store.database(True) as db:
        for start in range(0, targets, 100):
            name = f"P{start // 100}"
            projects.project(db, "soak", dict(project=name, interval=interval))
            projects.enroll(db, "soak", True, dict(
                project=name, authorize=True, revision=store.config(db)[0],
                domains="\n".join(f"t{n}.{DOMAIN}" for n in range(start, min(targets, start + 100)))))
        _, assets = store.config(db)
        finding = store.dump([dict(level="warn", item="x" * 60, detail="y" * 200)] * 40)
        for n, (key, a) in enumerate(assets.items()):
            db.execute(
                """INSERT INTO baseline_scans(ts,asset_id,project,target,actor,state,passed,warn,fail,findings)
                   VALUES(?,?,?,?,'soak','done',30,?,?,?)""",
                (now - n, key, a["project"], a["target"], n % 3, int(n % 7 == 0), finding))
            db.executemany("INSERT OR IGNORE INTO samples VALUES(?,?,1,80.0)",
                           ((key, now - 60 - s * interval) for s in range(86000 // interval)))
        db.execute("INSERT INTO sessions VALUES(?,?,?,?)",
                   (store.digest("soak"), "soak", "admin", now + 30 * 86400))


def read_int(path, default=0):
    try:
        text = Path(path).read_text().split()[0]
        return int(text) if text != "max" else 0
    except (OSError, ValueError, IndexError):
        return default


def keyed(path):
    try:
        return {k: int(v) for k, v in (line.split()[:2] for line in Path(path).read_text().splitlines())}
    except (OSError, ValueError):
        return {}


def tree_pss(root):
    """Proportional memory of a process and its children, in bytes."""
    parents = {}
    for p in Path("/proc").glob("[0-9]*"):
        try:
            parents[int(p.name)] = int((p / "stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
    group, grew = {root}, True
    while grew:
        more = {k for k, v in parents.items() if v in group} - group
        group |= more
        grew = bool(more)
    total = 0
    for pid in group:
        try:
            for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
                if line.startswith("Pss:"):
                    total += int(line.split()[1]) * 1024
        except (OSError, ValueError):
            continue
    return total


class Soak:
    def __init__(self, a):
        self.a, self.out = a, Path(a.out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.state = Path(tempfile.mkdtemp(prefix="state-", dir=self.out.parent))
        self.certs = Path(tempfile.mkdtemp(prefix="cert-", dir="/tmp"))
        self.errors, self.took, self.lock = {}, {}, threading.Lock()
        self.stop = threading.Event()
        self.quiet = threading.Event()  # Set while the web process restarts on purpose.
        self.procs = {}
        self.restarts = self.crashes = 0
        self.results = {}

    def start(self, name):
        env = dict(os.environ, ATLAS_STATE=str(self.state), ATLAS_LITE="1", ATLAS_SITE_CHECKS="1", ATLAS_CHECKS="0",
                   ATLAS_LIVE="0", ATLAS_INTEL="0", ATLAS_CDN_POOLS="0", LOCAL_LOGIN="1", PROM_URL="",
                   SSL_CERT_FILE=str(self.certs / "ca.pem"))
        # Same Web command as the Dockerfile.
        cmd = dict(
            web=[sys.executable, "-m", "gunicorn", "--bind", "127.0.0.1:4186", "--workers", "1", "--threads", "4",
                 "--worker-tmp-dir", "/tmp", "app:app"],
            worker=[sys.executable, __file__, "--role", "worker"],
            stub=[sys.executable, __file__, "--role", "stub", "--out", str(self.certs)],
        )[name]
        log = (self.out / f"{name}.log").open("ab")
        self.procs[name] = subprocess.Popen(cmd, cwd=ROOT, env=env, stdout=log, stderr=log)

    def end(self, name):
        p = self.procs[name]
        p.send_signal(signal.SIGTERM)
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()

    def call(self, name, path, data=None, timeout=60):
        import urllib.request

        started = time.perf_counter()
        req = urllib.request.Request(
            "http://127.0.0.1:4186" + path, None if data is None else json.dumps(data).encode(),
            {"Cookie": "atlas=soak", "Content-Type": "application/json", "X-Atlas": "1"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                while r.read(65536):
                    pass
            with self.lock:
                self.took.setdefault(name, []).append((time.perf_counter() - started) * 1000)
            return True
        except Exception as exc:  # noqa: BLE001 - every failure is a result here
            if not self.quiet.is_set() and not self.stop.is_set():
                with self.lock:
                    key = f"{name}: {getattr(exc, 'code', type(exc).__name__)}"
                    self.errors[key] = self.errors.get(key, 0) + 1
            return False

    def ready(self):
        for _ in range(120):
            if self.call("ready", "/api/state?view=home", timeout=5):
                return
            time.sleep(0.25)
        raise RuntimeError("Web 未能启动，请看 web.log")

    def browse(self):
        while not self.stop.wait(1):  # Far more often than the 30 s refresh of the page.
            self.call("home", "/api/state?view=home")

    def report(self):
        n = 0
        while not self.stop.wait(5):
            n += 1
            self.call("report", "/api/assessment/reports", {"project": "" if n % 2 else "P0"})
            self.call("history", "/api/assessment/reports?project=")

    def export(self):
        while not self.stop.wait(15):
            both = [threading.Thread(target=self.job, args=("export", "report_csv", dict(hours=24, project=p)))
                    for p in ("", "P0")]
            [t.start() for t in both]
            [t.join() for t in both]

    def job(self, name, kind, args):
        """One export or import, the way the page does it: submit, follow, download."""
        import urllib.request

        def ask(path, data=None):
            req = urllib.request.Request(
                "http://127.0.0.1:4186/api/" + path, None if data is None else json.dumps(data).encode(),
                {"Cookie": "atlas=soak", "Content-Type": "application/json", "X-Atlas": "1"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)

        started = time.perf_counter()
        job = None
        while not self.stop.is_set():
            try:
                if job is None:
                    r = ask("heavy-jobs", dict(kind=kind, args=args))
                    if "direct" in r:
                        self.call(name, r["direct"])
                        return
                    job = r["job"]
                else:
                    job = ask(f"heavy-jobs/{job['id']}")
            except Exception as exc:  # noqa: BLE001 - a planned restart is not a failure
                if not self.quiet.is_set() and not self.stop.is_set():
                    with self.lock:
                        key = f"{name}: {getattr(exc, 'code', type(exc).__name__)}"
                        self.errors[key] = self.errors.get(key, 0) + 1
                    return
            if job and job["state"] == "done":
                with self.lock:
                    self.took.setdefault(name, []).append((time.perf_counter() - started) * 1000)
                if job["ready"]:
                    self.call("download", f"/api/heavy-jobs/{job['id']}/file")
                else:
                    self.results[name] = job["result"]
                return
            if job and job["state"] in ("failed", "cancelled"):
                with self.lock:
                    self.errors[f"{name}: {job['error']}"] = self.errors.get(f"{name}: {job['error']}", 0) + 1
                return
            time.sleep(0.5)

    def templates(self):
        """A large template import that also has to survive the restart half way."""
        if not self.a.templates:
            return
        source = self.state / "templates"
        source.mkdir()
        for n in range(self.a.templates):
            (source / f"t{n:05d}.yaml").write_text(TEMPLATE.replace("NNNN", f"{n:05d}"))
        self.stop.wait(min(20, self.a.minutes * 20))
        self.job("import", "nuclei_import", dict(source_dir=str(source)))

    def lag(self):
        """Seconds each enabled target is overdue beyond its own interval."""
        import sqlite3

        db = sqlite3.connect(f"file:{self.state / 'atlas.sqlite'}?mode=ro", uri=True, timeout=5)
        try:
            found = db.execute("""SELECT ts,json_extract(body,'$.ok')=1 AND json_extract(body,'$.expiry')>0
                                  FROM observations WHERE id LIKE 'a-%'""").fetchall()
        finally:
            db.close()
        now = time.time()
        late = sorted(max(0, now - r[0] - self.a.interval) for r in found)
        return len(found), sum(r[1] or 0 for r in found), late[len(late) // 2] if late else 0, late[-1] if late else 0

    def sample(self, began):
        cg = Path("/sys/fs/cgroup")
        stat = keyed(cg / "memory.stat")
        current = read_int(cg / "memory.current")
        meminfo = keyed_kb("/proc/meminfo")
        disk = sum(p.stat().st_size for p in self.state.rglob("*") if p.is_file())
        seen, online, mid, worst = self.lag()
        return dict(
            second=round(time.time() - began), group_mib=round(current / MIB, 1),
            # Page cache can be dropped. This is what cannot.
            unreclaimable_mib=round((current - stat.get("inactive_file", 0) - stat.get("active_file", 0)) / MIB, 1),
            web_mib=round(tree_pss(self.procs["web"].pid) / MIB, 1),
            worker_mib=round(tree_pss(self.procs["worker"].pid) / MIB, 1),
            swap_mib=round(read_int(cg / "memory.swap.current") / MIB, 1),
            host_available_mib=round(meminfo.get("MemAvailable", 0) / MIB),
            state_mib=round(disk / MIB, 2), targets_seen=seen, targets_online=online, lag_median_s=round(mid, 1), lag_max_s=round(worst, 1),
        )

    def run(self):
        a, seconds = self.a, max(20, round(self.a.minutes * 60))
        os.environ["ATLAS_STATE"] = str(self.state)
        certificates(self.certs)
        # A separate process, so that seeding does not stay in this one's memory.
        subprocess.run([sys.executable, __file__, "--role", "seed", "--targets", str(a.targets),
                        "--interval", str(a.interval)], check=True, cwd=ROOT)
        for name in ("stub", "web", "worker"):
            self.start(name)
        self.ready()
        self.took.clear()
        self.errors.clear()
        began, rows = time.time(), []
        threads = [threading.Thread(target=f, daemon=True) for f in (self.browse, self.report, self.export, self.templates)]
        [t.start() for t in threads]
        every = max(1, min(60, seconds // 60))
        # One restart half way; every six hours in a long run.
        pause = min(seconds / 2, 6 * 3600)
        next_restart = pause
        columns = None
        with (self.out / "samples.csv").open("w", newline="") as f:
            while time.time() - began < seconds:
                time.sleep(every)
                for name, p in self.procs.items():
                    if p.poll() is not None:
                        self.crashes += 1
                        self.start(name)
                if time.time() - began >= next_restart and next_restart < seconds:
                    next_restart += pause
                    self.restarts += 1
                    self.quiet.set()
                    self.end("web")
                    self.end("worker")
                    self.start("web")
                    self.start("worker")
                    self.ready()
                    self.quiet.clear()
                row = self.sample(began)
                if columns is None:
                    columns = csv.DictWriter(f, row)
                    columns.writeheader()
                columns.writerow(row)
                f.flush()
                rows.append(row)
        self.stop.set()
        [t.join(60) for t in threads]
        result = self.summary(rows, time.time() - began)
        for name in ("web", "worker", "stub"):
            self.end(name)
        (self.out / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=1))
        import shutil

        shutil.rmtree(self.state, ignore_errors=True)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        return 0 if result["ok"] else 2

    def summary(self, rows, seconds):
        events = keyed("/sys/fs/cgroup/memory.events")
        limit = read_int("/sys/fs/cgroup/memory.max")

        def spread(values):
            v = sorted(values)
            return dict(n=len(v), median=round(v[len(v) // 2]), p95=round(v[int(len(v) * 0.95)]), max=round(v[-1]))

        warm = [r for r in rows if r["second"] > self.a.interval * 1.5] or rows[-1:]
        problems = []
        if events.get("oom_kill") or events.get("oom"):
            problems.append("OOM")
        if self.crashes:
            problems.append("进程异常退出")
        if self.errors:
            problems.append("请求失败")
        if warm[-1]["targets_seen"] < self.a.targets:
            problems.append("有目标从未被检查")
        # The stub fails 4 % on purpose. Many more means that the TLS checks do not really work.
        if warm[-1]["targets_online"] < 0.8 * warm[-1]["targets_seen"]:
            problems.append("模拟目标大多检查失败，测量无效")
        if max(r["lag_max_s"] for r in warm) > self.a.interval:
            problems.append("监控延迟超过一个周期")
        full = seconds >= FULL_SECONDS
        return dict(
            memory=self.a.memory, limit_mib=round(limit / MIB), cpus=1, targets=self.a.targets,
            interval_s=self.a.interval, seconds=round(seconds), restarts=self.restarts, crashes=self.crashes,
            group_peak_mib=round(read_int("/sys/fs/cgroup/memory.peak") / MIB, 1),
            unreclaimable_peak_mib=max(r["unreclaimable_mib"] for r in rows),
            web_peak_mib=max(r["web_mib"] for r in rows), worker_peak_mib=max(r["worker_mib"] for r in rows),
            swap_peak_mib=max(r["swap_mib"] for r in rows), host_available_min_mib=min(r["host_available_mib"] for r in rows),
            oom=events.get("oom", 0), oom_kill=events.get("oom_kill", 0), limit_hits=events.get("max", 0),
            disk_growth_mib=round(rows[-1]["state_mib"] - rows[0]["state_mib"], 2), disk_mib=rows[-1]["state_mib"],
            targets_seen=warm[-1]["targets_seen"], targets_online=warm[-1]["targets_online"], lag_median_s=warm[-1]["lag_median_s"],
            lag_max_s=max(r["lag_max_s"] for r in warm),
            ms={k: spread(v) for k, v in sorted(self.took.items()) if k != "ready"},
            results=self.results, errors=self.errors, problems=problems, ok=not problems,
            accepted=full and not problems,
            note="" if full else "运行不足 24 小时，仅为短时测量，不能作为最低配置的验收结论",
        )


def keyed_kb(path):
    try:
        return {line.split(":")[0]: int(line.split()[1]) * 1024 for line in Path(path).read_text().splitlines()}
    except (OSError, ValueError, IndexError):
        return {}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--memory", default="512m")
    p.add_argument("--targets", type=int, default=50)
    p.add_argument("--interval", type=int, default=60, choices=(60, 300, 900))
    p.add_argument("--minutes", type=float, default=0)
    p.add_argument("--hours", type=float, default=0)
    p.add_argument("--templates", type=int, default=0, help="同时导入的模拟模板数量")
    p.add_argument("--out", default="soak-result")
    p.add_argument("--image", default="atlas-secops:local")
    p.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--role", choices=("stub", "worker", "seed"), help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.role == "stub":
        return stub(Path(a.out))
    if a.role == "worker":
        return simulated_worker()
    if a.role == "seed":
        return seed(a.targets, a.interval)
    if a.inside:
        return Soak(a).run()
    if not a.minutes and not a.hours:
        p.error("请用 --hours 24 做验收，或用 --minutes 做短时测量")
    return host(a)


if __name__ == "__main__":
    sys.exit(main())
