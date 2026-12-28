#!/usr/bin/env python3
"""Nginx-style CLI and process supervisor for AtlasSecOps (/opt/atlasec)."""

import argparse
import os
import re
import secrets
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "1.1.0"
DEFAULT_PREFIX = Path(os.getenv("ATLASEC_HOME", "/opt/atlasec"))
_CLI_FILE = Path(__file__).resolve()
_DEFAULT_APP_DIR = _CLI_FILE.parents[2] if _CLI_FILE.parent.name == "atlasec" and (_CLI_FILE.parent / "core").is_dir() else _CLI_FILE.parent
APP_DIR = Path(os.getenv("ATLASEC_APP_DIR") or _DEFAULT_APP_DIR)

CONF_KEYS = {
    "bind": "ATLASEC_BIND",
    "workers": "ATLASEC_WORKERS",
    "threads": "ATLASEC_THREADS",
    "local_login": "LOCAL_LOGIN",
    "atlas_secure": "ATLAS_SECURE",
    "atlas_lite": "ATLAS_LITE",
    "atlas_heavy_mb": "ATLAS_HEAVY_MB",
    "atlas_live": "ATLAS_LIVE",
    "atlas_site_checks": "ATLAS_SITE_CHECKS",
    "atlas_checks": "ATLAS_CHECKS",
    "atlas_intel": "ATLAS_INTEL",
    "atlas_allow_file": "ATLAS_ALLOW_FILE",
    "atlas_state": "ATLAS_STATE",
    "prom_config_root": "PROM_CONFIG_ROOT",
    "prom_original_root": "PROM_ORIGINAL_ROOT",
    "prom_allowed_urls": "PROM_ALLOWED_URLS",
    "prom_url": "PROM_URL",
    "prom_token": "PROM_TOKEN",
    "prom_interval": "PROM_INTERVAL",
    "prom_ca": "PROM_CA",
    "trusted_proxies": "TRUSTED_PROXIES",
    "whatsapp_daily_limit": "WHATSAPP_DAILY_LIMIT",
    "telegram_daily_limit": "TELEGRAM_DAILY_LIMIT",
    "message_limit": "MESSAGE_LIMIT",
    "repeat_seconds": "REPEAT_SECONDS",
    "telemetry_token": "TELEMETRY_TOKEN",
    "findings_token": "FINDINGS_TOKEN",
    "edge_token": "EDGE_TOKEN",
    "metrics_token": "METRICS_TOKEN",
    "access_client_token": "ACCESS_CLIENT_TOKEN",
    "access_edge_token": "ACCESS_EDGE_TOKEN",
    "access_gateway_token": "ACCESS_GATEWAY_TOKEN",
    "access_app_token": "ACCESS_APP_TOKEN",
    "sso_key_file": "SSO_KEY_FILE",
    "sso_issuer": "SSO_ISSUER",
    "sso_audience": "SSO_AUDIENCE",
    "sso_groups": "SSO_GROUPS",
}

BOOL_KEYS = {
    "local_login",
    "atlas_secure",
    "atlas_lite",
    "atlas_live",
    "atlas_site_checks",
    "atlas_checks",
    "atlas_intel",
}

INT_BOUNDS = {
    "workers": (1, 16),
    "threads": (1, 32),
    "prom_interval": (30, 3600),
    "whatsapp_daily_limit": (1, 100000),
    "telegram_daily_limit": (1, 100000),
    "message_limit": (200, 4000),
    "repeat_seconds": (60, 86400),
}


def default_conf_text(prefix: Path) -> str:
    return f"""# AtlasSecOps 主配置文件（类似 nginx.conf）
# 修改后可执行：atlasec -t && atlasec -s reload

[server]
bind = 127.0.0.1:4186
workers = 1
threads = 4
local_login = 1
atlas_secure = 0

[checks]
atlas_lite = 1
atlas_site_checks = 1
atlas_checks = 0
atlas_intel = 1
atlas_live = 0
atlas_allow_file = {prefix}/conf/allow.txt

[prometheus]
prom_config_root = {prefix}/conf/prom-config
prom_original_root = /usr/local/prometheus
prom_allowed_urls =
prom_url =
prom_token =
prom_interval = 60
prom_ca =

[notifications]
# Telegram / WhatsApp / 入站 Webhook Token / 告警抑制均在后台网页配置并写入数据库
whatsapp_daily_limit = 100
telegram_daily_limit = 100
message_limit = 800
repeat_seconds = 3600

[tokens]
# 如需外部系统推送访问日志或监控指标，可在此填写对应 Bearer Token
telemetry_token =
findings_token =
edge_token =
metrics_token =
trusted_proxies =
"""


def default_settings(prefix: Path) -> dict[str, str]:
    return {
        "bind": "127.0.0.1:4186",
        "workers": "1",
        "threads": "4",
        "local_login": "1",
        "atlas_secure": "0",
        "atlas_lite": "1",
        "atlas_live": "0",
        "atlas_site_checks": "1",
        "atlas_checks": "0",
        "atlas_intel": "1",
        "atlas_allow_file": str(prefix / "conf" / "allow.txt"),
        "atlas_state": str(prefix / "data"),
        "prom_config_root": str(prefix / "conf" / "prom-config"),
        "prom_original_root": "/usr/local/prometheus",
        "prom_allowed_urls": "",
        "prom_url": "",
        "prom_token": "",
        "prom_interval": "60",
        "prom_ca": "",
        "trusted_proxies": "",
        "whatsapp_daily_limit": "100",
        "telegram_daily_limit": "100",
        "message_limit": "800",
        "repeat_seconds": "3600",
        "telemetry_token": "",
        "findings_token": "",
        "edge_token": "",
        "metrics_token": "",
        "access_client_token": "",
        "access_edge_token": "",
        "access_gateway_token": "",
        "access_app_token": "",
        "sso_key_file": "",
        "sso_issuer": "",
        "sso_audience": "",
        "sso_groups": "",
    }


def _strip_quotes(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1]
    return val


def parse_conf(conf_path: Path, prefix: Path) -> dict[str, str]:
    if not conf_path.is_file():
        raise FileNotFoundError(f"配置文件不存在: {conf_path}")
    cfg = default_settings(prefix)
    for lineno, raw in enumerate(conf_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line:
            k, v = line.split(":", 1)
        else:
            raise ValueError(f"{conf_path}:{lineno}: 语法错误（缺少 '='）")
        key = k.strip().lower()
        if key not in CONF_KEYS:
            raise ValueError(f"{conf_path}:{lineno}: 未知配置项 '{key}'")
        val = _strip_quotes(v)
        if key in BOOL_KEYS:
            low = val.lower()
            if low in ("1", "true", "on", "yes"):
                val = "1"
            elif low in ("0", "false", "off", "no"):
                val = "0"
            else:
                raise ValueError(f"{conf_path}:{lineno}: '{key}' 必须为 0/1 或 true/false")
        cfg[key] = val
    if not cfg["atlas_state"]:
        cfg["atlas_state"] = str(prefix / "data")
    if not cfg["atlas_allow_file"]:
        cfg["atlas_allow_file"] = str(prefix / "conf" / "allow.txt")
    if not cfg["prom_config_root"]:
        cfg["prom_config_root"] = str(prefix / "conf" / "prom-config")
    return cfg


def validate_allow_file(path: Path) -> None:
    if not path.exists():
        return
    if not path.is_file():
        raise ValueError(f"授权清单不是普通文件: {path}")
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(" ", 1)
        if len(parts) != 2 or parts[0] not in ("http", "tcp", "dns") or not parts[1].strip():
            raise ValueError(f"{path}:{lineno}: 格式错误，应为 'http|tcp|dns <target>'")


def validate_config(cfg: dict[str, str], prefix: Path, app_dir: Path) -> None:
    bind = cfg["bind"]
    if ":" not in bind:
        raise ValueError(f"bind 格式错误（应为 host:port）: {bind}")
    host, port_str = bind.rsplit(":", 1)
    if not host:
        raise ValueError(f"bind 主机不能为空: {bind}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"bind 端口无效: {port_str}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"bind 端口超出范围 1–65535: {port}")

    for key, (lo, hi) in INT_BOUNDS.items():
        try:
            num = int(cfg[key])
        except ValueError as exc:
            raise ValueError(f"{key} 必须为整数: {cfg[key]}") from exc
        if not lo <= num <= hi:
            raise ValueError(f"{key} 超出范围 {lo}–{hi}: {num}")

    for raw_url in cfg["prom_allowed_urls"].split(","):
        u = raw_url.strip()
        if u:
            parsed = urlsplit(u)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"prom_allowed_urls 包含无效地址: {u}")

    if cfg["prom_url"]:
        parsed = urlsplit(cfg["prom_url"])
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"prom_url 无效: {cfg['prom_url']}")

    validate_allow_file(Path(cfg["atlas_allow_file"]))

    state_dir = Path(cfg["atlas_state"])
    if state_dir.exists() and not state_dir.is_dir():
        raise ValueError(f"atlas_state 不是目录: {state_dir}")
    db_path = state_dir / "atlas.sqlite"
    if db_path.exists():
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as db:
            row = db.execute("PRAGMA quick_check").fetchone()
            if not row or row[0] != "ok":
                raise ValueError(f"数据库校验失败: {db_path}")

    for req_file in ("app.py", "worker.py", "manage.py", "schema.sql"):
        if not (app_dir / req_file).is_file():
            raise ValueError(f"缺少核心程序文件: {app_dir / req_file}")


def build_env(cfg: dict[str, str], app_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = os.pathsep.join([str(app_dir), str(app_dir / "src")])
    for key, env_name in CONF_KEYS.items():
        if key in cfg:
            env[env_name] = cfg[key]
    return env


def ensure_layout(prefix: Path, conf_path: Path) -> None:
    for d, mode in (
        (prefix, 0o755),
        (prefix / "conf", 0o755),
        (prefix / "conf" / "prom-config", 0o755),
        (prefix / "data", 0o700),
        (prefix / "run", 0o755),
        (prefix / "logs", 0o755),
        (prefix / "bin", 0o755),
    ):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, mode)
        except OSError:
            pass
    if not conf_path.exists():
        conf_path.write_text(default_conf_text(prefix), encoding="utf-8")
    allow_file = prefix / "conf" / "allow.txt"
    if not allow_file.exists():
        allow_file.write_text(
            "# 每行一条授权检查：http https://example.org/health | tcp host:port | dns host\n",
            encoding="utf-8",
        )


def read_pid(path: Path) -> int | None:
    if not path.is_file():
        return None
    try:
        pid = int(path.read_text().strip())
    except ValueError:
        return None
    try:
        os.kill(pid, 0)
        return pid
    except OSError:
        path.unlink(missing_ok=True)
        return None


def wait_exit(pid: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            return True
        time.sleep(0.15)
    return False


def stop_pid(path: Path, name: str, timeout: float = 10.0) -> None:
    pid = read_pid(path)
    if pid is None:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        path.unlink(missing_ok=True)
        return
    if not wait_exit(pid, timeout):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        wait_exit(pid, 3.0)
    path.unlink(missing_ok=True)


def run_test(prefix: Path, conf_path: Path, app_dir: Path, dump_cfg: bool = False) -> dict[str, str]:
    cfg = parse_conf(conf_path, prefix)
    validate_config(cfg, prefix, app_dir)
    env = build_env(cfg, app_dir)
    res = subprocess.run(
        [sys.executable, "-m", "gunicorn", "--check-config", "app:app"],
        cwd=str(app_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()
        raise RuntimeError(f"Gunicorn 配置校验失败: {detail}")
    print(f"atlasec: configuration file {conf_path} syntax is ok")
    print(f"atlasec: configuration file {conf_path} test is successful")
    if dump_cfg:
        print(f"# configuration file {conf_path}:")
        for k in sorted(cfg):
            v = "***" if ("token" in k or k == "prom_ca") and cfg[k] else cfg[k]
            print(f"{k} = {v}")
    return cfg


def _spawn_web(cfg: dict[str, str], env: dict[str, str], prefix: Path, app_dir: Path, foreground: bool):
    run_dir = prefix / "run"
    log_dir = prefix / "logs"
    web_pid = run_dir / "web.pid"
    cmd = [
        sys.executable,
        "-m",
        "gunicorn",
        "--bind",
        cfg["bind"],
        "--workers",
        cfg["workers"],
        "--threads",
        cfg["threads"],
        "--pid",
        str(web_pid),
        "app:app",
    ]
    if foreground:
        return subprocess.Popen(cmd, cwd=str(app_dir), env=env)
    out = (log_dir / "web.log").open("ab")
    err = (log_dir / "web.error.log").open("ab")
    return subprocess.Popen(
        cmd,
        cwd=str(app_dir),
        env=env,
        stdout=out,
        stderr=err,
        start_new_session=True,
    )


def _spawn_worker(env: dict[str, str], prefix: Path, app_dir: Path, foreground: bool):
    log_dir = prefix / "logs"
    if foreground:
        proc = subprocess.Popen([sys.executable, "worker.py"], cwd=str(app_dir), env=env)
    else:
        out = (log_dir / "worker.log").open("ab")
        proc = subprocess.Popen(
            [sys.executable, "worker.py"],
            cwd=str(app_dir),
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    (prefix / "run" / "worker.pid").write_text(str(proc.pid))
    return proc


def supervise(prefix: Path, conf_path: Path, app_dir: Path) -> int:
    ensure_layout(prefix, conf_path)
    cfg = run_test(prefix, conf_path, app_dir)
    env = build_env(cfg, app_dir)
    subprocess.run(
        [sys.executable, "manage.py", "ensure"],
        cwd=str(app_dir),
        env=env,
        check=True,
    )
    run_dir = prefix / "run"
    sup_pid_file = run_dir / "atlasec.pid"
    sup_pid_file.write_text(str(os.getpid()))

    web_proc = _spawn_web(cfg, env, prefix, app_dir, foreground=True)
    worker_proc = _spawn_worker(env, prefix, app_dir, foreground=True)

    state = {"stop": False, "reload": False}

    def on_stop(_sig, _frame):
        state["stop"] = True

    def on_reload(_sig, _frame):
        state["reload"] = True

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)
    signal.signal(signal.SIGHUP, on_reload)

    try:
        while not state["stop"]:
            if state["reload"]:
                state["reload"] = False
                try:
                    new_cfg = run_test(prefix, conf_path, app_dir)
                    new_env = build_env(new_cfg, app_dir)
                    if new_cfg["bind"] != cfg["bind"] or new_cfg["workers"] != cfg["workers"]:
                        web_proc.terminate()
                        web_proc.wait(timeout=10)
                        web_proc = _spawn_web(new_cfg, new_env, prefix, app_dir, foreground=True)
                    else:
                        web_proc.send_signal(signal.SIGHUP)
                    worker_proc.terminate()
                    worker_proc.wait(timeout=10)
                    worker_proc = _spawn_worker(new_env, prefix, app_dir, foreground=True)
                    cfg, env = new_cfg, new_env
                    print("atlasec: reload completed", flush=True)
                except Exception as exc:
                    print(f"atlasec: reload aborted: {exc}", file=sys.stderr, flush=True)

            if web_proc.poll() is not None and not state["stop"]:
                print("atlasec: web exited unexpectedly, restarting...", file=sys.stderr, flush=True)
                time.sleep(1)
                web_proc = _spawn_web(cfg, env, prefix, app_dir, foreground=True)
            if worker_proc.poll() is not None and not state["stop"]:
                print("atlasec: worker exited unexpectedly, restarting...", file=sys.stderr, flush=True)
                time.sleep(1)
                worker_proc = _spawn_worker(env, prefix, app_dir, foreground=True)
            time.sleep(0.4)
    finally:
        for proc in (worker_proc, web_proc):
            if proc and proc.poll() is None:
                proc.terminate()
        for proc in (worker_proc, web_proc):
            if proc and proc.poll() is None:
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for p in ("worker.pid", "web.pid", "atlasec.pid"):
            (run_dir / p).unlink(missing_ok=True)
    return 0


def cmd_start(prefix: Path, conf_path: Path, app_dir: Path, foreground: bool) -> int:
    ensure_layout(prefix, conf_path)
    cfg = run_test(prefix, conf_path, app_dir)
    if foreground:
        return supervise(prefix, conf_path, app_dir)

    run_dir = prefix / "run"
    if read_pid(run_dir / "atlasec.pid") or read_pid(run_dir / "web.pid"):
        print("atlasec: already running", file=sys.stderr)
        return 1

    env = build_env(cfg, app_dir)
    subprocess.run(
        [sys.executable, "manage.py", "ensure"],
        cwd=str(app_dir),
        env=env,
        check=True,
    )
    sup_log = (prefix / "logs" / "atlasec.log").open("ab")
    proc = subprocess.Popen(
        [
            sys.executable,
            str(app_dir / "atlasec.py" if (app_dir / "atlasec.py").is_file() else Path(__file__).resolve()),
            "-p",
            str(prefix),
            "-c",
            str(conf_path),
            "start",
            "--foreground",
        ],
        cwd=str(app_dir),
        env=env,
        stdout=sup_log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    host, port = cfg["bind"].rsplit(":", 1)
    probe_host = "127.0.0.1" if host == "0.0.0.0" else ("[::1]" if host == "[::]" else host)
    url = f"http://{probe_host}:{port}/"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            print(f"atlasec: failed to start (exit {proc.returncode}), check {prefix}/logs/atlasec.log", file=sys.stderr)
            return 1
        if read_pid(run_dir / "web.pid") and read_pid(run_dir / "worker.pid"):
            try:
                with urllib.request.urlopen(url, timeout=1):
                    break
            except (urllib.error.URLError, TimeoutError, OSError):
                pass
        time.sleep(0.2)
    print(f"atlasec: started (http://{cfg['bind']})")
    return 0


def cmd_signal(sig_name: str, prefix: Path, conf_path: Path, app_dir: Path) -> int:
    run_dir = prefix / "run"
    sup_pid = read_pid(run_dir / "atlasec.pid")
    web_pid = read_pid(run_dir / "web.pid")
    worker_pid = read_pid(run_dir / "worker.pid")

    if sig_name in ("stop", "quit"):
        if sup_pid:
            stop_pid(run_dir / "atlasec.pid", "supervisor")
        else:
            stop_pid(run_dir / "worker.pid", "worker")
            stop_pid(run_dir / "web.pid", "web")
        print("atlasec: stopped")
        return 0

    if sig_name == "reload":
        cfg = run_test(prefix, conf_path, app_dir)
        if sup_pid:
            os.kill(sup_pid, signal.SIGHUP)
            print("atlasec: reload signal sent")
            return 0
        if not web_pid and not worker_pid:
            print("atlasec: not running", file=sys.stderr)
            return 1
        env = build_env(cfg, app_dir)
        if web_pid:
            os.kill(web_pid, signal.SIGHUP)
        if worker_pid:
            stop_pid(run_dir / "worker.pid", "worker")
            _spawn_worker(env, prefix, app_dir, foreground=False)
        print("atlasec: reloaded web and worker")
        return 0

    if sig_name == "reopen":
        if web_pid:
            os.kill(web_pid, signal.SIGUSR1)
        print("atlasec: reopen signal sent")
        return 0

    print(f"atlasec: invalid signal '{sig_name}' (expected: stop, quit, reload, reopen)", file=sys.stderr)
    return 2


def cmd_status(prefix: Path, conf_path: Path, app_dir: Path) -> int:
    run_dir = prefix / "run"
    sup_pid = read_pid(run_dir / "atlasec.pid")
    web_pid = read_pid(run_dir / "web.pid")
    worker_pid = read_pid(run_dir / "worker.pid")
    print(f"prefix: {prefix}")
    print(f"config: {conf_path}")
    print(f"supervisor: {'running (' + str(sup_pid) + ')' if sup_pid else 'stopped'}")
    print(f"web:        {'running (' + str(web_pid) + ')' if web_pid else 'stopped'}")
    print(f"worker:     {'running (' + str(worker_pid) + ')' if worker_pid else 'stopped'}")
    if conf_path.is_file():
        try:
            cfg = parse_conf(conf_path, prefix)
            host, port = cfg["bind"].rsplit(":", 1)
            probe_host = "127.0.0.1" if host == "0.0.0.0" else ("[::1]" if host == "[::]" else host)
            url = f"http://{probe_host}:{port}/"
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    print(f"endpoint:   {url} (HTTP {resp.status})")
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                print(f"endpoint:   {url} (unreachable: {exc})")
        except Exception as exc:
            print(f"config err: {exc}")
    return 0 if (web_pid and worker_pid) else 1


def cmd_manage(action: str, extra: list[str], prefix: Path, conf_path: Path, app_dir: Path) -> int:
    ensure_layout(prefix, conf_path)
    cfg = parse_conf(conf_path, prefix)
    env = build_env(cfg, app_dir)
    res = subprocess.run(
        [sys.executable, "manage.py", action, *extra],
        cwd=str(app_dir),
        env=env,
    )
    return res.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="atlasec",
        description="AtlasSecOps 服务管理与配置工具（类似 nginx CLI）",
        add_help=True,
    )
    parser.add_argument("-v", "-V", "--version", action="store_true", help="显示版本信息")
    parser.add_argument("-p", "--prefix", default=str(DEFAULT_PREFIX), help="安装根目录（默认 /opt/atlasec）")
    parser.add_argument("-c", "--conf", default="", help="配置文件路径（默认 <prefix>/conf/atlasec.conf）")
    parser.add_argument("-t", dest="test_only", action="store_true", help="校验配置与运行环境后退出")
    parser.add_argument("-T", dest="test_dump", action="store_true", help="校验并打印生效配置")
    parser.add_argument("-s", dest="signal", choices=("stop", "quit", "reload", "reopen"), help="向运行中的服务发送控制信号")
    parser.add_argument("--foreground", action="store_true", help="前台监督模式（供 systemd 使用）")
    parser.add_argument("command", nargs="*", help="子命令: start | stop | reload | restart | status | test | init | reset | backup | restore PATH")

    args = parser.parse_args(argv)
    if args.version:
        print(f"atlasec version: AtlasSecOps/{VERSION}")
        return 0

    prefix = Path(args.prefix).resolve()
    conf_path = Path(args.conf).resolve() if args.conf else (prefix / "conf" / "atlasec.conf")
    app_dir = APP_DIR

    try:
        if args.test_only or args.test_dump:
            run_test(prefix, conf_path, app_dir, dump_cfg=args.test_dump)
            return 0
        if args.signal:
            return cmd_signal(args.signal, prefix, conf_path, app_dir)

        cmd = args.command[0] if args.command else "start"
        rest = args.command[1:] if len(args.command) > 1 else []
        if cmd == "start":
            return cmd_start(prefix, conf_path, app_dir, foreground=args.foreground)
        if cmd in ("stop", "quit", "reload", "reopen"):
            return cmd_signal(cmd, prefix, conf_path, app_dir)
        if cmd == "restart":
            run_test(prefix, conf_path, app_dir)
            cmd_signal("stop", prefix, conf_path, app_dir)
            return cmd_start(prefix, conf_path, app_dir, foreground=False)
        if cmd == "status":
            return cmd_status(prefix, conf_path, app_dir)
        if cmd == "test":
            run_test(prefix, conf_path, app_dir)
            return 0
        if cmd in ("init", "ensure", "reset", "backup", "restore"):
            return cmd_manage(cmd, rest, prefix, conf_path, app_dir)
        parser.error(f"未知命令: {cmd}")
    except Exception as exc:
        print(f"atlasec: [emerg] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
