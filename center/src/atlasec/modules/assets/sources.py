"""Read-only Prometheus inventory sources. Never schedule a discovered target."""

import os
import re
from pathlib import Path

import yaml

from atlasec.modules.assets.projects import web_enabled
from atlasec.modules.exporter.prometheus import endpoints, request_data
from atlasec.core.db import (
    ROOT,
    asset_id,
    config,
    database,
    digest,
    dimensions,
    dump,
    get,
    now,
    put,
    validate_asset,
)

MODES = ("standalone", "linked", "hybrid")


def root():
    return Path(os.getenv("PROM_CONFIG_ROOT") or ROOT / "prom-config").resolve()


def files():
    base = root()
    if not base.is_dir() or not os.access(base, os.R_OK | os.X_OK):
        return []
    return sorted(
        p.name
        for p in base.iterdir()
        if p.is_file()
        and not p.is_symlink()
        and re.fullmatch(r"[\w.-]+\.(?:ya?ml|json)", p.name)
    )[:100]


def settings(db):
    saved = get(db, "source_config")
    if saved is not None:
        return saved
    url = os.getenv("PROM_URL", "").rstrip("/")
    return {
        "mode": "hybrid" if url else "standalone",
        "url": url if url in endpoints() else "",
        "file": "",
        "method": "off",
        "auto": False,
        "interval": max(30, int(os.getenv("PROM_INTERVAL", "60"))),
        "period": 300,
        "version": 0,
        "local": os.getenv("ATLAS_CHECKS") == "1" or web_enabled(),
    }


def validate(b):
    if b.get("mode") not in MODES or b.get("method") not in (
        "off",
        "file",
        "api",
        "both",
    ):
        raise ValueError("请选择运行模式与发现来源")
    method, mode = b["method"], b["mode"]
    url = b.get("url", "") if mode != "standalone" else ""
    filename = b.get("file", "") if method in ("file", "both") else ""
    if not isinstance(url, str) or (url and url not in endpoints()):
        raise ValueError("请选择已由管理员授权的 API 地址")
    if mode == "standalone":
        method = "off"
        filename = ""
    elif not url and method != "file":
        raise ValueError("联动需要选择已授权的 API 或使用本地文件发现")
    if method in ("api", "both") and not url:
        raise ValueError("发现在线目标需要 API")
    if method in ("file", "both") and filename not in files():
        raise ValueError("请选择只读目录中的配置文件")
    interval = int(b.get("interval", 60))
    period = int(b.get("period", 300))
    if not 30 <= interval <= 3600 or not 60 <= period <= 86400:
        raise ValueError("指标周期为 30–3600 秒，发现周期为 60–86400 秒")
    return {
        "mode": mode,
        "url": url,
        "file": filename,
        "method": method,
        "interval": interval,
        "period": period,
        "auto": method != "off" and b.get("auto") is True,
        "local": mode != "linked" and b.get("local") is True,
    }


def site_active(opts):
    return opts["mode"] != "linked" and opts["local"] and web_enabled()


def active_local(opts):
    return (
        opts["mode"] != "linked" and opts["local"] and os.getenv("ATLAS_CHECKS") == "1"
    )


def public_status(db, admin):
    opts = settings(db)
    status = get(db, "discovery", {})
    candidates = status.pop("candidates", {})
    if admin:
        _, assets = config(db)
        status["candidates"] = [
            dict(a, id=k, registered=k in assets) for k, a in candidates.items()
        ]
    return {
        "options": opts if admin else {"mode": opts["mode"]},
        "urls": endpoints() if admin else [],
        "files": files() if admin else [],
        "allowed": os.getenv("ATLAS_CHECKS") == "1" or web_enabled(),
        "local": active_local(opts) or site_active(opts),
        "ack": get(db, "source_ack", -1),
        "pending": get(db, "discover_now", False),
        "discovery": status,
    }


def read_yaml(path, limits):
    if (
        not path.is_file()
        or path.is_symlink()
        or not path.resolve().is_relative_to(root())
    ):
        raise ValueError("配置超出只读目录")
    limits[0] += 1
    if limits[0] > 100:
        raise ValueError("文件数量超限")
    with path.open("rb") as f:
        raw = f.read(1024 * 1024 + 1)
    limits[1] += len(raw)
    if len(raw) > 1024 * 1024 or limits[1] > 5 * 1024 * 1024:
        raise ValueError("配置文件超限")
    text = raw.decode("utf-8")
    if any(
        isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
        for t in yaml.scan(text)
    ):
        raise ValueError("不接受 YAML 锚点")
    return yaml.safe_load(text)


def inventory(filename):
    if filename not in files():
        raise ValueError("未找到入口文件")
    limits = [0, 0]
    base = root()
    data = read_yaml(base / filename, limits)
    if isinstance(data, dict) and "scrape_configs" in data:
        jobs = data["scrape_configs"]
    elif isinstance(data, dict) and (
        "static_configs" in data or "file_sd_configs" in data
    ):
        jobs = [data]
    elif isinstance(data, list) or isinstance(data, dict) and "targets" in data:
        jobs = [{"static_configs": data if isinstance(data, list) else [data]}]
    else:
        raise ValueError("不支持的格式")
    for job in jobs:
        name = job.get("job_name", "")
        blocks = list(job.get("static_configs", []))
        for sd in job.get("file_sd_configs", []):
            for raw in sd["files"]:
                path = Path(raw)
                if path.is_absolute():
                    path = path.relative_to(
                        Path(os.getenv("PROM_ORIGINAL_ROOT") or base)
                    )
                if (
                    ".." in path.parts
                    or not re.fullmatch(r"[\w./*-]+\.(?:yaml|yml|json)", str(path))
                    or "*" in str(path.parent)
                ):
                    raise ValueError("不支持的 file_sd 路径")
                parent = (base / path.parent).resolve()
                if not parent.is_relative_to(base):
                    raise ValueError("file_sd 越界")
                found = False
                for p in parent.glob(path.name):
                    found = True
                    extra = read_yaml(p, limits)
                    if not isinstance(extra, list):
                        raise TypeError("file_sd 格式错误")
                    blocks.extend(extra)
                if not found:
                    raise ValueError("file_sd 目标清单缺失")
        for block in blocks:
            if not isinstance(block.get("targets"), list):
                raise TypeError("targets 格式错误")
            for target in block["targets"]:
                yield target, {"job": name, **(block.get("labels") or {})}


def scan(opts, fetch=request_data):
    candidates = {}
    skipped = duplicates = 0

    def add(target, labels):
        nonlocal skipped, duplicates
        try:
            if (
                not isinstance(target, str)
                or not target
                or re.search(r"[\s@?#\\]", target)
            ):
                raise ValueError()
            asset = validate_asset(
                dict(dimensions(labels), target=target, kind="observe")
            )
        except (ValueError, TypeError):
            skipped += 1
            return
        key = asset_id(asset)
        if key in candidates:
            duplicates += 1
        candidates[key] = asset
        if len(candidates) > 3000:
            raise ValueError("清单数量超限")

    if opts["mode"] == "standalone" or opts["method"] == "off":
        raise ValueError("发现未启用")
    if opts["method"] in ("file", "both"):
        for target, labels in inventory(opts["file"]):
            add(target, labels)
    if opts["method"] in ("api", "both"):
        data = fetch(opts["url"], "targets", {"state": "active"})
        for item in data["activeTargets"]:
            labels = item.get("labels", {})
            # Ignore scrapeUrl and discoveredLabels, including internal auth parameters.
            add(labels.get("instance"), labels)
    return {
        "candidates": candidates,
        "skipped": skipped,
        "duplicates": duplicates,
        "ts": now(),
        "stamp": digest(dump([opts["version"], candidates])),
    }


def discover(opts, fetch=request_data):
    try:
        with database() as db:
            if settings(db) != opts:
                return
        snapshot = scan(opts, fetch)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        yaml.YAMLError,
        RecursionError,
        RuntimeError,
    ):
        snapshot = None
    with database(True) as db:
        if settings(db) != opts:
            return
        prior = get(db, "discovery", {})
        if snapshot is None:
            prior.update(
                error="发现失败，请检查只读挂载、文件引用及 API 权限。上次清单仅供参考。",
                attempt=now(),
            )
            put(db, "discovery", prior)
        else:
            old = set(prior.get("candidates", {}))
            new = set(snapshot["candidates"])
            snapshot.update(added=len(new - old), removed=len(old - new))
            put(db, "discovery", snapshot)
        put(db, "discover_now", False)
