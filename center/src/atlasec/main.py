import csv
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
from pathlib import Path

import jwt
import yaml
from flask import Flask, abort, g, jsonify, request, send_file, stream_with_context
from werkzeug.security import check_password_hash, generate_password_hash

import atlasec.modules.monitors.access_audit as access_audit
import atlasec.modules.exposure.alert_rules as alert_rules
import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.cdn_xff.catalog as cdn_nodes
import atlasec.modules.cdn_xff.pools as cdn_pools
import atlasec.modules.monitors.endpoint_trials as endpoint_trials
import atlasec.modules.intel_sbom.feeds as intel_feeds
import atlasec.modules.intel_sbom.intelligence as intelligence
import atlasec.modules.exposure.ip_audit as ip_audit
import atlasec.modules.monitors.journal as journal
import atlasec.modules.monitors.scan_log as scan_log
import atlasec.modules.web_audit.lab as lab_probes
import atlasec.core.taxonomy as layers
import atlasec.modules.waf_nginx.nginx_validator as nginx_audit
import atlasec.modules.assets.projects as projects
import atlasec.modules.retest_reports.reports as reports
import atlasec.modules.retest_reports.retest as retest
import atlasec.modules.intel_sbom.sbom as sbom_match
import atlasec.scanners.importer as scanner_results
import atlasec.modules.assets.sources as sources
import atlasec.modules.waf_nginx.denials as denials
import atlasec.modules.waf_nginx.xff as xff_evidence
from atlasec.modules.notify.notifications import (
    CHANNELS,
    defaults as channel_defaults,
    supported,
    channel_config,
    channels,
    delete_events,
    effective_webhook_token,
    enqueue,
    public_channel_config,
    public_webhook_config,
    suppression_status,
    validate_channel_config,
    validate_suppression,
    validate_webhook_config,
    webhook_config,
    webhook_events,
)
from atlasec.core.db import (
    SCHEMA_VERSION,
    asset_id,
    audit,
    authorized,
    clean,
    config,
    database,
    digest,
    dimensions,
    dump,
    get,
    init,
    merged,
    now,
    put,
    rows,
    sample_id,
    validate_asset,
)

# v3 platform modules
from atlasec.core import security as core_security
from atlasec.modules.api_lab import diff as api_lab_diff
from atlasec.modules.auth import connectors as auth_connectors, directory as auth_directory, rbac as auth_rbac
from atlasec.modules.ai_assist import audit as ai_audit, config as ai_config
from atlasec.modules.ai_assist import provider as ai_provider, tasks as ai_tasks
from atlasec.modules.campaigns import engine as campaigns_engine
from atlasec.modules.cdn_xff import cdn_catalog, origin_exposure, report as cdn_report
from atlasec.modules.cdn_xff import review as inventory_review
from atlasec.modules.cdn_xff import active_probe, batch_verify, trust_boundary, xff_spoof_probe
from atlasec.modules.config_release import release as config_release
from atlasec.modules.exporter import metrics as exporter_metrics
from atlasec.modules.monitors import net_probe, tls_probe
from atlasec.modules.notify import templates as notify_templates
from atlasec.modules.notify import weekly as notify_weekly
from atlasec.modules.pentest import engine as pentest_engine
from atlasec.modules.recon import discovery as recon_discovery
from atlasec.modules.retest_reports import snapshots, summary
from atlasec.modules.waf_nginx import cloud_armor
from atlasec.modules.web_audit import chain_engine, combos, lab_checks, replay
from atlasec.modules.delivery import (
    capacity as delivery_capacity,
    casebook as delivery_casebook,
    exports as delivery_exports,
    heavy,
    intel_explain as delivery_intel,
    onboarding as delivery_onboarding,
    ops as delivery_ops,
    real_probe as delivery_probe,
    xff_special as delivery_xff,
)
from atlasec.modules.delivery.common import (
    limits as delivery_limits,
    retention as delivery_retention,
    save_limits as delivery_save_limits,
    save_retention as delivery_save_retention,
    window as delivery_window,
)
from atlasec.scanners import contracts as scanner_contracts
from atlasec.scanners import cve_probe, cve_sweep, combo_sweep, cve_verifier, scheduler, registry as scanner_registry
from atlasec.cve_poc.payloads import catalog as cve_payload_catalog
from atlasec.cve_poc.payloads import importer as cve_template_importer
from atlasec.scanners import sandbox_runner

app = Flask(__name__, static_folder=str(Path(__file__).resolve().parents[2] / "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
init()


def _warm_payload_catalog():
    """后台预热载荷库派生缓存：大库首算 summary()/all_payloads() 需数秒，
    预热后首个 /api/security 等页面即时返回。仅在服务进程（ATLAS_WARM_CATALOG=1）启用，
    测试进程不触发，不拖慢用例。"""
    try:
        cve_payload_catalog.summary()
        cve_payload_catalog.all_payloads(valid_only=True)
    except Exception:  # noqa: BLE001 - 预热失败不得影响服务启动
        pass


if os.getenv("ATLAS_LITE", "1") == "0" and os.getenv("ATLAS_WARM_CATALOG") == "1":
    import threading

    threading.Thread(target=_warm_payload_catalog, name="warm-catalog", daemon=True).start()
HEAVY_WAIT = 5  # Seconds a direct export waits for the one before it.
HEAVY_PATH = re.compile(r"/api/heavy-jobs(/\d+/cancel)?")
MACHINE = {
    **access_audit.TOKENS,
    "/webhook": "WEBHOOK_TOKEN",
    "/ingest/telemetry": "TELEMETRY_TOKEN",
    "/ingest/findings": "FINDINGS_TOKEN",
    "/metrics": "METRICS_TOKEN",
    "/ingest/edge": "EDGE_TOKEN",
    "/ingest/scanner": "SCANNER_TOKEN",
}


def body():
    try:
        value = request.get_json(silent=True)
    except RecursionError:
        abort(400)
    if not isinstance(value, dict):
        abort(400)
    return value


@app.errorhandler(sqlite3.Error)
def unavailable(exc):
    return jsonify(error="本地存储暂不可用"), 503


@app.errorhandler(TypeError)
@app.errorhandler(ValueError)
def invalid(exc):
    return jsonify(error="请检查字段格式、授权清单或版本"), 400


@app.after_request
def headers(response):
    response.headers.update(
        {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            "Referrer-Policy": "no-referrer",
        }
    )
    return response


@app.before_request
def boot_webhook_port():
    if _webhook_bind["booted"]:
        return
    _webhook_bind["booted"] = True
    try:
        with database() as db:
            apply_webhook_listener(webhook_config(db).get("listen_port") or 0)
    except Exception:
        _webhook_bind["booted"] = False


@app.before_request
def authorize():
    path = request.path
    if path == "/set-channel":
        abort(404)
    if path in MACHINE:
        if path == "/webhook":
            with database() as db:
                cfg = webhook_config(db)
                if not cfg["enabled"]:
                    abort(403)
                if cfg["anonymous"]:
                    return
                key = effective_webhook_token(db)
        else:
            key = os.getenv(MACHINE[path])
        if not key or not hmac.compare_digest(
            request.headers.get("Authorization", "").encode(),
            ("Bearer " + key).encode(),
        ):
            abort(401)
        return
    if path == "/" or path.startswith("/static/"):
        return
    if request.method != "GET" and (
        request.headers.get("X-Atlas") != "1" or not request.is_json
    ):
        abort(403)
    if path in ("/api/login", "/api/sso") or (path == "/api/login-options" and request.method == "GET"):
        return
    g.sid = digest(request.cookies.get("atlas", ""))
    with database() as db:
        s = db.execute(
            "SELECT * FROM sessions WHERE id=? AND expires>?", (g.sid, now())
        ).fetchone()
        if not s or (s["actor"] == "ainerops" and os.getenv("LOCAL_LOGIN", "1") != "1"):
            abort(401)
        g.actor, g.role = s["actor"], s["role"]
        g.rotate = g.actor == "ainerops" and get(db, "rotate", False)
        if g.rotate and path not in ("/api/me", "/api/password", "/api/logout"):
            abort(403)
        if request.method != "GET" and g.role != "admin" and path != "/api/logout":
            allowed = {
                "operator": {
                    "/api/assessment/reports",
                    "/api/assessment/dismiss",
                    "/api/preview",
                    "/api/publish",
                    "/api/refresh",
                    "/api/probe-now",
                    "/api/baseline-scan",
                    "/api/nginx-audit",
                    "/api/sbom",
                    "/api/domains",
                    "/api/projects",
                    "/api/scan-enroll",
                    "/api/scanner/plan",
                    "/api/cdn-pools",
                    "/api/config-releases",
                    "/api/config-releases/publish",
                    "/api/config-releases/rollback",
                    "/api/delivery/import-preview",
                    "/api/delivery/scan-selection",
                    "/api/delivery/jobs/action",
                    "/api/delivery/requests",
                    "/api/delivery/findings/link",
                    "/api/delivery/schedules",
                    "/api/delivery/schedules/action",
                    "/api/delivery/retention",
                    "/api/delivery/capacity",
                    "/api/pentest/findings/update",
                },
                "security_analyst": {
                    "/api/assessment/reports",
                    "/api/assessment/dismiss",
                    "/api/plan",
                    "/api/ip-review",
                    "/api/nginx-audit",
                    "/api/intel",
                    "/api/assessment",
                    "/api/access/import",
                    "/api/ip-audit/import",
                    "/api/ip-audit/recompute",
                    "/api/sbom",
                    "/api/retest",
                    "/api/scanner-import",
                    "/api/scanner-review",
                    "/api/l3/request",
                    "/api/scanner/plan",
                    "/api/cve-poc/plan",
                    "/api/cve-poc/probe/plan",
                    "/api/cve-poc/probe/execute",
                    "/api/cve-poc/import/nuclei",
                    "/api/cve-poc/import/review",
                    "/api/cve-poc/chains/evaluate",
                    "/api/cve-poc/chains/replay",
                    "/api/cve-poc/combos/run",
                    "/api/cve-poc/combos/whitehat",
                    "/api/cve-poc/combos/stop",
                    "/api/recon/discover",
                    "/api/cdn-xff/assess",
                    "/api/cdn-xff/probe/plan",
                    "/api/cdn-xff/probe/execute",
                    "/api/cdn-xff/batch-verify",
                    "/api/cdn-pools",
                    "/api/cdn-catalog",
                    "/api/ai/config",
                    "/api/ai/run",
                    "/api/campaigns",
                    "/api/campaigns/start",
                    "/api/campaigns/stop",
                    "/api/campaigns/complete",
                    "/api/config-releases",
                    "/api/api-lab/assess",
                    "/api/waf/crs-evaluate",
                    "/api/v3/monitors/evaluate",
                    "/api/notify/preview",
                    "/api/delivery/import-preview",
                    "/api/delivery/scan-selection",
                    "/api/delivery/jobs/action",
                    "/api/delivery/intel/recompute",
                    "/api/delivery/intel/custom",
                    "/api/delivery/cases",
                    "/api/delivery/retest/from-finding",
                    "/api/delivery/dispositions",
                    "/api/delivery/requests",
                    "/api/delivery/findings/link",
                    "/api/delivery/schedules",
                    "/api/delivery/schedules/action",
                    "/api/delivery/retention",
                    "/api/delivery/notify/lifecycle",
                    "/api/delivery/capacity",
                    "/api/delivery/real-probe/plan",
                    "/api/delivery/real-probe/execute",
                    "/api/scan-schedule",
                    "/api/scan-enroll",
                    "/api/pentest",
                    "/api/pentest/composite",
                    "/api/pentest/start",
                    "/api/pentest/stop",
                    "/api/pentest/complete",
                    "/api/pentest/findings",
                    "/api/pentest/findings/update",
                    "/api/pentest/poc",
                    "/api/pentest/steps/run",
                },
                "approver": {
                    "/api/review",
                    "/api/ip-review",
                    "/api/l3/decide",
                    "/api/campaigns/review",
                    "/api/config-releases/approve",
                    "/api/ai/review",
                    "/api/cve-poc/lab/review",
                    "/api/cve-poc/import/review",
                    "/api/delivery/dispositions",
                },
            }
            # Exports are open to every role that can read; heavy.py checks each kind and owner.
            if path not in allowed.get(g.role, set()) and not HEAVY_PATH.fullmatch(path):
                abort(403)


@app.get("/")
def index():
    return app.send_static_file("index.html")


def sign_in(user, role, ttl=28800):
    sid = secrets.token_urlsafe(36)
    with database(True) as db:
        db.execute(
            "INSERT INTO sessions VALUES(?,?,?,?)",
            (digest(sid), user, role, now() + ttl),
        )
        audit(db, user, "登录")
    res = jsonify(ok=True)
    res.set_cookie(
        "atlas",
        sid,
        httponly=True,
        samesite="Strict",
        secure=os.getenv("ATLAS_SECURE") == "1",
        max_age=ttl,
    )
    return res


@app.get("/api/login-options")
def login_options():
    with database() as db:
        return jsonify(auth_directory.options(db))


@app.post("/api/login")
def login():
    b = body()
    ip = request.remote_addr
    username = b.get("username")
    password = b.get("password")
    with database(True) as db:
        db.execute("DELETE FROM attempts WHERE ts<?", (now() - 300,))
        if (
            db.execute("SELECT COUNT(*) FROM attempts WHERE ip=?", (ip,)).fetchone()[0]
            >= 8
        ):
            abort(429)
        db.execute("INSERT INTO attempts VALUES(?,?)", (ip, now()))
        cfg = auth_directory.load(db)
        hashed = get(db, "admin", "")
    local_on = os.getenv("LOCAL_LOGIN", "1") == "1" and cfg["local_login"]
    if local_on and username == "ainerops":
        if not hashed:
            return jsonify(error="尚未初始化本地管理员"), 503
        if (
            not isinstance(password, str)
            or len(password) > 256
            or not check_password_hash(hashed, password)
        ):
            with database(True) as db:
                audit(db, "local", "登录失败")
            abort(401)
        with database(True) as db:
            if hashed != get(db, "admin"):
                abort(401)
            db.execute("DELETE FROM attempts WHERE ip=?", (ip,))
        return sign_in("ainerops", "admin")
    if cfg["ldap"]["enabled"]:
        try:
            with database() as db:
                user, role = auth_directory.authenticate(db, username, password)
        except auth_directory.Denied as exc:
            with database(True) as db:
                audit(db, "ldap", "目录登录被拒绝" if exc.forbidden else "目录登录失败")
            abort(403 if exc.forbidden else 401)
        with database(True) as db:
            db.execute("DELETE FROM attempts WHERE ip=?", (ip,))
        return sign_in("ldap/" + str(user)[:64], role)
    if not local_on:
        abort(403)
    with database(True) as db:
        audit(db, "local", "登录失败")
    abort(401)


@app.post("/api/sso")
def sso():
    # Signed short-lived assertion from an existing corporate authentication proxy.
    with database() as db:
        ready = auth_directory.material(db)
    if not ready:
        return jsonify(error="尚未配置企业身份代理"), 403
    try:
        claims = jwt.decode(
            request.headers.get("X-Atlas-Assertion", ""),
            ready["key"],
            algorithms=["RS256"],
            issuer=ready["issuer"],
            audience=ready["audience"],
            options={"require": ["exp", "iat", "sub", "groups", "iss", "aud"]},
        )
        mapping = ready["groups"]
        if not isinstance(mapping, dict) or not isinstance(claims["groups"], list) or claims["exp"] - claims["iat"] > 900:
            abort(403)
        roles = {mapping.get(k) for k in claims["groups"]}
        role = next(
            r
            for r in ("admin", "approver", "security_analyst", "operator", "viewer")
            if r in roles
        )
    except (jwt.PyJWTError, StopIteration, KeyError, TypeError, ValueError):
        abort(403)
    return sign_in(
        "sso/" + clean(claims["sub"]), role, min(900, int(claims["exp"]) - now())
    )


@app.post("/api/identity")
def identity_save():
    if g.role != "admin":
        abort(403)
    with database(True) as db:
        return jsonify(auth_directory.save(db, g.actor, body()))


@app.post("/api/identity/test")
def identity_test():
    if g.role != "admin":
        abort(403)
    with database() as db:
        return jsonify(auth_directory.probe(db, body()))


@app.get("/api/me")
def me():
    return jsonify(actor=g.actor, role=g.role, rotate=g.rotate)


@app.post("/api/password")
def password():
    p = body().get("password", "")
    if g.actor != "ainerops" or not isinstance(p, str) or not 12 <= len(p) <= 256:
        return jsonify(error="新密码需为 12–256 位"), 400
    with database() as db:
        old = get(db, "admin")
    if check_password_hash(old, p):
        return jsonify(error="新密码不能与初始密码相同"), 400
    hashed = generate_password_hash(p)
    with database(True) as db:
        if old != get(db, "admin"):
            abort(409)
        put(db, "admin", hashed)
        put(db, "rotate", False)
        db.execute("DELETE FROM sessions WHERE actor='ainerops' AND id!=?", (g.sid,))
        audit(db, g.actor, "修改密码")
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    with database(True) as db:
        db.execute("DELETE FROM sessions WHERE id=?", (g.sid,))
        audit(db, g.actor, "退出")
    res = jsonify(ok=True)
    res.delete_cookie("atlas")
    return res


_webhook_bind = {"server": None, "port": 0, "lock": __import__("threading").Lock(), "booted": False}


def apply_webhook_listener(port):
    """Bind an extra port for POST /webhook. 0 keeps only the console port."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    port = int(port or 0)
    with _webhook_bind["lock"]:
        if _webhook_bind["port"] == port and (port == 0 or _webhook_bind["server"]):
            return
        old = _webhook_bind["server"]
        _webhook_bind["server"] = None
        _webhook_bind["port"] = 0
        if old:
            old.shutdown()
            old.server_close()
        if not port:
            return

        class Relay(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                path = self.path.split("?", 1)[0]
                if path != "/webhook":
                    self._send(404, b"not found")
                    return
                try:
                    length = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    length = 0
                if not 1 <= length <= 1_000_000:
                    self._send(400, b"bad request")
                    return
                raw = self.rfile.read(length)
                headers = {}
                auth = self.headers.get("Authorization")
                if auth:
                    headers["Authorization"] = auth
                resp = app.test_client().post("/webhook", data=raw, headers=headers, content_type="application/json")
                self._send(resp.status_code, resp.data or b"")

            def do_GET(self):
                self._send(404, b"not found")

            def _send(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                return

        try:
            server = ThreadingHTTPServer(("0.0.0.0", port), Relay)
        except OSError as exc:
            raise ValueError("端口无法监听：" + (exc.strerror or str(exc))) from exc
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, name="webhook-listen", daemon=True).start()
        _webhook_bind["server"] = server
        _webhook_bind["port"] = port


@app.post("/webhook")
def webhook():
    try:
        with database(True) as db:
            enqueue(db, webhook_events(db, body()))
    except (TypeError, AttributeError, KeyError, OverflowError, ValueError):
        abort(400)
    return "done"


@app.post("/ingest/access/client")
@app.post("/ingest/access/edge")
@app.post("/ingest/access/gateway")
@app.post("/ingest/access/app")
def access_records():
    stage = request.path.rsplit("/",1)[-1]
    secret=os.getenv(access_audit.TOKENS[request.path])
    if sum(os.getenv(k)==secret for k in set(MACHINE.values()))!=1:
        abort(403)
    with database(True) as db:
        return jsonify(access_audit.ingest(db,body().get("records"),stage=stage))


@app.post("/api/access/import")
def import_access():
    with database(True) as db:
        return jsonify(access_audit.ingest(db,body().get("records"),actor=g.actor))


@app.post("/ingest/edge")
def edge():
    with database(True) as db:
        events, _ = ip_audit.collect(db, body().get("records"))
        enqueue(db, events)
    return jsonify(flags=len(events))


@app.get("/api/requests")
def request_history():
    args = request.args
    end = now()
    since, until = int(args.get("since") or 0), int(args.get("until") or 0)
    pinned_kind = args.get("kind", "") if args.get("kind", "") in scan_log.KINDS else ""
    try:
        pinned_id = int(args.get("scan") or 0)
    except ValueError:
        abort(400)
    pinned = bool(pinned_kind and pinned_id and "hours" not in args and not since and not until)
    if pinned:
        start, end = 0, now()
        hours = 0
    elif since or until:
        end = min(until or end, end)
        start = since or end - 604800
        if start >= end:
            start = end - 3600
        if end - start > 604800:
            start = end - 604800
        hours = 0
    else:
        hours = int(args.get("hours", 168))
        if hours not in (1, 24, 168):
            abort(400)
        start = end - 3600 * hours
    view = args.get("view", "issues")
    if view not in ("issues", "all", "scan"):
        abort(400)
    project, asset = args.get("project", ""), args.get("asset", "")
    scope = (start, end, project, asset)
    before = int(args.get("before", 0))
    if args.get("format") == "jsonl":
        return journal.export(*scope, every=view == "all")
    with database() as db:
        if view == "scan":
            data = scan_log.recent(
                db,
                *scope[:2],
                {
                    a["id"]: a["target"]
                    for a in merged(db)
                    if (not project or a["project"] == project) and asset in ("", a["id"])
                },
                before,
                problems=args.get("problems") == "1",
                mark=args.get("mark", "") if args.get("mark") in ("baseline", "whitehat", "cve_global", "combo", "latest") else "",
                status=args.get("status", "") if args.get("status") in ("200", "not200", "4xx", "5xx", "none") else "",
                level=args.get("level", "") if args.get("level") in ("fail", "warn", "pass") else "",
                sort=args.get("sort", "ts") if args.get("sort") in ("ts", "status", "ms", "path", "level") else "ts",
                direction="asc" if args.get("dir") == "asc" else "desc",
                q=args.get("q", ""),
                offset=max(0, int(args.get("offset") or 0)),
                size=min(100, max(1, int(args.get("size") or 40))),
                scan_kind=pinned_kind,
                scan_id=pinned_id,
            )
        else:
            data = journal.page(db, *scope, before, every=view == "all")
        return jsonify(dict(data, view=view, log=journal.mode(db)))


@app.post("/api/requests/settings")
def request_log_settings():
    with database(True) as db:
        return jsonify(journal.configure(db, g.actor, body()))


@app.get("/api/security")
def security():
    project = request.args.get("project", "")
    key = request.args.get("asset", "")
    end = now()
    start = end - 604800
    try:
        xff_page = int(request.args.get("xff_page", 1))
        xff_size = int(request.args.get("xff_size", 60))
    except ValueError:
        abort(400)
    if not 1 <= xff_page <= 10000 or not 1 <= xff_size <= 200:
        abort(400)
    xff_filters = {
        k: request.args.get("xff_" + k, "")
        for k in ("outcome", "origin", "unlinked", "conflict", "rid")
        if request.args.get("xff_" + k, "")
    }
    with database() as db:
        try:
            nets = [str(n) for n in ip_audit.configured(db)]
            problem = ""
        except projects.InputError as e:
            nets = []
            problem = str(e)
        admin = g.role == "admin"
        profiles = []
        error = ""
        try:
            profiles = [
                {k: v for k, v in p.items() if k != "body"}
                for p in endpoint_trials.profiles(db)
            ]
        except projects.InputError as e:
            error = str(e)
        lab_defs = []
        lab_error = ""
        try:
            lab_defs = [
                p
                for p in lab_probes.public_profiles(db)
                if (not project or p["project"] == project)
                and (not key or p["asset_id"] == key)
            ]
        except projects.InputError as e:
            lab_error = str(e)
        payload_summary = {row["cve"]: row for row in cve_payload_catalog.summary()}
        draft_cves = {
            r[0]
            for r in db.execute(
                "SELECT DISTINCT cve_id FROM cve_template_drafts WHERE state='draft'"
            )
        }
        return jsonify(
            risks=journal.assessments(db, project, key),
            layers=layers.LAYERS,
            coverage=layers.scope(db, project, key),
            layerCoverage=layers.layer_coverage(db, payload_summary, draft_cves, project),
            cveSweep=cve_sweep.latest(db, project) if project else None,
            alertRules=alert_rules.load(db),
            scanRuns=alert_rules.recent_runs(db, project) if project else [],
            comboSweep=combo_sweep.latest(db, project) if project else None,
            scanSchedule=scheduler.get(db, project) if project else None,
            probeEnrolled=cve_sweep.is_enrolled(db, project) if project else False,
            proxyCount=len(nets),
            proxies=nets if admin else [],
            proxyError=problem,
            edge=bool(os.getenv("EDGE_TOKEN")),
            addresses=ip_audit.report(
                db,
                start,
                end,
                project,
                key,
                xff_filters=xff_filters,
                xff_page=xff_page,
                xff_size=xff_size,
            ),
            routes=profiles,
            routeError=error,
            trials=endpoint_trials.history(db, start, end, project, key),
            baselineScans=baseline_audit.history(db, project, key),
            projectReport=baseline_audit.project_report(db, project)
            if project and request.args.get("board") == "1"
            else None,
            nginxAudits=nginx_audit.history(db),
            nginxSample=nginx_audit.SAMPLE_CONF,
            labProfiles=lab_defs,
            labError=lab_error,
            labRuns=lab_probes.history(db, start, end, project, key),
            scannerResults=scanner_results.history(db, project, key),
            sbom=sbom_match.evaluate(db, project, key),
            retests=retest.history(db, project, key),
            cdnPools=cdn_pools.status(
                db, [a for a in merged(db) if not project or a["project"] == project]
            ),
            cdnNodes=cdn_nodes.list_nodes(db, project),
        )


@app.post("/api/baseline-scan")
def run_baseline_scan():
    b = body()
    with database(True) as db:
        if isinstance(b.get("rules"), dict):
            return jsonify(alert_rules.save(db, g.actor, b["rules"]))
        if b.get("clear") is True:
            return jsonify(
                alert_rules.clear_selected(
                    db,
                    g.actor,
                    b.get("project", ""),
                    b.get("asset_id", ""),
                    b.get("since") or 0,
                    b.get("until") or 0,
                    b.get("scan_id") or 0,
                    b.get("kind") or "",
                    b.get("scans") if isinstance(b.get("scans"), list) else None,
                )
            )
        if "cancel" in b:
            return jsonify(baseline_audit.cancel(db, g.actor, int(b["cancel"])))
        if "ids" in b:
            return jsonify(
                baseline_audit.enqueue_many(db, g.actor, b["ids"], b.get("layer", "all"))
            )
        return jsonify(
            baseline_audit.enqueue_scan(
                db, g.actor, b.get("id", ""), b.get("layer", "all")
            )
        )


@app.get("/api/scan-projects")
def scan_projects():
    """Project list for the layered scan page: one rollup per project."""
    with database() as db:
        return jsonify(projects=baseline_audit.project_index(db))


@app.get("/api/scan-progress")
def scan_progress():
    """Light status of running scans, so pages follow them without a full reload."""
    args = request.args
    probes = [x for x in args.get("probe", "").split(",") if x]
    if len(probes) > 50:
        abort(400)
    with database() as db:
        return jsonify(
            now=now(),
            **scan_log.progress(
                db,
                lambda layer: baseline_audit.LAYER_LABELS.get(layer, "分层扫描"),
                args.get("project", ""),
                args.get("asset", ""),
                args.get("kind", ""),
                int(args.get("id", 0)),
                int(args.get("after", 0)),
                probes,
            ),
        )


@app.get("/api/scan-requests")
def scan_requests():
    args = request.args
    kind, scan_id = args.get("kind", ""), int(args.get("id", 0))
    if kind not in scan_log.KINDS:
        abort(400)
    if args.get("format") == "jsonl":
        return scan_log.export(kind, scan_id)
    with database() as db:
        if "seq" in args:
            item = scan_log.detail(db, kind, scan_id, int(args["seq"]))
            if not item:
                return jsonify(error="该请求明细已过保留期"), 404
            return jsonify(item)
        items = scan_log.listing(db, kind, scan_id, int(args.get("after", 0)))
        return jsonify(items=items, more=len(items) == scan_log.PAGE)


@app.post("/api/nginx-audit")
def run_nginx_audit():
    b = body()
    with database(True) as db:
        return jsonify(
            nginx_audit.save_audit(db, g.actor, b.get("text", ""), b.get("label", "nginx.conf"))
        )


@app.get("/api/denials")
def denial_report():
    """Who returned the 403s: read from imported logs, no request is sent."""
    hours = int(request.args.get("hours", 168))
    if hours not in (1, 24, 168):
        abort(400)
    end = now()
    with database() as db:
        return jsonify(
            denials.report(
                db,
                end - hours * 3600,
                end,
                request.args.get("project", ""),
                request.args.get("asset", ""),
            )
        )


@app.get("/api/ip-audit/export")
def xff_export():
    hours = int(request.args.get("hours", 168))
    if hours not in (1, 24, 168):
        abort(400)
    end = now()
    return xff_evidence.export(
        end - hours * 3600,
        end,
        request.args.get("project", ""),
        request.args.get("asset", ""),
    )


@app.get("/api/ip-audit/self-test")
def check_ip_rules():
    return jsonify(ip_audit.self_check())


@app.post("/api/ip-audit/settings")
def set_trust():
    with database(True) as db:
        return jsonify(ip_audit.configure(db, g.actor, body()))


@app.post("/api/ip-audit/policies")
def proxy_policy():
    if g.role != "admin":
        abort(403)
    with database(True) as db:
        return jsonify(ip_audit.save_policy(db, g.actor, body()))


@app.get("/api/cdn-xff/review")
def review_inventory():
    args = request.args
    if set(args) - {"project", "asset", "chain", "cve"} or ("chain" in args and "cve" in args):
        abort(400)
    definition = None
    if "chain" in args or "cve" in args:
        if g.role not in ("admin", "security_analyst"):
            abort(403)
        definition = {"chain_id": args["chain"]} if "chain" in args else {"steps": args.getlist("cve")}
    try:
        with database() as db:
            return jsonify(inventory_review.run(db, args.get("project", ""), args.get("asset", ""), definition))
    except ValueError as exc:
        return v3_fail(exc)


@app.get("/api/cdn-pools")
def cdn_pool_lookup():
    args = request.args
    with database() as db:
        if "ip" in args:
            return jsonify(cdn_pools.lookup(db, args["ip"]))
        if "vendor" in args:
            return jsonify(cdn_pools.detail(db, args["vendor"]))
        return jsonify(cdn_pools.status(db, merged(db)))


@app.post("/api/cdn-pools")
def cdn_pool_settings():
    b = body()
    if g.role != "admin" and set(b) != {"refresh"}:
        abort(403)
    with database(True) as db:
        return jsonify(cdn_pools.configure(db, g.actor, b))


@app.post("/api/cdn-nodes")
def manage_cdn_nodes():
    if g.role != "admin":
        abort(403)
    with database(True) as db:
        return jsonify(cdn_nodes.save(db, g.actor, body()))


@app.post("/api/ip-audit/recompute")
def recompute_xff():
    b = body()
    hours = int(b.get("hours", 168))
    if hours not in (1, 24, 168):
        abort(400)
    with database(True) as db:
        return jsonify(
            xff_evidence.recompute(
                db,
                g.actor,
                b.get("project", ""),
                b.get("asset", ""),
                b.get("env", ""),
                b.get("entry", ""),
                hours,
            )
        )


@app.post("/api/sbom")
def save_sbom():
    b = body()
    with database(True) as db:
        saved = sbom_match.save_components(db, g.actor, b)
        if not b.get("delete"):
            evaluation = sbom_match.evaluate(db, b.get("project", ""), b.get("asset_id", ""), persist=True)
            saved["evaluation"] = {
                "summary": evaluation["summary"],
                "diff": evaluation["diff"],
                "explanation": evaluation["explanation"],
            }
        return jsonify(saved)


@app.post("/api/retest")
def run_retest():
    b = body()
    with database(True) as db:
        if b.get("from_finding") or (b.get("finding_key") and not b.get("kind")):
            return jsonify(delivery_casebook.from_finding(db, g.actor, b))
        return jsonify(retest.run_retest(db, g.actor, b))


@app.post("/api/ip-audit/import")
def import_ip_records():
    with database(True) as db:
        data = body()
        if "text" in data:
            return jsonify(ip_audit.import_text(db, data, g.actor))
        _, saved = ip_audit.collect(db, data.get("records"), g.actor)
        return jsonify(saved=saved)


@app.post("/api/trials")
def trial():
    b = body()
    with database(True) as db:
        if "cancel" in b:
            return jsonify(endpoint_trials.cancel(db, g.actor, int(b["cancel"])))
        return jsonify(endpoint_trials.submit(db, g.actor, b))


@app.post("/api/lab-probes")
def lab_probe():
    b = body()
    with database(True) as db:
        if "cancel" in b:
            return jsonify(lab_probes.cancel(db, g.actor, int(b["cancel"])))
        return jsonify(lab_probes.submit(db, g.actor, b))


@app.post("/api/scanner-import")
def scanner_import():
    b = body()
    with database(True) as db:
        return jsonify(
            scanner_results.ingest(
                db, g.actor, b.get("engine"), b.get("content")
            )
        )


@app.post("/api/scanner-review")
def scanner_review():
    b = body()
    with database(True) as db:
        return jsonify(
            scanner_results.review(db, g.actor, b.get("id"), b.get("status"))
        )


@app.post("/ingest/scanner")
def ingest_scanner():
    b = body()
    with database(True) as db:
        return jsonify(
            scanner_results.ingest(
                db, "scanner-ingest", b.get("engine"), b.get("content")
            )
        )


@app.post("/ingest/findings")
def findings():
    """Accept explicitly scoped results from a trusted inventory or audit system."""
    records = body().get("records")
    if not isinstance(records, list) or not 1 <= len(records) <= 500:
        abort(400)
    events = []
    with database(True) as db:
        assets = {a["id"]: a for a in merged(db)}
        for finding in records:
            if not isinstance(finding, dict):
                abort(400)
            e = intelligence.assess(db, finding, assets)
            if "request" in finding:
                journal.from_audit(db, finding, assets[finding["asset_id"]])
            if e:
                events.append(e)
        enqueue(db, events)
    return jsonify(accepted=len(records))


@app.get("/api/intel")
def list_intel():
    with database() as db:
        data = intelligence.catalog(db, request.args)
        data["sbom"] = sbom_match.evaluate(
            db, request.args.get("project", ""), request.args.get("asset", "")
        )
        return jsonify(data)


@app.get("/api/intel/detail")
def intel_detail():
    with database() as db:
        return jsonify(intelligence.details(db, request.args))


@app.post("/api/intel")
def save_intel():
    with database(True) as db:
        return jsonify(intelligence.bulletin(db, body(), g.actor))


@app.post("/api/assessment")
def assessment():
    with database(True) as db:
        b = body()
        assets = {a["id"]: a for a in merged(db)}
        item = intelligence.assess(db, b, assets, g.actor)
        if "request" in b:
            journal.from_audit(db, b, assets[b["asset_id"]], manual=True)
        if item:
            enqueue(db, [item])
    return jsonify(ok=True)


@app.post("/api/intel/sync")
def intel_sync():
    with database(True) as db:
        return jsonify(intel_feeds.configure(db, g.actor, body()))


@app.get("/metrics")
def metrics():
    with database() as db:
        depth = db.execute(
            "SELECT COUNT(*) FROM outbox WHERE state IN ('pending','sending')"
        ).fetchone()[0]
        risks = intelligence.totals(db)
        lines = [
            f"secops_vulnerabilities_open {risks['active']}",
            f"secops_kev_open {risks['exploited']}",
            f"secops_notification_queue_depth {depth}",
            f"secops_worker_timestamp_seconds {get(db, 'worker', 0)}",
        ]
        for a in merged(db):
            for k, name in (
                ("ts", "probe_last_run_timestamp_seconds"),
                ("ok", "probe_success"),
                ("expiry", "tls_cert_expiry_timestamp_seconds"),
                ("status", "probe_http_status_code"),
                ("ms", "probe_duration_seconds"),
            ):
                v = a.get(k)
                if v is not None:
                    lines.append(
                        f'secops_{name}{{asset_id="{a["id"]}"}} {v / 1000 if k == "ms" else v}'
                    )
        extra = exporter_metrics.collect(db)
    return "\n".join(lines) + "\n" + extra, 200, {"Content-Type": "text/plain; version=0.0.4"}


@app.errorhandler(delivery_onboarding.ImportError)
def delivery_import_error(exc):
    return jsonify(error=str(exc), detail=exc.detail), 400


@app.errorhandler(delivery_probe.RealProbeError)
def real_probe_error(exc):
    return jsonify(error=str(exc), decision=exc.decision), 400


@app.errorhandler(403)
def forbidden_error(exc):
    return jsonify(error=getattr(exc, "description", "无权执行此操作")), 403


@app.post("/api/delivery/import-preview")
def delivery_import_preview():
    with database(True) as db:
        return jsonify(delivery_onboarding.preview(db, g.actor, body()))


@app.post("/api/delivery/scan-selection")
def delivery_scan_selection():
    with database(True) as db:
        return jsonify(delivery_onboarding.scan_selection(db, g.actor, body()))


@app.get("/api/delivery/jobs")
def delivery_jobs():
    with database() as db:
        return jsonify(
            jobs=delivery_onboarding.list_jobs(
                db, request.args.get("project", ""), request.args.get("state", "")
            ),
            limits=delivery_limits(db),
            retention=delivery_retention(db),
        )


@app.post("/api/delivery/jobs/action")
def delivery_jobs_action():
    with database(True) as db:
        return jsonify(delivery_onboarding.job_action(db, g.actor, body()))


@app.get("/api/delivery/xff")
def delivery_xff_report():
    args = request.args
    try:
        start, end = delivery_window(args, 24)
        page = int(args.get("page", 1))
        size = int(args.get("size", 60))
    except (ValueError, projects.InputError) as exc:
        return jsonify(error=str(exc)), 400
    with database() as db:
        return jsonify(
            delivery_xff.report(
                db,
                start,
                end,
                args.get("project", ""),
                args.get("asset", ""),
                args.get("env", ""),
                args.get("entry", ""),
                page,
                size,
            )
        )


@app.get("/api/delivery/intel/explain")
def delivery_intel_explain():
    args = request.args
    with database() as db:
        result = sbom_match.evaluate(db, args.get("project", ""), args.get("asset", ""))
        return jsonify(
            summary=result["summary"],
            explanation=result["explanation"],
            diff=result["diff"],
            matches=result["matches"],
            customFindings=result["customFindings"],
            snapshot=result["snapshot"],
        )


@app.post("/api/delivery/intel/recompute")
def delivery_intel_recompute():
    b = body()
    with database(True) as db:
        result = sbom_match.evaluate(db, b.get("project", ""), b.get("asset", ""), persist=True)
        audit(db, g.actor, "重算 CVE 匹配快照并保留前后差异")
        return jsonify(
            summary=result["summary"],
            explanation=result["explanation"],
            diff=result["diff"],
            customFindings=result["customFindings"],
            matches=result["matches"][:100],
        )


@app.post("/api/delivery/intel/custom")
def delivery_intel_custom():
    with database(True) as db:
        return jsonify(delivery_intel.register_custom(db, g.actor, body()))


@app.get("/api/delivery/intel/history")
def delivery_intel_history():
    ref = request.args.get("ref", "")
    with database() as db:
        return jsonify(ref=ref, history=delivery_intel.history(db, ref))


@app.get("/api/delivery/cases")
def delivery_cases():
    args = request.args
    with database() as db:
        if args.get("id"):
            row = db.execute("SELECT * FROM case_cards WHERE id=?", (int(args["id"]),)).fetchone()
            if not row:
                return jsonify(error="用例卡不存在"), 404
            return jsonify(card=delivery_casebook._card_dict(row))
        return jsonify(
            templates=delivery_casebook.templates(),
            cards=delivery_casebook.list_cards(
                db,
                args.get("project", ""),
                args.get("asset", ""),
                args.get("case_code", ""),
                args.get("history", "") == "1",
            ),
        )


@app.post("/api/delivery/cases")
def delivery_cases_create():
    with database(True) as db:
        return jsonify(delivery_casebook.create_card(db, g.actor, body()))


@app.post("/api/delivery/retest/from-finding")
def delivery_retest_from_finding():
    with database(True) as db:
        return jsonify(delivery_casebook.from_finding(db, g.actor, body()))


@app.get("/api/delivery/dispositions")
def delivery_dispositions():
    args = request.args
    with database() as db:
        return jsonify(
            items=delivery_casebook.dispositions(
                db, args.get("project", ""), args.get("asset", ""), args.get("state", "")
            ),
            states=list(delivery_casebook.DISPOSITION_STATES),
            transitions={k: sorted(v) for k, v in delivery_casebook.TRANSITIONS.items()},
            coverage=delivery_casebook.coverage(db, args.get("project", ""), args.get("asset", "")),
        )


@app.post("/api/delivery/dispositions")
def delivery_dispositions_set():
    with database(True) as db:
        return jsonify(delivery_casebook.set_disposition(db, g.actor, body(), g.role))


@app.get("/api/delivery/coverage")
def delivery_coverage():
    with database() as db:
        return jsonify(
            delivery_casebook.coverage(
                db, request.args.get("project", ""), request.args.get("asset", "")
            )
        )


@app.get("/api/delivery/requests")
def delivery_requests():
    with database() as db:
        return jsonify(delivery_exports.request_view(db, request.args))


@app.post("/api/delivery/requests")
def delivery_requests_add():
    with database(True) as db:
        return jsonify(delivery_exports.add_request(db, g.actor, body()))


@app.post("/api/delivery/findings/link")
def delivery_findings_link():
    with database(True) as db:
        return jsonify(delivery_exports.link_finding(db, g.actor, body()))


@app.get("/api/delivery/reports/export")
def delivery_reports_export():
    args = request.args
    kind = args.get("kind", "project")
    fmt = args.get("format", "json")
    if fmt not in delivery_exports.FORMATS:
        return jsonify(error="导出格式需为 json / html / csv / jsonl"), 400
    if (fmt == "jsonl" or args.get("detail") in ("1", "true")) and g.role not in delivery_exports.DETAIL_ROLES:
        return jsonify(error="详细证据与完整请求记录导出需要管理员或安全分析员权限"), 403
    if fmt == "jsonl":
        with database() as db:
            stream = delivery_exports.iter_jsonl(db, kind, args, g.role)
            return app.response_class(
                stream_with_context(stream),
                mimetype="application/x-ndjson",
                headers={"Content-Disposition": f'attachment; filename="atlas-{kind}-requests.jsonl"'},
            )
    with heavy.slot(HEAVY_WAIT):
        payload, _ = delivery_exports.produce(g.actor, kind, fmt, args, g.role)
    mime, place = {
        "json": ("application/json", ""),
        "html": ("text/html; charset=utf-8", "inline"),
        "csv": ("text/csv; charset=utf-8", "attachment"),
    }[fmt]
    return app.response_class(
        payload,
        mimetype=mime,
        headers={"Content-Disposition": f'{place}; filename="atlas-{kind}.{fmt}"'} if place else {},
    )


@app.get("/api/delivery/exports")
def delivery_exports_list():
    with database() as db:
        return jsonify(items=delivery_exports.list_exports(db))


@app.get("/api/delivery/schedules")
def delivery_schedules():
    with database() as db:
        return jsonify(
            items=delivery_ops.list_schedules(db, request.args.get("project", "")),
            budget=delivery_ops.budget_status(db),
        )


@app.post("/api/delivery/schedules")
def delivery_schedules_save():
    with database(True) as db:
        return jsonify(delivery_ops.save_schedule(db, g.actor, body()))


@app.post("/api/delivery/schedules/action")
def delivery_schedules_action():
    with database(True) as db:
        return jsonify(delivery_ops.schedule_action(db, g.actor, body()))


@app.get("/api/delivery/limits")
def delivery_limits_view():
    with database() as db:
        return jsonify(
            limits=delivery_limits(db),
            budget=delivery_ops.budget_status(db),
            retention=delivery_retention(db),
        )


@app.post("/api/delivery/limits")
def delivery_limits_save():
    b = body()
    with database(True) as db:
        if b.get("retention"):
            saved = delivery_save_retention(db, g.actor, b["retention"])
            audit(db, g.actor, "修改保留期配置")
            return jsonify(retention=saved)
        saved = delivery_save_limits(db, g.actor, b)
        audit(db, g.actor, "修改任务限额配置")
        return jsonify(limits=saved)


@app.get("/api/delivery/retention")
def delivery_retention_view():
    with database() as db:
        return jsonify(delivery_ops.retention_status(db))


@app.post("/api/delivery/retention")
def delivery_retention_action():
    b = body()
    with database(True) as db:
        if b.get("cleanup"):
            return jsonify(delivery_ops.run_retention_cleanup(db, g.actor))
        if "config" in b:
            saved = delivery_save_retention(db, g.actor, b["config"])
            audit(db, g.actor, "修改保留期配置")
            return jsonify(config=saved, status=delivery_ops.retention_status(db))
        return jsonify(error="操作需为 cleanup 或 config"), 400


@app.post("/api/delivery/notify/lifecycle")
def delivery_notify_lifecycle():
    b = body()
    with database(True) as db:
        fingerprint = clean(str(b.get("fingerprint") or b.get("summary") or ""), 120)
        if not fingerprint:
            return jsonify(error="缺少事件指纹"), 400
        event = {
            "source": clean(str(b.get("source") or "manual"), 40),
            "fingerprint": fingerprint,
            "project": clean(str(b.get("project") or ""), 100),
            "category": clean(str(b.get("category") or "风险"), 80),
            "env": clean(str(b.get("env") or ""), 40),
            "severity": b.get("severity", "warning"),
            "target": clean(str(b.get("target") or ""), 300),
            "status": b.get("status", "firing"),
            "summary": clean(str(b.get("summary") or fingerprint), 300),
            "start": b.get("start", ""),
            "end": b.get("end", ""),
        }
        if event["severity"] not in ("critical", "warning", "info"):
            event["severity"] = "warning"
        if event["status"] not in ("firing", "resolved"):
            event["status"] = "firing"
        result = delivery_ops.dispatch_lifecycle(
            db,
            event,
            clean(str(b.get("report_link") or "#/reports"), 300),
            clean(str(b.get("evidence_status") or "证据待核对"), 120),
        )
        return jsonify(result)


@app.get("/api/delivery/acceptance")
def delivery_acceptance():
    with database() as db:
        return jsonify(delivery_ops.acceptance(db, g.actor))


@app.get("/api/delivery/capacity")
def delivery_capacity_view():
    with database() as db:
        return jsonify(latest=delivery_capacity.latest(db))


@app.post("/api/delivery/capacity")
def delivery_capacity_run():
    b = body()
    isolated = b.get("isolated", True) is not False
    try:
        if isolated:
            return jsonify(delivery_capacity.run_isolated(g.actor, b))
        return jsonify(delivery_capacity.run_local(g.actor, b))
    except (ValueError, RuntimeError) as exc:
        return jsonify(error=str(exc)), 400


@app.post("/api/delivery/real-probe/plan")
def delivery_real_probe_plan():
    b = body()
    try:
        with database(True) as db:
            return jsonify(delivery_probe.plan(db, g.actor, b))
    except delivery_probe.RealProbeError as exc:
        return jsonify(error=str(exc), decision=exc.decision), 403


@app.post("/api/delivery/real-probe/execute")
def delivery_real_probe_execute():
    b = body()
    with database(True) as db:
        return jsonify(delivery_probe.execute(db, g.actor, b))


@app.get("/api/delivery/real-probe/runs")
def delivery_real_probe_runs():
    with database() as db:
        return jsonify(runs=delivery_probe.runs(db, request.args.get("project", "")))


@app.get("/api/delivery/real-probe/runs/<int:rid>")
def delivery_real_probe_detail(rid):
    with database() as db:
        return jsonify(delivery_probe.run_detail(db, rid, request.args.get("project", "")))


@app.errorhandler(projects.InputError)
def form_error(exc):
    return jsonify(error=str(exc)), 400


@app.post("/api/projects")
def create_project():
    with database(True) as db:
        return jsonify(projects.project(db, g.actor, body()))


@app.post("/api/domains")
def add_domains():
    b = body()
    with database(True) as db:
        if b.get("preview"):
            return jsonify(delivery_onboarding.preview(db, g.actor, b))
        if b.get("start_scan") or b.get("preview_token"):
            return jsonify(
                delivery_onboarding.enroll_and_scan(db, g.actor, g.role == "admin", b)
            )
        return jsonify(projects.enroll(db, g.actor, g.role == "admin", b))


@app.post("/ingest/telemetry")
def telemetry():
    with database(True) as db:
        return jsonify(reports.ingest(db, body()))


@app.get("/api/assessment")
def local_assessment():
    """A read-only report that is not stored, for roles without write access."""
    with database() as db:
        db.execute("PRAGMA query_only=ON")
        project = snapshots.check_scope(db, request.args.get("project", ""))
        return jsonify(snapshots.live(db, summary.assess(db, project)))


@app.get("/api/assessment/reports")
def assessment_reports():
    with database() as db:
        return jsonify(snapshots.history(db, request.args.get("project", "")))


@app.post("/api/assessment/reports")
def assessment_report_create():
    b = body()
    with database() as db:
        db.execute("PRAGMA query_only=ON")
        project = snapshots.check_scope(db, b.get("project", ""))
        data = summary.assess(db, project)
    # Reading may take a while with many targets, so the write lock is taken afterwards.
    with database(True) as db:
        key = snapshots.save(db, g.actor, data)
        return jsonify(snapshots.load(db, key))


@app.get("/api/assessment/reports/<int:key>")
def assessment_report_view(key):
    args = request.args
    with database() as db:
        if args.get("part"):
            return jsonify(snapshots.page(db, key, args["part"], int(args.get("offset", 0)),
                                          int(args.get("limit", snapshots.PAGE))))
        return jsonify(snapshots.load(db, key))


@app.post("/api/assessment/dismiss")
def assessment_dismiss():
    b = body()
    with database(True) as db:
        return jsonify(snapshots.dismiss(db, g.actor, str(b.get("project") or ""), str(b.get("key") or "")))


@app.get("/api/report")
def report():
    if request.args.get("format") == "csv":
        with heavy.slot(HEAVY_WAIT), database() as db:
            return reports.csv_response(reports.report(db, request.args))
    with database() as db:
        return jsonify(reports.report(db, request.args))


@app.errorhandler(heavy.Busy)
def heavy_busy(exc):
    return jsonify(error="另一项导入或导出正在进行，请稍后再试"), 429


@app.get("/api/heavy-jobs")
def heavy_jobs():
    with database() as db:
        return jsonify(items=heavy.listing(db, g.actor, g.role))


@app.post("/api/heavy-jobs")
def heavy_job_submit():
    with database(True) as db:
        return jsonify(heavy.submit(db, g.actor, g.role, body()))


@app.get("/api/heavy-jobs/<int:key>")
def heavy_job_view(key):
    with database() as db:
        return jsonify(heavy.view(db, g.actor, g.role, key))


@app.post("/api/heavy-jobs/<int:key>/cancel")
def heavy_job_cancel(key):
    with database(True) as db:
        return jsonify(heavy.cancel(db, g.actor, g.role, key))


@app.get("/api/heavy-jobs/<int:key>/file")
def heavy_job_file(key):
    with database() as db:
        path, name = heavy.download(db, g.actor, g.role, key)
    # Always an attachment: a stored report must not run as a page of this site.
    return send_file(path, mimetype="application/octet-stream", as_attachment=True, download_name=name)


@app.post("/api/ip-review")
def ip_review():
    with database(True) as db:
        return jsonify(reports.review(db, g.actor, g.role, body()))


@app.get("/api/state")
def state():
    with database() as db:
        rev = db.execute("SELECT MAX(id) FROM revisions").fetchone()[0]
        opts = sources.settings(db)
        if request.args.get("view") == "home":
            names, unassigned = projects.project_counts(db)
            return jsonify(
                compact=True, now=now(), revision=rev,
                siteChecks=sources.site_active(opts), siteAllowed=projects.web_enabled(),
                projects=names, unassigned=unassigned,
            )
        assets = merged(db)
        grants = projects.grants(db)
        for a in assets:
            if a.get("managed"):
                a["approved"] = projects.grant_matches(grants.get(a["id"]), a)
        return jsonify(
            projects=projects.project_names(db, assets),
            siteChecks=sources.site_active(opts),
            siteAllowed=projects.web_enabled(),
            telemetry=bool(os.getenv("TELEMETRY_TOKEN")),
            assets=assets,
            now=now(),
            revision=rev,
            ack=get(db, "ack", 0),
            worker=get(db, "worker", 0),
            prom=get(db, "prom", {}),
            source=sources.public_status(db, g.role == "admin"),
            configured=bool(sources.settings(db)["url"]),
            live=os.getenv("ATLAS_LIVE") == "1",
            checks=sources.active_local(sources.settings(db)),
            requestLog=journal.mode(db),
            feeds=reports.feeds(db),
            channels=channel_defaults(db),
            channelConfig=public_channel_config(db, g.role == "admin"),
            webhookConfig=public_webhook_config(db, g.role == "admin"),
            suppression=suppression_status(db),
            routes=[dict(r, channels=",".join(supported((r["channels"] or "").split(","))))
                    for r in rows(db, "SELECT * FROM routes ORDER BY id DESC")],
            events=rows(db, "SELECT * FROM events ORDER BY id DESC LIMIT 200"),
            queue=rows(
                db,
                "SELECT state,channel,count(*) AS n FROM outbox GROUP BY state,channel",
            ),
            deliveries=rows(
                db,
                "SELECT id,event_id,channel,state,tries,due FROM outbox ORDER BY id DESC LIMIT 100",
            ),
            revisions=rows(
                db, "SELECT id,ts,actor FROM revisions ORDER BY id DESC LIMIT 30"
            ),
            plans=rows(db, "SELECT * FROM plans ORDER BY id DESC LIMIT 100"),
            audit=rows(db, "SELECT * FROM audit ORDER BY id DESC LIMIT 100")
            if g.role == "admin"
            else [],
            identity=auth_directory.public(db) if g.role == "admin" else None,
            pentest=pentest_engine.state_summary(db),
        )


@app.post("/api/alert-events")
def alert_events_delete():
    b = body()
    with database(True) as db:
        return jsonify(delete_events(db, g.actor, b.get("ids") if isinstance(b.get("ids"), list) else []))


@app.get("/api/related/<key>")
def asset_related(key):
    with database() as db:
        asset = next((a for a in merged(db) if a["id"] == key), None)
        if not asset:
            abort(404)
        return jsonify(reports.asset_related(db, asset))


@app.get("/api/history/<key>")
def history(key):
    with database() as db:
        return jsonify(
            rows(
                db,
                "SELECT ts,ok,ms FROM samples WHERE id=? AND ts>=? ORDER BY ts",
                (sample_id(key, config(db)[1].get(key, {})), now() - 86400),
            )
        )


@app.post("/api/source")
def update_source():
    if g.role != "admin":
        abort(403)
    b = body()
    try:
        opts = sources.validate(b)
    except (ValueError, TypeError) as e:
        return jsonify(
            error=str(e)
            if str(e).startswith(("请选择", "联动", "发现", "指标"))
            else "配置格式无效"
        ), 400
    with database(True) as db:
        prior = sources.settings(db)
        if b.get("version") != prior["version"]:
            return jsonify(error="运行设置已改变，请刷新"), 409
        opts["version"] = prior["version"] + 1
        if opts["url"] != prior["url"]:
            db.execute("DELETE FROM observations WHERE id LIKE 'p-%'")
            put(db, "prom", {})
        if any(opts[k] != prior[k] for k in ("url", "file", "method")):
            put(db, "discovery", {})
        if sources.active_local(prior) != sources.active_local(
            opts
        ) or sources.site_active(prior) != sources.site_active(opts):
            db.execute("DELETE FROM observations WHERE id LIKE 'a-%'")
            db.execute("DELETE FROM conditions")
        put(db, "source_config", opts)
        put(db, "discover_now", opts["auto"])
        audit(
            db,
            g.actor,
            f"数据源 v{opts['version']} · {opts['mode']} · {opts['method']}",
        )
    return jsonify(ok=True, version=opts["version"])


@app.post("/api/discover")
def discover_now():
    if g.role != "admin":
        abort(403)
    with database(True) as db:
        opts = sources.settings(db)
        if opts["method"] == "off":
            return jsonify(error="请先选择发现来源"), 409
        if now() - get(db, "scan_requested", 0) < 15:
            abort(429)
        put(db, "scan_requested", now())
        put(db, "discover_now", True)
        audit(db, g.actor, "请求只读发现")
    return jsonify(ok=True)


@app.post("/api/refresh")
def refresh():
    with database(True) as db:
        if not sources.settings(db)["url"]:
            abort(409)
        if now() - get(db, "last_refresh", 0) < 15:
            abort(429)
        put(db, "last_refresh", now())
        put(db, "refresh", True)
    return jsonify(ok=True)


@app.post("/api/probe-now")
def probe_now():
    b = body()
    ids = b.get("ids")
    if ids is None and isinstance(b.get("id"), str):
        ids = [b["id"]]
    if (
        not isinstance(ids, list)
        or not 1 <= len(ids) <= 50
        or not all(isinstance(x, str) and x.startswith("a-") for x in ids)
    ):
        return jsonify(error="请选择需要立即探测的已授权域名或资产"), 400
    with database(True) as db:
        if now() - get(db, "last_probe_now", 0) < 5:
            abort(429)
        opts = sources.settings(db)
        _, assets = config(db)
        grants = projects.grants(db)
        allow_list = None
        accepted = []
        for key in dict.fromkeys(ids):
            a = assets.get(key)
            if not a or not a.get("enabled"):
                return jsonify(error="目标不存在或已停用"), 404
            if a.get("managed"):
                if not projects.grant_matches(grants.get(key), a):
                    return jsonify(error="该域名尚未获管理员授权，请先在「项目与域名」中勾选授权"), 403
                if not projects.web_enabled():
                    return jsonify(error="当前部署未开启站点检查（ATLAS_SITE_CHECKS=1）"), 409
                if not sources.site_active(opts):
                    return jsonify(error="当前数据源模式已暂停本地检查，请在「数据源与采集」中启用"), 409
            else:
                if allow_list is None:
                    try:
                        allow_list = authorized()
                    except OSError:
                        allow_list = set()
                if a.get("kind") not in ("http", "tcp", "dns") or (
                    a["kind"] + " " + a["target"] not in allow_list
                ):
                    return jsonify(error="目标未列入独立授权清单"), 403
                if not sources.active_local(opts):
                    return jsonify(error="当前未开启独立高级检查（ATLAS_CHECKS=1）"), 409
            accepted.append(key)
        queued = list(dict.fromkeys([*get(db, "probe_now", []), *accepted]))
        put(db, "probe_now", queued)
        put(db, "last_probe_now", now())
        audit(db, g.actor, f"触发立即探测检查 {len(accepted)} 项")
        started = now()
    return jsonify(ok=True, count=len(accepted), ts=started)


@app.post("/api/channels")
def defaults():
    value = channels(body().get("channels"))
    with database(True) as db:
        put(db, "channels", value)
        audit(db, g.actor, "默认渠道 " + (",".join(value) or "全局停发"))
    return jsonify(ok=True)


@app.post("/api/channel-config")
def update_channel_config():
    if g.role != "admin":
        abort(403)
    b = body()
    with database(True) as db:
        existing = channel_config(db)
        try:
            updated = validate_channel_config(b, existing)
        except (ValueError, TypeError) as exc:
            return jsonify(error=str(exc)), 400
        put(db, "channel_config", updated)
        changed = [k for k in ("telegram", "whatsapp") if k in b]
        audit(
            db,
            g.actor,
            "更新渠道接口配置 " + (",".join(changed) or "all"),
        )
        return jsonify(ok=True, channelConfig=public_channel_config(db, True))


@app.post("/api/webhook-config")
def update_webhook_config():
    if g.role != "admin":
        abort(403)
    b = body()
    with database(True) as db:
        existing = webhook_config(db)
        try:
            updated, generated = validate_webhook_config(b, existing)
        except (ValueError, TypeError) as exc:
            return jsonify(error=str(exc)), 400
        put(db, "webhook_config", updated)
        try:
            apply_webhook_listener(updated.get("listen_port") or 0)
        except ValueError as exc:
            updated["listen_port"] = existing.get("listen_port") or 0
            put(db, "webhook_config", updated)
            return jsonify(error=str(exc)), 400
        audit(
            db,
            g.actor,
            f"更新入站 Webhook 配置 · {'启用' if updated['enabled'] else '停用'}"
            + (" · 轮换令牌" if generated else ""),
        )
        return jsonify(
            ok=True,
            webhookConfig=public_webhook_config(db, True),
            generated=generated,
        )


@app.post("/api/suppression")
def update_suppression():
    if g.role != "admin":
        abort(403)
    try:
        cfg = validate_suppression(body())
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400
    with database(True) as db:
        put(db, "suppression", cfg)
        audit(
            db,
            g.actor,
            f"更新告警抑制策略 {'启用' if cfg['enabled'] else '关闭'} · {cfg['repeat_minutes']}m/{cfg['max_repeats']}次/{cfg['backoff_hours']}h",
        )
        return jsonify(ok=True, suppression=suppression_status(db))


@app.post("/api/route")
def route():
    b = body()
    with database(True) as db:
        if b.get("delete"):
            db.execute("DELETE FROM routes WHERE id=?", (int(b["delete"]),))
        else:
            fields = [
                clean(b.get(k, ""), 100)
                for k in ("project", "category", "env", "severity")
            ]
            value = channels(b.get("channels"))
            minutes = int(b.get("minutes") or 0)
            if not value or not any(fields) or not 0 <= minutes <= 43200:
                return jsonify(
                    error="至少填写一个匹配项、一个渠道，静默最多 30 天"
                ), 400
            db.execute(
                "INSERT OR REPLACE INTO routes(project,category,env,severity,channels,muted) VALUES(?,?,?,?,?,?)",
                (*fields, ",".join(value), now() + minutes * 60 if minutes else 0),
            )
        audit(db, g.actor, "修改告警路由")
    return jsonify(ok=True)


@app.post("/api/plan")
def plan():
    with database(True) as db:
        eid = int(body().get("event_id", 0))
        row = db.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone()
        if not row or row["status"] != "firing":
            abort(400)
        advice = {
            "漏洞报告": "核实软件版本、发行版补丁与厂商公告，排定升级并复测",
            "代理链": "复核直连来源、可信代理范围与客户端地址日志，再对照应用侧记录",
            "安全基线": "复核响应头策略，在预发布环境验证兼容性并准备回滚",
            "证书": "核对到期链及签发记录，安排续签并复验域名",
        }
        db.execute(
            "INSERT OR IGNORE INTO plans(event_id,action,status,author) VALUES(?,?,'待复核',?)",
            (
                eid,
                advice.get(
                    row["category"], "核实业务影响、负责人和回滚方案，在预发布环境复测"
                ),
                g.actor,
            ),
        )
        audit(db, g.actor, f"创建建议 #{eid}")
    return jsonify(ok=True)


@app.post("/api/review")
def review():
    b = body()
    if b.get("status") not in ("已复核", "已驳回"):
        abort(400)
    with database(True) as db:
        if not db.execute(
            "UPDATE plans SET status=? WHERE id=? AND author!=? AND status='待复核'",
            (b["status"], int(b["id"]), g.actor),
        ).rowcount:
            return jsonify(error="需由另一位审批人复核待处理建议"), 409
        audit(db, g.actor, f"建议 #{int(b['id'])} " + b["status"])
    return jsonify(ok=True)


def parse_import(text):
    # Parse pasted file_sd/static_configs only. Never open referenced files.
    if not isinstance(text, str) or len(text) > 500000:
        raise ValueError()
    try:
        if any(
            isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken))
            for t in yaml.scan(text)
        ):
            raise ValueError()
        data = yaml.safe_load(text)
        if isinstance(data, dict) and "assets" in data:
            return [validate_asset(a) for a in data["assets"]]
        if isinstance(data, dict) and "scrape_configs" in data:
            jobs = data["scrape_configs"]
        elif isinstance(data, dict) and "static_configs" in data:
            jobs = [data]
        else:
            jobs = [{"static_configs": data if isinstance(data, list) else [data]}]
        result = []
        for job in jobs:
            for block in job.get("static_configs", []):
                if not isinstance(block["targets"], list):
                    raise TypeError()
                for t in block["targets"]:
                    a = dimensions(
                        {"job": job.get("job_name", ""), **block.get("labels", {})}
                    )
                    result.append(validate_asset(dict(a, target=t, kind="observe")))
        if not result:
            raise ValueError()
        return result
    except (yaml.YAMLError, TypeError, AttributeError, KeyError, RecursionError):
        raise ValueError() from None


@app.get("/api/export")
def export():
    with database() as db:
        rev, assets = config(db)
        result = jsonify(
            revision=rev,
            assets=[v for k, v in assets.items() if k.startswith("a-")],
            overrides={k: v for k, v in assets.items() if k.startswith("p-")},
        )
        result.headers["Content-Disposition"] = "attachment; filename=atlas-assets.json"
        return result


@app.post("/api/preview")
@app.post("/api/publish")
def change():
    b = body()
    publish = request.path.endswith("publish")
    imports = parse_import(b["text"]) if "text" in b else []
    with database(publish) as db:
        rev, old = config(db)
        if rev != b.get("revision"):
            return jsonify(error="版本已变更，请刷新后重试"), 409
        updated = old.copy()
        if "discovered" in b:
            if g.role != "admin":
                abort(403)
            snap = get(db, "discovery", {})
            ids = b["discovered"]
            if (
                not snap.get("stamp")
                or snap.get("stamp") != b.get("snapshot")
                or snap.get("error")
                or not isinstance(ids, list)
                or not 1 <= len(ids) <= 3000
            ):
                return jsonify(error="请刷新清单后重新选择目标"), 409
            for key in ids:
                if not isinstance(key, str) or key not in snap["candidates"]:
                    abort(400)
                a = validate_asset(dict(snap["candidates"][key], kind="observe"))
                updated.setdefault(asset_id(a), a)
        elif "rollback" in b:
            _, updated = config(db, int(b["rollback"]))
        elif imports:
            for a in imports:
                updated.setdefault(asset_id(a), a)
        elif "asset" in b:
            raw = b["asset"]
            if (
                isinstance(b.get("id"), str)
                and b["id"].startswith("p-")
                and isinstance(raw, dict)
            ):
                raw = dict(raw, kind="observe", target="placeholder.invalid")
            a = validate_asset(raw)
            key = b.get("id") or asset_id(a)
            if not isinstance(key, str):
                abort(400)
            if key.startswith("p-"):
                obs = db.execute(
                    "SELECT body FROM observations WHERE id=?", (key,)
                ).fetchone()
                if not obs:
                    abort(409)
                orig = json.loads(obs[0])
                updated[key] = {
                    k: a[k]
                    for k in ("project", "category", "env", "name", "company", "idc")
                }
                updated[key].update(
                    target=orig["target"],
                    job=orig["job"],
                    source_project=orig["project"],
                    source_env=orig["env"],
                    source_idc=orig["idc"],
                )
            else:
                if b.get("id") and key not in old:
                    abort(400)
                if b.get("id"):
                    del updated[key]
                new_key = asset_id(a)
                if new_key in updated:
                    return jsonify(error="相同目标与分组已存在"), 409
                updated[new_key] = a
        elif "ids" in b and isinstance(b["ids"], list):
            for key in b["ids"]:
                if not isinstance(key, str) or key not in old:
                    abort(400)
                if b.get("action") == "delete":
                    updated.pop(key, None)
                elif key.startswith("a-") and b.get("action") in ("enable", "disable"):
                    updated[key] = validate_asset(
                        dict(old[key], enabled=b["action"] == "enable"),
                        managed=old[key].get("managed", False),
                    )
                else:
                    abort(400)
        else:
            abort(400)
        if len(updated) > 3000:
            abort(413)
        for k, a in updated.items():
            if k.startswith("a-") and a != old.get(k):
                validate_asset(a, managed=a.get("managed", False))
        changes = sorted(
            k for k in set(old) | set(updated) if old.get(k) != updated.get(k)
        )
        stamp = digest(dump([rev, updated]))
        if not publish:
            return jsonify(
                diff=[{"before": old.get(k), "after": updated.get(k)} for k in changes],
                stamp=stamp,
            )
        if not changes or b.get("stamp") != stamp:
            abort(409)
        rev = db.execute(
            "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
            (now(), g.actor, dump(updated)),
        ).lastrowid
        for k in changes:
            if k.startswith("a-"):
                if not updated.get(k, {}).get("managed"):
                    db.execute("DELETE FROM site_grants WHERE asset_id=?", (k,))
                db.execute("DELETE FROM observations WHERE id=?", (k,))
                db.execute("DELETE FROM conditions WHERE id LIKE ?", (k + "/%",))
        audit(db, g.actor, f"发布 v{rev}，变更 {len(changes)} 项")
        return jsonify(revision=rev)


# ---------------------------------------------------------------------------
# v3 platform APIs (architecture v3.0): authorization ledger, registry/CVE,
# recon, CDN/XFF boundary assessment, AI assist, campaigns, config release.
# ---------------------------------------------------------------------------


def v3_fail(exc):
    return jsonify(error=str(exc)), 400


@app.get("/api/v3/overview")
def v3_overview():
    with database() as db:
        reg = scanner_registry.load_registry()
        audit_info = scanner_registry.startup_audit(reg)
        # Opening this page must not walk every CVE directory and payload file.
        # That scan is what made 企业架构 time out once the library grew.
        index = cve_verifier.load_index()
        # Index entries carry the review fields; structure checks only stat/list
        # the directories (never YAML parsing), so the page stays open on big libraries.
        cve_items = []
        root = cve_verifier.poc_root()
        for entry in index.get("cves") or []:
            if isinstance(entry, str):
                entry = {"id": entry}
            if not isinstance(entry, dict) or not entry.get("id"):
                continue
            cve_id = str(entry["id"])
            directory = root / cve_id
            missing = [
                name
                for name in cve_verifier.REQUIRED_FILES
                if not (directory / name).is_file()
            ]
            if not (directory / "poc").is_dir():
                missing.append("poc/")
            if not (directory / "payloads").is_dir():
                missing.append("payloads/")
            cve_items.append(
                {
                    "id": cve_id,
                    "title": str(entry.get("title") or "")[:200],
                    "component": str(entry.get("component") or "")[:120],
                    "gate": str(entry.get("gate") or "")[:10],
                    "verification_level": str(entry.get("verification_level") or "")[:40],
                    "poc_available": bool(entry.get("poc_available")),
                    "no_safe_verification": bool(entry.get("no_safe_verification")),
                    "complete": not missing,
                    "missing": missing,
                    "payload_count": (
                        len(list((directory / "payloads").glob("*.yml")))
                        if not missing
                        else 0
                    ),
                }
            )
        cves = [{"id": item["id"]} for item in cve_items]
        chain_errors = []
        chains = chain_engine.list_chains(chain_errors)
        auth_items = [
            a
            for a in core_security.list_authorizations(db)
            if not a["revoked"] and a["expires_at"] > now()
        ]
        return jsonify(
            schema_version=SCHEMA_VERSION,
            role=g.role,
            permissions=sorted(auth_rbac.PERMISSIONS.get(g.role, set())),
            registry=audit_info,
            tools=[
                {
                    k: t.get(k)
                    for k in (
                        "id",
                        "name",
                        "execution_mode",
                        "effective_mode",
                        "gate",
                        "capabilities",
                        "allowed_profiles",
                        "verification_issues",
                        "disabled_reason",
                        "license",
                        "last_verified",
                    )
                }
                for t in reg["tools"]
            ],
            cve={
                "count": len(cves),
                "complete": len(cves),
                "integrity": {
                    "ok": bool(cves),
                    "cves": len(cves),
                    "errors": [] if cves else ["index_empty"],
                },
                "items": cve_items,
            },
            replay_skills=replay.catalog(cves),
            replays=replay.history(db),
            chain_errors=chain_errors,
            lab_presets=lab_checks.presets(),
            lab_checks=lab_checks.history(db),
            chains=[
                {
                    "id": c.get("id"),
                    "title": c.get("title", ""),
                    "steps": [s.get("ref") for s in (c.get("steps") or []) if isinstance(s, dict)],
                    "mode": (c.get("evaluation") or {}).get("mode", ""),
                }
                for c in chains
            ],
            authorizations=auth_items,
            l3_requests=rows(
                db,
                "SELECT r.id,r.authorization_id,r.target,r.action,r.requested_by,r.state,r.expires_at,"
                "(SELECT COUNT(*) FROM l3_approvals a WHERE a.request_id=r.id) approvers "
                "FROM l3_requests r ORDER BY r.id DESC LIMIT 20",
            ),
            campaigns=rows(
                db,
                "SELECT campaign_id,project,target,state,review_state,created,finished FROM campaigns ORDER BY id DESC LIMIT 20",
            ),
            releases=rows(
                db,
                "SELECT id,project,kind,state,revision,author,approver,published_ts,note FROM config_releases ORDER BY id DESC LIMIT 20",
            ),
            scanner_tasks=rows(
                db,
                "SELECT task_id,project,target,engine,capability,gate,state,ts FROM scanner_tasks ORDER BY id DESC LIMIT 20",
            ),
            ai_annotations=rows(
                db,
                "SELECT id,project,task,status,model,ts FROM ai_annotations ORDER BY id DESC LIMIT 20",
            ),
            ai_configs=rows(
                db,
                "SELECT project,enabled,provider,model,allow_external,budget_tokens FROM ai_config ORDER BY project",
            ),
            routes=rows(
                db,
                "SELECT project,target,COUNT(*) total,SUM(CASE WHEN review_state='unreviewed' THEN 1 ELSE 0 END) pending "
                "FROM recon_routes GROUP BY project,target ORDER BY total DESC LIMIT 20",
            ),
            cdn_catalog=rows(
                db,
                "SELECT vendor,source_url,fetched_at,expires_at,digest FROM cdn_catalog_records ORDER BY id DESC LIMIT 20",
            ),
            weekly=notify_weekly.get_config(db),
            xff_batch=batch_verify.latest_run(db),
        )


@app.get("/api/authorizations")
def list_authorizations():
    project = request.args.get("project", "")
    with database() as db:
        items = core_security.list_authorizations(db, project or None)
    return jsonify(items=items)


@app.post("/api/authorizations")
def create_authorization():
    try:
        with database(True) as db:
            item = core_security.register_authorization(db, g.actor, body())
            audit(db, g.actor, f"登记授权台账 {item['id']}（{item['environment']}，{len(item['targets'])} 个目标）")
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)
    return jsonify(item)


@app.post("/api/authorizations/revoke")
def revoke_authorization():
    b = body()
    try:
        with database(True) as db:
            core_security.revoke_authorization(db, str(b.get("id") or ""), g.actor)
            audit(db, g.actor, f"撤销授权台账 {b.get('id')}")
    except ValueError as exc:
        return v3_fail(exc)
    return jsonify(ok=True)


@app.post("/api/l3/request")
def request_l3():
    b = body()
    try:
        with database(True) as db:
            rid = core_security.request_l3(
                db,
                g.actor,
                str(b.get("authorization_id") or ""),
                str(b.get("target") or ""),
                str(b.get("action") or ""),
                ttl=int(b.get("ttl") or 3600),
            )
            audit(db, g.actor, f"提交 L3 审批请求 #{rid}")
            return jsonify(core_security.get_l3_request(db, rid))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/l3/decide")
def decide_l3():
    b = body()
    try:
        with database(True) as db:
            result = core_security.decide_l3(db, int(b.get("id") or 0), g.actor, bool(b.get("approve")))
            audit(db, g.actor, f"L3 审批 #{b.get('id')}: {'同意' if b.get('approve') else '拒绝'}")
            return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/scanner/registry")
def scanner_registry_view():
    reg = scanner_registry.load_registry()
    matrix = scanner_registry.load_matrix()
    return jsonify(
        meta=reg["meta"],
        tools=reg["tools"],
        capabilities=matrix,
        audit=scanner_registry.startup_audit(reg, matrix),
    )


@app.post("/api/scanner/plan")
def scanner_plan():
    b = body()
    try:
        task = scanner_contracts.ScanTask(
            task_id=str(b.get("task_id") or f"TASK-{now()}-{secrets.token_hex(3)}"),
            project=str(b.get("project") or ""),
            asset_id=str(b.get("asset_id") or ""),
            target=str(b.get("target") or ""),
            capability=str(b.get("capability") or ""),
            engine=str(b.get("engine") or ""),
            profile=str(b.get("profile") or ""),
            gate=str(b.get("gate") or "L2"),
            authorization_id=str(b.get("authorization_id") or ""),
            parameters=b.get("parameters") if isinstance(b.get("parameters"), dict) else {},
        )
        with database(True) as db:
            plan = sandbox_runner.plan_task(task, db=db)
            state = "planned" if plan["allowed"] else "rejected"
            db.execute(
                "INSERT INTO scanner_tasks(task_id,project,asset_id,target,capability,engine,profile,gate,authorization_id,state,plan,actor,ts) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    task.task_id,
                    task.project,
                    task.asset_id,
                    task.target,
                    task.capability,
                    task.engine,
                    task.profile,
                    task.gate,
                    task.authorization_id,
                    state,
                    dump(plan),
                    g.actor,
                    now(),
                ),
            )
            audit(db, g.actor, f"生成扫描任务计划 {task.task_id}（{task.engine}/{task.capability}，{state}）")
        return jsonify(task=task.to_dict(), plan=plan, state=state)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc")
def cve_poc_list():
    summary = {row["cve"]: row for row in cve_payload_catalog.summary()}
    cves = []
    for item in cve_verifier.list_cves():
        entry = {k: v for k, v in item.items() if k != "directory"}
        payload_row = summary.get(item["id"]) or {}
        entry["payload_count"] = payload_row.get("total", 0)
        entry["payload_valid"] = payload_row.get("valid", 0)
        entry["payload_approved"] = payload_row.get("approved", 0)
        cves.append(entry)
    return jsonify(
        cves=cves,
        payloads=cve_payload_catalog.summary(),
        integrity=cve_verifier.integrity_report(),
    )


@app.get("/api/cve-poc/payloads")
def cve_poc_payloads():
    cve_id = str(request.args.get("cve_id") or "").strip()
    try:
        if cve_id:
            items = cve_payload_catalog.load_payloads(cve_id)
            return jsonify(
                cve_id=cve_id,
                payloads=items,
                summary=[r for r in cve_payload_catalog.summary() if r["cve"] == cve_id],
            )
        return jsonify(payloads=cve_payload_catalog.all_payloads(), summary=cve_payload_catalog.summary())
    except ValueError as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/coverage")
def cve_poc_coverage():
    with database() as db:
        return jsonify(cve_template_importer.coverage(db, request.args.get("gap_limit", 50)))


@app.get("/api/cve-poc/import/drafts")
def cve_poc_import_drafts():
    try:
        with database() as db:
            return jsonify(
                cve_template_importer.list_drafts(
                    db,
                    state=str(request.args.get("state") or "").strip(),
                    cve_id=str(request.args.get("cve_id") or "").strip(),
                    limit=request.args.get("limit", 100),
                )
            )
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/import/nuclei")
def cve_poc_import_nuclei():
    b = body()
    cve_ids = b.get("cve_ids") or []
    if isinstance(cve_ids, str):
        cve_ids = [c.strip() for c in cve_ids.split(",") if c.strip()]
    options = dict(cve_ids=cve_ids, limit=b.get("limit"), dry_run=bool(b.get("dry_run")))
    content = b.get("content")
    try:
        with heavy.slot(HEAVY_WAIT):
            if isinstance(content, str) and content.strip():
                with database(True) as db:
                    result = cve_template_importer.import_uploaded(db, g.actor, content, **options)
            else:
                result = cve_template_importer.import_directory(
                    g.actor, str(b.get("source_dir") or "").strip() or None, **options
                )
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/import/review")
def cve_poc_import_review():
    b = body()
    try:
        with database(True) as db:
            result = cve_template_importer.review_drafts(
                db,
                g.actor,
                b.get("ids"),
                str(b.get("decision") or "").strip(),
                lab_status=str(b.get("lab_status") or "pending"),
                lab_ref=str(b.get("lab_ref") or ""),
                note=str(b.get("note") or ""),
            )
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/import/review-all")
def cve_poc_import_review_all():
    b = body()
    cve_ids = b.get("cve_ids") or []
    if isinstance(cve_ids, str):
        cve_ids = [c.strip() for c in cve_ids.split(",") if c.strip()]
    try:
        with database(True) as db:
            result = cve_template_importer.approve_all(
                db, g.actor, str(b.get("note") or ""), cve_ids=cve_ids or None, limit=b.get("limit")
            )
            audit(db, g.actor, f"CVE 模板一键批量核准：批准 {result['approved']} / {result['total']}")
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/scan-enroll")
def scan_enroll():
    b = body()
    try:
        with database(True) as db:
            result = cve_sweep.enroll(db, g.actor, (b or {}).get("project"))
            audit(db, g.actor, "项目加入探测 " + result["project"])
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/sweep")
def cve_poc_sweep_start():
    b = body()
    try:
        with database(True) as db:
            result = cve_sweep.start(db, g.actor, b)
            audit(
                db,
                g.actor,
                f"CVE 全量 #{result['sweep_id']}（{result['project']}，{result['tasks']} 个 CVE 探测，{result['window_hours']}h）",
            )
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/sweep/status")
def cve_poc_sweep_status():
    with database() as db:
        return jsonify(sweep=cve_sweep.latest(db, str(request.args.get("project") or "").strip()))


@app.post("/api/cve-poc/sweep/stop")
def cve_poc_sweep_stop():
    b = body()
    try:
        with database(True) as db:
            result = cve_sweep.stop(db, g.actor, b.get("sweep_id"))
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/combo-sweep/plan")
def cve_poc_combo_sweep_plan():
    try:
        with database() as db:
            return jsonify(
                combo_sweep.plan(
                    db,
                    str(request.args.get("project") or "").strip(),
                    depth=request.args.get("depth", combo_sweep.DEPTH_DEFAULT),
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/combo-sweep")
def cve_poc_combo_sweep_start():
    b = body()
    try:
        with database(True) as db:
            result = combo_sweep.start(db, g.actor, b)
            audit(
                db,
                g.actor,
                f"深度跨层组合探测 #{result['sweep_id']}（{result['project']}，{result['tasks']} 个组合，跨 {result['depth']} 层，{result['window_hours']}h）",
            )
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/combo-sweep/status")
def cve_poc_combo_sweep_status():
    with database() as db:
        return jsonify(sweep=combo_sweep.latest(db, str(request.args.get("project") or "").strip()))


@app.post("/api/cve-poc/combo-sweep/stop")
def cve_poc_combo_sweep_stop():
    b = body()
    try:
        with database(True) as db:
            result = combo_sweep.stop(db, g.actor, b.get("sweep_id"))
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/scan-schedule")
def scan_schedule_status():
    with database() as db:
        return jsonify(schedule=scheduler.get(db, str(request.args.get("project") or "").strip()))


@app.post("/api/scan-schedule")
def scan_schedule_set():
    b = body()
    try:
        with database(True) as db:
            return jsonify(schedule=scheduler.set_schedule(db, g.actor, b))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/probe/plan")
def cve_poc_probe_plan():
    b = body()
    try:
        with database(True) as db:
            plan = cve_probe.plan(
                db,
                str(b.get("cve_id") or ""),
                str(b.get("authorization_id") or ""),
                str(b.get("target") or ""),
                str(b.get("mode") or "detect"),
            )
            db.execute(
                "INSERT INTO cve_verifications(cve_id,project,asset_id,target,mode,gate,allowed,reasons,state,actor,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    plan.get("cve", ""),
                    str(b.get("project") or ""),
                    str(b.get("asset_id") or ""),
                    str(b.get("target") or ""),
                    str(b.get("mode") or "detect"),
                    plan.get("gate", ""),
                    int(bool(plan.get("allowed"))),
                    dump(plan.get("reasons") or []),
                    "planned" if plan.get("allowed") else "rejected",
                    g.actor,
                    now(),
                ),
            )
            audit(
                db,
                g.actor,
                f"CVE 探测载荷计划 {plan.get('cve')}（{plan.get('gate')}，{plan.get('payload_count', 0)} 条载荷，{'允许' if plan.get('allowed') else '拒绝'}）",
            )
        return jsonify(plan)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/probe/execute")
def cve_poc_probe_execute():
    b = body()
    try:
        with database(True) as db:
            result = cve_probe.execute(db, g.actor, b)
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/probe/runs")
def cve_poc_probe_runs():
    cve_id = str(request.args.get("cve_id") or "").strip()
    with database() as db:
        return jsonify(runs=cve_probe.runs(db, cve_id))


@app.get("/api/cve-poc/probe/runs/<int:rid>")
def cve_poc_probe_run_detail(rid):
    try:
        with database() as db:
            return jsonify(run=cve_probe.run_detail(db, rid))
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/plan")
def cve_poc_plan():
    b = body()
    try:
        with database(True) as db:
            plan = cve_verifier.verification_plan(
                str(b.get("cve_id") or ""),
                db,
                str(b.get("authorization_id") or ""),
                str(b.get("target") or ""),
                str(b.get("mode") or "detect"),
            )
            db.execute(
                "INSERT INTO cve_verifications(cve_id,project,asset_id,target,mode,gate,allowed,reasons,state,actor,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    plan.get("cve", ""),
                    str(b.get("project") or ""),
                    str(b.get("asset_id") or ""),
                    str(b.get("target") or ""),
                    str(b.get("mode") or "detect"),
                    plan.get("gate", ""),
                    int(bool(plan.get("allowed"))),
                    dump(plan.get("reasons") or []),
                    "planned" if plan.get("allowed") else "rejected",
                    g.actor,
                    now(),
                ),
            )
            audit(db, g.actor, f"CVE 验证计划 {plan.get('cve')}（{plan.get('gate')}，{'允许' if plan.get('allowed') else '拒绝'}）")
        return jsonify(plan)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/chains")
def cve_chains():
    return jsonify(chains=chain_engine.list_chains())


@app.get("/api/cve-poc/combos")
def cve_combos():
    args = request.args
    try:
        with database() as db:
            return jsonify(
                catalog=combos.catalog(),
                history=combos.history(db, args.get("project", ""), args.get("asset", "")),
            )
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/combos/run")
def cve_combo_run():
    try:
        with database(True) as db:
            return jsonify(combos.submit(db, g.actor, body()))
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/combos/whitehat")
def cve_combo_whitehat():
    try:
        with database(True) as db:
            result = combos.start_whitehat(db, g.actor, body())
            audit(db, g.actor, f"白帽交叉「{result['project']}」排队 {result['queued']} 个组合")
        return jsonify(result)
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/combos/stop")
def cve_combo_stop():
    try:
        with database(True) as db:
            return jsonify(combos.cancel(db, g.actor, int(body().get("id") or 0)))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/combos/<int:rid>")
def cve_combo_detail(rid):
    try:
        with database() as db:
            return jsonify(combos.detail(db, rid))
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/lab/start")
def lab_check_start():
    try:
        with database(True) as db:
            return jsonify(lab_checks.start(db, g.actor, body()))
    except ValueError as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/lab/<int:rid>")
def lab_check_detail(rid):
    try:
        with database() as db:
            return jsonify(lab_checks.detail(db, rid))
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/lab/review")
def lab_check_review():
    try:
        with database(True) as db:
            return jsonify(lab_checks.review(db, g.actor, body()))
    except ValueError as exc:
        return v3_fail(exc)


@app.post("/api/cve-poc/chains/replay")
def replay_chain():
    try:
        with database(True) as db:
            return jsonify(replay.run(db, g.actor, body(), replay.catalog(cve_verifier.list_cves())))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/cve-poc/chains/replay/<int:rid>")
def replay_detail(rid):
    with database() as db:
        result = replay.detail(db, rid)
        if not result:
            abort(404)
        return jsonify(result)


@app.post("/api/cve-poc/chains/evaluate")
def cve_chain_evaluate():
    b = body()
    try:
        with database(True) as db:
            chain = chain_engine.load_chain(str(b.get("chain_id") or ""))
            evaluation = chain_engine.evaluate_chain(chain, b.get("step_states") or {})
            evaluation["graph"] = chain_engine.graph(chain, evaluation)
            audit(db, g.actor, f"组合链研判 {chain.get('id')}（{evaluation['conclusion']}）")
        return jsonify(evaluation)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/recon/discover")
def recon_discover():
    b = body()
    try:
        project = str(b.get("project") or "").strip()
        target = str(b.get("target") or "").strip()
        if not project or not target:
            raise ValueError("请选择项目与目标")
        max_level = int(b.get("max_level") or 1)
        if max_level not in recon_discovery.ALLOWED_LEVELS:
            raise ValueError("max_level 必须在 0-3")
        observations = b.get("observations")
        result = {
            "seeds": recon_discovery.seed_paths(max_level=max_level)[:200],
            "subdomains": recon_discovery.subdomain_candidates(target)[:100],
            "auto_expanded": False,
        }
        if observations is not None:
            if not isinstance(observations, list) or len(observations) > 500:
                raise ValueError("observations 需为不超过 500 项的列表")
            baselines = b.get("baselines") if isinstance(b.get("baselines"), list) else []
            root_sig = b.get("root_signature") if isinstance(b.get("root_signature"), dict) else None
            classified = []
            with database(True) as db:
                for item in observations:
                    if not isinstance(item, dict):
                        continue
                    path = str(item.get("path") or "")
                    if not path.startswith("/") or len(path) > 400:
                        raise ValueError("路径格式无效")
                    resp = item.get("response") if isinstance(item.get("response"), dict) else {}
                    outcome = recon_discovery.classify_response(
                        resp, baselines, blocked=bool(item.get("blocked")), root_signature=root_sig
                    )
                    level = int(item.get("level") or (1 if path.startswith(("/api/", "/doc", "/mini/")) else 0))
                    record = {
                        "path": path,
                        "level": level,
                        "kind": outcome["kind"],
                        "exists": outcome["exists"],
                        "review_state": "unreviewed",
                        "evidence_ref": "recon:"
                        + digest(f"{project}|{target}|{path}|{outcome['signature']['status']}|{outcome['signature']['body_hash']}")[:16],
                    }
                    classified.append(record)
                    db.execute(
                        """INSERT INTO recon_routes(project,asset_id,target,path,level,kind,review_state,signature,source,actor,ts)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(project,target,path) DO UPDATE SET level=excluded.level,kind=excluded.kind,
                        signature=excluded.signature,ts=excluded.ts""",
                        (
                            project,
                            str(b.get("asset_id") or ""),
                            target,
                            path,
                            level,
                            outcome["kind"],
                            "unreviewed",
                            dump(outcome["signature"]),
                            str(item.get("source") or "observation")[:60],
                            g.actor,
                            now(),
                        ),
                    )
                audit(db, g.actor, f"记录发现候选 {len(classified)} 条（待审核，不自动扩面）")
            result["candidates"] = classified
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cdn-xff/assess")
def cdn_xff_assess():
    b = body()
    try:
        with database(True) as db:
            origin = origin_exposure.assess_origin_exposure(
                b.get("origin_observations") or [],
                cdn_records=b.get("cdn_records") or cdn_pools.records(db),
                internal_networks=b.get("internal_networks") or [],
            )
            xff = xff_spoof_probe.evaluate_forwarded_trust(
                b.get("trusted_networks") or [],
                b.get("xff_observations") or [],
                header=str(b.get("header") or "X-Forwarded-For"),
            )
            boundary = trust_boundary.assess_trust_boundary(origin, xff)
            report = cdn_report.build_report(
                str(b.get("asset") or ""), origin, xff, boundary, generated_at=now()
            )
            if b.get("asset_id"):
                replay.save_boundary(db, g.actor, b["asset_id"], b.get("asset"), origin, xff)
            audit(db, g.actor, f"CDN/XFF 边界评估（源站 {origin['conclusion']}，XFF {xff['conclusion']}）")
        return jsonify(origin=origin, xff=xff, boundary=boundary, report=report)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/cdn-xff/probe/plan")
def cdn_xff_probe_plan():
    b = body()
    try:
        with database(True) as db:
            plan = active_probe.build_plan(db, g.actor, b)
            audit(
                db,
                g.actor,
                f"生成 XFF 伪造探测计划 {plan['host']}（授权 {plan['authorization_id']}，节点 {len(plan['edges'])}，探测项 {len(plan['cases'])}）",
            )
        return jsonify(plan)
    except active_probe.ProbeError as exc:
        if exc.decision and not exc.decision.get("allowed"):
            return jsonify(error=str(exc), decision=exc.decision), 403
        return v3_fail(exc)


@app.post("/api/cdn-xff/probe/execute")
def cdn_xff_probe_execute():
    b = body()
    try:
        with database(True) as db:
            result = active_probe.execute_plan(db, g.actor, b)
        return jsonify(result)
    except active_probe.ProbeError as exc:
        if exc.decision and not exc.decision.get("allowed"):
            return jsonify(error=str(exc), decision=exc.decision), 403
        return v3_fail(exc)


@app.post("/api/cdn-xff/batch-verify")
def cdn_xff_batch_verify():
    b = body()
    try:
        with database(True) as db:
            result = batch_verify.verify_project(db, g.actor, b)
        return jsonify(result)
    except batch_verify.BatchError as exc:
        return v3_fail(exc)
    except active_probe.ProbeError as exc:
        if exc.decision and not exc.decision.get("allowed"):
            return jsonify(error=str(exc), decision=exc.decision), 403
        return v3_fail(exc)


@app.get("/api/cdn-xff/batch-verify")
def cdn_xff_batch_latest():
    project = request.args.get("project", "")
    with database() as db:
        return jsonify(run=batch_verify.latest_run(db, project))


@app.post("/api/cdn-catalog")
def cdn_catalog_save():
    b = body()
    try:
        record = cdn_catalog.build_catalog_record(
            str(b.get("vendor") or ""),
            str(b.get("source_url") or ""),
            b.get("cidrs"),
            fetched_at=b.get("fetched_at"),
            expires_at=b.get("expires_at"),
            digest=b.get("digest"),
        )
        with database(True) as db:
            db.execute(
                "INSERT OR IGNORE INTO cdn_catalog_records(vendor,source_url,cidrs,fetched_at,expires_at,digest,actor) VALUES(?,?,?,?,?,?,?)",
                (
                    record["vendor"],
                    record["source_url"],
                    dump(record["cidrs"]),
                    record["fetched_at"],
                    record["expires_at"],
                    record["digest"],
                    g.actor,
                ),
            )
            audit(db, g.actor, f"登记 CDN 官方目录 {record['vendor']}（{len(record['cidrs'])} 个网段）")
        return jsonify(record)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/ai/config")
def ai_config_get():
    project = request.args.get("project", "")
    with database() as db:
        return jsonify(config=ai_config.public_config(db, project))


@app.post("/api/ai/config")
def ai_config_save():
    b = body()
    try:
        with database(True) as db:
            return jsonify(config=ai_config.save_config(db, g.actor, str(b.get("project") or ""), b))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/ai/annotations")
def ai_annotations_list():
    project = request.args.get("project", "")
    with database() as db:
        return jsonify(items=ai_audit.list_annotations(db, project))


@app.post("/api/ai/run")
def ai_run():
    b = body()
    try:
        with database(True) as db:
            item = ai_tasks.run_task(
                db,
                g.actor,
                str(b.get("project") or ""),
                str(b.get("task") or ""),
                b.get("context") if isinstance(b.get("context"), dict) else {},
                transport=None,
                finding_key=str(b.get("finding_key") or ""),
                asset_id=str(b.get("asset_id") or ""),
            )
        return jsonify(item)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/ai/review")
def ai_review():
    b = body()
    try:
        with database(True) as db:
            item = ai_audit.review_annotation(db, int(b.get("id") or 0), g.actor, str(b.get("decision") or ""))
        return jsonify(item)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/campaigns")
def campaigns_list():
    project = request.args.get("project", "")
    with database() as db:
        return jsonify(items=campaigns_engine.list_campaigns(db, project))


@app.post("/api/campaigns")
def campaigns_create():
    b = body()
    try:
        with database(True) as db:
            return jsonify(campaigns_engine.create_campaign(db, g.actor, b))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/campaigns/start")
def campaigns_start():
    b = body()
    try:
        with database(True) as db:
            return jsonify(campaigns_engine.start_campaign(db, g.actor, str(b.get("campaign_id") or "")))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/campaigns/stop")
def campaigns_stop():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                campaigns_engine.stop_campaign(
                    db, g.actor, str(b.get("campaign_id") or ""), str(b.get("reason") or "")
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/campaigns/complete")
def campaigns_complete():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                campaigns_engine.complete_campaign(
                    db,
                    g.actor,
                    str(b.get("campaign_id") or ""),
                    b.get("step_results") or {},
                    tool_refs=b.get("tool_refs"),
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/campaigns/review")
def campaigns_review():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                campaigns_engine.review_campaign(
                    db, str(b.get("campaign_id") or ""), g.actor, str(b.get("decision") or "")
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


# ---------------------------------------------------------------------------
# Pentest engagements: authorization-bound phases, evidence-first findings and
# immutable reports. GET is open to every role; POST paths follow the RBAC
# whitelist above (analyst drives, approver reviews, operator updates findings).
# ---------------------------------------------------------------------------


@app.get("/api/pentest")
def pentest_list():
    project = str(request.args.get("project") or "").strip()
    with database() as db:
        index = cve_verifier.load_index()
        cve_ids = []
        for entry in index.get("cves") or []:
            if isinstance(entry, str):
                entry = {"id": entry}
            if isinstance(entry, dict) and entry.get("id"):
                cve_ids.append({"id": str(entry["id"])})
        names = [p["name"] for p in projects.project_names(db, merged(db))]
        hosts, ledger = pentest_engine.target_choices(
            db,
            names,
            [
                a
                for a in core_security.list_authorizations(db)
                if not a["revoked"] and a["expires_at"] > now()
            ],
        )
        return jsonify(
            items=pentest_engine.list_engagements(db, project),
            authorizations=ledger,
            projects=names,
            hosts=hosts,
            cve_ids=cve_ids,
            summary=pentest_engine.state_summary(db),
            role=g.role,
            permissions=sorted(auth_rbac.PERMISSIONS.get(g.role, set())),
        )


@app.post("/api/pentest")
def pentest_create():
    b = body()
    try:
        with database(True) as db:
            return jsonify(pentest_engine.create_engagement(db, g.actor, b))
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/composite")
def pentest_composite():
    """一键复合：免审批直扫（跳过书面授权与 L3 双人审批，创建即启动）。"""
    b = body()
    try:
        with database(True) as db:
            return jsonify(pentest_engine.create_composite(db, g.actor, b))
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.get("/api/pentest/findings")
def pentest_findings_list():
    args = request.args
    with database() as db:
        return jsonify(
            items=pentest_engine.findings_list(
                db,
                str(args.get("project") or "").strip(),
                str(args.get("state") or "").strip(),
                str(args.get("severity") or "").strip(),
            )
        )


@app.get("/api/pentest/lateral")
def pentest_lateral_list():
    args = request.args
    with database() as db:
        return jsonify(
            items=pentest_engine.lateral_list(
                db,
                str(args.get("project") or "").strip(),
                str(args.get("engagement_id") or "").strip(),
                str(args.get("state") or "").strip(),
            )
        )


@app.get("/api/pentest/<engagement_id>")
def pentest_detail(engagement_id):
    with database() as db:
        try:
            item = pentest_engine.get_engagement(db, engagement_id)
        except pentest_engine.PentestError:
            abort(404)
        item["l3_pending"] = pentest_engine.l3_requests_for(db, engagement_id)
        return jsonify(engagement=item)


@app.post("/api/pentest/start")
def pentest_start():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                pentest_engine.start_engagement(db, g.actor, str(b.get("engagement_id") or ""))
            )
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/stop")
def pentest_stop():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                pentest_engine.stop_engagement(
                    db, g.actor, str(b.get("engagement_id") or ""), str(b.get("reason") or "")
                )
            )
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/complete")
def pentest_complete():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                pentest_engine.complete_engagement(db, g.actor, str(b.get("engagement_id") or ""))
            )
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/findings")
def pentest_finding_create():
    b = body()
    engagement_id = str(b.pop("engagement_id", "") or "")
    try:
        with database(True) as db:
            return jsonify(pentest_engine.add_finding(db, g.actor, engagement_id, b))
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/findings/update")
def pentest_finding_update():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                pentest_engine.update_finding(db, g.actor, int(b.get("id") or 0), b)
            )
    except (pentest_engine.PentestError, TypeError, ValueError) as exc:
        return v3_fail(exc)


@app.post("/api/pentest/poc")
def pentest_poc_add():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                pentest_engine.add_poc_step(
                    db,
                    g.actor,
                    str(b.get("engagement_id") or ""),
                    str(b.get("target") or ""),
                    str(b.get("cve_id") or ""),
                )
            )
    except pentest_engine.PentestError as exc:
        return v3_fail(exc)


@app.post("/api/pentest/steps/run")
def pentest_step_run():
    b = body()
    try:
        step_id = int(b.get("step_id") or 0)
    except (TypeError, ValueError):
        step_id = 0
    with database(True) as db:
        row = db.execute("SELECT * FROM pentest_steps WHERE id=?", (step_id,)).fetchone()
        if not row:
            return jsonify(error="步骤不存在"), 404
        if row["state"] not in ("queued", "done", "failed", "needs_authorization"):
            return jsonify(error="仅排队 / 已完成 / 失败步骤可手动执行"), 409
        engagement_row = db.execute(
            "SELECT * FROM pentest_engagements WHERE engagement_id=?",
            (row["engagement_id"],),
        ).fetchone()
        decision = None
        if not engagement_row["waiver"]:
            meta = pentest_engine.PHASE_META[row["phase"]]
            decision = core_security.authorize_action(
                db,
                engagement_row["authorization_id"],
                row["target"],
                meta["action"],
                gate=meta["gate"],
            )
        if decision and not decision["allowed"]:
            db.execute(
                "UPDATE pentest_steps SET state='needs_authorization',reason=? WHERE id=? AND state='queued'",
                (decision["reason"], step_id),
            )
            return jsonify(error="授权门禁拒绝: " + decision["reason"], decision=decision), 403
        if not db.execute(
            "UPDATE pentest_steps SET state='running',ts=? WHERE id=? AND state IN ('queued','done','failed','needs_authorization')",
            (now(), step_id),
        ).rowcount:
            return jsonify(error="步骤已被 worker 认领，请稍候"), 409
        engagement_id = row["engagement_id"]
    # The step runs on its own connection; the write transaction above is closed.
    result = pentest_engine.run_step({"step_id": step_id})
    with database() as db:
        return jsonify(
            result=result,
            engagement=pentest_engine.get_engagement(db, engagement_id),
        )


@app.get("/api/pentest/report/<engagement_id>")
def pentest_report(engagement_id):
    with database() as db:
        try:
            item = pentest_engine.get_engagement(db, engagement_id)
        except pentest_engine.PentestError:
            abort(404)
        report = (
            item["report"]
            if item["state"] == "completed" and item["report"]
            else pentest_engine.build_report(db, engagement_id)
        )
        if request.args.get("format") == "csv":
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(
                ["标题", "严重级", "状态", "目标", "阶段", "CVE", "证据", "修复建议", "来源", "创建人", "时间"]
            )
            for f in item["findings"]:
                cells = [
                    f["title"],
                    f["severity"],
                    f["state"],
                    f["target"],
                    f["phase"],
                    f["cve_id"],
                    ", ".join(f["evidence"])[:500],
                    f["remediation"],
                    f["source"],
                    f["actor"],
                    f["ts"],
                ]
                writer.writerow(
                    [
                        "'" + c
                        if isinstance(c, str) and c.lstrip().startswith(("=", "+", "-", "@"))
                        else c
                        for c in cells
                    ]
                )
            res = app.response_class(output.getvalue(), mimetype="text/csv")
            res.headers["Content-Disposition"] = (
                f'attachment; filename="pentest-{engagement_id}-findings.csv"'
            )
            return res
        return jsonify(
            report=report, state=item["state"], engagement_id=engagement_id, immutable=report.get("immutable", False)
        )


@app.get("/api/config-releases")
def config_releases_list():
    project = request.args.get("project", "")
    with database() as db:
        return jsonify(items=config_release.list_releases(db, project))


@app.post("/api/config-releases")
def config_releases_create():
    b = body()
    try:
        with database(True) as db:
            return jsonify(config_release.create_draft(db, g.actor, b))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/config-releases/approve")
def config_releases_approve():
    b = body()
    try:
        with database(True) as db:
            return jsonify(config_release.approve_release(db, int(b.get("id") or 0), g.actor))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/config-releases/publish")
def config_releases_publish():
    b = body()
    try:
        with database(True) as db:
            return jsonify(config_release.publish_release(db, int(b.get("id") or 0), g.actor))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/config-releases/rollback")
def config_releases_rollback():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                config_release.rollback_release(
                    db, g.actor, int(b.get("id") or 0), str(b.get("note") or "")
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/notify/preview")
def notify_preview():
    b = body()
    try:
        channel = str(b.get("channel") or "telegram")
        if channel not in CHANNELS:
            raise ValueError("仅支持 whatsapp / telegram 模板预览")
        if b.get("kind") == "weekly":
            text = notify_templates.weekly_report(
                b.get("rows") or [],
                int(b.get("start_ts") or 0),
                int(b.get("end_ts") or 0),
                mode=str(b.get("mode") or "simple"),
                channel=channel,
                top_n=int(b.get("top_n") or 3),
                previous_rows=b.get("previous_rows"),
            )
        else:
            text = notify_templates.format_alert(
                b.get("event") if isinstance(b.get("event"), dict) else {},
                channel=channel,
            )
        return jsonify(channel=channel, text=text)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/api-lab/assess")
def api_lab_assess():
    b = body()
    try:
        result = api_lab_diff.assess_api_lab(
            b.get("resources") or [],
            role_a_name=str(b.get("role_a_name") or "role_a"),
            role_b_name=str(b.get("role_b_name") or "role_b"),
            sensitive_markers=b.get("sensitive_markers") or [],
        )
        return jsonify(result)
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/waf/crs-evaluate")
def waf_crs_evaluate():
    b = body()
    try:
        if b.get("crs_422") is not None:
            return jsonify(
                cloud_armor.compare_versions(
                    b.get("crs_33") or {}, b.get("crs_422") or {}
                )
            )
        return jsonify(cloud_armor.evaluate_matrix(b.get("observed") or {}))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/v3/monitors/evaluate")
def v3_monitors_evaluate():
    b = body()
    try:
        kind = str(b.get("kind") or "")
        if kind == "tls":
            return jsonify(
                tls_probe.evaluate_certificate(
                    b.get("cert"),
                    int(b.get("now_ts") or now()),
                    expected_host=str(b.get("expected_host") or ""),
                    previous=b.get("previous"),
                )
            )
        if kind == "dual_stack":
            return jsonify(net_probe.evaluate_dual_stack(b.get("observations") or []))
        if kind == "dns":
            return jsonify(net_probe.diff_dns(b.get("previous") or {}, b.get("current") or {}))
        if kind == "icmp":
            return jsonify(net_probe.evaluate_icmp(b.get("samples") or []))
        raise ValueError("kind 仅支持 tls / dual_stack / dns / icmp")
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/notify/weekly")
def notify_weekly_get():
    with database() as db:
        return jsonify(config=notify_weekly.get_config(db))


@app.post("/api/notify/weekly")
def notify_weekly_save():
    try:
        with database(True) as db:
            return jsonify(config=notify_weekly.save_config(db, g.actor, body()))
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.post("/api/notify/weekly/run")
def notify_weekly_run():
    b = body()
    try:
        with database(True) as db:
            return jsonify(
                notify_weekly.run_weekly(
                    db, actor=g.actor, force=True, dry_run=bool(b.get("dry_run"))
                )
            )
    except (ValueError, TypeError) as exc:
        return v3_fail(exc)


@app.get("/api/exporter/metrics")
def exporter_metrics_view():
    with database() as db:
        return app.response_class(exporter_metrics.render_metrics(db), mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "4186")), debug=False)
