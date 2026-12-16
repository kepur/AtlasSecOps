import hmac
import ipaddress
import json
import os
import secrets
import sqlite3
from pathlib import Path

import jwt
import yaml
from flask import Flask, abort, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

import atlasec.modules.monitors.access_audit as access_audit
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
import atlasec.modules.waf_nginx.xff as xff_evidence
from atlasec.modules.notify.notifications import (
    LEGACY,
    CHANNELS,
    defaults as channel_defaults,
    supported,
    channel_config,
    channels,
    effective_legacy_token,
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
from atlasec.modules.auth import connectors as auth_connectors, rbac as auth_rbac
from atlasec.modules.ai_assist import audit as ai_audit, config as ai_config
from atlasec.modules.ai_assist import provider as ai_provider, tasks as ai_tasks
from atlasec.modules.campaigns import engine as campaigns_engine
from atlasec.modules.cdn_xff import cdn_catalog, origin_exposure, report as cdn_report
from atlasec.modules.cdn_xff import trust_boundary, xff_spoof_probe
from atlasec.modules.config_release import release as config_release
from atlasec.modules.exporter import metrics as exporter_metrics
from atlasec.modules.monitors import net_probe, tls_probe
from atlasec.modules.notify import templates as notify_templates
from atlasec.modules.notify import weekly as notify_weekly
from atlasec.modules.recon import discovery as recon_discovery
from atlasec.modules.waf_nginx import cloud_armor
from atlasec.modules.web_audit import chain_engine, combos, lab_checks, replay
from atlasec.scanners import contracts as scanner_contracts
from atlasec.scanners import cve_verifier, registry as scanner_registry
from atlasec.scanners import sandbox_runner

app = Flask(__name__, static_folder=str(Path(__file__).resolve().parents[2] / "static"), static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
init()
MACHINE = {
    **access_audit.TOKENS,
    "/webhook": "WEBHOOK_TOKEN",
    "/ingest/telemetry": "TELEMETRY_TOKEN",
    "/set-channel": "CONTROL_TOKEN",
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
def authorize():
    path = request.path
    if path in MACHINE:
        if path == "/webhook":
            with database() as db:
                if not webhook_config(db)["enabled"]:
                    abort(403)
                key = effective_webhook_token(db)
        elif path == "/set-channel":
            with database() as db:
                key = effective_legacy_token(db)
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
    if path in ("/api/login", "/api/sso"):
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
                    "/api/preview",
                    "/api/publish",
                    "/api/refresh",
                    "/api/probe-now",
                    "/api/baseline-scan",
                    "/api/nginx-audit",
                    "/api/sbom",
                    "/api/domains",
                    "/api/projects",
                    "/api/scanner/plan",
                    "/api/cdn-pools",
                    "/api/config-releases",
                    "/api/config-releases/publish",
                    "/api/config-releases/rollback",
                },
                "security_analyst": {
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
                    "/api/cve-poc/chains/evaluate",
                    "/api/cve-poc/chains/replay",
                    "/api/cve-poc/combos/run",
                    "/api/cve-poc/combos/stop",
                    "/api/recon/discover",
                    "/api/cdn-xff/assess",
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
                },
                "approver": {
                    "/api/review",
                    "/api/ip-review",
                    "/api/l3/decide",
                    "/api/campaigns/review",
                    "/api/config-releases/approve",
                    "/api/ai/review",
                    "/api/cve-poc/lab/review",
                },
            }
            if path not in allowed.get(g.role, set()):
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


@app.post("/api/login")
def login():
    if os.getenv("LOCAL_LOGIN", "1") != "1":
        abort(403)
    b = body()
    ip = request.remote_addr
    with database(True) as db:
        db.execute("DELETE FROM attempts WHERE ts<?", (now() - 300,))
        if (
            db.execute("SELECT COUNT(*) FROM attempts WHERE ip=?", (ip,)).fetchone()[0]
            >= 8
        ):
            abort(429)
        db.execute("INSERT INTO attempts VALUES(?,?)", (ip, now()))
        hashed = get(db, "admin", "")
    password = b.get("password")
    if not hashed:
        return jsonify(error="尚未初始化本地管理员"), 503
    if (
        b.get("username") != "ainerops"
        or not isinstance(password, str)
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


@app.post("/api/sso")
def sso():
    # Signed short-lived assertion from an existing corporate authentication proxy.
    if not os.getenv("SSO_KEY_FILE"):
        return jsonify(error="尚未配置企业身份代理"), 403
    try:
        claims = jwt.decode(
            request.headers.get("X-Atlas-Assertion", ""),
            Path(os.environ["SSO_KEY_FILE"]).read_bytes(),
            algorithms=["RS256"],
            issuer=os.environ["SSO_ISSUER"],
            audience=os.environ["SSO_AUDIENCE"],
            options={"require": ["exp", "iat", "sub", "groups", "iss", "aud"]},
        )
        mapping = json.loads(os.environ["SSO_GROUPS"])
        if (
            not isinstance(claims["groups"], list)
            or claims["exp"] - claims["iat"] > 900
        ):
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


@app.post("/webhook")
def webhook():
    try:
        with database(True) as db:
            enqueue(db, webhook_events(db, body()))
    except (TypeError, AttributeError, KeyError, OverflowError, ValueError):
        abort(400)
    return "done"


@app.get("/set-channel")
def legacy():
    code = request.args.get("channel_id", "")
    with database() as db:
        legacy_on = (
            webhook_config(db)["legacy_enabled"] or os.getenv("ENABLE_LEGACY") == "1"
        )
    if not legacy_on or not ipaddress.ip_address(request.remote_addr).is_private:
        abort(403)
    if code not in LEGACY:
        abort(400)
    with database(True) as db:
        put(db, "channels", LEGACY[code])
        audit(db, "legacy", "变更默认渠道 " + code)
    return (
        "success stop alert"
        if code == "0"
        else "success start " + LEGACY[code][0] + " alert"
    )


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
    hours = int(args.get("hours", 168))
    if hours not in (1, 24, 168):
        abort(400)
    view = args.get("view", "issues")
    if view not in ("issues", "all", "scan"):
        abort(400)
    project, asset = args.get("project", ""), args.get("asset", "")
    scope = (end - 3600 * hours, end, project, asset)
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
        return jsonify(
            risks=journal.assessments(db, project, key),
            layers=layers.LAYERS,
            coverage=layers.scope(db, project, key),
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
    with database(True) as db:
        return jsonify(sbom_match.save_components(db, g.actor, body()))


@app.post("/api/retest")
def run_retest():
    with database(True) as db:
        return jsonify(retest.run_retest(db, g.actor, body()))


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


@app.errorhandler(projects.InputError)
def form_error(exc):
    return jsonify(error=str(exc)), 400


@app.post("/api/projects")
def create_project():
    with database(True) as db:
        return jsonify(projects.project(db, g.actor, body()))


@app.post("/api/domains")
def add_domains():
    with database(True) as db:
        return jsonify(projects.enroll(db, g.actor, g.role == "admin", body()))


@app.post("/ingest/telemetry")
def telemetry():
    with database(True) as db:
        return jsonify(reports.ingest(db, body()))


@app.get("/api/report")
def report():
    with database() as db:
        data = reports.report(db, request.args)
        if request.args.get("format") == "csv":
            return reports.csv_response(data)
        return jsonify(data)


@app.post("/api/ip-review")
def ip_review():
    with database(True) as db:
        return jsonify(reports.review(db, g.actor, g.role, body()))


@app.get("/api/state")
def state():
    with database() as db:
        rev = db.execute("SELECT MAX(id) FROM revisions").fetchone()[0]
        assets = merged(db)
        opts = sources.settings(db)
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
        )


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
        cves = cve_verifier.list_cves()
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
                "complete": sum(1 for c in cves if c["complete"]),
                "integrity": cve_verifier.integrity_report(),
                "items": [
                    {
                        "id": c["id"],
                        "title": c.get("title") or c.get("meta", {}).get("title", ""),
                        "component": c.get("component", ""),
                        "gate": c.get("gate", ""),
                        "complete": c["complete"],
                        "missing": c["missing"],
                        "verification_level": c.get("verification_level", ""),
                        "poc_available": c.get("poc_available", False),
                    }
                    for c in cves
                ],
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
    return jsonify(
        cves=[
            {k: v for k, v in item.items() if k != "directory"}
            for item in cve_verifier.list_cves()
        ],
        integrity=cve_verifier.integrity_report(),
    )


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
