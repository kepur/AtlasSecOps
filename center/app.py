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

import access_audit
import baseline_audit
import cdn_nodes
import endpoint_trials
import intel_feeds
import intelligence
import ip_audit
import journal
import lab_probes
import layers
import nginx_audit
import projects
import reports
import retest
import sbom_match
import scanner_results
import sources
import xff_evidence
from notifications import (
    LEGACY,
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
from store import (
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
    validate_asset,
)

app = Flask(__name__)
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
                },
                "approver": {"/api/review", "/api/ip-review"},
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
    scope = (end - 3600 * hours, end, args.get("project", ""), args.get("asset", ""))
    if args.get("format") == "jsonl":
        return journal.export(*scope)
    with database() as db:
        return jsonify(journal.page(db, *scope, int(args.get("before", 0))))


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
            cdnCatalog=cdn_nodes.CDN_PRESETS,
            cdnNodes=cdn_nodes.list_nodes(db, project),
        )


@app.post("/api/baseline-scan")
def run_baseline_scan():
    b = body()
    with database(True) as db:
        return jsonify(
            baseline_audit.enqueue_scan(
                db, g.actor, b.get("id", ""), b.get("layer", "all")
            )
        )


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
    return "\n".join(lines) + "\n", 200, {"Content-Type": "text/plain; version=0.0.4"}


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
        grants = {r[0] for r in db.execute("SELECT asset_id FROM site_grants")}
        for a in assets:
            if a.get("managed"):
                a["approved"] = a["id"] in grants
        return jsonify(
            projects=projects.project_names(db, assets),
            siteChecks=sources.site_active(opts),
            siteAllowed=projects.web_enabled(),
            telemetry=bool(os.getenv("TELEMETRY_TOKEN")),
            assets=assets,
            revision=rev,
            ack=get(db, "ack", 0),
            worker=get(db, "worker", 0),
            prom=get(db, "prom", {}),
            source=sources.public_status(db, g.role == "admin"),
            configured=bool(sources.settings(db)["url"]),
            live=os.getenv("ATLAS_LIVE") == "1",
            checks=sources.active_local(sources.settings(db)),
            channels=get(db, "channels", ["whatsapp"]),
            channelConfig=public_channel_config(db, g.role == "admin"),
            webhookConfig=public_webhook_config(db, g.role == "admin"),
            suppression=suppression_status(db),
            routes=rows(db, "SELECT * FROM routes ORDER BY id DESC"),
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
                (key, now() - 86400),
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
        grants = {r[0] for r in db.execute("SELECT asset_id FROM site_grants")}
        allow_list = None
        accepted = []
        for key in dict.fromkeys(ids):
            a = assets.get(key)
            if not a or not a.get("enabled"):
                return jsonify(error="目标不存在或已停用"), 404
            if a.get("managed"):
                if key not in grants:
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
    return jsonify(ok=True, count=len(accepted))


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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "4186")), debug=False)
