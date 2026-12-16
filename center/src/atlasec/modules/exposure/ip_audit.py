"""Passive client identity consistency checks. Never send requests or retain raw addresses."""

import ipaddress
import json
import os
import re

import atlasec.modules.cdn_xff.pools as cdn_pools
import atlasec.modules.waf_nginx.xff as xff_evidence
from atlasec.modules.monitors.checks import event, public_ip
from atlasec.modules.assets.projects import InputError
from atlasec.core.db import audit, clean, digest, dump, get, merged, now, put, rows

EXTRA = (
    ("real_ip", "Real-IP"),
    ("client_ip", "应用客户端地址"),
    ("cdn_client_ip", "CDN 客户端地址"),
    ("uri_client_ip", "URI 客户端地址"),
)
UNKNOWN = "未配置可信代理，无法判定"


def networks(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise InputError("请填写可信代理网段")
    try:
        nets = list(
            dict.fromkeys(
                ipaddress.ip_network(s)
                for s in re.split(r"[\s,，]+", value.strip())
                if s
            )
        )
    except ValueError as e:
        raise InputError("可信代理列表包含无效的 IP 或 CIDR") from e
    if len(nets) > 128 or any(n.prefixlen == 0 for n in nets):
        raise InputError("最多 128 个代理网段，不能信任所有地址")
    return nets


def configured(db):
    return networks(get(db, "ip_proxies", os.getenv("TRUSTED_PROXIES", "")))


def scope_label(project="", env="", entry=""):
    if not (project or env or entry):
        return "全局"
    return " / ".join(
        (
            "项目=" + (project or "*"),
            "环境=" + (env or "*"),
            "入口=" + (entry or "*"),
        )
    )


def _specificity(policy):
    return (
        int(bool(policy["project"]))
        + int(bool(policy["env"]))
        + int(bool(policy["entry"]))
    )


def _overlap(a, b):
    return all(
        not a[k] or not b[k] or a[k] == b[k] for k in ("project", "env", "entry")
    )


def resolve_policy(db, project="", env="", entry="", asset_id=""):
    """Configured proxies plus the edge pool of the CDN the domain really uses."""
    nets, meta = _resolve_policy(db, project, env, entry)
    vendor, pool = cdn_pools.trusted(db, asset_id)
    if vendor:
        meta = dict(
            meta,
            pool={"vendor": vendor, "label": cdn_pools.label(vendor), "count": len(pool)},
            scopeLabel=meta["scopeLabel"] + " + " + cdn_pools.label(vendor) + " 地址池",
        )
        nets = list(dict.fromkeys([*nets, *pool]))
    return nets, meta


def _resolve_policy(db, project="", env="", entry=""):
    project, env, entry = project or "", env or "", entry or ""
    candidates = rows(
        db,
        """SELECT * FROM proxy_policies
        WHERE active=1 AND project IN ('',?) AND env IN ('',?) AND entry IN ('',?)""",
        (project, env, entry),
    )
    conflicts = []
    if candidates:
        top = max(_specificity(r) for r in candidates)
        best = [r for r in candidates if _specificity(r) == top]
        best.sort(
            key=lambda r: (
                bool(r["project"]),
                bool(r["env"]),
                bool(r["entry"]),
                r["version"],
                r["id"],
            ),
            reverse=True,
        )
        chosen = best[0]
        if len(best) > 1:
            conflicts.append(
                "同一优先级存在多个生效策略，已按最新发布生效，请复核："
                + "、".join("#%s" % r["id"] for r in best[1:])
            )
        for r in candidates:
            if (
                r["id"] != chosen["id"]
                and _specificity(r) < top
                and r["networks"] != chosen["networks"]
            ):
                conflicts.append(
                    "覆盖了更宽范围的策略 #%s（%s）"
                    % (r["id"], scope_label(r["project"], r["env"], r["entry"]))
                )
        return networks(chosen["networks"]), {
            "id": chosen["id"],
            "version": chosen["version"],
            "project": chosen["project"],
            "env": chosen["env"],
            "entry": chosen["entry"],
            "scope": "policy",
            "scopeLabel": scope_label(
                chosen["project"], chosen["env"], chosen["entry"]
            ),
            "conflict": bool(conflicts),
            "conflicts": conflicts,
        }
    return configured(db), {
        "id": 0,
        "version": 0,
        "project": "",
        "env": "",
        "entry": "",
        "scope": "global",
        "scopeLabel": "全局设置（兼容 TRUSTED_PROXIES）",
        "conflict": False,
        "conflicts": [],
    }


def list_policies(db, project=""):
    where = " WHERE project IN ('',?)" if project else ""
    args = (project,) if project else ()
    items = rows(
        db,
        "SELECT * FROM proxy_policies" + where + " ORDER BY active DESC,id DESC LIMIT 100",
        args,
    )
    for item in items:
        item["scopeLabel"] = scope_label(item["project"], item["env"], item["entry"])
        item["networkList"] = [x for x in item["networks"].split(",") if x]
    return items


def save_policy(db, actor, b):
    if b.get("revoke"):
        pid = int(b["revoke"])
        row = db.execute("SELECT * FROM proxy_policies WHERE id=?", (pid,)).fetchone()
        if not row or not row["active"]:
            raise InputError("策略不存在或已撤销")
        db.execute("UPDATE proxy_policies SET active=0 WHERE id=?", (pid,))
        _, fallback = resolve_policy(db, row["project"], row["env"], row["entry"])
        audit(db, actor, f"撤销可信代理策略 #{pid}")
        return {
            "ok": True,
            "revoked": pid,
            "fallback": fallback,
            "conflicts": [
                "撤销后该范围回退到：" + fallback.get("scopeLabel", "未配置策略")
            ],
        }
    project = clean(b.get("project", ""), 100)
    env = clean(b.get("env", ""), 60)
    entry = clean(b.get("entry", ""), 100)
    nets = networks(b.get("networks"))
    if not nets:
        raise InputError("策略网段不能为空；如需撤销请点击撤销按钮")
    scope = {"project": project, "env": env, "entry": entry}
    spec = _specificity(scope)
    existing = rows(db, "SELECT * FROM proxy_policies WHERE active=1")
    same = [
        r for r in existing if all(r[k] == scope[k] for k in ("project", "env", "entry"))
    ]
    hints = []
    if same:
        hints.append(
            "将替换同范围生效策略 #%s v%s"
            % (same[0]["id"], same[0]["version"])
        )
    for r in existing:
        if r in same:
            continue
        rspec = _specificity(r)
        if not _overlap(r, scope):
            continue
        if rspec > spec and all(
            not scope[k] or r[k] == scope[k] for k in ("project", "env", "entry")
        ):
            hints.append(
                "更窄范围策略 #%s（%s）仍将覆盖其子范围"
                % (r["id"], scope_label(r["project"], r["env"], r["entry"]))
            )
        elif rspec == spec:
            hints.append(
                "与策略 #%s（%s）存在同优先级重叠范围，命中时将提示需复核"
                % (r["id"], scope_label(r["project"], r["env"], r["entry"]))
            )
    if b.get("preview") is True:
        return {
            "ok": False,
            "preview": True,
            "conflicts": hints,
            "replaced": same[0]["id"] if same else None,
            "scopeLabel": scope_label(project, env, entry),
        }
    prev = db.execute(
        "SELECT COALESCE(MAX(version),0) FROM proxy_policies WHERE project=? AND env=? AND entry=?",
        (project, env, entry),
    ).fetchone()[0]
    db.execute(
        "UPDATE proxy_policies SET active=0 WHERE project=? AND env=? AND entry=? AND active=1",
        (project, env, entry),
    )
    ver = prev + 1
    pid = db.execute(
        """INSERT INTO proxy_policies(project,env,entry,networks,version,active,actor,ts)
           VALUES(?,?,?,?,?,1,?,?)""",
        (project, env, entry, ",".join(map(str, nets)), ver, actor, now()),
    ).lastrowid
    audit(
        db,
        actor,
        f"发布可信代理策略 #{pid} v{ver} ({scope_label(project, env, entry)})",
    )
    return {
        "ok": True,
        "id": pid,
        "version": ver,
        "scopeLabel": scope_label(project, env, entry),
        "conflicts": hints,
        "replaced": same[0]["id"] if same else None,
    }


def configure(db, actor, b):
    if b.get("inherit") is True:
        networks(os.getenv("TRUSTED_PROXIES", ""))
        db.execute("DELETE FROM settings WHERE k='ip_proxies'")
    else:
        nets = networks(b.get("networks"))
        put(db, "ip_proxies", ",".join(map(str, nets)))
    audit(db, actor, "更新全局可信代理列表")
    return {"ok": True}


def address(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError()
    addr = ipaddress.ip_address(value.strip())
    return getattr(addr, "ipv4_mapped", None) or addr


def analyze(record, nets):
    try:
        peer = address(record.get("peer"))
    except ValueError as e:
        raise InputError("缺少有效的原始直连地址") from e
    if not nets:
        return "unknown", [UNKNOWN]
    chain = record.get("xff", "")
    if not isinstance(chain, str) or len(chain) > 2048 or chain.count(",") > 30:
        return "review", ["转发链长度异常"]

    def trusted(value):
        return any(value in n for n in nets)

    flags = []
    if trusted(peer):
        if not chain:
            return "review", ["可信代理缺少转发链"]
        try:
            hops = [address(s) for s in chain.split(",")]
        except ValueError:
            return "review", ["转发地址格式异常"]
        while hops and trusted(hops[-1]):
            hops.pop()
        if not hops:
            return "review", ["缺少可判定的客户端地址"]
        client = hops.pop()
        if hops:
            flags.append("可信边界外存在额外前缀")
    else:
        client = peer
        if chain or record.get("real_ip") or record.get("cdn_client_ip"):
            flags.append("非可信直连携带转发头")
    if not public_ip(client):
        flags.append("公网入口出现非公网客户端地址")
    for key, label in EXTRA:
        if not record.get(key):
            continue
        try:
            if address(record[key]) != client:
                flags.append(label + " 与可信链不一致")
        except ValueError:
            flags.append(label + " 格式异常")
    if flags:
        return "review", flags
    if not record.get("client_ip"):
        return "unknown", ["缺少应用客户端地址，无法核实最终取值"]
    return "consistent", []


def self_check():
    # Fixed classifier fixtures, not network requests. No configured endpoint involved.
    nets = networks("10.0.0.0/24")
    fixture = {"peer": "10.0.0.2", "xff": "8.8.8.8", "client_ip": "8.8.8.8"}
    cases = [
        ("可信代理与应用取值一致", {}, "consistent"),
        ("非可信直连携带转发头", {"peer": "8.8.8.8"}, "review"),
        ("可信代理缺少转发链", {"xff": ""}, "review"),
        ("转发链包含额外前缀", {"xff": "192.0.2.1, 8.8.8.8"}, "review"),
        ("应用地址不一致", {"client_ip": "192.0.2.4"}, "review"),
        ("URI 地址不一致", {"uri_client_ip": "192.0.2.4"}, "review"),
        ("CDN 地址不一致", {"cdn_client_ip": "192.0.2.4"}, "review"),
        ("Real-IP 地址不一致", {"real_ip": "192.0.2.4"}, "review"),
        ("缺少应用取值", {"client_ip": ""}, "unknown"),
        ("地址格式错误", {"xff": "invalid"}, "review"),
    ]
    result = []
    for label, change, expected in cases:
        actual, _ = analyze({**fixture, **change}, nets)
        result.append(
            {
                "label": label,
                "expected": expected,
                "actual": actual,
                "ok": actual == expected,
            }
        )
    return {"cases": result}


def collect(db, records, actor=None, *, upload=None, stats=None):
    if not isinstance(records, list) or not 1 <= len(records) <= (
        5000 if upload else 500
    ):
        raise InputError("请提交有效的日志批次")
    mapping = xff_evidence.validate_mapping(upload.get("mapping") if upload else None)
    alias = xff_evidence.alias_key(db)
    assets = {a["id"]: a for a in merged(db)}
    events = []
    saved = 0
    origin = "manual" if actor else "edge"
    repeats = {}
    detected = {}
    policies = {}
    for index, record in enumerate(records, 1):
        try:
            v = xff_evidence.flatten(record, mapping)
            if upload and not detected and isinstance(record, dict):
                try:
                    detected = xff_evidence.detect_mapping(record, mapping)
                except InputError:
                    detected = {}
            asset_id = upload.get("asset") if upload else v("asset_id")
            a = assets.get(asset_id)
            if not a:
                raise InputError("请选择已登记的目标")
            env_val = v("env") or a.get("env", "")
            entry_val = v("entry")
            scope_key = (a["project"], env_val, entry_val, a["id"])
            if scope_key not in policies:
                policies[scope_key] = resolve_policy(db, *scope_key)
            nets, pmeta = policies[scope_key]
            parsed = xff_evidence.inspect(
                v,
                a,
                nets,
                upload.get("offset") if upload else None,
                pmeta,
                alias,
            )
            ts, rid, state, info, _, _ = parsed
            ident = rid
            if not ident and v("_id"):
                ident = "elastic/" + digest(dump([v("_index"), v("_id")]))
            if not ident and upload:
                fp = digest(dump(record))
                repeats[fp] = repeats.get(fp, 0) + 1
                ident = "file/" + fp + "/" + str(repeats[fp])
            if ident:
                info["rawMeta"]["ident"] = ident
        except (InputError, ValueError, RecursionError) as exc:
            msg = str(exc) if isinstance(exc, InputError) else "日志格式无效"
            if not upload:
                raise InputError(msg) from exc
            stats["rejected"] += 1
            if len(stats["errors"]) < 20:
                stats["errors"].append({"line": index, "message": msg})
            continue
        duplicate = False
        conflict = False
        if ident:
            key_seen = digest("\n".join((origin, a["id"], a["project"], ident)))
            if not db.execute(
                "INSERT OR IGNORE INTO ip_seen VALUES(?,?)", (key_seen, ts)
            ).rowcount:
                fp = info["rawMeta"].get("fp", "")
                same = db.execute(
                    """SELECT 1 FROM xff_evidence WHERE asset_id=? AND project=? AND origin=?
                    AND coalesce(json_extract(raw_meta,'$.ident'),rid)=?
                    AND coalesce(json_extract(raw_meta,'$.fp'),'')=? LIMIT 1""",
                    (a["id"], a["project"], origin, ident, fp),
                ).fetchone()
                if same:
                    duplicate = True
                else:
                    conflict = True
                    info["review"] = list(
                        dict.fromkeys([*info["review"], "同编号证据冲突"])
                    )
                    state = "review"
                    parsed = (ts, rid, state, info, parsed[4], parsed[5])
                    # Existing rows for the same identifier are kept side by side
                    # and downgraded to review as well.
                    for old_row in db.execute(
                        """SELECT id,detail FROM xff_evidence WHERE asset_id=? AND project=? AND origin=?
                        AND coalesce(json_extract(raw_meta,'$.ident'),rid)=?""",
                        (a["id"], a["project"], origin, ident),
                    ):
                        old_detail = json.loads(old_row["detail"])
                        old_review = old_detail.get("review", [])
                        if "同编号证据冲突" not in old_review:
                            old_detail["review"] = [*old_review, "同编号证据冲突"]
                            db.execute(
                                "UPDATE xff_evidence SET outcome='review',detail=? WHERE id=?",
                                (dump(old_detail), old_row["id"]),
                            )
        if duplicate:
            continue
        flags = info["review"]
        summary = "、".join(flags or info["gaps"]) or "已提供的地址一致"
        xff_evidence.save(db, a, origin, parsed)
        if stats is not None:
            stats[state] += 1
            if conflict:
                stats["conflicts"] = stats.get("conflicts", 0) + 1
            if len(stats["sample"]) < 3:
                stats["sample"].append(
                    {
                        "line": index,
                        "state": state,
                        "summary": summary,
                        "method": info["method"],
                        "path": info["path"],
                        "status": info["status"],
                        "response": info["conclusions"]["response"]["text"],
                        "upstream": info["conclusions"]["upstream"]["text"],
                        "auth": info["conclusions"]["auth"]["text"],
                        "business": info["conclusions"]["business"]["text"],
                    }
                )
        db.execute(
            """INSERT INTO ip_checks(asset_id,project,target,origin,ts,outcome,summary,n,latest)
            VALUES(?,?,?,?,?,?,?,1,?) ON CONFLICT(asset_id,project,origin,ts,outcome,summary)
            DO UPDATE SET n=n+1,latest=max(latest,excluded.latest)""",
            (
                a["id"],
                a["project"],
                a["target"],
                origin,
                ts // 60 * 60,
                state,
                summary,
                ts,
            ),
        )
        saved += 1
        if not actor and state == "review":
            for flag in flags:
                events.append(event(a, "代理链", flag, a["id"] + flag, source="edge"))
    if upload and stats is not None:
        stats["mapping"] = detected
    if actor:
        audit(db, actor, f"手工导入 IP 核验日志 {saved} 条")
    return events, saved


def report(
    db,
    start,
    end,
    project="",
    asset="",
    xff_filters=None,
    xff_page=1,
    xff_size=60,
):
    where = "ts>=? AND ts<=?"
    args = [start // 60 * 60, end]
    for field, value in (("project", project), ("asset_id", asset)):
        if value:
            where += " AND " + field + "=?"
            args.append(value)
    stats = rows(
        db,
        f"SELECT origin,outcome,sum(n) n,max(latest) latest FROM ip_checks WHERE {where} GROUP BY origin,outcome",
        args,
    )
    items = rows(
        db,
        f"""SELECT project,target,origin,outcome,summary,sum(n) n,max(latest) latest
        FROM ip_checks WHERE {where} GROUP BY project,target,origin,outcome,summary
        ORDER BY latest DESC LIMIT 200""",
        args,
    )
    xff = xff_evidence.report(
        db,
        start,
        end,
        project,
        asset,
        filters=xff_filters,
        page=xff_page,
        size=xff_size,
    )
    env_val = ""
    if asset:
        for a in merged(db):
            if a["id"] == asset:
                env_val = a.get("env", "")
                project = project or a.get("project", "")
                break
    nets, pmeta = resolve_policy(db, project, env_val, "", asset)
    xff["effective"] = {
        "id": pmeta.get("id", 0),
        "version": pmeta.get("version", 0),
        "scope": pmeta.get("scope", "global"),
        "scopeLabel": pmeta.get("scopeLabel", ""),
        "conflict": bool(pmeta.get("conflict")),
        "conflicts": pmeta.get("conflicts", []),
        "networkCount": len(nets),
        "networks": [str(n) for n in _resolve_policy(db, project, env_val, "")[0]],
        "pool": pmeta.get("pool"),
    }
    runs = rows(
        db,
        """SELECT id,ts,actor,project,asset,hours,total,updated,unchanged,requires_reimport
        FROM xff_recompute_runs WHERE (?='' OR project=?) AND (?='' OR asset=?)
        ORDER BY id DESC LIMIT 5""",
        (project, project, asset, asset),
    )
    return {
        "stats": stats,
        "items": items,
        "xff": xff,
        "policies": list_policies(db, project),
        "recomputeRuns": runs,
    }


def import_text(db, b, actor):
    if not isinstance(b.get("asset"), str) or type(b.get("preview")) != bool:
        raise InputError("请选择域名并预览日志")
    mapping = xff_evidence.validate_mapping(b.get("mapping"))
    records = xff_evidence.parse(b.get("text"))
    xff_evidence.alias_key(db)
    result = {
        "rejected": 0,
        "errors": [],
        "sample": [],
        "consistent": 0,
        "review": 0,
        "unknown": 0,
        "conflicts": 0,
        "mapping": {},
    }
    if b["preview"]:
        db.execute("SAVEPOINT xff_preview")
    _, saved = collect(db, records, actor, upload=b, stats=result)
    if b["preview"]:
        db.execute("ROLLBACK TO xff_preview")
        db.execute("RELEASE xff_preview")
    return dict(
        result,
        total=len(records),
        saved=saved,
        duplicates=len(records) - saved - result["rejected"],
        preview=b["preview"],
    )
