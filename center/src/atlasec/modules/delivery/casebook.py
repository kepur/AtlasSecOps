"""V-01 .. V-08 versioned case cards, from-finding retest tasks and disposition state machine."""

import json
import re
from collections import OrderedDict

import atlasec.modules.exposure.baseline as baseline_audit
import atlasec.modules.retest_reports.retest as retest
from atlasec.modules.assets.projects import InputError
from atlasec.modules.delivery.common import ImportError, json_load
from atlasec.core.db import audit, clean, config, digest, dump, now, rows

CASE_TEMPLATES = OrderedDict(
    [
        (
            "V-01",
            {
                "title": "来源地址",
                "applicableAssets": "启用可信代理的域名与入口",
                "preconditions": "已登记项目/环境/入口，且具备版本化可信代理策略与入口记录",
                "inputEvidence": ["已脱敏的入口记录", "策略版本", "各层真实取值", "授权决策"],
                "expectedProperty": "客户端地址按可信代理链正确还原，策略预期、Nginx、网关与应用取值一致",
                "controlSample": "合法代理链（含内部跳点）且应用取值与决策均符合预期",
                "decisionRule": "可稳定重现错误取值；若声明授权失效，还需证明决策受影响",
                "falsePositive": "合法内部代理跳点或业务地址与客户端地址不同但未影响授权决策",
                "stopCondition": "缺少原始对端/生效策略/应用日志时停止确认，仅标记待复核；出现内网或回环响应立即停止主动探测",
                "evidenceRetention": "保留脱敏入口记录、策略版本、逐层取值与判定摘要，原日志留在授权日志平台",
                "retestMethod": "同资产/环境/接口/规则版本再次运行 XFF 核验，确认错误采用消失且正常代理用户未被误拒",
            },
        ),
        (
            "V-02",
            {
                "title": "CDN 与域名绑定",
                "applicableAssets": "接入 CDN、负载均衡或自定义 Host/SNI 的域名",
                "preconditions": "已登记域名归属、预期站点、分发与路由快照及上游服务标识",
                "inputEvidence": ["域名归属", "预期站点", "分发和路由快照", "上游服务标识"],
                "expectedProperty": "请求归属与实际路由符合批准的域名绑定关系",
                "controlSample": "预期站点与合法别名均路由到批准的上游",
                "decisionRule": "已确认的请求归属与实际路由违反批准的绑定关系",
                "falsePositive": "共享 CDN 节点、默认站点或缓存响应，不能仅凭节点地址定性",
                "stopCondition": "节点不属于官方 CDN 地址池或授权范围时禁止发包；响应出现内网/元数据地址立即停止整批",
                "evidenceRetention": "保留绑定快照、节点归属、响应摘要与请求编号",
                "retestMethod": "同资产/环境/规则版本复核绑定关系，确认预期站点匹配、合法别名正常、旧异常不再出现",
            },
        ),
        (
            "V-03",
            {
                "title": "XSS",
                "applicableAssets": "存在用户输入回显的 Web 页面与接口",
                "preconditions": "已定位模板位置、输出上下文、编码策略与隔离渲染断言",
                "inputEvidence": ["模板位置", "输出上下文", "编码策略", "隔离渲染断言"],
                "expectedProperty": "输出位置按上下文进行编码，隔离渲染断言证明未执行脚本",
                "controlSample": "普通文本内容在同一渲染位置按文本显示",
                "decisionRule": "证据证明对应输出位置违反安全渲染约束，普通文本回显不足以确认",
                "falsePositive": "仅普通文本回显、无上下文证据或断言未覆盖该渲染位置",
                "stopCondition": "不在生产环境发送攻击载荷；仅接受隔离环境或已有审计报告证据",
                "evidenceRetention": "保留位置模板、规则版本、断言结果与报告编号，不保存载荷原文",
                "retestMethod": "修复构建在同一渲染位置通过安全断言，且正常内容显示正确",
            },
        ),
        (
            "V-04",
            {
                "title": "SQL 注入",
                "applicableAssets": "使用数据库的 Web/API 接口",
                "preconditions": "具备数据访问代码、参数绑定审计与隔离用例结果",
                "inputEvidence": ["数据访问代码", "参数绑定审计", "隔离用例结果"],
                "expectedProperty": "查询与数据分离，参数绑定覆盖所有外部输入",
                "controlSample": "正常参数查询结果正确且绑定审计通过",
                "decisionRule": "能定位违反查询与数据分离约束的位置；异常响应或超时只能作为线索",
                "falsePositive": "仅异常响应、超时或错误页差异，缺少代码或绑定审计证据",
                "stopCondition": "禁止在生产执行注入载荷；仅离线审计或隔离回归",
                "evidenceRetention": "保留代码位置、规则版本、绑定审计与隔离断言摘要",
                "retestMethod": "修复构建通过相同约束检查与正常查询回归",
            },
        ),
        (
            "V-05",
            {
                "title": "Java 或组件 CVE",
                "applicableAssets": "运行 Java 或第三方组件的资产",
                "preconditions": "已登记运行构建、依赖标识、厂商受影响范围、补丁及配置前提",
                "inputEvidence": ["运行构建", "依赖标识", "厂商受影响范围", "补丁及配置前提"],
                "expectedProperty": "运行版本不在受影响范围，或回移补丁已覆盖且公告前提不成立",
                "controlSample": "同组件已修补版本或已登记回移补丁",
                "decisionRule": "产品、版本和适用前提共同成立，已排除回移修复",
                "falsePositive": "仅 HTTP Server/页面文字/路径名称命中，或组件版本未知、公告缺少结构化范围",
                "stopCondition": "仅在隔离靶场执行复现；确认需要版本、公告条件与前提同时满足",
                "evidenceRetention": "保留 SBOM/构建标识、公告条件、满足/排除/未知项与评分来源",
                "retestMethod": "确认线上运行版本已更换，公告条件不再成立（缺失日志不自动关闭）",
            },
        ),
        (
            "V-06",
            {
                "title": "环境配置与敏感信息",
                "applicableAssets": "存在配置、制品、备份或密钥暴露风险的资产",
                "preconditions": "具备发布制品、访问策略、脱敏内容分类和审计证据",
                "inputEvidence": ["发布制品", "访问策略", "脱敏内容分类", "审计证据"],
                "expectedProperty": "受保护内容不对外可见，访问策略与发布物一致",
                "controlSample": "通用首页、登录页或统一错误页不被判定为泄露",
                "decisionRule": "确认受保护内容违反可见性要求；通用首页或错误页不算",
                "falsePositive": "统一错误页、登录页、前端回退页或已脱敏的占位内容",
                "stopCondition": "只保存类型、位置模板与证据引用，禁止保存秘密值",
                "evidenceRetention": "保留位置模板、内容分类、指纹与策略版本，不保存明文秘密",
                "retestMethod": "发布物和访问策略均已修复，必要时附凭据轮换状态",
            },
        ),
        (
            "V-07",
            {
                "title": "K8s 与服务暴露",
                "applicableAssets": "Kubernetes 集群、Ingress、Service 与工作负载",
                "preconditions": "具备已生效资源快照、预期边界、入口与服务归属",
                "inputEvidence": ["已生效资源快照", "预期边界", "入口与服务归属"],
                "expectedProperty": "部署边界与获批清单一致，合法业务连通正常",
                "controlSample": "已批准服务与命名空间边界",
                "decisionRule": "实际部署的服务边界与获批清单冲突",
                "falsePositive": "仅配置模板或未生效资源，缺少生效快照",
                "stopCondition": "只读快照核对，不修改集群资源",
                "evidenceRetention": "保留资源快照版本、规则版本与差异摘要",
                "retestMethod": "运行资源与批准策略一致，合法业务连通正常",
            },
        ),
        (
            "V-08",
            {
                "title": "API 权限及方法",
                "applicableAssets": "已登记接口、权限矩阵的 API 服务",
                "preconditions": "已批准的权限矩阵、测试主体、接口合约与业务审计",
                "inputEvidence": ["已批准的权限矩阵", "测试主体", "接口合约", "业务审计"],
                "expectedProperty": "允许场景正常，拒绝场景符合预期，无额外业务副作用",
                "controlSample": "合法主体与合法方法的正常调用",
                "decisionRule": "隔离回归证据证明实际授权或业务结果违反合约",
                "falsePositive": "仅状态码差异或缺少业务审计证据，不能证明越权结果",
                "stopCondition": "写入和压力验证仅在隔离环境执行，具备停止条件与清理要求",
                "evidenceRetention": "保留权限矩阵版本、测试主体标识、合约断言与业务审计摘要",
                "retestMethod": "允许场景仍正常，拒绝场景符合预期，无额外业务副作用",
            },
        ),
    ]
)

CASE_FIELDS = (
    "applicableAssets",
    "preconditions",
    "inputEvidence",
    "expectedProperty",
    "controlSample",
    "actualObservation",
    "decisionRule",
    "falsePositive",
    "stopCondition",
    "evidenceRetention",
    "retestMethod",
)

DISPOSITION_STATES = (
    "待复核",
    "处理中",
    "已缓解",
    "待复测",
    "已修复",
    "误报",
    "已接受风险",
    "复发",
)
EXCEPTIONS = ("已接受风险", "误报")
TRANSITIONS = {
    "": set(DISPOSITION_STATES),
    "待复核": {"处理中", "已缓解", "待复测", "已修复", "误报", "已接受风险", "复发"},
    "处理中": {"已缓解", "待复测", "已修复", "误报", "已接受风险"},
    "已缓解": {"待复测", "处理中", "已修复", "复发"},
    "待复测": {"已修复", "处理中", "复发", "已缓解", "复测不完整"},
    "已修复": {"复发", "待复测"},
    "误报": {"待复核", "复发"},
    "已接受风险": {"待复核", "处理中", "已修复"},
    "复发": {"处理中", "待复测", "已修复", "已缓解"},
}


def templates():
    return [
        {"code": code, "title": tpl["title"], **{k: tpl[k] for k in CASE_FIELDS if k in tpl}}
        for code, tpl in CASE_TEMPLATES.items()
    ]


def _case_code_for(kind, ref_text):
    low = (ref_text or "").lower()
    if kind == "exposure":
        return "V-05"
    if "xss" in low:
        return "V-03"
    if "sql" in low or "injection" in low:
        return "V-04"
    if any(x in low for x in ("cdn", "host", "sni", "route", "binding")):
        return "V-02"
    if any(x in low for x in (".env", "secret", "config", "credential", "backup", "exposure")):
        return "V-06"
    if "k8s" in low or "kube" in low or "container" in low:
        return "V-07"
    if any(x in low for x in ("api", "auth", "method", "idor", "permission", "cors", "csrf")):
        return "V-08"
    if kind == "scanner":
        return "V-01" if "xff" in low or "ip" in low else "V-05"
    return "V-01"


def _latest_version(db, project, asset_id, case_code):
    row = db.execute(
        "SELECT id,version FROM case_cards WHERE project=? AND asset_id=? AND case_code=? ORDER BY version DESC,id DESC LIMIT 1",
        (project, asset_id, case_code),
    ).fetchone()
    return (row["id"], row["version"]) if row else (None, 0)


def create_card(db, actor, b):
    code = b.get("case_code") or b.get("code")
    if code not in CASE_TEMPLATES:
        raise InputError("用例编号需为 V-01 至 V-08")
    tpl = CASE_TEMPLATES[code]
    project = clean(b.get("project", ""), 100)
    asset_id = clean(b.get("asset_id", ""), 40)
    prev_id, prev_version = _latest_version(db, project, asset_id, code)
    body = {}
    for field in CASE_FIELDS:
        default = tpl.get(field, "")
        value = b.get(field, default)
        if field == "inputEvidence":
            if isinstance(value, str):
                value = [clean(x, 120) for x in value.splitlines() if x.strip()]
            elif isinstance(value, list):
                value = [clean(str(x), 120) for x in value[:20]]
            else:
                raise InputError("输入证据需为文本列表")
        else:
            value = clean(str(value or ""), 600)
        body[field] = value
    for forbidden in ("payload", "exploit", "attack", "poc"):
        if forbidden in b:
            raise InputError("用例卡不包含攻击载荷或针对真实站点的利用步骤")
    body.update(
        findingKey=clean(b.get("finding_key", ""), 200),
        version=prev_version + 1,
        noAttackPayload=True,
        recordedAt=now(),
    )
    cid = db.execute(
        """INSERT INTO case_cards(ts,actor,project,asset_id,case_code,title,version,previous_id,state,body)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (
            now(),
            actor,
            project,
            asset_id,
            code,
            tpl["title"],
            prev_version + 1,
            prev_id,
            "active",
            dump(body),
        ),
    ).lastrowid
    audit(db, actor, f"创建用例卡 {code} v{prev_version + 1} · {project or '全局'}")
    return _card_dict(db.execute("SELECT * FROM case_cards WHERE id=?", (cid,)).fetchone())


def _card_dict(row):
    item = dict(row)
    item["body"] = json_load(item.get("body"), {})
    return item


def list_cards(db, project="", asset_id="", case_code="", history=False):
    where, args = "WHERE 1", []
    for col, val in (("project", project), ("asset_id", asset_id), ("case_code", case_code)):
        if val:
            where += f" AND {col}=?"
            args.append(val)
    if history:
        items = rows(db, f"SELECT * FROM case_cards {where} ORDER BY case_code,version DESC,id DESC", args)
        return [_card_dict(r) for r in items]
    latest = {}
    for r in db.execute(f"SELECT * FROM case_cards {where} ORDER BY case_code,version DESC,id DESC", args):
        key = (r["project"], r["asset_id"], r["case_code"])
        if key not in latest:
            latest[key] = _card_dict(r)
    return list(latest.values())


def _asset_context(db, asset_id):
    rev, assets = config(db)
    a = assets.get(asset_id)
    if not a:
        raise InputError("资产不存在或已移除")
    snapshot = {
        "target": a.get("target", ""),
        "health_path": a.get("health_path", "/"),
        "project": a.get("project", ""),
        "env": a.get("env", ""),
        "interval": a.get("interval", 300),
        "category": a.get("category", ""),
    }
    version = digest(dump([rev, snapshot]))[:16]
    return rev, a, {
        "assetId": asset_id,
        "assetVersion": version,
        "configVersion": str(rev),
        "environment": a.get("env", ""),
        "interface": a.get("health_path", "/"),
        "observerNode": "local-worker",
        "dataSource": "production",
        "target": a.get("target", ""),
        "project": a.get("project", ""),
    }


def _resolve_finding(db, finding_key, b):
    parts = finding_key.split(":", 3)
    kind = parts[0] if parts else ""
    if kind == "baseline" and len(parts) >= 3:
        asset_id, layer = parts[1], parts[2]
        rev, a, ctx = _asset_context(db, asset_id)
        base_id = int(b.get("base_run_id") or 0)
        if base_id:
            base = db.execute("SELECT * FROM baseline_scans WHERE id=? AND asset_id=?", (base_id, asset_id)).fetchone()
        else:
            base = db.execute(
                "SELECT * FROM baseline_scans WHERE asset_id=? AND layer=? ORDER BY id DESC LIMIT 1",
                (asset_id, layer),
            ).fetchone()
        if not base:
            raise InputError("未找到对应的基线运行记录")
        ctx.update(layer=layer, baseRunId=base["id"], ruleVersion=f"baseline:{layer}:{rev}")
        return {
            "kind": "baseline",
            "finding_key": finding_key,
            "asset": {**a, "id": asset_id},
            "context": ctx,
            "old_verdict": base["summary"] or f"状态 {base['state']}",
            "base_run_id": base["id"],
            "layer": layer,
            "actual": base["summary"] or "",
            "ref_text": f"{layer} {base['summary']}",
        }
    if kind == "exposure" and len(parts) >= 4:
        ref, asset_id, component = parts[1], parts[2], parts[3]
        rev, a, ctx = _asset_context(db, asset_id)
        exp = db.execute(
            "SELECT * FROM exposure WHERE ref=? AND asset_id=? AND component=?",
            (ref, asset_id, component),
        ).fetchone()
        if not exp:
            raise InputError("未找到对应的漏洞评估记录")
        ctx.update(component=component, ref=ref, ruleVersion=f"advisory:{ref}:{rev}")
        return {
            "kind": "exposure",
            "finding_key": finding_key,
            "asset": {**a, "id": asset_id},
            "context": ctx,
            "old_verdict": exp["status"],
            "actual": exp["evidence"] or exp["status"],
            "ref": ref,
            "component": component,
            "ref_text": ref + " " + component,
        }
    if kind == "scanner" and len(parts) >= 2:
        fp = parts[1]
        row = db.execute("SELECT * FROM scanner_findings WHERE fingerprint=?", (fp,)).fetchone()
        if not row:
            raise InputError("未找到对应的扫描发现")
        rev, a, ctx = _asset_context(db, row["asset_id"])
        ctx.update(
            rule=row["rule"],
            interface=row["location"] or ctx["interface"],
            ruleVersion=f"scanner:{row['rule']}:{rev}",
            dataSource="external_report" if row["engine"] != "custom_policy" else "offline",
        )
        return {
            "kind": "scanner",
            "finding_key": finding_key,
            "asset": {**a, "id": row["asset_id"]},
            "context": ctx,
            "old_verdict": row["status"],
            "actual": row["evidence"] or row["name"],
            "finding_id": row["id"],
            "ref_text": f"{row['rule']} {row['name']}",
        }
    raise InputError("发现标识格式无效（baseline:/exposure:/scanner:）")


def _compare_context(previous, current):
    fields = (
        ("assetVersion", "资产版本"),
        ("configVersion", "配置版本"),
        ("ruleVersion", "规则版本"),
        ("environment", "环境"),
        ("interface", "接口"),
        ("observerNode", "观察节点"),
        ("dataSource", "数据来源"),
        ("target", "目标"),
    )
    diffs = []
    for key, label in fields:
        old = (previous or {}).get(key, "")
        new = (current or {}).get(key, "")
        diffs.append({"field": key, "label": label, "old": old, "new": new, "changed": old != new})
    return {
        "previous": previous or {},
        "current": current,
        "differences": diffs,
        "changedFields": [d["field"] for d in diffs if d["changed"]],
        "comparable": True,
    }


def from_finding(db, actor, b):
    """UX-06 / AT-08: start a linked retest from a finding, reusing its context."""
    finding_key = clean(b.get("finding_key", ""), 200)
    if not finding_key:
        raise InputError("请选择发现点")
    resolved = _resolve_finding(db, finding_key, b)
    asset_id = resolved["asset"]["id"]
    project = resolved["asset"].get("project", "")
    current_ctx = resolved["context"]
    prev = db.execute(
        "SELECT env_diff FROM retests WHERE finding_key=? ORDER BY id DESC LIMIT 1",
        (finding_key,),
    ).fetchone()
    previous_ctx = json_load(prev["env_diff"], {}).get("context") if prev else None
    diff = _compare_context(previous_ctx, current_ctx)
    code = b.get("case_code") or _case_code_for(resolved["kind"], resolved["ref_text"])
    if code not in CASE_TEMPLATES:
        raise InputError("用例编号无效")
    _, prev_ver = _latest_version(db, project, asset_id, code)
    card_body = {
        field: CASE_TEMPLATES[code].get(field, "") for field in CASE_FIELDS
    }
    card_body.update(
        actualObservation=clean(str(b.get("actual", resolved["actual"]))[:400], 400),
        findingKey=finding_key,
        version=prev_ver + 1,
        context=current_ctx,
        contextDiff=diff,
        noAttackPayload=True,
        recordedAt=now(),
    )
    prev_card_id, _ = _latest_version(db, project, asset_id, code)
    card_id = db.execute(
        """INSERT INTO case_cards(ts,actor,project,asset_id,case_code,title,version,previous_id,state,body)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (now(), actor, project, asset_id, code, CASE_TEMPLATES[code]["title"], prev_ver + 1, prev_card_id, "active", dump(card_body)),
    ).lastrowid
    current_ctx["ruleVersion"] = f"{current_ctx['ruleVersion']}:card-v{prev_ver + 1}"
    dedupe = digest(f"retest|{finding_key}|{current_ctx['configVersion']}|{current_ctx['ruleVersion']}")
    active = db.execute(
        "SELECT * FROM delivery_jobs WHERE dedupe=? AND state IN ('queued','running') ORDER BY id DESC LIMIT 1",
        (dedupe,),
    ).fetchone()
    if active:
        return {
            "ok": True,
            "duplicate": True,
            "case": _card_dict(db.execute("SELECT * FROM case_cards WHERE id=?", (card_id,)).fetchone()),
            "context": current_ctx,
            "diff": diff,
            "job": _job_dict(db, active),
        }
    ts = now()
    retest_result = None
    state, error, result, tasks = "queued", "", {}, []
    if resolved["kind"] == "baseline":
        if b.get("retest_run_id"):
            retest_result = retest.run_retest(
                db,
                actor,
                {
                    "kind": "baseline",
                    "base_run_id": resolved["base_run_id"],
                    "retest_run_id": int(b["retest_run_id"]),
                    "evidence": b.get("evidence", ""),
                    "context": current_ctx,
                    "reviewer": b.get("reviewer", ""),
                    "reviewed_ts": b.get("reviewed_ts", 0),
                    "evidence_missing": bool(b.get("evidence_missing") or b.get("missingEvidence")),
                },
            )
            state = "completed"
            result = retest_result
        elif b.get("trigger", True):
            try:
                scan = baseline_audit.enqueue_scan(db, actor, asset_id, resolved["layer"])
            except InputError as exc:
                raise ImportError(str(exc), {"finding_key": finding_key, "case": code, "diff": diff}) from exc
            tasks = [{"id": scan["id"], "asset_id": asset_id}]
            state = "queued"
            result = {
                "baseRunId": resolved["base_run_id"],
                "scanId": scan["id"],
                "layer": resolved["layer"],
                "context": current_ctx,
                "findingKey": finding_key,
            }
        else:
            later = db.execute(
                "SELECT id FROM baseline_scans WHERE asset_id=? AND layer=? AND id>? AND state='done' ORDER BY id DESC LIMIT 1",
                (asset_id, resolved["layer"], resolved["base_run_id"]),
            ).fetchone()
            if not later:
                raise InputError("尚无同层级后续运行，请勾选立即发起复测")
            retest_result = retest.run_retest(
                db,
                actor,
                {
                    "kind": "baseline",
                    "base_run_id": resolved["base_run_id"],
                    "retest_run_id": later["id"],
                    "evidence": b.get("evidence", ""),
                    "context": current_ctx,
                    "reviewer": b.get("reviewer", ""),
                    "reviewed_ts": b.get("reviewed_ts", 0),
                    "evidence_missing": bool(b.get("evidence_missing") or b.get("missingEvidence")),
                },
            )
            state = "completed"
            result = retest_result
    elif resolved["kind"] == "exposure":
        retest_result = retest.run_retest(
            db,
            actor,
            {
                "kind": "exposure",
                "ref": resolved["ref"],
                "asset_id": asset_id,
                "component": resolved["component"],
                "evidence": b.get("evidence", ""),
                "old_verdict": resolved["old_verdict"],
                "context": current_ctx,
                "reviewer": b.get("reviewer", ""),
                "reviewed_ts": b.get("reviewed_ts", 0),
                "evidence_missing": bool(b.get("evidence_missing") or b.get("missingEvidence")),
            },
        )
        state = "completed"
        result = retest_result
    else:
        retest_result = retest.run_retest(
            db,
            actor,
            {
                "kind": "scanner",
                "finding_id": resolved["finding_id"],
                "evidence": b.get("evidence", ""),
                "old_verdict": resolved["old_verdict"],
                "context": current_ctx,
                "reviewer": b.get("reviewer", ""),
                "reviewed_ts": b.get("reviewed_ts", 0),
                "evidence_missing": bool(b.get("evidence_missing") or b.get("missingEvidence")),
            },
        )
        state = "completed"
        result = retest_result
    job_id = db.execute(
        """INSERT INTO delivery_jobs(ts,actor,project,kind,state,dedupe,total,done,failed,skipped,
           attempts,paused,next_run_at,asset_ids,payload,result,error,updated)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            ts,
            actor,
            project,
            "retest",
            state,
            dedupe,
            1,
            1 if state == "completed" else 0,
            0,
            0,
            1,
            0,
            0,
            dump([asset_id]),
            dump(
                {
                    "finding_key": finding_key,
                    "case_code": code,
                    "context": current_ctx,
                    "evidence": clean(b.get("evidence", ""), 300),
                }
            ),
            dump(result),
            error,
            ts,
        ),
    ).lastrowid
    audit(db, actor, f"从发现点发起复测 · {finding_key} · 用例 {code} v{prev_ver + 1} · 任务 #{job_id} {state}")
    out = {
        "ok": True,
        "duplicate": False,
        "case": _card_dict(db.execute("SELECT * FROM case_cards WHERE id=?", (card_id,)).fetchone()),
        "context": current_ctx,
        "diff": diff,
        "job": _job_dict(db, db.execute("SELECT * FROM delivery_jobs WHERE id=?", (job_id,)).fetchone()),
    }
    if retest_result:
        out["retest"] = retest_result
    return out


def _job_dict(db, row):
    from atlasec.modules.delivery.onboarding import job_dict

    return job_dict(row)


def tick(db, ts=None):
    """Finish queued retest jobs whose baseline scan is terminal."""
    ts = ts or now()
    changed = 0
    for row in db.execute(
        "SELECT * FROM delivery_jobs WHERE kind='retest' AND state='queued' AND paused=0 ORDER BY id"
    ):
        result = json_load(row["result"], {})
        scan_id = result.get("scanId")
        if not scan_id:
            continue
        scan = db.execute("SELECT * FROM baseline_scans WHERE id=?", (scan_id,)).fetchone()
        if not scan or scan["state"] in ("queued", "running"):
            continue
        payload = json_load(row["payload"], {})
        try:
            outcome = retest.run_retest(
                db,
                row["actor"],
                {
                    "kind": "baseline",
                    "base_run_id": result.get("baseRunId"),
                    "retest_run_id": scan_id,
                    "evidence": payload.get("evidence", ""),
                    "context": payload.get("context", {}),
                },
            )
            state = "completed"
            error = ""
            result = outcome
        except InputError as exc:
            state = "failed"
            error = str(exc)[:200]
        db.execute(
            "UPDATE delivery_jobs SET state=?,done=1,failed=?,result=?,error=?,updated=? WHERE id=?",
            (state, 1 if state == "failed" else 0, dump(result), error, ts, row["id"]),
        )
        changed += 1
    return changed


def _disposition_dict(row):
    item = dict(row)
    item["history"] = json_load(item.get("history"), [])
    item["isException"] = item["state"] in EXCEPTIONS
    item["expired"] = bool(
        item["isException"] and item.get("due_at") and item["due_at"] < now()
    )
    return item


def set_disposition(db, actor, b, role=""):
    finding_key = clean(b.get("finding_key", ""), 200)
    if not finding_key:
        raise InputError("请选择发现点")
    state = b.get("state")
    if state not in DISPOSITION_STATES:
        raise InputError("处置状态需为：" + " / ".join(DISPOSITION_STATES))
    row = db.execute("SELECT * FROM dispositions WHERE finding_key=?", (finding_key,)).fetchone()
    old_state = row["state"] if row else ""
    if state != old_state and state not in TRANSITIONS.get(old_state, set()):
        raise InputError(f"处置状态不能从「{old_state or '未登记'}」直接变更为「{state}」")
    project = clean(b.get("project", ""), 100) or (row["project"] if row else "")
    asset_id = clean(b.get("asset_id", ""), 40) or (row["asset_id"] if row else "")
    if not project:
        parts = finding_key.split(":")
        if parts[0] == "exposure" and len(parts) >= 3:
            asset_id = asset_id or parts[2]
        elif parts[0] == "baseline" and len(parts) >= 2:
            asset_id = asset_id or parts[1]
        if asset_id:
            _, assets = config(db)
            project = (assets.get(asset_id) or {}).get("project", "")
    if not project:
        raise InputError("缺少项目归属")
    owner = clean(b.get("owner", row["owner"] if row else ""), 80)
    try:
        due_at = int(b.get("due_at", row["due_at"] if row else 0) or 0)
    except (TypeError, ValueError):
        raise InputError("到期时间需为 Unix 秒")
    note = clean(b.get("note", ""), 300)
    if state in EXCEPTIONS:
        if not owner or not due_at:
            raise InputError("例外状态（已接受风险/误报）必须填写责任人和到期时间")
        if due_at <= now():
            raise InputError("例外到期时间必须晚于当前时间")
    if state == "已修复" and b.get("only_waf"):
        state = "已缓解"
        note = (note + " · 仅 WAF 拦截，保留缓解记录").strip(" ·")
    reviewer = clean(b.get("reviewer", ""), 80)
    reviewed_ts = int(b.get("reviewed_ts") or 0)
    if b.get("review") or state in ("已修复", "误报", "已接受风险", "复发"):
        if not reviewer:
            reviewer = actor
        if not reviewed_ts:
            reviewed_ts = now()
    history = json_load(row["history"], []) if row else []
    history.append(
        {
            "ts": now(),
            "actor": actor,
            "from": old_state,
            "to": state,
            "owner": owner,
            "due_at": due_at,
            "note": note,
            "reviewer": reviewer,
            "reviewed_ts": reviewed_ts,
        }
    )
    ts = now()
    if row:
        db.execute(
            """UPDATE dispositions SET ts=?,actor=?,project=?,asset_id=?,state=?,owner=?,due_at=?,
               reviewer=?,reviewed_ts=?,note=?,updated=?,history=? WHERE finding_key=?""",
            (ts, actor, project, asset_id, state, owner, due_at, reviewer, reviewed_ts, note, ts, dump(history), finding_key),
        )
    else:
        db.execute(
            """INSERT INTO dispositions(ts,actor,project,asset_id,finding_key,state,owner,due_at,reviewer,reviewed_ts,note,updated,history)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (ts, actor, project, asset_id, finding_key, state, owner, due_at, reviewer, reviewed_ts, note, ts, dump(history)),
        )
    audit(db, actor, f"处置状态变更 · {finding_key} · {old_state or '未登记'} → {state}")
    return _disposition_dict(
        db.execute("SELECT * FROM dispositions WHERE finding_key=?", (finding_key,)).fetchone()
    )


def dispositions(db, project="", asset_id="", state=""):
    where, args = "WHERE 1", []
    for col, val in (("project", project), ("asset_id", asset_id), ("state", state)):
        if val:
            where += f" AND {col}=?"
            args.append(val)
    return [
        _disposition_dict(r)
        for r in db.execute(
            f"SELECT * FROM dispositions {where} ORDER BY updated DESC,id DESC", args
        )
    ]


def coverage(db, project="", asset_id=""):
    """Coverage = explicit conclusions / planned applicable checks, deduped by asset/interface/rule."""
    retests = rows(
        db,
        "SELECT * FROM retests WHERE 1"
        + (" AND project=?" if project else "")
        + (" AND asset_id=?" if asset_id else ""),
        ([project] if project else []) + ([asset_id] if asset_id else []),
    )
    seen = {}
    for r in retests:
        key = (r["asset_id"], r["finding_key"], r["kind"])
        seen[key] = r
    total = len(seen)
    concluded = sum(1 for r in seen.values() if r["outcome"] != "复测不完整")
    incomplete = total - concluded
    dispositions_count = db.execute(
        "SELECT COUNT(*) FROM dispositions WHERE 1"
        + (" AND project=?" if project else "")
        + (" AND asset_id=?" if asset_id else ""),
        ([project] if project else []) + ([asset_id] if asset_id else []),
    ).fetchone()[0]
    return {
        "plannedApplicable": total,
        "explicitConclusion": concluded,
        "incomplete": incomplete,
        "excludedNotApplicable": 0,
        "rate": round(concluded / total, 4) if total else None,
        "text": f"{concluded * 100 / total:.1f}%" if total else "不适用",
        "dispositions": dispositions_count,
    }
