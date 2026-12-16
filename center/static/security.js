"use strict";
let secProject = "",
  secAsset = "",
  secData,
  secTabs = { 9: "layers", 10: "xff" },
  secLogView = "issues",
  secLog,
  secLogQuery,
  secBack = [];
const ipLabel = (k) =>
  badge(
    { review: "待复核", unknown: "证据不足", consistent: "取值一致" }[k],
    { review: "amber", consistent: "green" }[k],
  );
const outcomeTotal = (d, k) =>
  d.stats.filter((r) => r.outcome === k).reduce((a, b) => a + b.n, 0);
function addressTable(d) {
  return d.items.length
    ? table(
        ["最近时间", "项目 / 域名", "来源", "结果", "依据", "次数"],
        d.items.map((r) => [
          tm(r.latest),
          esc(r.project) + "<br>" + esc(r.target),
          r.origin === "manual" ? "手工" : "采集",
          ipLabel(r.outcome),
          esc(r.summary),
          r.n,
        ]),
      )
    : '<p class="muted">还没有代理链证据。接入边缘日志或选择域名后导入已脱敏的记录。</p>';
}
function trialTable(d, edit = false) {
  return table(
    ["时间", "接口", "状态", "成功 / 计划", "响应码", "平均 / P95", "说明"],
    d.map((r) => [
      tm(r.ts),
      esc(r.method + " " + r.target.replace(/\/$/, "") + r.path),
      badge(
        {
          queued: "排队中",
          running: "采样中",
          done: "完成",
          stopped: "已停止",
        }[r.state],
        r.state === "done" ? "green" : "blue",
      ),
      r.ok + " / " + r.planned,
      esc(r.codes.join(" · ") || "—"),
      fmt(r.avg, " ms") + " / " + fmt(r.p95, " ms"),
      edit && ["queued", "running"].includes(r.state)
        ? link("停止", "secCancel", r.id)
        : esc(r.reason || "—"),
    ]),
  );
}
function riskList(items) {
  if (!items.length)
    return '<p class="muted">未关联 CVE 或厂商预警。需导入资产审计结果或在漏洞情报库登记评估。</p>';
  return table(
    [
      "公告 / 资产",
      "组件与依据",
      "评估结果",
      "告警级别",
      "CVSS / 风险",
      "利用信息",
      "评估时间",
    ],
    items.map((r) => [
      '<details class="riskText"><summary>' +
        esc(r.ref) +
        "</summary>" +
        esc(r.title || "尚无公开摘要") +
        "<p>" +
        esc(r.fix || "暂无修复建议") +
        "</p></details>" +
        esc(r.target),
      '<div class="riskText">' +
        esc(r.component) +
        "<p>" +
        esc(r.evidence || "未提供依据") +
        "</p></div>",
      badge(
        intelStates[r.status],
        r.status === "confirmed"
          ? "red"
          : r.status === "suspected"
            ? "amber"
            : "",
      ) + (r.withdrawn ? badge("公告已撤回") : ""),
      badge(
        { critical: "严重", warning: "警告", info: "信息" }[r.severity],
        r.severity === "critical" ? "red" : "blue",
      ),
      cvssLabel(r.cvss),
      (r.kev_date ? badge("KEV", "red") + " " : "") +
        "EPSS " +
        esc(epssLabel(r.epss)),
      tm(r.updated),
    ]),
  );
}
function requestRows(data, query, reset = true) {
  secLog = data;
  secLogQuery = query;
  if (reset) secBack = [];
  const scan = data.view === "scan";
  const rows = data.items.map((r, i) => {
    if (scan)
      return [
        link("#" + r.id, "scanReq", r.kind + "/" + r.scan_id + "/" + r.seq),
        tm(r.ts),
        esc(r.target),
        esc(r.kind),
        esc(r.method + " " + r.path),
        statusBadge(r),
        fmt(r.ms, " ms"),
        levelBadge(r.level),
        esc(r.note),
      ];
    const v = r.result;
    return [
      link("#" + r.id, "secLog", i),
      tm(r.ts),
      esc(r.target),
      badge(
        {
          manual_audit: "手工证据",
          audit: "审计证据",
          scheduled: "定期",
          manual: "立即",
          trial: "接口 #" + v.trial,
        }[r.origin],
        "blue",
      ),
      esc(r.method + " " + r.uri),
      v.status
        ? badge(
            v.status,
            v.status < 300 ||
              (v.status === 404 && ["scheduled", "manual"].includes(r.origin))
              ? "green"
              : "amber",
          )
        : esc(v.error || "未收到响应"),
      fmt(v.ms, " ms"),
      esc(v.tls || "—"),
      r.risks?.length
        ? link(
            r.risks[0].ref +
              (r.risks.length > 1 ? " 等 " + r.risks.length + " 条" : ""),
            "secLog",
            i,
          ) +
          " " +
          cvssLabel(r.risks[0].cvss)
        : "未关联",
    ];
  });
  return panel(
    "请求记录 · " + (query.hours || 168) + " 小时",
    tabsBar(
      [
        ["issues", "异常记录"],
        ["scan", "扫描请求"],
        ["all", "全部记录"],
      ],
      data.view || "issues",
      "secLogView",
    ) +
      '<div class="line pad">' +
      (data.log?.mode === "debug"
        ? badge("调试记录中", "amber")
        : "仅保留异常与扫描记录") +
      (me.role === "admin" ? link("记录设置", "secLogMode") : "") +
      "</div>" +
      (rows.length
        ? table(
            [
              "详情",
              "时间",
              "域名",
              "触发",
              "请求 URI",
              "响应",
              "总耗时",
              scan ? "判定" : "TLS",
              scan ? "说明" : "关联公告 / 记录时风险",
            ],
            rows,
          )
        : '<p class="muted">此范围还没有检查记录。首轮结果将由调度器写入。</p>') +
      '<div class="line pad"><p>点击编号查看响应摘要和当时的关联依据。HTTP 200 无法证明应用已接收请求或存在漏洞。</p><div class="actions">' +
      (secBack.length ? btn("上一页", "secPrev") : "") +
      (data.before ? btn("下一页", "secNext") : "") +
      "</div></div>",
    scan
      ? ""
      : '<a href="/api/requests?format=jsonl&amp;' +
          esc(new URLSearchParams(query).toString()) +
          '" download>导出全量 JSONL</a>',
  );
}
function requestDetail(i) {
  const r = secLog.items[i],
    v = r.result;
  modal(
    "检查记录 #" + r.id,
    "<p>" +
      tm(r.ts) +
      " · " +
      esc(r.project) +
      "</p><h3>" +
      esc(r.method + " " + r.target.replace(/\/$/, "") + r.uri) +
      "</h3><p>" +
      (v.status
        ? "HTTP" + (v.http ? "/" + esc(v.http) : "") + "　" + v.status
        : v.sent
          ? "已发送，未收到响应"
          : "未确认发送") +
      " · " +
      fmt(v.ms, " ms") +
      " · DNS " +
      fmt(v.dns, " ms") +
      " · " +
      esc(v.tls || "TLS 未记录") +
      "</p><p>" +
      esc(v.error || v.notes?.join("、") || v.request_id || "") +
      "</p><h3>响应摘要</h3><pre>" +
      esc(JSON.stringify(v.headers || {}, null, 2)) +
      "</pre><h3>" +
      (r.origin.endsWith("audit")
        ? "原审计报告关联的漏洞"
        : "记录时的资产评估") +
      "</h3><p>按项目和资产关联，依据来自评估记录。响应头布尔值表示是否观察到该字段。</p>" +
      riskList(r.risks) +
      (v.exchange ? exchangeView(r, v.exchange) : ""),
  );
}
function secReport(d) {
  return (
    panel(
      "资产风险 · 当前评估",
      riskList(d.assessments),
      link("分层扫描", "secReportScan"),
    ) +
    (d.coverage.length
      ? panel(
          "按类别统计 · 同一公告可跨类",
          table(
            ["分类", "评估数", "待判断", "未关闭", "最近评估"],
            d.coverage.map((c) => [
              esc(c.label),
              c.assessed,
              c.unknown,
              c.active,
              tm(c.latest),
            ]),
          ),
        )
      : "") +
    '<div id="requestRows">' +
    requestRows(d.requests, { project: d.project || "", hours }) +
    "</div>" +
    xffPanel(d.addresses.xff, true) +
    (d.addresses.items.length
      ? panel("防伪造 IP · 日志核验", addressTable(d.addresses))
      : "") +
    (d.trials.length ? panel("接口测试", trialTable(d.trials)) : "")
  );
}
const levelBadge = (lvl) =>
  badge(
    { pass: "通过", warn: "警告", fail: "风险" }[lvl] || lvl,
    { pass: "green", warn: "amber", fail: "red" }[lvl] || "blue",
  );
function retestPanel(d) {
  const items = d.retests || [];
  const body = items.length
    ? table(
        [
          "时间",
          "类型",
          "目标 / 发现",
          "复测前",
          "复测后",
          "复测结论",
          "差异说明",
        ],
        items.map((r) => [
          tm(r.ts),
          badge(
            { baseline: "基线", exposure: "CVE/组件", scanner: "扫描器" }[
              r.kind
            ] || r.kind,
            "blue",
          ),
          esc(r.target) + "<br><small>" + esc(r.finding_key) + "</small>",
          esc(r.old_verdict),
          esc(r.new_verdict),
          badge(
            r.outcome,
            r.outcome === "已修复" || r.outcome === "维持正常"
              ? "green"
              : r.outcome === "复发"
                ? "red"
                : "amber",
          ),
          '<div class="riskText">' +
            esc(r.evidence || JSON.stringify(r.env_diff || {})) +
            "</div>",
        ]),
      )
    : '<p class="muted">暂无可比复测记录。对同一域名再次执行核查、更新 SBOM 修复版本或核验扫描器结果后可点击「对比复测」。</p>';
  return panel("修复前后可比复测记录 (AT-08)", body);
}
function policyPanel(d) {
  const list = d.addresses?.policies || [];
  const eff = d.addresses?.xff?.effective || {};
  const effective = eff.scopeLabel
    ? '<div class="info">当前范围生效：' +
      esc(eff.scopeLabel) +
      (eff.scope === "policy"
        ? " · v" + eff.version + "（#" + eff.id + "）"
        : " · 兼容全局设置") +
      " · " +
      eff.networkCount +
      " 个网段" +
      (eff.conflict
        ? " · " +
          badge("冲突提示", "amber") +
          " " +
          esc((eff.conflicts || []).join("；"))
        : "") +
      "</div>"
    : "";
  const body = list.length
    ? table(
        ["版本", "范围", "可信网段 (CIDR)", "状态", "操作"],
        list.map((p) => [
          "v" + p.version + " · #" + p.id,
          esc(
            p.scopeLabel ||
              [
                p.project || "全部项目",
                p.env || "全部环境",
                p.entry || "全部入口",
              ].join(" / "),
          ),
          '<div class="riskText">' + esc(p.networks) + "</div>",
          badge(p.active ? "生效中" : "已撤销/历史", p.active ? "green" : ""),
          p.active && me.role === "admin"
            ? link("撤销", "secPolicyRevoke", p.id)
            : tm(p.ts),
        ]),
      )
    : '<p class="muted">尚未定义按项目/环境/入口的分级代理策略，当前使用全局默认设置。发布或撤销策略后可点击上方「离线复算」重新校验已保存记录。</p>';
  return panel(
    "版本化可信代理策略（按项目 / 环境 / 入口）",
    effective + body,
    me.role === "admin" ? btn("新增策略", "secPolicyAdd", "", "primary") : "",
  );
}
function nginxAuditPanel(d) {
  const list = d.nginxAudits || [];
  const body = list.length
    ? table(
        ["时间", "配置名", "评分", "风险 / 警告 / 通过", "操作者", "操作"],
        list.map((r, idx) => [
          tm(r.ts),
          esc(r.label),
          badge(r.score + " 分", r.fail ? "red" : r.warn ? "amber" : "green"),
          `${r.fail} / ${r.warn} / ${r.passed}`,
          esc(r.actor),
          link("查看报告", "secNginxDetail", idx),
        ]),
      )
    : '<p class="muted">可粘贴 nginx.conf 或 ip.map，离线检查 CF-Connecting-IP / EO-Client-IP / XFF 伪造风险、私有网段覆盖度、敏感路径与 TRACE 拦截规则。</p>';
  return panel(
    "Nginx / ip.map 静态安全审计",
    body,
    intelEdit() ? btn("粘贴配置审计", "secNginxAudit", "", "primary") : "",
  );
}
function layerView(d, a) {
  if (!a)
    return empty(
      "请选择已登记的域名",
      "可在项目中添加域名，并授权健康检查。",
      btn("项目与域名", "page", 1),
    );
  return (
    keep("scanConsole", scanConsole()) +
    comboPanel(d) +
    '<div class="info line"><span>健康接口 ' +
    esc(a.health_path || "/") +
    "　" +
    projectHealth(a) +
    "</span>" +
    link("XFF 日志", "secXffAsset", a.id) +
    "</div>" +
    '<div class="layerBox">' +
    d.layers
      .map(([k, title, tags], i) =>
        panel(
          "<small>0" + (i + 1) + "</small>　" + title,
          "<p>" +
            [
              "DNS / 标准端口 / TLS 协议实测，CDN 代理链按日志核对",
              "环境配置 (.env / .ssh / .kube) 与服务端信息泄露核查",
              "Nginx / Java / Vue 前端 / PHP / Python 等框架暴露面与组件匹配",
              "备份下载 / XSS / SSTI / 反序列化 / 原型链 / 响应头 + 扫描核对",
            ][i] +
            '</p><div class="secTags">' +
            Object.entries(tags)
              .map(([tag, label]) => {
                const item = d.coverage.find((c) => c.tag === tag);
                return btn(
                  esc(label) +
                    "　" +
                    (item
                      ? item.active + " 未关闭 / " + item.assessed + " 条"
                      : "未覆盖"),
                  "secTag",
                  k + "/" + tag,
                  item?.active ? "riskTag" : "",
                );
              })
              .join("") +
            '</div><div class="actions">' +
            (canEdit() ? btn("扫描本层", "secBaselineLayer", k) : "") +
            link("核对本层关联", "secScope", k) +
            link("查看全库", "secCatalog", k) +
            "</div>",
        ),
      )
      .join("") +
    "</div>" +
    retestPanel(d) +
    panel(
      "漏洞复核队列 · 主动验证 / CVE 组合 / 分层 / 扫描器",
      scannerTable(d),
      intelEdit() ? btn("导入扫描结果", "secScannerImport", "", "primary") : "",
    ) +
    panel("当前资产评估", riskList(d.risks), link("接入报告", "findings"))
  );
}
function trialView(d) {
  const routes = d.routes.filter(
    (r) =>
      (!secProject || r.project === secProject) &&
      (!secAsset || r.asset_id === secAsset),
  );
  return (
    panel(
      "测试环境接口",
      "<p>支持 GET、HEAD、OPTIONS、POST、PUT、PATCH。单任务串行、每秒最多一次，收到非 2xx 即停止。</p>" +
        (routes.length
          ? table(
              ["项目", "域名", "方法", "URI", "最多次数", "操作"],
              routes.map((r) => [
                esc(r.project),
                esc(r.target),
                badge(r.method, "blue"),
                esc(r.path),
                r.repeat ? 10 : 1,
                me.role === "admin"
                  ? btn("开始采样", "secTrial", r.profile, "primary")
                  : "仅管理员",
              ]),
            )
          : '<div class="info">' +
            esc(
              d.routeError ||
                "当前范围无可用接口。部署时在 deploy/test-routes.json 登记隔离测试路由，并对同项目域名授权。",
            ) +
            "</div>"),
      btn("隔离测试与报告", "page", 12) + link("配置示例", "secExample"),
    ) +
    (d.trials.length
      ? panel("最近 7 天 · 接口测试", trialTable(d.trials, me.role === "admin"))
      : "")
  );
}
const labStateText = {
  queued: "排队中",
  running: "验证中",
  done: "完成",
  stopped: "已停止",
  error: "异常",
};
const scannerStatusText = {
  suspected: "待复核",
  confirmed: "已确认",
  dismissed: "已忽略",
};
function labFindingsTable(findings) {
  if (!findings?.length)
    return '<p class="muted">未发现风险或待复核项。未检出不代表漏洞不存在，仍需结合人工复核。</p>';
  return table(
    ["状态", "类别", "检测项", "方法", "证据"],
    findings.map((f) => [
      badge(
        f.state === "risk" ? "风险" : f.state === "review" ? "待复核" : f.state,
        f.state === "risk" ? "red" : "amber",
      ),
      esc(f.category),
      esc(f.item),
      esc(f.technique),
      esc(f.evidence),
    ]),
  );
}
function labRunTable(d) {
  const runs = d.labRuns || [];
  if (!runs.length) return '<p class="muted">尚未执行主动验证任务。</p>';
  return table(
    ["提交时间", "目标 / 类型", "状态", "已发送 / 计划", "摘要", "操作"],
    runs.map((r, idx) => [
      tm(r.ts),
      esc(r.target) +
        "<br>" +
        badge(r.kind === "ip" ? "IP 伪造" : "注入验证", "blue"),
      badge(
        labStateText[r.state] || r.state,
        r.state === "done"
          ? "green"
          : r.state === "error"
            ? "red"
            : r.state === "stopped"
              ? "amber"
              : "blue",
      ),
      taskCell("lab", r.id, "count", r.sent + " / " + r.planned),
      esc(r.summary || r.reason || "—") +
        (r.reason && r.summary ? "<br>" + esc(r.reason) : ""),
      link("请求记录", "scanLog", "lab/" + r.id) +
        (r.findings?.length ? link("查看明细", "secLabDetail", idx) : "") +
        (["queued", "running"].includes(r.state) && me.role === "admin"
          ? " " + link("停止", "secLabCancel", r.id)
          : ""),
    ]),
  );
}
function scannerTable(d) {
  const items = (d.scannerResults || []).filter(
    (r) =>
      (!secProject || r.project === secProject) &&
      (!secAsset || r.asset_id === secAsset),
  );
  const pending = items.filter((r) => r.status === "suspected").length,
    confirmed = items.filter((r) => r.status === "confirmed").length;
  const summary =
    '<div class="info line"><span>共 ' +
    items.length +
    " 条候选证据 · " +
    badge("待复核 " + pending, pending ? "amber" : "") +
    " " +
    badge("已确认漏洞 " + confirmed, confirmed ? "red" : "") +
    '</span><span class="muted">机器判定均为候选，人工复核后方可确认漏洞</span></div>';
  if (!items.length)
    return '<p class="muted">尚无候选证据。主动验证、CVE 组合与分层组合的命中会在此排队，经人工复核后方可确认漏洞；也可导入 Nuclei JSONL 或 ZAP JSON。未检出不代表不存在漏洞。</p>';
  return (
    summary +
    table(
    [
      "最近发现",
      "引擎",
      "资产",
      "规则 / 名称",
      "严重级别",
      "类别",
      "位置 / 参数",
      "状态",
      "操作",
    ],
    items.map((r, idx) => [
      tm(r.last_seen),
      badge(scannerEngineLabel(r.engine), "blue"),
      esc(r.project + " · " + r.target),
      esc(r.rule) + "<br>" + esc(r.name),
      badge(
        { critical: "严重", warning: "警告", info: "信息" }[r.severity] ||
          r.severity,
        r.severity === "critical"
          ? "red"
          : r.severity === "warning"
            ? "amber"
            : "blue",
      ),
      esc(r.category),
      esc(r.location || "—") +
        (r.parameter ? "<br>参数：" + esc(r.parameter) : ""),
      badge(
        scannerStatusText[r.status] || r.status,
        r.status === "confirmed"
          ? "red"
          : r.status === "dismissed"
            ? "green"
            : "amber",
      ),
      link("证据", "secScannerDetail", r.id) +
        (intelEdit()
          ? " " +
            (r.status !== "confirmed"
              ? link("确认", "secScannerReview", r.id + "/confirmed")
              : "") +
            (r.status !== "dismissed"
              ? " " + link("忽略", "secScannerReview", r.id + "/dismissed")
              : "") +
            (r.status !== "suspected"
              ? " " + link("重开", "secScannerReview", r.id + "/suspected")
              : "") +
            " " +
            link("复测判定", "secRetestScanner", r.id)
          : ""),
    ]),
    )
  );
}
const scannerEngineLabel = (engine) =>
  ({
    nuclei: "Nuclei",
    zap: "ZAP",
    "atlas-lab": "主动验证",
    "atlas-combo": "CVE/分层组合",
    "atlas-layer": "分层组合",
    "atlas-baseline": "基线核查",
  })[engine] || engine;
function poolPanel(d) {
  const p = d.cdnPools,
    admin = me.role === "admin";
  return panel(
    "CDN 地址池",
    table(
      ["服务商", "IPv4 / IPv6", "关联资产", "来源", "可信代理", "更新"],
      p.items.map((r) => [
        link(r.label, "secPoolDetail", r.vendor),
        r.v4 + " / " + r.v6,
        r.assets.length,
        esc(r.error || (r.fetched ? tm(r.fetched) : r.note || "内置记录")),
        (r.trust ? "已启用" : "已停用") +
          (admin
            ? link(r.trust ? "停用" : "启用", "secPoolTrust", r.vendor)
            : ""),
        r.pending
          ? "等待同步"
          : p.allowed && r.sources.length && (canEdit() || intelEdit())
            ? link("同步", "secPoolRefresh", r.vendor)
            : "—",
      ]),
    ),
    btn("查询 IP 归属", "secPoolLookup") +
      (admin && p.allowed
        ? btn(p.auto ? "关闭自动同步" : "开启自动同步", "secPoolAuto")
        : ""),
  );
}
function securityBody() {
  const d = secData,
    a = state.assets.find((r) => r.id === secAsset);
  const journal = () =>
    '<div id="requestRows">' + requestRows(secLog, secLogQuery) + "</div>";
  if (page === 9)
    return (
      tabsBar(
        [
          ["layers", "分层扫描"],
          ["journal", "请求记录"],
          ["reports", "报告与复核"],
        ],
        secTabs[9],
        "secTab",
      ) +
      (secTabs[9] === "journal"
        ? journal()
        : secTabs[9] === "reports"
          ? reportsPanel(d)
          : layerView(d, a))
    );
  if (page === 10)
    return (
      '<div class="line pad"><span>' +
      esc(d.proxyError || "可信代理网段 " + d.proxyCount + " 个") +
      '</span><div class="actions">' +
      (me.role === "admin" ? btn("可信代理", "secTrust") : "") +
      btn("规则自测", "secTest") +
      "</div></div>" +
      tabsBar(
        [
          ["xff", "XFF 核验"],
          ["logs", "日志"],
          ["policy", "信任策略"],
          ["cdn", "CDN 地址池"],
          ["nginx", "Nginx 审计"],
        ],
        secTabs[10],
        "secTab",
      ) +
      {
        xff: () => xffPanel(d.addresses.xff),
        logs: () =>
          panel(
            "日志核验",
            addressTable(d.addresses),
            link("请求链路", "accessAll") + link("日志接入", "edge"),
          ),
        policy: () => policyPanel(d),
        cdn: () => poolPanel(d),
        nginx: () => nginxAuditPanel(d),
      }[secTabs[10]]()
    );
  if (page === 11)
    return keep("taskLive", taskLive("trial")) + trialView(d) + journal();
  return (
    keep("taskLive", taskLive("lab")) +
    panel(
      "隔离测试证据",
      "<p>查看 lab-probes.json 对应的历史记录，或导入隔离测试报告进行人工复核。</p>",
      btn("CVE 组合验证", "v3LabOpen", "", "primary"),
    ) +
    panel("最近 7 天的记录", labRunTable(d)) +
    reportsPanel(d)
  );
}
function reportsPanel(d) {
  return (
    panel(
      "漏洞复核队列 · 主动验证 / CVE 组合 / 分层 / 扫描器",
      scannerTable(d),
      btn("隔离证据验证", "v3LabOpen") +
        (intelEdit()
          ? btn("导入扫描结果", "secScannerImport", "", "primary")
          : ""),
    ) + retestPanel(d)
  );
}
async function securityPage() {
  titleActions("");
  const view = page;
  const domains = state.assets.filter(
    (r) =>
      (view === 10 || r.managed) && (!secProject || secProject === r.project),
  );
  let a = domains.find((r) => r.id === secAsset);
  if (!a && view === 9) a = domains[0];
  secAsset = a?.id || "";
  mount(
    $("#content"),
    String(view),
    '<div class="filters"><select aria-label="选择项目" id="secProject"><option value="">全部项目</option>' +
      options(projectChoices(), secProject) +
      '</select><select aria-label="选择域名" id="secAsset">' +
      (view !== 9 ? '<option value="">全部目标</option>' : "") +
      domainOptions(secProject, secAsset, view !== 10) +
      "</select></div>" +
      keep("secBody", skeleton()),
  );
  $("#secProject").onchange = (e) => {
    secProject = e.target.value;
    secAsset = "";
    xffQuery.page = 1;
    securityPage();
  };
  $("#secAsset").onchange = (e) => {
    secAsset = e.target.value;
    xffQuery.page = 1;
    securityPage();
  };
  const root = $("#secBody"),
    query = { project: secProject, asset: secAsset };
  if (view === 10) {
    query.xff_page = xffQuery.page;
    query.xff_size = xffQuery.size;
    for (const k of ["outcome", "origin", "unlinked", "conflict", "rid"])
      if (xffQuery[k]) query["xff_" + k] = xffQuery[k];
  }
  const args = new URLSearchParams(query);

  const done = await fillFrom(
    root,
    String(args),
    async () => {
      const [data, log, combos] = await Promise.all([
        api("security?" + args),
        view === 9 || view === 11
          ? api("requests?" + args + "&view=" + secLogView)
          : null,
        view === 9 ? api("cve-poc/combos?" + args).catch(() => null) : null,
      ]);
      return { data, log, combos };
    },
    ({ data, log, combos }) => {
      secData = data;
      if (combos) secData.combos = combos;
      if (log) {
        secLog = log;
        secLogQuery = { ...query, view: secLogView };
        secBack = [];
      }
      return securityBody();
    },
  );
  if (done) drawLive();
}
async function startScan(assetId, layer) {
  secTabs[9] = "layers";
  scanStarted(assetId, await startScans([assetId], layer));
}
async function securityAction(action, id) {
  const admin = me.role === "admin";
  if (action === "secTab") {
    secTabs[page] = id;
    patch($("#secBody"), securityBody());
    drawLive();
    return;
  }
  async function loadJournal(view) {
    const node = $("#requestRows"),
      query = { ...secLogQuery, view };
    const data = await api("requests?" + new URLSearchParams(query));
    if (node?.isConnected) {
      secLogView = view;
      patch(node, requestRows(data, query));
    }
  }
  if (action === "secLogView") return loadJournal(id);
  if (action === "secLogMode" && admin)
    return modal(
      "请求记录设置",
      '<label>记录方式<select name="mode">' +
        selectItems(
          [
            ["issues", "异常与扫描"],
            ["debug", "全部记录"],
          ],
          secLog.log?.mode,
        ) +
        "</select></label>" +
        '<label>调试时长<select name="hours">' +
        selectItems(
          [
            ["1", "1 小时"],
            ["24", "24 小时"],
            ["168", "7 天"],
            ["0", "手动关闭"],
          ],
          "24",
        ) +
        "</select></label>",
      "保存",
      async (v) => {
        await api("requests/settings", { mode: v.mode, hours: +v.hours });
        dlg.close();
        await loadJournal(secLog.view || "issues");
      },
    );
  if (action === "secPoolLookup")
    return modal(
      "查询 IP 归属",
      '<label>IP 地址<input name="ip" required></label><p id="poolHit"></p>',
      "查询",
      async (v) => {
        const r = await api("cdn-pools?ip=" + encodeURIComponent(v.ip.trim()));
        $("#poolHit").textContent = r.label
          ? r.label + " · " + r.network
          : "未匹配到已收录网段";
      },
    );
  if (action === "secPoolDetail") {
    const r = await api("cdn-pools?vendor=" + encodeURIComponent(id));
    return modal(
      r.label,
      "<p>" +
        esc(r.sources.join(" · ")) +
        "</p><pre>" +
        esc(r.cidrs.join("\n")) +
        "</pre>",
    );
  }
  if (["secPoolAuto", "secPoolRefresh", "secPoolTrust"].includes(action)) {
    const p = secData.cdnPools;
    await api(
      "cdn-pools",
      action === "secPoolAuto"
        ? { auto: !p.auto }
        : action === "secPoolRefresh"
          ? { refresh: id }
          : { vendor: id, trust: !p.items.find((r) => r.vendor === id).trust },
    );
    return securityPage();
  }
  if (action === "secLog") return requestDetail(+id);
  if (action === "secNext" || action === "secPrev") {
    const node = $("#requestRows"),
      prior = secLog,
      back = [...secBack];
    if (action === "secNext") back.push(prior.before);
    else back.pop();
    const data = await api(
      "requests?" +
        new URLSearchParams({ ...secLogQuery, before: back.at(-1) || 0 }),
    );
    if (node?.isConnected && prior === secLog) {
      secBack = back;
      node.innerHTML = requestRows(data, secLogQuery, false);
    }
    return;
  }
  if (action === "secReportScan" || action === "secIntel") {
    secProject =
      action === "secReportScan" ? reportProject : intelQuery.project;
    secAsset = action === "secIntel" ? intelQuery.asset || "" : "";
    page = 9;
    return render();
  }
  if (["secScope", "secCatalog", "secTag"].includes(action)) {
    const [layer, tag] = id.split("/"),
      global = action === "secCatalog";
    intelQuery = {
      page: 1,
      project: global ? "" : secProject,
      asset: global ? "" : secAsset,
      layer,
      tag: tag || "",
      q: "",
      tab: "all",
    };
    page = 8;
    return render();
  }

  if (["secStart", "secOpen", "secBaselineLayer"].includes(action)) {
    const selected = action === "secBaselineLayer" ? secAsset : id;
    const a = state.assets.find((r) => r.id === selected && r.managed);
    if (!a) throw Error("请先登记域名");
    secTabs[9] = "layers";
    if (action === "secOpen") return scanStarted(a.id, "");
    return startScan(a.id, action === "secBaselineLayer" ? id : "all");
  }
  if (action === "secBatchScan") {
    const picked = all("[name=selected]:checked").map((x) => x.value);
    const ids = picked.length
      ? picked
      : state.assets
          .filter(
            (r) =>
              r.managed &&
              r.approved &&
              r.enabled &&
              (!currentProject || r.project === currentProject),
          )
          .map((r) => r.id);
    if (!ids.length) throw Error("请先勾选需要扫描的已授权域名");

    toast(await startScans(ids, "all"));
    return;
  }
  if (action === "secTest") {
    const { cases } = await api("ip-audit/self-test");
    return modal(
      "本地规则自测 · " +
        cases.filter((r) => r.ok).length +
        " / " +
        cases.length,
      "<p>仅验证内置判断规则，不能证明生产域名已防护。</p>" +
        table(
          ["样本", "预期", "实际", "自测"],
          cases.map((r) => [
            esc(r.label),
            ipLabel(r.expected),
            ipLabel(r.actual),
            badge(r.ok ? "通过" : "失败", r.ok ? "green" : "red"),
          ]),
        ),
    );
  }
  if (action === "secTrust" && admin)
    return modal(
      "全局可信代理",
      '<label>可信直连代理 CIDR，每行一个<textarea name="networks">' +
        esc(secData.proxies.join("\n")) +
        '</textarea></label><label class="check"><input name="inherit" type="checkbox">恢复部署环境中的 TRUSTED_PROXIES</label><p>仅对之后接收的日志生效。列表为空时无法判定。</p>',
      "保存",
      async (v) => {
        await api("ip-audit/settings", {
          networks: v.networks,
          inherit: !!v.inherit,
        });
        dlg.close();
        securityPage();
      },
    );
  if (action === "secImport") return xffImport();
  if (action === "secXffAsset" || action === "secXffReport") {
    const asset = state.assets.find((r) => r.id === id);
    secProject = asset ? asset.project : reportProject || "";
    secAsset = asset?.id || "";
    secTabs[10] = "xff";
    page = 10;
    return render();
  }
  if (action === "secExample")
    return modal(
      "登记隔离测试接口",
      "<p>使用部署文件 deploy/test-routes.json，域名和项目需与授权记录一致。写入类接口还需预设固定的 json 对象。仅为可重复调用的测试接口启用 repeat_safe。</p><pre>" +
        esc(
          JSON.stringify(
            [
              {
                sandbox: true,
                project: "测试",
                domain: "stage.example.org",
                method: "GET",
                path: "/health",
                repeat_safe: true,
              },
            ],
            null,
            2,
          ),
        ) +
        "</pre>",
    );
  if (action === "secTrial") {
    const route = secData.routes.find((r) => r.profile === id);
    return modal(
      "确认低频接口采样",
      "<p>" +
        esc(route.method + " " + route.target.slice(0, -1) + route.path) +
        '</p><label>采样次数<select name="count">' +
        options(route.repeat ? ["1", "5", "10"] : ["1"], "1") +
        '</select></label><label class="check"><input name="confirm" type="checkbox" required>我确认该接口为获准的隔离测试环境，已核对方法和预设请求内容。</label>',
      "提交采样",
      async (v) => {
        await api("trials", {
          profile: id,
          count: +v.count,
          confirmed: !!v.confirm,
        });
        dlg.close();
        securityPage();
      },
    );
  }
  if (action === "secCancel") {
    await api("trials", { cancel: +id });
    securityPage();
  }
  if (action === "secNginxAudit") {
    modal(
      "Nginx / ip.map 配置静态安全审计",
      '<div class="grid"><label class="full">配置名称<input name="label" maxlength="80" value="nginx.conf"></label><label class="full">粘贴 nginx.conf / ip.map 内容<textarea name="text" required placeholder="粘贴 server {}、location、if ($uri ...) 或 map $http_cf_connecting_ip ... 配置"></textarea></label><p class="full">离线静态审计：检查 IP 伪造风险（CF-Connecting-IP / EO-Client-IP / XFF 是否绑定 set_real_ip_from）、内网段覆盖度、敏感路径拦截、TRACE 禁用及 TLS/安全头配置。</p></div>',
      "开始静态审计",
      async (v) => {
        const res = await api("nginx-audit", { label: v.label, text: v.text });
        dlg.close();
        await securityPage();
        showNginxReport(res);
      },
    );
    const fillBtn = document.createElement("button");
    fillBtn.type = "button";
    fillBtn.className = "link";
    fillBtn.textContent = "填入示例配置";
    fillBtn.onclick = () => {
      $("#modal").elements.text.value = secData.nginxSample || "";
    };
    $("#modal footer").prepend(fillBtn);
    return;
  }
  if (action === "secNginxDetail") {
    const item = (secData.nginxAudits || [])[+id];
    if (item) showNginxReport(item);
    return;
  }
  if (action === "secPolicyAdd" && admin) {
    const publish = async (v) => {
      const res = await api("ip-audit/policies", v);
      dlg.close();
      securityPage();
      toast(
        "已发布策略 v" +
          res.version +
          (res.conflicts && res.conflicts.length
            ? " · " + res.conflicts.join("；")
            : "，可执行「离线复算」核对存量日志"),
      );
    };
    return modal(
      "新增可信代理策略",
      '<div class="grid"><label>项目（留空通配）<input name="project" maxlength="100" value="' +
        esc(secProject) +
        '"></label><label>环境（如 prd / stg，留空通配）<input name="env" maxlength="60"></label><label class="full">入口标识（如 ingress / gateway，留空通配）<input name="entry" maxlength="100"></label><label class="full">可信代理 CIDR（逗号或换行分隔）<textarea name="networks" required placeholder="10.0.0.0/8&#10;172.16.0.0/12"></textarea></label><p class="full">匹配优先级：明确指定项目+环境+入口 > 部分通配 > 全局设置。保存后自动递增版本号；发布前会提示同范围替换、更窄范围覆盖或同优先级重叠等冲突。</p></div>',
      "预览冲突并发布",
      async (v) => {
        const pre = await api("ip-audit/policies", { ...v, preview: true });
        if (pre.conflicts && pre.conflicts.length) {
          return modal(
            "策略冲突提示 · " + esc(pre.scopeLabel || ""),
            "<p>发布前请确认以下影响：</p><ul>" +
              pre.conflicts.map((x) => "<li>" + esc(x) + "</li>").join("") +
              "</ul>",
            "确认发布",
            async () => publish(v),
          );
        }
        await publish(v);
      },
    );
  }
  if (action === "secPolicyRevoke" && admin) {
    const res = await api("ip-audit/policies", { revoke: +id });
    securityPage();
    toast(
      "已撤销策略 #" +
        res.revoked +
        (res.conflicts && res.conflicts.length
          ? " · " + res.conflicts.join("；")
          : "，可执行「离线复算」重新判定关联记录"),
    );
    return;
  }
  if (action === "secXffFilter") {
    const [key, ...rest] = String(id).split(":");
    const value = rest.join(":");
    if (["outcome", "origin", "unlinked", "conflict", "rid"].includes(key)) {
      xffQuery[key] = value;
      xffQuery.page = 1;
      securityPage();
    }
    return;
  }
  if (action === "secXffPage") {
    xffQuery.page = Math.max(1, +id || 1);
    securityPage();
    return;
  }
  if (action === "secXffRecompute") {
    const res = await api("ip-audit/recompute", {
      project: secProject,
      asset: secAsset,
      hours: 168,
    });
    securityPage();
    toast(
      `离线复算完成（仅脱敏证据）：共 ${res.total} 条 · 重算 ${res.updated} · 判定变化 ${res.changed} · 需重导原始日志 ${res.requires_reimport} · 未变 ${res.unchanged}`,
    );
    return;
  }
  if (action === "secRetestBaseline") {
    const res = await api("retest", {
      kind: "baseline",
      base_run_id: +id,
      trigger: true,
    });
    securityPage();
    toast(
      res.queued
        ? "已发起新一轮同层级基线核查，完成后再次点击即可对比"
        : `基线复测结论：${res.outcome}（${res.old_verdict} → ${res.new_verdict}）`,
    );
    return;
  }
  if (action === "secRetestScanner") {
    const res = await api("retest", { kind: "scanner", finding_id: +id });
    securityPage();
    toast(
      `扫描发现复测结论：${res.outcome}（${res.old_verdict} → ${res.new_verdict}）`,
    );
    return;
  }
  if (action === "secLabDetail") {
    const run = (secData.labRuns || [])[+id];
    if (!run) return;
    return modal(
      "主动验证明细 · " + run.target + " #" + run.id,
      "<p>" +
        tm(run.ts) +
        " · " +
        labKindBadge(run.kind) +
        " · 已发送 " +
        run.sent +
        " / 计划 " +
        run.planned +
        " · " +
        esc(run.summary || "—") +
        (run.reason ? "　·　" + esc(run.reason) : "") +
        "</p>" +
        labFindingsTable(run.findings || []),
    );
  }
  if (action === "secLabCancel") {
    await api("lab-probes", { cancel: +id });
    securityPage();
    return;
  }
  if (action === "secScannerImport") {
    return modal(
      "导入 Nuclei / OWASP ZAP 结果",
      '<div class="grid"><label>扫描引擎<select name="engine">' +
        options(["nuclei", "zap"], "nuclei") +
        '</select></label><label class="full">结果内容<textarea name="content" required placeholder="Nuclei JSONL（每行一个 JSON）或 JSON 数组；ZAP 传统 JSON 报告"></textarea></label><p class="full">仅保留规则、级别、脱敏位置与摘要文本；请求/响应正文、攻击载荷、Cookie 与凭据不会入库。结果按已授权域名匹配资产，默认标记为待复核。</p></div>',
      "导入并复核线索",
      async (v) => {
        const res = await api("scanner-import", {
          engine: v.engine,
          content: v.content,
        });
        dlg.close();
        securityPage();
        toast(
          "已导入：新增 " +
            res.accepted +
            " · 更新 " +
            res.updated +
            " · 忽略 " +
            res.ignored,
        );
      },
    );
  }
  if (action === "secScannerDetail") {
    const item = (secData.scannerResults || []).find((r) => r.id === +id);
    if (!item) return;
    return modal(
      "扫描结果证据 · " + item.name,
      "<p>" +
        tm(item.last_seen) +
        " · " +
        esc(item.engine) +
        " · " +
        esc(item.rule) +
        " · " +
        esc(item.target) +
        "</p><p>位置：" +
        esc(item.location || "—") +
        (item.parameter ? "　参数：" + esc(item.parameter) : "") +
        "</p><p>分类：" +
        esc(item.category) +
        "　级别：" +
        esc(item.raw_severity || item.severity) +
        "　状态：" +
        esc(scannerStatusText[item.status] || item.status) +
        "</p><h3>证据摘要</h3><p>" +
        esc(item.evidence || "未提供摘要") +
        "</p>" +
        (item.tags?.length
          ? "<p>标签：" + esc(item.tags.join("、")) + "</p>"
          : "") +
        '<p class="muted">原始请求与响应正文未保存；扫描结果需结合人工验证确认，不代表资产已确认存在漏洞。</p>',
    );
  }
  if (action === "secScannerReview") {
    const [findingId, status] = id.split("/");
    await api("scanner-review", { id: +findingId, status });
    securityPage();
    return;
  }
  if (action === "secComboRun") {
    const [kind, comboId] = id.split("/");
    const cat = (secData.combos && secData.combos.catalog) || { cve: [], layers: [] };
    const combo = (kind === "cve" ? cat.cve : cat.layers).find((c) => c.id === comboId);
    const a = state.assets.find((r) => r.id === secAsset && r.managed);
    if (!a) throw Error("请先登记并选择域名");
    const steps = (combo?.steps || []).map((s) => s.label).join(" → ");
    modal(
      "一键组合扫描 · " + (combo?.name || comboId),
      "<p>目标：<b>" +
        esc(a.target) +
        "</b></p><p>组合环节：" +
        esc(steps || "—") +
        "</p><p class=\"note\">将在 L2 授权范围内发送只读检测载荷。命中项仅作为<b>候选证据</b>进入复核队列，<b>人工复核后方可确认漏洞</b>；不执行利用、不做真实串联复现。</p>" +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认该目标已获书面授权，且仅发送非破坏性检测请求。</label>',
      "确认并开始组合扫描",
      async (v) => {
        if (!v.confirm) throw Error("请先确认授权");
        const res = await api("cve-poc/combos/run", {
          kind,
          combo_id: comboId,
          asset_id: a.id,
          confirmed: true,
        });
        toast("已提交组合扫描：" + (res.combo || comboId) + "（计划 " + res.planned + " 个请求）");
        securityPage();
      },
    );
    return;
  }
  if (action === "secComboStop") {
    await api("cve-poc/combos/stop", { id: +id });
    securityPage();
    return;
  }
  if (action === "secComboDetail") {
    const item = await api("cve-poc/combos/" + +id);
    showComboDetail(item);
    return;
  }
}
function showComboDetail(item) {
  const r = item.result || {},
    steps = r.steps || [];
  modal(
    "组合扫描详情 · " + esc(item.title),
    '<div class="line"><span>目标 ' +
      esc(item.target) +
      "</span><span>" +
      (comboConclusion[item.conclusion]
        ? badge(...comboConclusion[item.conclusion])
        : esc(item.state)) +
      "</span></div>" +
      (r.statement ? '<p class="note">' + esc(r.statement) + "</p>" : "") +
      (steps.length
        ? table(
            ["环节", "检测项", "参数", "状态", "证据"],
            steps.map((s) => [
              esc(s.label),
              esc(s.type),
              esc(s.parameter || "—"),
              badge(...(comboStepState[s.state] || [s.state, "blue"])),
              esc((s.evidence || []).join("；") || "—"),
            ]),
          )
        : '<p class="muted">' + esc(item.summary || item.reason || "无结果") + "</p>") +
      '<p class="muted">命中项已进入「报告与复核」队列，请在那里人工复核后确认漏洞或标记误报。</p>',
  );
}
function labKindBadge(kind) {
  return badge(kind === "ip" ? "IP 伪造" : "注入验证", "blue");
}
function showNginxReport(r) {
  modal(
    "Nginx 静态审计报告 · " + r.label + " (" + r.score + " 分)",
    "<p>" +
      tm(r.ts) +
      " · 风险 " +
      r.fail +
      " · 警告 " +
      r.warn +
      " · 通过 " +
      r.passed +
      "</p>" +
      table(
        ["类别", "审计项", "级别", "说明", "加固建议"],
        (r.findings || []).map((f) => [
          esc(f.category),
          esc(f.item),
          levelBadge(f.level),
          esc(f.detail),
          esc(f.fix || "—"),
        ]),
      ),
  );
}
