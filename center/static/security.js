"use strict";
let secProject = "",
  secAsset = "",
  secData,
  secWait,
  secTimer,
  secLog,
  secLogQuery,
  secBack = [];
const selectItems = (entries, value) =>
  entries
    .map(
      ([key, label]) =>
        '<option value="' +
        esc(key) +
        '" ' +
        (key === value ? "selected" : "") +
        ">" +
        esc(label) +
        "</option>",
    )
    .join("");
function domainOptions(project, id, managed = false) {
  return selectItems(
    state.assets
      .filter(
        (a) => (!managed || a.managed) && (!project || a.project === project),
      )
      .map((a) => [a.id, a.target + (a.name ? " · " + a.name : "")]),
    id,
  );
}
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
function cvssLabel(n) {
  return n == null
    ? "未评分"
    : badge(
        n.toFixed(1) +
          " · " +
          (n >= 9
            ? "严重"
            : n >= 7
              ? "高"
              : n >= 4
                ? "中"
                : n > 0
                  ? "低"
                  : "无"),
        n >= 9 ? "red" : n >= 7 ? "amber" : "blue",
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
  const rows = data.items.map((r, i) => {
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
        ? badge(v.status, v.status < 300 ? "green" : "amber")
        : esc(v.error || "未收到响应"),
      fmt(v.ms, " ms"),
      esc(v.tls || "—"),
      r.risks.length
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
            "TLS",
            "关联公告 / 记录时风险",
          ],
          rows,
        )
      : '<p class="muted">此范围还没有检查记录。首轮结果将由调度器写入。</p>') +
      '<div class="line pad"><p>点击编号查看响应摘要和当时的关联依据。HTTP 200 无法证明应用已接收请求或存在漏洞。</p><div class="actions">' +
      (secBack.length ? btn("上一页", "secPrev") : "") +
      (data.before ? btn("下一页", "secNext") : "") +
      "</div></div>",
    '<a href="/api/requests?format=jsonl&amp;' +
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
      riskList(r.risks),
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
    xffPanel(d.addresses.xff,true)+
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
function baselinePanel(d, a) {
  const scans = d.baselineScans || [];
  const latestDone = scans.find((s) => s.state === "done" && s.findings?.length);
  const layerNameMap = {
    network: "L3/L4 网络·CDN",
    platform: "L5 系统·K8s",
    runtime: "L6 中间件·框架",
    web: "L7 Web安全",
  };
  const inlineFindings = latestDone
    ? "<h3>最新完成扫描明细（" +
      esc(latestDone.layerLabel || "全局扫描") +
      " · " +
      esc(latestDone.summary) +
      "）</h3>" +
      table(
        ["层级", "分类", "检查项", "结果", "实际响应", "结论与建议"],
        [...latestDone.findings]
          .sort(
            (x, y) =>
              ({ fail: 0, warn: 1, pass: 2 }[x.level] ?? 9) -
              ({ fail: 0, warn: 1, pass: 2 }[y.level] ?? 9),
          )
          .map((f) => [
            badge(layerNameMap[f.layer] || f.layer, "blue"),
            esc(f.category),
            esc(f.item),
            levelBadge(f.level),
            esc(f.actual),
            esc(f.detail),
          ]),
      )
    : "";
  const body =
    (scans.length
      ? table(
          ["时间", "层级", "目标", "状态", "摘要", "通过 / 警告 / 风险", "操作"],
          scans.map((r, idx) => [
            tm(r.ts),
            badge(r.layerLabel || r.layer || "全局", "blue"),
            esc(r.target),
            badge(
              { queued: "排队中", running: "扫描中", done: "完成", error: "失败" }[r.state] || r.state,
              r.state === "done" ? (r.fail ? "red" : "green") : r.state === "error" ? "amber" : "blue",
            ),
            esc(r.summary),
            `${r.passed} / ${r.warn} / ${r.fail}`,
            (r.findings?.length ? link("全部明细", "secBaselineDetail", idx) : "—") +
              (r.findings?.length && r.state === "done" && intelEdit()
                ? "　" + link("对比复测", "secRetestBaseline", r.id)
                : ""),
          ]),
        )
      : '<p class="muted">尚未运行扫描。点击上方「全局扫描」或任意层级按钮，即可立即检查网络/TLS、Kubernetes、前后端框架、Web 安全及 CDN/IP 伪造边界。</p>') +
    inlineFindings;
  return panel(
    "全局与分层安全扫描结果",
    body,
    canEdit() && a ? btn("立即全局扫描", "secBaselineRun", a.id, "primary") : "",
  );
}
function retestPanel(d) {
  const items = d.retests || [];
  const body = items.length
    ? table(
        ["时间", "类型", "目标 / 发现", "复测前", "复测后", "复测结论", "差异说明"],
        items.map((r) => [
          tm(r.ts),
          badge({ baseline: "基线", exposure: "CVE/组件", scanner: "扫描器" }[r.kind] || r.kind, "blue"),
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
          esc(p.scopeLabel || [p.project || "全部项目", p.env || "全部环境", p.entry || "全部入口"].join(" / ")),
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
      "可在项目中添加域名，并授权首页检查。",
      btn("项目与域名", "page", 1),
    );
  const waiting = secWait?.id === a.id && !(a.ts > secWait.previous);
  const summary = waiting
    ? Date.now() - secWait.start < 35000
      ? "等待本轮扫描结果，以下为上次记录"
      : "暂未收到新结果，请检查调度器"
    : a.error || a.notes?.join("、") || "最近检查 " + tm(a.ts);
  return (
    '<div class="info line"><div>' +
    projectHealth(a) +
    "　" +
    esc(summary) +
    '</div><div class="actions">' +
    (canEdit()
      ? btn("全局扫描 (L3–L7 + IP边界)", "secStart", a.id, "primary") +
        btn("L3/L4 网络", "secBaselineLayer", "network") +
        btn("L5 系统与环境", "secBaselineLayer", "platform") +
        btn("Kubernetes", "secBaselineLayer", "k8s") +
        btn("L6 中间件/框架", "secBaselineLayer", "runtime") +
        btn("L7 Web安全", "secBaselineLayer", "web") +
        btn("CDN / IP伪造核查", "secBaselineLayer", "cdn")
      : "") +
    link("XFF 日志", "secXffAsset", a.id) +
    "</div></div>" +
    '<div class="cards">' +
    card("DNS 耗时", fmt(a.dns, " ms"), "最近一次解析", 0, "blue") +
    card(
      "TLS",
      esc(a.tls || "—"),
      "证书剩余 " + fmt(days(a), " 天"),
      2,
      "blue",
    ) +
    card(
      "首页响应",
      a.status || "—",
      "GET / · " + fmt(a.ms, " ms"),
      1,
      "green",
    ) +
    card(
      "关联评估",
      d.risks.length,
      "已确认 " +
        d.risks.filter((r) => r.status === "confirmed").length +
        " 条",
      5,
      "amber",
    ) +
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
    baselinePanel(d, a) +
    retestPanel(d) +
    panel(
      "外部扫描结果 · Nuclei / OWASP ZAP",
      scannerTable(d),
      intelEdit() ? btn("导入扫描结果", "secScannerImport", "", "primary") : "",
    ) +
    panel("当前资产评估", riskList(d.risks), link("接入报告", "findings"))
  );
}
function cdnNodePanel(d) {
  const nodes = d.cdnNodes || [];
  const catalog = d.cdnCatalog || [];
  const nodeTable = nodes.length
    ? table(
        ["名称 / 厂商", "范围", "虚拟 DNS 节点 IP", "节点 Host", "自动真实 IP 头", "状态", "操作"],
        nodes.map((n) => [
          esc(n.name) + "<br><small>" + esc(n.vendorLabel || n.vendor) + "</small>",
          esc(n.project || "全部项目"),
          esc(n.connect_ip || "—"),
          esc(n.node_host || "—"),
          "<code>" + esc((n.headers || []).join("、")) + "</code>",
          badge(n.enabled ? "已启用" : "已停用", n.enabled ? "green" : ""),
          me.role === "admin"
            ? link(n.enabled ? "停用" : "启用", "secCdnToggle", n.id) +
              " " +
              link("删除", "secCdnDel", n.id)
            : "仅管理员",
        ]),
      )
    : '<p class="muted">尚未添加自定义 CDN 节点。添加后可在授权隔离环境中通过虚拟 DNS 绑定节点 IP 并自动附带对应真实 IP 头探测。</p>';
  const presetTable = catalog.length
    ? "<details><summary>内置常见 CDN 厂商与真实 IP 头规则库（" +
      catalog.length +
      " 家）</summary>" +
      table(
        ["厂商", "真实 IP 头", "边缘域名模式", "操作"],
        catalog.map((c) => [
          esc(c.label),
          "<code>" + esc((c.headers || []).join("、")) + "</code>",
          "<code>" + esc(c.host_hint || "—") + "</code>",
          me.role === "admin"
            ? link("快速添加节点", "secCdnPreset", c.vendor) +
              (c.cidrs ? " " + link("同步网段为代理策略", "secCdnSync", c.vendor) : "")
            : "—",
        ]),
      ) +
      "</details>"
    : "";
  return panel(
    "常见 CDN 节点与虚拟 DNS 绑定库",
    nodeTable + presetTable,
    me.role === "admin" ? btn("添加 CDN 节点", "secCdnAdd", "", "primary") : "",
  );
}
function ipView(d) {
  return (
    '<div class="info line"><span>' +
    esc(d.proxyError || "已配置 " + d.proxyCount + " 个可信代理网段") +
    "　·　" +
    (d.edge ? "已配置采集令牌" : "未配置采集令牌") +
    "　·　此处可管理 CDN 厂商网段与转发日志边界，并在「分层扫描」直接执行全层与 IP 伪造边界核查" +
    '</span><div class="actions">' +
    btn("前往分层扫描", "page", 9) +
    (me.role === "admin" ? btn("可信代理", "secTrust") : "") +
    (intelEdit() ? btn("Nginx / ip.map 审计", "secNginxAudit") : "") +
    btn("规则自测", "secTest") +
    "</div></div>" +
    cdnNodePanel(d) +
    xffPanel(d.addresses.xff) +
    policyPanel(d) +
    panel(
      "防伪造 IP · 日志核验",
      "<p>只分析现有请求日志。规则自测使用内置样本，不向域名发送伪造请求。</p>" +
        addressTable(d.addresses),
      link("请求链路", "accessAll") +
        link("日志接入", "edge"),
    ) +
    nginxAuditPanel(d)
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
      link("配置示例", "secExample"),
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
function labProfileTable(d) {
  const profiles = (d.labProfiles || []).filter(
    (p) =>
      (!secProject || p.project === secProject) &&
      (!secAsset || p.asset_id === secAsset),
  );
  if (!profiles.length)
    return (
      '<div class="info">' +
      esc(
        d.labError ||
          "尚无已授权的实验室接口。部署时在 deploy/lab-probes.json 登记隔离测试路由、查询/表单/JSON 字段与登录态环境变量引用。",
      ) +
      "</div>"
    );
  return table(
    ["项目 / 域名", "名称与接口", "枚举参数", "URI / CDN 节点 Host", "登录态", "操作"],
    profiles.map((p) => [
      esc(p.project) + "<br>" + esc(p.target),
      esc(p.name) + "<br><code>" + esc(p.method + " " + p.path) + "</code>",
      p.paramCount +
        " 个" +
        (p.paramCount ? "<br>" + esc(p.paramNames.join("、")) : ""),
      esc((p.uriParams || []).join("、") || "默认") +
        (p.cdnHosts?.length
          ? "<br>节点：" +
            esc(p.cdnHosts.join("、")) +
            (p.virtualDnsCount ? "（虚拟 DNS " + p.virtualDnsCount + " 个）" : "")
          : ""),
      p.hasLogin
        ? badge("登录后", "green")
        : p.hasHeaders
          ? badge("认证头", "green")
          : "无",
      me.role === "admin"
        ? (p.ipEnabled
            ? btn("IP 伪造", "secLabRun", p.profile + "/ip")
            : "") +
            " " +
            (p.paramCount
              ? btn("注入验证", "secLabRun", p.profile + "/input")
              : "")
        : "仅管理员",
    ]),
  );
}
function labRunTable(d) {
  const runs = d.labRuns || [];
  if (!runs.length)
    return '<p class="muted">尚未执行主动验证任务。</p>';
  return table(
    ["提交时间", "目标 / 类型", "状态", "已发送 / 计划", "摘要", "操作"],
    runs.map((r, idx) => [
      tm(r.ts),
      esc(r.target) + "<br>" + badge(r.kind === "ip" ? "IP 伪造" : "注入验证", "blue"),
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
      r.sent + " / " + r.planned,
      esc(r.summary || r.reason || "—") +
        (r.reason && r.summary ? "<br>" + esc(r.reason) : ""),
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
  if (!items.length)
    return '<p class="muted">尚无外部扫描器结果。可由隔离执行器提交 Nuclei JSONL 或 ZAP JSON，或由分析员导入脱敏摘要。原始请求/响应不会被保存。</p>';
  return table(
    ["最近发现", "引擎", "资产", "规则 / 名称", "严重级别", "类别", "位置 / 参数", "状态", "操作"],
    items.map((r, idx) => [
      tm(r.last_seen),
      badge(r.engine === "nuclei" ? "Nuclei" : "ZAP", "blue"),
      esc(r.project + " · " + r.target),
      esc(r.rule) + "<br>" + esc(r.name),
      badge(
        { critical: "严重", warning: "警告", info: "信息" }[r.severity] || r.severity,
        r.severity === "critical" ? "red" : r.severity === "warning" ? "amber" : "blue",
      ),
      esc(r.category),
      esc(r.location || "—") + (r.parameter ? "<br>参数：" + esc(r.parameter) : ""),
      badge(
        scannerStatusText[r.status] || r.status,
        r.status === "confirmed" ? "red" : r.status === "dismissed" ? "green" : "amber",
      ),
      link("证据", "secScannerDetail", idx) +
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
  );
}
function labView(d) {
  return (
    '<div class="info line"><span>仅对配置声明的隔离授权域名发送低频单线程请求；绑定虚拟 DNS 将直接连接所选公网 CDN 节点 IP 并保持目标域名 Host 与 SNI。检测结果仅作为证据候选，需人工复核。</span></div>' +
    cdnNodePanel(d) +
    panel(
      "IP 伪造主动验证与输入注入验证",
      "<p>向沙箱接口发送伪造 X-Forwarded-For / CF-Connecting-IP 等头、URI IP 参数及已关联 CDN 节点的虚拟 DNS 绑定请求，检测是否可跳过 IP 访问限制、回源隔离或回显伪造地址；并对查询、表单与 JSON 参数逐项验证 SQL 注入、XSS、模板注入、路径遍历与命令注入。</p>" +
        labProfileTable(d),
      link("配置示例", "secLabExample"),
    ) +
    panel("最近 7 天 · 主动验证记录", labRunTable(d)) +
    panel(
      "扫描引擎结果 · Nuclei / OWASP ZAP",
      scannerTable(d),
      intelEdit() ? btn("导入扫描结果", "secScannerImport", "", "primary") : "",
    )
  );
}
async function securityPage() {
  clearTimeout(secTimer);
  const view = page;
  const domains = state.assets.filter(
    (r) =>
      (view === 10 || r.managed) && (!secProject || secProject === r.project),
  );
  let a = domains.find((r) => r.id === secAsset);
  if (!a && view === 9) a = domains[0];
  secAsset = a?.id || "";
  $("#content").innerHTML =
    '<div class="filters"><select aria-label="选择项目" id="secProject"><option value="">全部项目</option>' +
    options(projectChoices(), secProject) +
    '</select><select aria-label="选择域名" id="secAsset">' +
    (view !== 9 ? '<option value="">全部目标</option>' : "") +
    domainOptions(secProject, secAsset, view !== 10) +
    '</select></div><div id="secBody">正在读取检查记录…</div>';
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
  try {
    const [d, log] = await Promise.all([
      api("security?" + args),
      view === 10 || view === 12 ? null : api("requests?" + args),
    ]);
    if (!root.isConnected) return;
    secData = d;
    root.innerHTML =
      (view === 9
        ? layerView(d, a)
        : view === 10
          ? ipView(d)
          : view === 12
            ? labView(d)
            : trialView(d)) +
      (log && (view === 11 || a)
        ? '<div id="requestRows">' + requestRows(log, query) + "</div>"
        : "");
    if (
      (view === 9 &&
        ((secWait?.id === a?.id &&
          secWait &&
          !(a.ts > secWait.previous) &&
          Date.now() - secWait.start < 35000) ||
          (d.baselineScans || []).some((s) =>
            ["queued", "running"].includes(s.state),
          ))) ||
      (view === 11 &&
        d.trials.some((t) => ["queued", "running"].includes(t.state))) ||
      (view === 12 &&
        d.labRuns.some((t) => ["queued", "running"].includes(t.state)))
    ) {
      secTimer = setTimeout(() => {
        if (root.isConnected && !dlg.open)
          reload().catch((e) => toast(e.message));
      }, 2000);
    }
  } catch (e) {
    if (root.isConnected) root.textContent = e.message;
  }
}

async function securityAction(action, id) {
  const admin = me.role === "admin";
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
  if (action === "secStart" || action === "secOpen") {
    const a = state.assets.find((r) => r.id === id && r.managed);
    if (!a) throw Error("请先登记域名");
    function openScan(start) {
      secProject = a.project;
      secAsset = a.id;
      page = 9;
      if (start) secWait = { id: a.id, previous: a.ts || 0, start: Date.now() };
      render();
    }
    if (action === "secOpen") return openScan(false);
    if (!a.enabled) throw Error("该域名已停用，请先在项目中启用");
    if (!state.siteChecks)
      return modal(
        "检查未启用",
        "<p>" +
          (state.siteAllowed
            ? "请开启独立或混合采集模式。"
            : "部署未启用 ATLAS_SITE_CHECKS，请检查联动模式。") +
          "</p>",
      );
    if (!a.approved) {
      if (!admin) throw Error("请管理员先授权域名");
      return modal(
        "授权并开始扫描",
        "<p>" +
          esc(a.target) +
          "</p><p>确认你有权检查此域名。将立即检查首页，并按项目周期持续检查 DNS、TLS 与 HTTP 响应头。</p>",
        "授权定期检查并开始",
        async () => {
          await api("domains", {
            project: a.project,
            id: a.id,
            note: a.name || "",
            revision: state.revision,
            authorize: true,
          });
          dlg.close();
          state = await api("state");
          openScan(true);
        },
      );
    }
    await api("probe-now", { id });
    api("baseline-scan", { id, layer: "all" }).catch(() => {});
    openScan(true);
    toast("已提交首页扫描与四层基线核查，正在等待调度器返回结果");
    return;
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
    await api("probe-now", { ids: ids.slice(0, 50) });
    for (const aid of ids.slice(0, 10))
      await api("baseline-scan", { id: aid, layer: "all" }).catch(() => {});
    toast("已启动 " + Math.min(ids.length, 50) + " 个域名的全局扫描（L3–L7 / K8s / IP边界）");
    return;
  }
  if (action === "secBaselineLayer") {
    const a = state.assets.find((r) => r.id === secAsset && r.managed);
    if (!a) throw Error("请先选择已登记的项目域名");
    if (!a.approved) throw Error("该域名尚未获管理员授权，请先在「项目与域名」中勾选授权");
    await api("baseline-scan", { id: a.id, layer: id || "all" });
    toast("已提交该层安全基线核查，正在执行…");
    securityPage();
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
    const asset = state.assets.find(r => r.id === id);
    secProject = asset ? asset.project : reportProject || "";
    secAsset = asset?.id || "";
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
  if (action === "secBaselineRun") {
    const a = state.assets.find((r) => r.id === id && r.managed);
    if (!a) throw Error("请先选择已登记的项目域名");
    if (!a.approved) throw Error("该域名尚未获管理员授权，请先在「项目与域名」中勾选授权");
    await api("baseline-scan", { id });
    toast("已提交敏感路径、危险方法与安全头基线核查，正在执行…");
    securityPage();
    return;
  }
  if (action === "secBaselineDetail") {
    const scan = (secData.baselineScans || [])[+id];
    if (!scan) return;
    return modal(
      "基线与暴露面核查明细 · " + scan.target,
      "<p>" +
        tm(scan.ts) +
        " · " +
        esc(scan.summary) +
        "</p>" +
        table(
          ["分类", "检查项", "结果", "实际响应", "结论与建议"],
          (scan.findings || []).map((f) => [
            esc(f.category),
            esc(f.item),
            levelBadge(f.level),
            esc(f.actual),
            esc(f.detail),
          ]),
        ),
    );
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
    toast(`扫描发现复测结论：${res.outcome}（${res.old_verdict} → ${res.new_verdict}）`);
    return;
  }
  if (action === "secLabExample")
    return modal(
      "主动验证接口配置示例",
      "<p>部署私有文件 deploy/lab-probes.json，仅登记已获授权的隔离测试路由。凭据不写入该文件，只在运行时从环境变量读取 ${变量名}。</p><pre>" +
        esc(
          JSON.stringify(
            [
              {
                sandbox: true,
                project: "测试",
                domain: "stage.example.org",
                name: "搜索接口",
                method: "POST",
                path: "/api/search",
                json: { keyword: "shirt", filters: { page: 1 } },
                headers: { Authorization: "Bearer ${ATLAS_LAB_TOKEN}" },
                login: {
                  method: "POST",
                  path: "/api/login",
                  form: { user: "test", password: "${ATLAS_LAB_PASSWORD}" },
                },
                ip: {
                  enabled: true,
                  uri_params: ["ip", "client_ip", "real_ip"],
                  cdn_hosts: ["edge-stage.example.net"],
                },
                params: ["json.keyword"],
              },
            ],
            null,
            2,
          ),
        ) +
        "</pre><p>枚举参数自动来自 query、form 与 JSON 叶子字段；可用 params 限定目标参数。CDN 节点 Host 探测会按节点域名推断 CF-Connecting-IP / True-Client-IP 等常见绑定头，也可写 headers 显式指定。</p>",
    );
  if (action === "secLabRun") {
    const [profileId, kind] = id.split("/");
    const p = (secData.labProfiles || []).find((r) => r.profile === profileId);
    if (!p) throw Error("验证配置已失效，请刷新");
    const planned = kind === "ip" ? p.plannedIp : p.plannedInput;
    return modal(
      "确认主动验证 · " + (kind === "ip" ? "IP 伪造" : "注入验证"),
      "<p>目标：<b>" +
        esc(p.project + " · " + p.target) +
        "</b></p><p>接口：<code>" +
        esc(p.method + " " + p.path) +
        "</code>　模式：" +
        (kind === "ip" ? "伪造来源头 / URI / CDN 节点 Host" : "参数注入与盲注判断") +
        "　计划最多 " +
        planned +
        " 次串行请求（约每秒 1 次）</p><p>该操作会发送主动探测请求，可能出现在应用日志、WAF 或告警中。检测结果为证据候选，不代表已确认漏洞。</p><label class=\"check\"><input name=\"confirmed\" type=\"checkbox\" required>我确认该接口位于已获授权的隔离测试环境，并同意执行上述低频验证</label>",
      "开始验证",
      async (v) => {
        await api("lab-probes", {
          profile: profileId,
          kind,
          confirmed: !!v.confirmed,
        });
        dlg.close();
        securityPage();
        toast("已提交主动验证任务，等待调度器执行");
      },
    );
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
  if (action === "secCdnAdd" || action === "secCdnPreset") {
    if (!admin) return;
    const preset =
      action === "secCdnPreset"
        ? (secData.cdnCatalog || []).find((c) => c.vendor === id)
        : null;
    const vendorOpts = [
      ...(secData.cdnCatalog || []).map((c) => [c.vendor, c.label]),
      ["custom", "自定义 CDN"],
    ];
    modal(
      "添加 CDN 节点与虚拟 DNS 绑定",
      '<div class="grid"><label>CDN 厂商<select name="vendor">' +
        selectItems(vendorOpts, preset?.vendor || "cloudflare") +
        '</select></label><label>节点名称<input name="name" maxlength="80" value="' +
        esc(preset ? preset.label + " 节点" : "Cloudflare 节点") +
        '" required></label><label>节点公网 IP（虚拟 DNS 连接目标）<input name="connect_ip" maxlength="64" placeholder="如 104.16.132.229（禁填内网 IP）"></label><label>或节点 CNAME / Host<input name="node_host" maxlength="200" placeholder="如 edge.cdn.cloudflare.net"></label><label class="full">自动携带的真实 IP 头（逗号分隔）<input name="headers" maxlength="200" value="' +
        esc((preset?.headers || ["CF-Connecting-IP", "CF-Connection-IP"]).join(", ")) +
        '"></label><label class="full">适用项目（留空对全部项目有效）<input name="project" maxlength="100" value="' +
        esc(secProject) +
        '"></label><p class="full">启用后，在「主动验证」针对授权隔离接口发起 IP 探测时，系统会自动通过虚拟 DNS 将请求连向此处公网节点 IP（保持目标 Host 与 SNI）并携带对应厂商真实 IP 头。</p></div>',
      "保存节点",
      async (v) => {
        await api("cdn-nodes", v);
        dlg.close();
        securityPage();
        toast("已添加 CDN 节点");
      },
    );
    const vSel = $("#fields [name=vendor]");
    if (vSel) {
      vSel.onchange = () => {
        const hit = (secData.cdnCatalog || []).find((c) => c.vendor === vSel.value);
        if (hit) {
          $("#fields [name=headers]").value = (hit.headers || []).join(", ");
          $("#fields [name=name]").value = hit.label + " 节点";
        }
      };
    }
    return;
  }
  if (action === "secCdnToggle" && admin) {
    await api("cdn-nodes", { toggle: +id });
    securityPage();
    return;
  }
  if (action === "secCdnDel" && admin) {
    await api("cdn-nodes", { delete: +id });
    securityPage();
    toast("已删除 CDN 节点");
    return;
  }
  if (action === "secCdnSync" && admin) {
    const preset = (secData.cdnCatalog || []).find((c) => c.vendor === id);
    if (!preset || !preset.cidrs) return;
    await api("ip-audit/policies", { project: secProject, networks: preset.cidrs });
    securityPage();
    toast("已将 " + preset.label + " 官方参考网段同步至可信代理策略");
    return;
  }
  if (action === "secScannerDetail") {
    const item = (secData.scannerResults || [])[+id];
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
        (item.tags?.length ? "<p>标签：" + esc(item.tags.join("、")) + "</p>" : "") +
        "<p class=\"muted\">原始请求与响应正文未保存；扫描结果需结合人工验证确认，不代表资产已确认存在漏洞。</p>",
    );
  }
  if (action === "secScannerReview") {
    const [findingId, status] = id.split("/");
    await api("scanner-review", { id: +findingId, status });
    securityPage();
    return;
  }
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
