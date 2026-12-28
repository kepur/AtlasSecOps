"use strict";
let secProject = "",
  secAsset = "",
  secData,
  // The open view of every page that has tabs.
  secTabs = { 0: "overview", 3: "events", 6: "sources", 9: "layers", 10: "requests", 15: "engagements" },
  secLogView = "issues",
  secLogMark = "",
  secProbe = {
    lens: "requests",
    hours: 168,
    since: 0,
    until: 0,
    status: "",
    level: "",
    sort: "ts",
    dir: "desc",
    q: "",
    offset: 0,
    size: 40,
  },
  secLog,
  secLogQuery,
  secBack = [],
  secSlide = 0,
  secAlertDraft = null,
  secTierDraft = null,
  secScanBatch = null;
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
function purposeCell(r) {
  const p = r.purpose || {};
  const lines = [];
  if (p.combo_name) lines.push("<b>" + esc(p.combo_name) + "</b>");
  if (p.combo_layers) lines.push("交叉层次 " + esc(p.combo_layers));
  if (p.combo_cves && p.combo_cves.length) lines.push("搭配 " + esc(p.combo_cves.join("、")));
  if (p.combo_steps) lines.push("搭配步骤 " + esc(p.combo_steps));
  if (p.cve_id) lines.push("CVE " + esc(p.cve_id));
  if (p.why) lines.push(esc(p.why));
  if (p.payload_file)
    lines.push("<small>载荷 " + esc(p.payload_id || "—") + " · " + esc(p.payload_file) + "</small>");
  if (lines.length) return '<div class="wrap">' + lines.join("<br>") + "</div>";
  if (r.kind === "baseline" || r.kind === "whitehat")
    return (
      '<div class="wrap">' +
      esc(r.note || "基础检查") +
      "<br><small>基础检查，不对应单个 CVE，也没有检测载荷文件</small></div>"
    );
  return '<div class="wrap">' + esc(r.note || "—") + "</div>";
}
function probeQuery(extra = {}) {
  const q = {
    project: secProject,
    asset: secAsset,
    view: "scan",
    mark: secLogMark || "",
    status: secProbe.status || "",
    level: secProbe.level || "",
    sort: secProbe.sort || "ts",
    dir: secProbe.dir || "desc",
    q: secProbe.q || "",
    offset: String(secProbe.offset || 0),
    size: String(secProbe.size || 40),
    ...extra,
  };
  if (secScanBatch?.kind && secScanBatch.id) {
    q.kind = secScanBatch.kind;
    q.scan = String(secScanBatch.id);
  }
  if (secProbe.since || secProbe.until) {
    if (secProbe.since) q.since = String(secProbe.since);
    if (secProbe.until) q.until = String(secProbe.until);
  } else if (!(secScanBatch?.id && !secProbe.hours)) q.hours = String(secProbe.hours || 168);
  return q;
}
function unixLocal(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000),
    p = (n) => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + "T" + p(d.getHours()) + ":" + p(d.getMinutes());
}
function readProbeInputs() {
  const q = $("#probeQ"),
    since = $("#probeSince"),
    until = $("#probeUntil");
  if (q) secProbe.q = q.value.trim();
  if (since) secProbe.since = since.value ? Math.floor(new Date(since.value).getTime() / 1000) : 0;
  if (until) secProbe.until = until.value ? Math.floor(new Date(until.value).getTime() / 1000) : 0;
}
function probeHead(label, key) {
  const mark = secProbe.sort === key ? (secProbe.dir === "asc" ? " ↑" : " ↓") : "";
  return btn(label + mark, "secProbeSort", key, "link");
}
function probePager(data, total, noun) {
  const size = [20, 40, 100].includes(secProbe.size) ? secProbe.size : 40;
  const from = total ? (data.offset || 0) + 1 : 0;
  const to = Math.min(total, (data.offset || 0) + (data.items?.length || 0));
  return (
    '<div class="pager"><span>共 <b>' +
    total +
    "</b> " +
    noun +
    (total ? " · 第 " + from + "–" + to + " 条" : "") +
    '</span><div class="actions">' +
    (data.offset ? btn("上一页", "secPrev") : "") +
    (data.more ? btn("下一页", "secNext") : "") +
    "<span>每页</span>" +
    [20, 40, 100]
      .map((n) => btn(String(n), "secProbeSize", n, size === n ? "chosen" : ""))
      .join("") +
    "</div></div>"
  );
}
function probeBoard(data, query) {
  const kinds = secData?.projectReport ? riskCatalog(projectRows(secData.projectReport)) : [];
  const lens = secProbe.lens === "risks" ? "risks" : "requests";
  const shownKinds = kinds.filter((g) => {
    if (secProbe.level === "fail" && g.level !== "fail") return false;
    if (secProbe.level === "warn" && g.level !== "warn") return false;
    if (secProbe.level === "pass") return false;
    const q = (secProbe.q || "").toLowerCase();
    if (!q) return true;
    return (g.item || "").toLowerCase().includes(q) || (g.category || "").toLowerCase().includes(q);
  });
  const chip = (label, action, id, on) => btn(label, action, id, on ? "chosen" : "");
  const total = lens === "risks" ? shownKinds.length : Number(data.total ?? data.items.length) || 0;
  const markLabel = secScanBatch?.label
    ? secScanBatch.label
    : { "": "全部", baseline: "基础", cve_global: "CVE全量", whitehat: "白帽", latest: "最新一次" }[
        secLogMark || ""
      ] || "全部";
  const pinned = secScanBatch?.id
    ? '<div class="info line"><span>只看这一批 <b>' +
      esc(secScanBatch.label || "") +
      "</b>，其他扫描不会出现在下面。</span><span class=\"actions\">" +
      btn("查看全部记录", "secLeaveBatch") +
      "</span></div>"
    : "";
  const filters =
    pinned +
    '<div class="probeBar">' +
    '<div class="chips">' +
    chip("请求", "secProbeLens", "requests", lens === "requests") +
    chip("风险类型 " + kinds.length, "secProbeLens", "risks", lens === "risks") +
    (secScanBatch?.id
      ? ""
      : "<i></i><span>来源</span>" +
        [
          ["", "全部"],
          ["baseline", "基础"],
          ["cve_global", "CVE全量"],
          ["whitehat", "白帽"],
          ["latest", "最新一次"],
        ]
          .map(([k, label]) => chip(label, "secLogMark", k, (secLogMark || "") === k))
          .join("")) +
    "<i></i><span>时间</span>" +
    [
      [1, "1 小时"],
      [24, "24 小时"],
      [168, "7 天"],
    ]
      .map(([h, label]) => chip(label, "secProbeHours", h, !secProbe.since && !secProbe.until && secProbe.hours === h))
      .join("") +
    '<input id="probeSince" type="datetime-local" aria-label="开始时间" value="' +
    esc(unixLocal(secProbe.since)) +
    '">' +
    "<span>–</span>" +
    '<input id="probeUntil" type="datetime-local" aria-label="结束时间" value="' +
    esc(unixLocal(secProbe.until)) +
    '">' +
    "</div>" +
    '<div class="chips">' +
    "<span>响应</span>" +
    [
      ["", "全部"],
      ["200", "200"],
      ["not200", "非 200"],
      ["4xx", "4xx"],
      ["5xx", "5xx"],
      ["none", "无响应"],
    ]
      .map(([k, label]) => chip(label, "secProbeStatus", k, secProbe.status === k))
      .join("") +
    "<i></i><span>判定</span>" +
    [
      ["", "全部"],
      ["fail", "风险"],
      ["warn", "警告"],
      ["pass", "通过"],
    ]
      .map(([k, label]) => chip(label, "secProbeLevel", k, secProbe.level === k))
      .join("") +
    "<i></i>" +
    '<input id="probeQ" value="' +
    esc(secProbe.q || "") +
    '" placeholder="路径或风险名">' +
    btn("筛选", "secProbeApply", "", "primary") +
    btn("清空", "secProbeClear") +
    "</div></div>";
  let body;
  if (lens === "risks") {
    body = shownKinds.length
      ? table(
          ["级别", "风险", "层级 / 分类", "涉及目标"],
          shownKinds.map((group) => [
            badge(group.level === "fail" ? "高危" : "中危", group.level === "fail" ? "red" : "amber"),
            btn(esc(group.item || "—"), "secProbeRisk", riskRef(group), "link"),
            esc(
              {
                network: "L3/L4 网络",
                platform: "L5 系统",
                k8s: "Kubernetes",
                runtime: "L6 框架",
                web: "L7 Web",
                cdn: "CDN / IP 边界",
              }[group.layer] ||
                layerNames[group.layer] ||
                group.layer ||
                "—",
            ) +
              "<br><small>" +
              esc(group.category || "") +
              "</small>",
            '<div class="wrap">' +
              group.hosts
                .slice(0, 8)
                .map((h) => link(hostOf(h.target), "secOpenTarget", h.id))
                .join("、") +
              (group.hosts.length > 8 ? " <small>等 " + group.hosts.length + " 个</small>" : "") +
              "</div>",
          ]),
        )
      : '<p class="note">这个筛选下没有风险类型。点「请求」看探测流水，或清空条件。</p>';
  } else if (!data.items.length) {
    body =
      '<p class="note">「' +
      esc(markLabel) +
      "」下没有探测请求。点上面的风险名称会打开那一次请求。HTTP 200 且正文不超过 200 字节是程序默认 JSON，不记为风险。</p>" +
      probePager(data, 0, "条");
  } else {
    body =
      table(
        [
          "查看",
          probeHead("时间", "ts"),
          "目标",
          "来源",
          probeHead("请求", "path"),
          probeHead("响应", "status"),
          "返回",
          probeHead("耗时", "ms"),
          probeHead("判定", "level"),
          "为什么 / CVE / 载荷",
        ],
        data.items.map((r) => [
          btn("查看", "scanReq", r.kind + "/" + r.scan_id + "/" + r.seq, "small"),
          tm(r.ts),
          assetLink(r),
          badge(
            { baseline: "基础", whitehat: "白帽", cve_global: "CVE全量", combo: "白帽", trial: "接口测试", lab: "隔离验证" }[
              r.kind
            ] || r.kind,
            r.kind === "cve_global" ? "amber" : "blue",
          ),
          btn(
            '<span class="method">' + esc(r.method) + "</span>" + esc(r.path),
            "scanReq",
            r.kind + "/" + r.scan_id + "/" + r.seq,
            "link",
          ),
          statusBadge(r),
          previewCell(r),
          fmt(r.ms, " ms"),
          r.level ? levelBadge(r.level) : "—",
          purposeCell(r),
        ]),
        data.items.map((r) => r.id),
      ) +
      probePager(data, total, "条");
  }
  return panel(
    "探测与风险　<small>" + esc(markLabel) + " · 共 " + total + (lens === "risks" ? " 类" : " 条") + "</small>",
    filters + body,
  );
}
function requestRows(data, query, reset = true) {
  secLog = data;
  secLogQuery = query;
  if (reset) secBack = [];
  if (page === 9 && data.view === "scan") return probeBoard(data, query);
  const scan = data.view === "scan",
    debug = data.log?.mode === "debug",
    risky = !scan && data.items.some((r) => r.risks?.length);
  const origins = {
    manual_audit: "手工证据",
    audit: "审计证据",
    scheduled: "定期检查",
    manual: "手动检查",
  };
  const rows = data.items.map((r, i) => {
    if (scan)
      return [
        link("#" + r.id, "scanReq", r.kind + "/" + r.scan_id + "/" + r.seq),
        tm(r.ts),
        assetLink(r),
        badge(
          {
            baseline: "基础",
            whitehat: "白帽",
            cve_global: "CVE全量",
            combo: "白帽",
            trial: "接口测试",
            lab: "隔离验证",
          }[r.kind] || r.kind,
          r.kind === "cve_global" ? "amber" : r.kind === "combo" ? "" : "blue",
        ),
        '<span class="method">' + esc(r.method) + "</span>" + esc(r.path),
        statusBadge(r),
        fmt(r.ms, " ms"),
        r.level ? levelBadge(r.level) : "—",
        purposeCell(r),
      ];
    const v = r.result;
    return [
      link("#" + r.id, "secLog", i),
      tm(r.ts) +
        (r.n > 1
          ? "<br><small>连续 " + r.n + " 次，最近 " + tm(r.last) + "</small>"
          : ""),
      assetLink(r),
      badge(origins[r.origin] || "接口 #" + v.trial, "blue"),
      '<span class="method">' + esc(r.method) + "</span>" + esc(r.uri),
      v.status
        ? badge(
            v.status,
            v.status < 300 ||
              (v.status === 404 && ["scheduled", "manual"].includes(r.origin))
              ? "green"
              : "amber",
          )
        : '<div class="wrap">' + esc(v.error || "未收到响应") + "</div>",
      r.closed === 0
        ? badge("持续中", "red")
        : r.closed > 0
          ? badge("已恢复", "green") + "<br><small>" + tm(r.closed) + "</small>"
          : "—",
      fmt(v.ms, " ms"),
      esc(v.tls || "—"),
      ...(risky
        ? [
            r.risks?.length
              ? link(
                  r.risks[0].ref +
                    (r.risks.length > 1 ? " 等 " + r.risks.length + " 条" : ""),
                  "secLog",
                  i,
                ) +
                " " +
                cvssLabel(r.risks[0].cvss)
              : "—",
          ]
        : []),
    ];
  });
  const probe = page === 9 && scan;
  const markChips = [
    ["", "全部"],
    ["baseline", "基础"],
    ["cve_global", "CVE全量"],
    ["whitehat", "白帽"],
    ["latest", "最新一次"],
  ]
    .map(([k, label]) =>
      btn(label, "secLogMark", k, (secLogMark || "") === k ? "chosen" : ""),
    )
    .join("");
  const blank = {
    issues: "最近 7 天没有失败的检查。成功的定期检查不写入记录，可用率与耗时照常统计。",
    scan: probe
      ? {
          "": "最近 7 天没有带标记的探测请求。上面可以按基础、CVE全量、白帽、最新一次筛选。",
          baseline: "最近 7 天没有基础检查请求。点「基础检查」才会写到这里。",
          whitehat: "最近 7 天没有白帽交叉请求。白帽是最高档，排队后会写明交叉了哪几层、搭配了哪些步骤。",
          cve_global: "最近 7 天没有 CVE 全量请求。默认档是 CVE 全量，一键加入或点「CVE全量」后记在这里。",
          latest: "最近 7 天没有可筛选的最新一次探测。",
        }[secLogMark || ""]
      : "最近 7 天没有扫描或测试请求。",
    all: "最近 7 天没有请求记录。",
  };
  return panel(
    probe ? "探测请求　<small>基础 · CVE全量 · 白帽</small>" : "请求记录 · 最近 7 天",
    '<div class="line pad"><div class="chips">' +
      (probe
        ? markChips
        : [
            ["issues", "异常检查"],
            ["scan", "安全扫描"],
            ["all", "全部记录"],
          ]
            .map(([k, label]) =>
              btn(label, "secLogView", k, (data.view || "issues") === k ? "chosen" : ""),
            )
            .join("") + (scan ? markChips : "")) +
      (me.role === "admin" ? btn("记录方式", "secLogMode") : "") +
      (scan
        ? ""
        : '<a class="button" href="/api/requests?format=jsonl&amp;' +
          esc(new URLSearchParams({ ...query, view: data.view || "issues" }).toString()) +
          '" download>导出 JSONL</a>') +
      "</div><span>" +
      (probe
        ? '<span class="muted">每一行写明为什么发、对应哪个 CVE、载荷文件在哪。组合还会写交叉层次和搭配的 CVE。白帽基础检查没有单一 CVE。</span>'
        : debug
          ? badge("调试中：记录全部检查" + (data.log.until ? "，" + tm(data.log.until) + " 结束" : ""), "amber")
          : '<span class="muted">只记下异常和安全扫描</span>') +
      "</span></div>" +
      (rows.length
        ? table(
            scan
              ? ["详情", "时间", "目标", "来源", "请求", "响应", "耗时", "判定", "为什么 / CVE / 载荷"]
              : [
                  "详情",
                  "时间",
                  "目标",
                  "触发",
                  "请求",
                  "响应",
                  "状态",
                  "耗时",
                  "TLS",
                  ...(risky ? ["关联公告 / 记录时风险"] : []),
                ],
            rows,
            data.items.map((r) => r.id),
          )
        : '<p class="note">' + blank[data.view || "issues"] + "</p>") +
      '<div class="line pad"><p>点击编号查看请求头、响应头、连接与分段耗时。同一故障连续出现时合并为一条并计次。</p><div class="actions">' +
      (secBack.length ? btn("上一页", "secPrev") : "") +
      (data.before ? btn("下一页", "secNext") : "") +
      "</div></div>",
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
  return panel(
    "修复前后可比复测记录 (AT-08)",
    body,
    link("从发现点复测与处置", "deliveryOpen", "cases"),
  );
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
function cveGapBanner(d) {
  if (d.probeEnrolled || !(canEdit() || intelEdit())) return "";
  const matched = (d.layerCoverage || []).reduce((n, c) => n + (c.matched || 0), 0);
  if (matched) return "";
  return (
    '<section class="panel"><div class="info line"><span>这个项目还没加入探测。点一次即可开始，不用填组件和版本。</span><span class="actions">' +
    btn("一键加入", "secJoinProject", secProject, "primary small") +
    "</span></div></section>"
  );
}
function countJump(n, action, id, label) {
  if (n || !(canEdit() || intelEdit())) return "<b>" + (n || 0) + "</b>";
  return link(String(n || 0), action, id) + " " + link(label, action, id);
}
function cveSweepLine(s) {
  if (!s) return "";
  const running = s.state === "active";
  const pct = s.total ? Math.round((s.done / s.total) * 100) : 100;
  const next =
    running && s.next_due
      ? s.next_due * 1000 <= Date.now()
        ? "，已有任务到点，正在排队执行"
        : "，下一次约 " + new Date(s.next_due * 1000).toLocaleString()
      : "";
  return (
    '<p class="note">最近 CVE 全量 · 项目 <b>' +
    esc(s.project || "—") +
    "</b>：" +
    badge(
      running ? "进行中" : s.state === "done" ? "已完成" : s.state,
      running ? "blue" : s.state === "done" ? "green" : "amber",
    ) +
    "　已处理 " +
    esc(s.done ?? 0) +
    " / " +
    esc(s.total ?? 0) +
    "（" +
    esc(pct) +
    "%）　已发出 " +
    esc(s.sent ?? 0) +
    (s.skipped
      ? "　跳过 " +
        esc(s.skipped) +
        (s.skip_reason ? "（" + esc(s.skip_reason) + "，未写入请求记录）" : "（未发出请求）")
      : "") +
    "　观测候选 " +
    esc(s.observed ?? 0) +
    "　窗口 " +
    esc(s.window_hours ?? 0) +
    "h" +
    (!s.total ? "　" + link("一键加入", "secJoinProject", s.project || secProject) : "") +
    esc(next) +
    (running && intelEdit() ? " " + link("停止", "secCveSweepStop", s.id) : "") +
    "</p>"
  );
}
function cveEntryPanel(d) {
  const lc = d.layerCoverage || [],
    sum = (key) => lc.reduce((n, c) => n + (c[key] || 0), 0),
    drafts = sum("drafts"),
    can = intelEdit();
  const tools = can
    ? (drafts ? btn("一键批量核准草稿 " + drafts, "secCveApproveAll", "") + " " : "") +
      btn("CVE全量", "secCveSweep", secProject, "primary") +
      " " +
      btn("白帽交叉", "secWhitehat", secProject) +
      " " +
      btn("基础检查", "secScanProject", secProject)
    : "";
  const library = sum("library"),
    matched = sum("matched"),
    payloads = sum("payloads");
  const gap = secAsset ? cveGapBanner(d) : "";
  const body =
    clearRunBar(d) +
    '<p class="note">三档分开，选高的就不会再跑低的。默认用 <b>CVE全量</b>：已核准 CVE 的只读探测，不附带基础检查。<b>白帽交叉</b>是最高档，跑多策略组合（注入、路径、XFF/CDN），不附带 CVE 全量，也不附带基础检查。<b>基础检查</b>只跑现有敏感路径基线。HTTP 200 或应用自己包的 404 不算高危，正文要命中敏感特征才记风险。</p>' +
    gap +
    '<div class="info line"><span>情报库(全库分类) <b>' +
    library +
    "</b> CVE　已核准 CVE <b>" +
    sum("approved_cves") +
    "</b>　已核准载荷 " +
    countJump(payloads, "secApprovePayloads", drafts ? "approve" : "", drafts ? "核准" : "去核准") +
    (d.probeEnrolled
      ? "　探测 " + badge("已加入", "green")
      : "　组件命中 " + countJump(matched, "secJoinProject", secProject, "一键加入")) +
    "　预计 CVE 探测请求(Tier2) <b>" +
    sum("requests") +
    "</b></span>" +
    (drafts ? '<span class="actions">' + badge("待核准草稿 " + drafts, "amber") + "</span>" : "") +
    "</div>" +
    cveSweepLine(d.cveSweep);
  return panel("扫描档位　<small>基础 · CVE全量 · 白帽</small>", body, tools);
}
const alertFields = [
  ["status", "状态码"],
  ["bytes", "返回字节"],
  ["ms", "耗时"],
  ["level", "判定"],
];
const alertOps = [
  ["eq", "等于"],
  ["ne", "不等于"],
  ["gt", "大于"],
  ["gte", "大于等于"],
  ["lt", "小于"],
  ["lte", "小于等于"],
  ["in", "属于"],
  ["not_in", "不属于"],
];
function alertPreset(kind) {
  if (kind === "baseline") return [{ field: "status", op: "not_in", value: "403,444" }];
  return [
    { field: "status", op: "eq", value: "200" },
    { field: "bytes", op: "gt", value: "200" },
  ];
}
function alertState(d) {
  if (secAlertDraft) return secAlertDraft;
  const raw = d.alertRules || {};
  const out = {};
  for (const kind of ["baseline", "cve_global", "whitehat", "combo"]) {
    const item = raw[kind] || {};
    out[kind] = {
      enabled: item.enabled !== false,
      match: item.match === "any" ? "any" : "all",
      rules: Array.isArray(item.rules) && item.rules.length ? item.rules : alertPreset(kind),
    };
  }
  return out;
}
function readAlertKind(kind) {
  const enabled = $("#alertOn-" + kind);
  if (!enabled) return null;
  return {
    enabled: enabled.checked,
    match: $("#alertMatch-" + kind)?.value === "any" ? "any" : "all",
    rules: [...document.querySelectorAll('[data-alert="' + kind + '"]')].map((row) => ({
      field: row.querySelector("[data-k=field]")?.value || "status",
      op: row.querySelector("[data-k=op]")?.value || "eq",
      value: row.querySelector("[data-k=value]")?.value.trim() || "",
    })),
  };
}
function readAlertDraft() {
  const raw = (secData && secData.alertRules) || {};
  const out = {};
  for (const kind of ["baseline", "cve_global", "whitehat", "combo"]) {
    const live = readAlertKind(kind);
    const remembered = !live && secAlertDraft && secAlertDraft[kind];
    const item = live || remembered || raw[kind] || {};
    out[kind] = live
      ? live
      : {
          enabled: item.enabled !== false,
          match: item.match === "any" ? "any" : "all",
          rules:
            Array.isArray(item.rules) && item.rules.length
              ? item.rules.map((rule) => ({ field: rule.field, op: rule.op, value: rule.value || "" }))
              : alertPreset(kind),
        };
  }
  return out;
}
function alertKindBox(kind) {
  const item = alertState(secData || {})[kind] || { enabled: true, match: "all", rules: alertPreset(kind) };
  const lock = canEdit() ? "" : " disabled";
  const pick = (list, value) =>
    list
      .map(([key, label]) => '<option value="' + key + '"' + (key === value ? " selected" : "") + ">" + label + "</option>")
      .join("");
  const rules = Array.isArray(item.rules) ? item.rules : [];
  return (
    '<div class="alertBox"><div class="tierHead"><b>告警条件</b><label class="check"><input id="alertOn-' +
    kind +
    '" type="checkbox"' +
    (item.enabled !== false ? " checked" : "") +
    lock +
    '>启用</label><select id="alertMatch-' +
    kind +
    '"' +
    lock +
    '><option value="all"' +
    (item.match !== "any" ? " selected" : "") +
    '>并且</option><option value="any"' +
    (item.match === "any" ? " selected" : "") +
    ">或者</option></select>" +
    (canEdit() ? btn("添加条件", "secAlertAdd", kind) : "") +
    "</div>" +
    rules
      .map(
        (rule, index) =>
          '<div class="tierHead" data-alert="' +
          kind +
          '"><select data-k="field"' +
          lock +
          ">" +
          pick(alertFields, rule.field) +
          '</select><select data-k="op"' +
          lock +
          ">" +
          pick(alertOps, rule.op) +
          '</select><input data-k="value" value="' +
          esc(rule.value || "") +
          '" placeholder="200 或 403,444"' +
          lock +
          ">" +
          (canEdit() ? btn("去掉", "secAlertDrop", kind + "/" + index) : "") +
          "</div>",
      )
      .join("") +
    '<p class="muted">判定按 通过 &lt; 警告 &lt; 风险。多个值用逗号，例如 403,444。</p></div>'
  );
}
function clearRunBar(d) {
  const runs = d.scanRuns || [];
  const names = { baseline: "基础", whitehat: "白帽", combo: "组合", cve_global: "CVE全量" };
  const active = new Set(["queued", "running", "active", "pending"]);
  const rows = runs.map((r) => {
    const host = String(r.target || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
    const key = r.kind + "/" + r.id;
    const busy = active.has(r.state);
    return [
      badge(names[r.kind] || r.kind, r.kind === "cve_global" ? "amber" : "blue"),
      "#" + r.id,
      tm(r.ts),
      esc(host || "—"),
      esc(r.stateLabel || r.state || "—"),
      r.requests == null ? "—" : String(r.requests),
      link("查看这批", "secOpenBatch", key),
      canEdit()
        ? busy
          ? '<span class="muted">进行中</span>'
          : '<input type="checkbox" class="runPick" value="' + esc(key) + '" aria-label="选择这次扫描">'
        : "",
    ];
  });
  return panel(
    "历史扫描　<small>" + runs.length + " 次</small>",
    (canEdit()
      ? '<div class="line pad"><span>勾选右边，可以一次删除多批。查看只打开这一批的请求。</span><span class="actions">' +
        btn("全选", "secRunAll") +
        btn("删除所选", "secClearRuns") +
        "</span></div>"
      : "") +
      (rows.length
        ? table(["档位", "编号", "时间", "目标", "状态", "请求", "查看", "选择"], rows)
        : '<p class="note">还没有扫描记录。</p>'),
  );
}
function scheduleTierLine(label, desc, t) {
  t = t || {};
  return (
    '<div class="info line"><span><b>' +
    label +
    "</b> " +
    badge(t.enabled ? "已开启" : "未开启", t.enabled ? "green" : "amber") +
    "　每 " +
    esc(t.interval_hours ?? "—") +
    " 小时" +
    (t.enabled && t.next_due ? "　下次约 " + new Date(t.next_due * 1000).toLocaleString() : "") +
    '<br><span class="muted">' +
    desc +
    "</span></span></div>"
  );
}
function readTierDraft() {
  const out = {};
  for (const key of ["hourly", "daily", "deep"]) {
    const on = $("#tierOn-" + key);
    const iv = $("#tierIv-" + key);
    if (!on || !iv) continue;
    out[key] = { enabled: on.checked, interval_hours: +iv.value || 1 };
  }
  const domain = $("#domainInterval");
  if (domain) out.domain = domain.value;
  return out;
}
function tierCard(key, title, desc, tier, kind, max, fallback) {
  const row = Object.assign({}, tier || {}, (secTierDraft && secTierDraft[key]) || {});
  const lock = intelEdit() ? "" : " disabled";
  const hours = row.interval_hours || fallback;
  const due =
    row.enabled && row.next_due
      ? "下次 " + new Date(row.next_due * 1000).toLocaleString()
      : row.enabled
        ? "等待下一次"
        : "当前关闭";
  return (
    '<article class="tierCard"><div class="tierHead"><h3>' +
    title +
    '</h3><label class="check"><input id="tierOn-' +
    key +
    '" type="checkbox"' +
    (row.enabled ? " checked" : "") +
    lock +
    '>开启</label><label class="hour">每 <input id="tierIv-' +
    key +
    '" type="number" min="1" max="' +
    max +
    '" value="' +
    hours +
    '"' +
    lock +
    '> 小时</label><span class="due">' +
    esc(due) +
    "</span></div><p class=\"muted\">" +
    desc +
    "　周期 1–" +
    max +
    " 小时。</p>" +
    alertKindBox(kind) +
    '<div class="tierFoot">' +
    (intelEdit() || canEdit() ? btn("保存这一档", "secTierSave", key, "primary") : "") +
    "</div></article>"
  );
}
function schedulePanel(d) {
  if (!secProject) {
    return panel(
      "定时调度",
      '<p class="note">请先进入某个项目再配置定时调度。　' + link("返回全部项目", "secScanHome") + "</p>",
    );
  }
  const t = (d.scanSchedule && d.scanSchedule.tiers) || {};
  const period = state.projects.find((p) => p.name === secProject);
  const current = +((secTierDraft && secTierDraft.domain) || period?.interval || 300);
  const domain =
    '<div class="domainRow"><div><h3>域名定期检查</h3><p class="muted">已授权域名的健康路径和证书。这不是扫描告警。</p></div>' +
    (canEdit()
      ? '<select id="domainInterval" aria-label="检查周期">' +
        Object.entries(intervals)
          .map(([v, label]) => '<option value="' + v + '"' + (+v === current ? " selected" : "") + ">" + label + "</option>")
          .join("") +
        "</select>" +
        btn("保存周期", "secDomainInterval")
      : badge("每 " + (intervals[current] || "5 分钟"), "green")) +
    link("检查记录", "secOpenRequests", secProject) +
    "</div>";
  const cards =
    tierCard("hourly", "基础检查", "敏感路径基线，到点只跑这一档。告警看基础请求，默认状态码不属于 403、444。", t.hourly, "baseline", 24, 1) +
    tierCard("daily", "CVE全量", "已核准 CVE 只读探测，不附带基础检查。告警看这次全量请求，默认状态码等于 200 并且返回字节大于 200。", t.daily, "cve_global", 168, 24) +
    tierCard("deep", "白帽交叉", "跨层组合，不附带 CVE 全量和基础检查。告警看组合请求，条件单独设置。", t.deep, "combo", 720, 168);
  return panel("定时调度　<small>" + esc(secProject) + "</small>", domain + '<div class="tierStack">' + cards + "</div>");
}
const hostOf = (target) => String(target || "").replace(/^https?:\/\//, "").replace(/\/$/, "");
function projectAssets(name) {
  return state.assets.filter((r) => r.managed && r.project === name);
}
function projectRows(report) {
  const assets = projectAssets(secProject);
  const scans = new Map((report?.targets || []).map((t) => [t.asset_id, t]));
  const attempts = new Map((report?.attempts || []).map((t) => [t.asset_id, t]));
  const rows = assets.map((asset) => ({
    asset,
    scan: scans.get(asset.id) || null,
    attempt: attempts.get(asset.id) || null,
  }));
  const known = new Set(assets.map((a) => a.id));
  for (const scan of report?.targets || []) {
    if (known.has(scan.asset_id)) continue;
    rows.push({
      asset: {
        id: scan.asset_id,
        target: scan.target,
        project: secProject,
        managed: true,
        approved: true,
        enabled: true,
      },
      scan,
      attempt: attempts.get(scan.asset_id) || null,
    });
  }
  const rank = (row) => {
    if (live.active.some((r) => r.kind === "baseline" && r.asset_id === row.asset.id)) return 0;
    if (row.scan?.fail) return 1;
    if (row.scan?.warn) return 2;
    if (!row.scan) return 3;
    return 4;
  };
  return rows.sort(
    (a, b) =>
      rank(a) - rank(b) ||
      (b.scan?.fail || 0) - (a.scan?.fail || 0) ||
      (b.scan?.warn || 0) - (a.scan?.warn || 0) ||
      hostOf(a.asset.target).localeCompare(hostOf(b.asset.target)),
  );
}
function riskRef(group) {
  const host = (group.hosts || [])[0];
  if (!host?.scan || !host.seq) return group.item || "";
  return ["baseline", host.scan, host.seq, group.item || ""].join("|");
}
function previewCell(r) {
  if (r.preview) return '<div class="wrap"><small>' + esc(r.preview) + "</small></div>";
  if (r.bytes == null) return "—";
  if (r.status === 200 && r.bytes <= 200) return esc(r.bytes + " B，默认 JSON");
  return esc(r.bytes + " B");
}
function riskNames(risks, level, scanId) {
  const picked = [];
  const seen = new Set();
  for (const finding of risks || []) {
    if (finding.level !== level || !finding.item || seen.has(finding.item)) continue;
    seen.add(finding.item);
    picked.push(finding);
  }
  if (!picked.length) return '<span class="muted">—</span>';
  const shown = picked.slice(0, 4).map((finding) =>
    scanId && finding.seq
      ? btn(
          esc(finding.item),
          "secProbeRisk",
          ["baseline", scanId, finding.seq, finding.item].join("|"),
          "link",
        )
      : esc(finding.item),
  );
  return shown.join("、") + (picked.length > 4 ? " <small>等 " + picked.length + " 项</small>" : "");
}
function targetScanState(row) {
  const item = live.active.find((r) => r.kind === "baseline" && r.asset_id === row.asset.id);
  if (item) return badge(item.state === "running" ? "扫描中" : "排队中", "blue");
  if (row.asset.approved === false) return badge("未授权");
  if (row.asset.enabled === false) return badge("已停用");
  if (row.attempt && row.attempt.state === "error" && !row.scan) return badge("失败", "red");
  if (!row.scan) return badge("未扫描", "blue");
  if (row.scan.fail) return badge("高危", "red");
  if (row.scan.warn) return badge("中危", "amber");
  return badge("通过", "green");
}
function riskCatalog(rows) {
  const map = new Map();
  for (const row of rows) {
    for (const finding of row.scan?.risks || []) {
      const key = [finding.level, finding.layer, finding.category, finding.item].join("\0");
      let group = map.get(key);
      if (!group) {
        group = { ...finding, hosts: [] };
        map.set(key, group);
      }
      if (!group.hosts.some((h) => h.id === row.asset.id))
        group.hosts.push({
          id: row.asset.id,
          target: row.asset.target,
          scan: row.scan.id,
          seq: finding.seq || 0,
        });
    }
  }
  return [...map.values()].sort((a, b) => {
    if (a.level !== b.level) return a.level === "fail" ? -1 : 1;
    return b.hosts.length - a.hosts.length || a.item.localeCompare(b.item);
  });
}
function donutSlice(cx, cy, inner, outer, a0, a1) {
  const large = a1 - a0 > Math.PI ? 1 : 0;
  const p = (r, a) => [cx + r * Math.sin(a), cy - r * Math.cos(a)];
  const [x0, y0] = p(outer, a0);
  const [x1, y1] = p(outer, a1);
  const [x2, y2] = p(inner, a1);
  const [x3, y3] = p(inner, a0);
  return (
    "M " + x0 + " " + y0 +
    " A " + outer + " " + outer + " 0 " + large + " 1 " + x1 + " " + y1 +
    " L " + x2 + " " + y2 +
    " A " + inner + " " + inner + " 0 " + large + " 0 " + x3 + " " + y3 +
    " Z"
  );
}
function riskPie(rows) {
  const slices = [];
  for (const group of riskCatalog(rows)) {
    for (const host of group.hosts) {
      slices.push({
        asset: host.id,
        host: hostOf(host.target),
        item: group.item || "—",
        level: group.level === "fail" ? "fail" : "warn",
      });
    }
  }
  if (!slices.length) return "";
  const palette = {
    fail: ["#d8484f", "#b4333c", "#e37b80", "#8e242c", "#f0a0a4"],
    warn: ["#e09a22", "#c47f10", "#f0bc55", "#8d5d08", "#d7a24a", "#a56b08"],
  };
  const used = { fail: 0, warn: 0 };
  const colored = slices.slice(0, 16).map((slice) => {
    const color = palette[slice.level][used[slice.level] % palette[slice.level].length];
    used[slice.level] += 1;
    return { ...slice, color };
  });
  const cx = 160;
  const cy = 160;
  const n = colored.length;
  const gap = n > 1 ? 0.03 : 0;
  let angle = 0;
  const paths = colored.map((slice) => {
    const sweep = (Math.PI * 2) / n;
    const a0 = angle + gap / 2;
    const a1 = angle + sweep - gap / 2;
    angle += sweep;
    const shape =
      n === 1
        ? '<circle cx="' + cx + '" cy="' + cy + '" r="118" fill="' + slice.color + '"/><circle cx="' + cx + '" cy="' + cy + '" r="68" fill="#fff"/>'
        : '<path d="' + donutSlice(cx, cy, 68, 118, a0, a1) + '" fill="' + slice.color + '"/>';
    return (
      '<g class="slice" data-do="secOpenTarget" data-id="' +
      esc(slice.asset) +
      '">' +
      shape +
      "<title>" +
      esc(slice.host + " · " + (slice.level === "fail" ? "高危 " : "中危 ") + slice.item) +
      "</title></g>"
    );
  });
  const domains = new Set(colored.map((slice) => slice.asset)).size;
  return panel(
    "域名风险　<small>" + domains + " 个域名 · " + n + " 项</small>",
    '<div class="riskPie"><svg viewBox="0 0 320 320" role="img" aria-label="各域名风险占比">' +
      paths.join("") +
      '<text x="160" y="156" text-anchor="middle" class="pieCount">' +
      n +
      '</text><text x="160" y="178" text-anchor="middle" class="pieLabel">项风险</text></svg><ul>' +
      colored
        .map(
          (slice) =>
            '<li><button type="button" data-do="secOpenTarget" data-id="' +
            esc(slice.asset) +
            '"><i style="background:' +
            slice.color +
            '"></i><b>' +
            esc(slice.host) +
            "</b><span>" +
            (slice.level === "fail" ? "高危" : "中危") +
            " · " +
            esc(slice.item) +
            "</span></button></li>",
        )
        .join("") +
      "</ul></div>",
  );
}
function projectWave() {
  const ids = new Set(projectAssets(secProject).map((a) => a.id));
  const active = live.active.filter((r) => r.kind === "baseline" && ids.has(r.asset_id));
  if (!active.length) return "";
  const running = active.filter((r) => r.state === "running").length;
  return (
    '<div class="info line"><span><b>本项目正在扫描</b>　' +
    badge(active.length + " 个目标排队或执行中", "blue") +
    (running ? "　其中 " + running + " 个执行中" : "") +
    "</span></div>"
  );
}
function projectHome(d) {
  const rows = projectRows(d.projectReport);
  const ready = rows.filter((r) => r.asset.approved !== false && r.asset.enabled !== false);
  const high = rows.filter((r) => r.scan?.fail > 0);
  const medium = rows.filter((r) => r.scan && !r.scan.fail && r.scan.warn > 0);
  const clean = rows.filter((r) => r.scan && !r.scan.fail && !r.scan.warn);
  const pending = rows.filter((r) => !r.scan);
  const picks =
    canEdit() && ready.length
      ? '<div class="chips"><span>按层</span>' +
        scanLayers.map(([k, v]) => btn(v, "secBaselineLayer", k)).join("") +
        "</div>"
      : "";
  const summary =
    '<div class="info line reportHead"><span>目标 <b>' +
    rows.length +
    "</b>　可扫描 <b>" +
    ready.length +
    "</b>　" +
    badge("高危目标 " + high.length, high.length ? "red" : "") +
    " " +
    badge("中危目标 " + medium.length, medium.length ? "amber" : "") +
    " " +
    badge("通过 " + clean.length, "green") +
    " " +
    badge("未扫描 " + pending.length, pending.length ? "blue" : "") +
    "</span>" +
    picks +
    "</div>";
  return (
    panel(
      "项目报告　<small>" + esc(secProject) + " · 每个目标最近一次扫描</small>",
      keep("projectWave", projectWave()) + summary,
      (intelEdit() ? btn("CVE全量", "secCveSweep", secProject, "primary") + " " : "") +
      (intelEdit() ? btn("白帽交叉", "secWhitehat", secProject) + " " : "") +
      (canEdit() && ready.length ? btn("基础检查", "secScanProject", secProject) : ""),
    ) +
    probeLogBox()
  );
}
function domainPanel(d) {
  const rows = projectRows(d.projectReport);
  return panel(
    "域名　<small>" + rows.length + " 个</small>",
    rows.length
      ? table(
          ["域名 / 实例", "状态", "高危", "中危", "通过", "高危项", "中危项", "最近扫描", "操作"],
          rows.map((row) => [
            link(hostOf(row.asset.target), "secOpenTarget", row.asset.id) +
              (row.asset.name ? "<br><small>" + esc(row.asset.name) + "</small>" : "") +
              '<div class="scanSlot" data-keep="slot-' +
              esc(row.asset.id) +
              '" data-asset="' +
              esc(row.asset.id) +
              '"></div>',
            targetScanState(row),
            row.scan ? row.scan.fail : "—",
            row.scan ? row.scan.warn : "—",
            row.scan ? row.scan.passed : "—",
            '<div class="wrap">' + riskNames(row.scan?.risks, "fail", row.scan?.id) + "</div>",
            '<div class="wrap">' + riskNames(row.scan?.risks, "warn", row.scan?.id) + "</div>",
            row.scan?.ts ? tm(row.scan.ts) : "—",
            '<div class="rowOps">' +
              (canEdit() && row.asset.approved && row.asset.enabled !== false
                ? btn("基础检查", "secStart", row.asset.id, "small")
                : "") +
              link("扫描记录", "secOpenTarget", row.asset.id) +
              "</div>",
          ]),
          rows.map((row) => row.asset.id),
        )
      : empty("这个项目还没有域名", "先在「项目与域名」登记并授权，再按项目扫描。", link("去项目与域名", "page", 1)),
  );
}
let secBoards = [];
let secProjectQuery = "";
function scanProjectNames(boards) {
  return [...new Set([...projectChoices(), ...(boards || []).map((b) => b.project)])];
}
function projectIndexRows(boards) {
  const byName = new Map((boards || []).map((b) => [b.project, b]));
  const q = secProjectQuery.trim().toLowerCase();
  const names = scanProjectNames(boards).filter((name) => !q || name.toLowerCase().includes(q));
  if (!names.length) return '<p class="muted">没有匹配的项目。</p>';
  return table(
    ["项目", "域名", "高危目标", "中危目标", "通过", "最近扫描", "操作"],
    names.map((name) => {
      const board = byName.get(name) || {};
      const assets = projectAssets(name);
      const ready = assets.filter((r) => r.approved && r.enabled !== false);
      return [
        link(name, "secOpenProject", name) +
          (board.running ? "<br>" + badge(board.running + " 个扫描中", "blue") : ""),
        String(assets.length),
        badge(board.high || 0, board.high ? "red" : ""),
        badge(board.medium || 0, board.medium ? "amber" : ""),
        badge(board.clean || 0, board.scanned ? "green" : ""),
        board.latest ? tm(board.latest) : "尚未扫描",
        '<div class="rowOps">' +
          (intelEdit() ? btn("CVE全量", "secCveSweep", name, "primary small") + " " : "") +
          (canEdit() && ready.length ? btn("基础检查", "secScanProject", name, "small") : "") +
          link("进入", "secOpenProject", name) +
          "</div>",
      ];
    }),
    names,
  );
}
function bindScanProjectSearch() {
  const input = $("#scanProjectSearch");
  if (!input) return;
  input.oninput = (e) => {
    secProjectQuery = e.target.value;
    const rows = $("#scanProjectRows");
    if (rows) patch(rows, projectIndexRows(secBoards));
  };
}
function scanCrumbs() {
  const asset = state.assets.find((r) => r.id === secAsset);
  return (
    '<nav class="scanCrumbs" aria-label="扫描位置">' +
    link("全部项目", "secScanHome") +
    "<i>/</i>" +
    (secAsset
      ? link(secProject, "secOpenProject", secProject) + "<i>/</i><b>" + esc(hostOf(asset?.target)) + "</b>"
      : "<b>" + esc(secProject) + "</b>") +
    "</nav>"
  );
}
async function projectIndexPage() {
  titleActions("");
  mount($("#content"), "9-projects", keep("secBody", skeleton()));
  const done = await fillFrom($("#secBody"), "projects", () => api("scan-projects"), (d) => {
    secBoards = d.projects || [];
    const names = scanProjectNames(secBoards);
    const byName = new Map(secBoards.map((b) => [b.project, b]));
    if (!names.length)
      return empty(
        "还没有项目",
        "先创建项目并登记域名。这里按项目列出，点项目名进入，再看里面的域名。",
        link("去项目与域名", "page", 1),
      );
    const high = names.filter((n) => byName.get(n)?.high).length;
    const mid = names.filter((n) => !byName.get(n)?.high && byName.get(n)?.medium).length;
    const pending = names.filter((n) => !byName.get(n)?.scanned).length;
    return (
      '<section class="panel projectBar"><div class="projectStats">' +
      [
        ["项目", names.length],
        ["有高危", high],
        ["仅中危", mid],
        ["尚未扫描", pending],
      ]
        .map(([k, v]) => "<div><p>" + k + "</p><b>" + v + "</b></div>")
        .join("") +
      "</div></section>" +
      panel(
        "项目　<small>" + names.length + " 个</small>",
        '<div class="filters"><input id="scanProjectSearch" placeholder="搜索项目…" value="' +
          esc(secProjectQuery) +
          '"></div>' +
          keep("scanProjectRows", projectIndexRows(secBoards)),
      )
    );
  });
  if (done && page === 9 && !secProject) {
    const rows = $("#scanProjectRows");
    if (rows) patch(rows, projectIndexRows(secBoards));
    bindScanProjectSearch();
    drawLive();
  }
}
function layerView(d, a) {
  const mgmt = state.assets.filter(
    (r) => r.managed && (!secProject || r.project === secProject),
  );
  const head = a
    ? '<div class="info line"><span>健康接口 ' +
      esc(a.health_path || "/") +
      "　" +
      projectHealth(a) +
      "</span>" +
      '<span class="actions">' +
      link("请求记录", "secRequests", a.id) +
      link("XFF 核验", "secXffAsset", a.id) +
      link("域名详情", "detail", a.id) +
      "</span></div>"
    : '<div class="info line"><span>范围：本项目 <b>' +
      mgmt.length +
      "</b> 个已登记域名" +
      (mgmt.length
        ? "，「全局扫描 / 扫描本层」默认扫全部（选上方某个域名可只扫它）"
        : "，请先在「项目与域名」登记并授权") +
      "</span></div>";
  return (
    keep("scanConsole", scanConsole()) +
    cveEntryPanel(d) +
    head +
    '<div class="layerBox">' +
    d.layers
      .map(([k, title, tags], i) => {
        const lc = (d.layerCoverage || []).find((c) => c.layer === k) || {};
        return panel(
          "<small>0" + (i + 1) + "</small>　" + title,
          "<p>" +
            [
              "DNS / 标准端口 / TLS 协议实测，CDN 代理链按日志核对",
              "环境配置 (.env / .ssh / .kube) 与服务端信息泄露核查",
              "Nginx / Java / Vue 前端 / PHP / Python 等框架暴露面与组件匹配",
              "备份下载 / XSS / SSTI / 反序列化 / 原型链 / 响应头 + 扫描核对",
            ][i] +
            '</p><p class="muted layerStat">情报库(全库分类) <b>' +
            (lc.library || 0) +
            "</b> CVE · 已核准载荷 <b>" +
            (lc.payloads || 0) +
            "</b> · 本项目 SBOM 命中 <b>" +
            (lc.matched || 0) +
            "</b> · 预计 CVE 探测(Tier2) <b>" +
            (lc.requests || 0) +
            "</b>" +
            (lc.matched ? "" : " · <small>命中为 0 时 Tier2 请求为 0，与上方 Tier1 基线扫描请求无关</small>") +
            (lc.drafts ? " · " + badge(lc.drafts + " 草稿待核准", "amber") : "") +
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
        );
      })
      .join("") +
    "</div>" +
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
    admin = me.role === "admin",
    byId = new Map(state.assets.map((a) => [a.id, a])),
    feeds = p.items
      .filter((r) => r.sources.length)
      .sort((a, b) => b.assets.length - a.assets.length),
    manual = p.items.filter((r) => !r.sources.length),
    refresh = p.allowed && (canEdit() || intelEdit());
  return panel(
    "CDN 地址池",
    '<p class="note">' +
      (!p.allowed
        ? "部署已关闭联网更新（ATLAS_CDN_POOLS=0），使用内置或上次获取的网段。"
        : p.auto
          ? "网段取自厂商公开接口，每 12 小时自动更新，无需令牌。识别到域名使用的 CDN 后，其网段自动作为该域名的可信代理。"
          : "自动更新已关闭，可手动更新。") +
      "</p>" +
      table(
        ["厂商", "网段", "真实 IP 头", "使用该 CDN 的域名", "最近更新", "可信代理", "操作"],
        feeds.map((r) => [
          "<b>" + esc(r.label) + "</b>",
          r.v4 + r.v6
            ? link("IPv4 " + r.v4 + " · IPv6 " + r.v6, "secPoolDetail", r.vendor)
            : "—",
          '<div class="wrap"><code>' + esc(r.headers.join("、")) + "</code></div>",
          r.assets.length
            ? r.assets
                .slice(0, 4)
                .map((id) => (byId.has(id) ? link(byId.get(id).target, "detail", id) : ""))
                .filter(Boolean)
                .join("<br>") + (r.assets.length > 4 ? "<br>等 " + r.assets.length + " 个" : "")
            : "—",
          (r.pending ? badge("更新中", "blue") + "<br>" : "") +
            (r.error
              ? badge("更新失败", "amber") + "<br><small>" + esc(r.error) + "</small><br>"
              : "") +
            (r.fetched ? tm(r.fetched) : r.shipped ? "<small>使用内置网段</small>" : "<small>等待首次获取</small>"),
          r.trust ? badge("自动信任", "green") : badge("不信任"),
          (refresh && !r.pending ? link("更新", "secPoolRefresh", r.vendor) + "　" : "") +
            (admin ? link(r.trust ? "停止信任" : "恢复信任", "secPoolTrust", r.vendor) : "") || "—",
        ]),
        feeds.map((r) => r.vendor),
      ) +
      (manual.length
        ? '<details class="pad"><summary>' +
          manual.length +
          " 家厂商没有免令牌的公开接口</summary>" +
          table(
            ["厂商", "真实 IP 头", "说明"],
            manual.map((r) => [
              esc(r.label),
              "<code>" + esc(r.headers.join("、")) + "</code>",
              '<div class="wrap">' + esc(r.note) + "</div>",
            ]),
          ) +
          "</details>"
        : ""),
    btn("查询 IP 归属", "secPoolLookup") +
      (admin && p.allowed ? btn(p.auto ? "关闭自动更新" : "开启自动更新", "secPoolAuto") : "") +
      (refresh ? btn("全部更新", "secPoolRefresh", "all", "primary") : ""),
  );
}
// Interface checks and client-address checks look at the same requests, so they
// share one page. The test views appear once something has been registered.
const guardViews = {
  requests: ["tab.guard.requests", null, () => '<div id="requestRows">' + requestRows(secLog, secLogQuery) + "</div>"],
  xff: ["tab.guard.xff", null, (d) =>
    panel(
      "一键核验",
      '<p class="note">自动匹配监控解析与 CDN 地址池，核对近 7 天的 XFF、应用取值和放行记录。仅读取已有证据。</p>',
      btn("规则自测", "secTest") +
        (secAsset || secProject ? btn("核验当前范围", "secReviewScope") : "") +
        btn("一键核验全部域名", "secReviewAll", "", "primary"),
    ) +
    denialPanel(d.denials) +
    xffPanel(d.addresses.xff) +
    (d.addresses.items.length
      ? panel("代理链日志汇总", addressTable(d.addresses), link("请求链路", "accessAll"))
      : "")],
  policy: ["tab.guard.policy", null, (d) =>
    '<div class="info line"><span>' +
    esc(d.proxyError || "全局可信代理 " + d.proxyCount + " 个网段，各域名另计生效策略与所用 CDN 的地址池") +
    '</span><div class="actions">' +
    (me.role === "admin" ? btn("修改全局网段", "secTrust") : "") +
    "</div></div>" +
    policyPanel(d) +
    nginxAuditPanel(d)],
  cdn: ["tab.guard.cdn", null, poolPanel],
  trials: ["tab.guard.trials", (d) => d.routes.length || d.trials.length, (d) =>
    keep("taskLive", taskLive("trial")) + trialView(d)],
  lab: ["tab.guard.lab", (d) => d.labProfiles.length || d.labRuns.length, (d) =>
    keep("taskLive", taskLive("lab")) +
    panel("隔离验证 · 最近 7 天", labRunTable(d), btn("CVE 组合验证", "v3LabOpen", "", "primary"))],
};
function probeLogBox() {
  if (!secLog || secLog.view !== "scan")
    return '<div id="requestRows"><p class="note">探测请求加载后会出现在这里，可按白帽、CVE全局、最新一次筛选。</p></div>';
  return '<div id="requestRows">' + requestRows(secLog, secLogQuery) + "</div>";
}
function securityBody() {
  const d = secData,
    view = secTabs[page];
  if (page === 9) {
    const suspected =
      (d.scannerResults || []).filter((r) => r.status === "suspected").length || undefined;
    const sub = ["layers", "domains", "tiers", "combo", "sched", "reports"].includes(view) ? view : "layers";
    const inner =
      sub === "reports"
        ? reportsPanel(d)
        : sub === "combo"
          ? comboPanel(d)
          : sub === "sched"
            ? schedulePanel(d)
            : sub === "domains"
              ? domainPanel(d)
              : sub === "tiers"
                ? cveGapBanner(d) + cveEntryPanel(d)
                : secAsset
                  ? layerView(d, state.assets.find((r) => r.id === secAsset))
                  : projectHome(d);
    return (
      tabsBar(
        [
          ["layers", secAsset ? t("tab.scan.target") : t("tab.scan.report")],
          ["domains", t("tab.scan.domains"), projectAssets(secProject).length || undefined],
          ["tiers", t("tab.scan.tiers")],
          ["combo", t("tab.scan.combo")],
          ["sched", t("tab.scan.sched")],
          ["reports", t("tab.scan.review"), suspected],
        ],
        sub,
        "secTab",
      ) +
      '<div class="pane' +
      (secSlide > 0 ? " slideNext" : secSlide < 0 ? " slidePrev" : "") +
      '" data-key="sec9-' +
      sub +
      '">' +
      inner +
      "</div>"
    );
  }
  return (
    tabsBar(
      Object.entries(guardViews)
        .filter(([k, [, has]]) => !has || has(d) || k === view)
        .map(([k, [label]]) => [k, t(label)]),
      view,
      "secTab",
    ) +
    '<div class="pane' +
    (secSlide > 0 ? " slideNext" : secSlide < 0 ? " slidePrev" : "") +
    '" data-key="' +
    view +
    '">' +
    guardViews[view][2](d) +
    "</div>"
  );
}
function reportsPanel(d) {
  return (
    (secProject ? riskPie(projectRows(d.projectReport)) : "") +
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
  secAlertDraft = null;
  secTierDraft = null;
  titleActions("");
  if (page === 9 && !secProject) return projectIndexPage();
  const view = page;
  const domains = state.assets.filter(
    (r) =>
      (view === 10 || r.managed) && (!secProject || secProject === r.project),
  );
  let a = domains.find((r) => r.id === secAsset);
  secAsset = a?.id || "";
  mount(
    $("#content"),
    String(view),
    (view === 10
      ? probeSwitch(10) +
        (secProject
          ? '<nav class="scanCrumbs" aria-label="检查记录">' +
            link("全部记录", "secRequestsHome") +
            "<i>/</i><b>" +
            esc(secProject) +
            "</b> " +
            link("定时", "secOpenSchedule", secProject) +
            "</nav>"
          : '<p class="note">定期检查的周期在进入项目之后的「定时」里修改。' +
            link("去项目列表", "page", 9) +
            "</p>")
      : scanCrumbs()) +
      (view === 9 || view === 10
        ? ""
        : '<div class="filters scope"><select aria-label="选择项目" id="secProject"><option value="">全部项目</option>' +
          options(projectChoices(), secProject) +
          '</select><select aria-label="选择域名" id="secAsset">' +
          '<option value="">全部目标</option>' +
          domainOptions(secProject, secAsset, true) +
          "</select></div>") +
      keep("secBody", skeleton()),
  );
  if (view !== 9 && view !== 10) {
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
  }
  const root = $("#secBody"),
    query = { project: secProject, asset: secAsset },
    // Paging back in the log is the reader's place; a refresh keeps it.
    paged =
      secBack.length &&
      secLogQuery?.project === secProject &&
      secLogQuery?.asset === secAsset &&
      $("#requestRows");
  const logView = view === 9 ? "scan" : secLogView;
  const logMark = view === 9 || logView === "scan" ? secLogMark || "" : "";
  if (view === 9 && secProject) query.board = "1";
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
      const [data, log, combos, denials] = await Promise.all([
        api("security?" + args),
        (view === 10 || (view === 9 && secProject)) && !paged
          ? api(
              "requests?" +
                new URLSearchParams(
                  view === 9
                    ? probeQuery()
                    : {
                        project: secProject,
                        asset: secAsset,
                        view: logView,
                        mark: logMark,
                      },
                ),
            )
          : null,
        view === 9 ? api("cve-poc/combos?" + args).catch(() => null) : null,
        view === 10
          ? api("denials?" + new URLSearchParams({ project: secProject, asset: secAsset })).catch(() => null)
          : null,
      ]);
      return { data, log, combos, denials };
    },
    ({ data, log, combos, denials }) => {
      secData = data;
      secData.denials = denials;
      if (combos) secData.combos = combos;
      if (log) {
        secLog = log;
        secLogQuery = {
          project: secProject,
          asset: secAsset,
          view: log.view || logView,
          mark: logMark,
        };
        secBack = [];
      }
      return securityBody();
    },
  );
  if (done && page === view) drawLive();
}
async function startScan(assetId, layer) {
  secTabs[9] = "layers";
  scanStarted(assetId, await startScans([assetId], layer));
}
// Scan scope: the chosen domain, or every authorized domain in the project
// (so 分层/全局/组合扫描 run project-wide when no single target is selected).
function secScanTargets() {
  if (secAsset) return [secAsset];
  return state.assets
    .filter(
      (r) =>
        r.managed &&
        r.approved &&
        r.enabled &&
        (!secProject || r.project === secProject),
    )
    .map((r) => r.id);
}
async function securityAction(action, id) {
  const admin = me.role === "admin";
  if (action === "secJoinProject" && (canEdit() || intelEdit())) {
    const project = id || secProject;
    if (!project) {
      toast("请先进入某个项目");
      return securityPage();
    }
    await api("scan-enroll", { project });
    if (intelEdit()) {
      try {
        const res = await api("cve-poc/sweep", { project, window_hours: 24 });
        toast(
          "已加入「" +
            project +
            "」，已开始 CVE 全量 " +
            res.tasks +
            " 个（不含基础检查）",
        );
      } catch (err) {
        toast("已加入「" + project + "」。" + err.message);
      }
    } else toast("已加入「" + project + "」，可以直接开始扫描");
    secProject = project;
    return securityPage();
  }
  if (action === "secRegisterSbom" && (canEdit() || intelEdit())) {
    const assets = projectAssets(secProject);
    intelQuery.project = secProject || "";
    intelQuery.asset = secAsset || (assets.length === 1 ? assets[0].id : "");
    return sbomModal();
  }
  if (action === "secApprovePayloads" && intelEdit()) {
    if (id === "approve") action = "secCveApproveAll";
    else return v3Action("v3CveImportOpen", "");
  }
  if (action === "secCveApproveAll" && intelEdit()) {
    modal(
      "一键批量核准草稿（人工复核）",
      '<div class="grid"><label class="full">复核说明（必填）<input name="note" maxlength="500" value="只读检测模板（GET/HEAD/OPTIONS、无利用动作），靶场回归不适用，经人工复核批量上线"></label><label class="full">仅指定 CVE（逗号分隔，可空=全部草稿）<input name="cve_ids" placeholder="留空＝核准全部待复核草稿"></label></div><p class="note">批量核准即由你作为复核人确认：均为只读检测模板，无攻击动作，靶场回归不适用（lab_status=not_applicable）。核准后写入复现库，成为 L2 只读探测载荷，仍不执行 L3 PoC。</p>',
      "确认批量核准",
      async (v) => {
        const res = await api("cve-poc/import/review-all", {
          note: v.note.trim(),
          cve_ids: v.cve_ids.trim(),
        });
        dlg.close();
        toast(
          "批量核准完成：批准 " +
            (res.approved || 0) +
            " / " +
            (res.total || 0) +
            (res.failed ? "，失败 " + res.failed : ""),
        );
        securityPage();
      },
    );
    return;
  }
  if (action === "secCveSweep" && intelEdit()) {
    const preset = id || secProject || (projectChoices()[0] || "");
    modal(
      "CVE 全量扫描",
      '<div class="grid"><label class="full">项目<select name="project" required>' +
        (projectChoices().length
          ? options(projectChoices(), preset)
          : '<option value="">还没有项目</option>') +
        '</select></label><label>分布窗口（小时，1–72，可自定义缩短）<input name="window_hours" type="number" min="1" max="72" value="24"></label></div><p class="note">只排已核准 CVE 的只读检测，在窗口内分布探测。不跑基础检查，也不跑白帽交叉。未复核草稿不探测。命中只作为候选，正文要能对上特征才进复核。</p>',
      "开始 CVE 全量",
      async (v) => {
        const res = await api("cve-poc/sweep", {
          project: v.project.trim(),
          window_hours: +v.window_hours || 24,
        });
        dlg.close();
        toast(
          "已启动 CVE 全量：项目 " +
            res.project +
            "，授权域名 " +
            res.assets +
            " 个，排程 " +
            res.tasks +
            " 个（窗口 " +
            res.window_hours +
            "h，不含基础检查）" +
            (res.tasks ? "" : "。先点「一键加入」，再开始探测"),
        );
        securityPage();
      },
    );
    return;
  }
  if (action === "secWhitehat" && intelEdit()) {
    const preset = id || secProject || "";
    if (!preset) {
      toast("请先进入某个项目");
      return;
    }
    modal(
      "白帽交叉 · " + preset,
      "<p>对项目 <b>" +
        esc(preset) +
        "</b> 排队多策略组合：网络与传输（IP/XFF/CDN）、系统与环境、中间件注入、Web 全注入，边界 × 载荷交叉（Host 主机头字典 / CDN 节点 / 内网段 XFF 绕过变体，仅对绕过成功的变体升级注入载荷），以及横向信息收集（首页/JS 端点、同站链接与证书透明子域；候选线索不自动扩面）。只发送只读检测。</p>" +
        '<p class="note">这是最高档。开始后不会再跑 CVE 全量，也不会跑基础检查。命中只作为候选；应用默认包一层 404 的 200 不算高危。</p>' +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认上述目标已获书面授权，且仅发送非破坏性检测请求。</label>',
      "开始白帽交叉",
      async (v) => {
        if (!v.confirm) throw Error("请先确认授权");
        const res = await api("cve-poc/combos/whitehat", {
          project: preset,
          confirmed: true,
        });
        dlg.close();
        toast("已排队白帽交叉 " + (res.queued || 0) + " 个组合（不含 CVE 全量和基础检查）");
        secProject = preset;
        secTabs[9] = "combo";
        securityPage();
      },
    );
    return;
  }
  if (action === "secCveSweepStop" && intelEdit()) {
    await api("cve-poc/sweep/stop", { sweep_id: +id });
    toast("已停止该项目的 CVE 全量");
    return securityPage();
  }
  if (action === "secComboSweep" && intelEdit()) {
    const pv = await api(
      "cve-poc/combo-sweep/plan?project=" +
        encodeURIComponent(secProject || "") +
        "&depth=2",
    ).catch(() => null);
    const preview =
      pv && pv.project && pv.total
        ? '<p class="note">按当前数据，跨 2 层约生成 <b>' +
          pv.total +
          "</b> 个组合" +
          (pv.capped ? "（将取高危前 " + pv.scheduled + " 个）" : "") +
          (pv.pairs && pv.pairs.length
            ? "：" +
              pv.pairs
                .slice(0, 5)
                .map((p) => esc(p.pair) + " " + p.count)
                .join("、")
            : "") +
          "。调高跨层数组合更多。</p>"
        : '<p class="note amberNote">当前项目暂无可组合的已核准 CVE（需 SBOM 命中 + 已核准载荷，且跨至少两层）。引擎已就绪，补齐数据后即可大规模搭配。</p>';
    modal(
      "一键深度跨层组合探测（Tier3 · 每周）",
      '<div class="grid"><label class="full">项目<select name="project" required>' +
        (projectChoices().length
          ? options(projectChoices(), secProject || projectChoices()[0])
          : '<option value="">还没有项目</option>') +
        '</select></label><label>跨层数（2–4）<input name="depth" type="number" min="2" max="4" value="2"></label><label>分布窗口（小时，1–168，可自定义缩短）<input name="window_hours" type="number" min="1" max="168" value="168"></label></div>' +
        '<label class="check"><input name="cross_boundary" type="checkbox">叠加边界变体交叉（先探 Host 字典 / CDN 节点 / 内网段 XFF 绕过，仅在绕过成功的变体上重放已核准 CVE 载荷）</label>' +
        preview +
        '<p class="note">系统自动把<b>不同层</b>的已核准 CVE（只读检测载荷）按高危搭配，在窗口内分布探测。单成员命中由 CVE 探测记录；一个组合有 ≥2 个成员命中即作为「跨层可达候选」进复核队列并告警。真实串联复现仍需人工在隔离靶场确认（§6）。排序预留 AI 关联钩子。</p>',
      "启动深度探测",
      async (v) => {
        const res = await api("cve-poc/combo-sweep", {
          project: v.project.trim(),
          depth: +v.depth || 2,
          window_hours: +v.window_hours || 168,
          cross_boundary: !!v.cross_boundary,
        });
        dlg.close();
        toast(
          "已启动深度跨层探测：项目 " +
            res.project +
            "，组合 " +
            res.tasks +
            " 个，跨 " +
            res.depth +
            " 层，窗口 " +
            res.window_hours +
            "h",
        );
        securityPage();
      },
    );
    return;
  }
  if (action === "secComboSweepStop" && intelEdit()) {
    await api("cve-poc/combo-sweep/stop", { sweep_id: +id });
    toast("已停止深度跨层探测");
    return securityPage();
  }
  if (action === "secSchedule" && intelEdit()) {
    if (!secProject) {
      toast("请先从项目列表进入某个项目");
      return securityPage();
    }
    const cur = (await api("scan-schedule?project=" + encodeURIComponent(secProject))).schedule || { tiers: {} };
    const t = cur.tiers || {};
    const row = (key, label, desc, def) => {
      const c = t[key] || {};
      return (
        '<div class="line"><label><input type="checkbox" name="' +
        key +
        '_on"' +
        (c.enabled ? " checked" : "") +
        "> <b>" +
        label +
        "</b></label>　每 <input type=\"number\" name=\"" +
        key +
        '_iv" min="1" max="720" value="' +
        (c.interval_hours || def) +
        '" style="width:5em"> 小时<br><span class="muted">' +
        desc +
        "</span></div>"
      );
    };
    modal(
      "配置定时调度 · " + esc(secProject),
      row("hourly", "每小时 · 基础暴露扫描", "一批高危接口 / 敏感路径基线核查（Tier1）", 1) +
        row("daily", "每日 · CVE 全量白帽", "已核准 CVE 只读检测载荷全过一遍（Tier2）", 24) +
        row("deep", "深度 · 跨层组合验证", "CVE 分层组合 payload 白帽验证（Tier3）", 168) +
        '<p class="note">区间：每小时档 1–24h，每日档 1–168h，深度档 1–720h（可自定义缩短，超出自动收敛）。到点自动排队，命中按严重度告警。</p>',
      "保存调度",
      async (v) => {
        await api("scan-schedule", {
          project: secProject,
          tiers: {
            hourly: { enabled: !!v.hourly_on, interval_hours: +v.hourly_iv || 1 },
            daily: { enabled: !!v.daily_on, interval_hours: +v.daily_iv || 24 },
            deep: { enabled: !!v.deep_on, interval_hours: +v.deep_iv || 168 },
          },
        });
        dlg.close();
        toast("已保存项目「" + secProject + "」定时调度");
        securityPage();
      },
    );
    return;
  }
  if (action === "secReviewLogs") {
    dlg.close();
    Object.assign(xffQuery, { outcome: "", origin: "", unlinked: "", conflict: "", rid: "", page: 1 });
    return securityAction("secXffAsset", id);
  }
  if (action.startsWith("secReview")) return reviewInventory(action, id);
  if (action === "secRequestsHome") {
    secProject = "";
    secAsset = "";
    page = 10;
    return securityPage();
  }
  if (action === "secOpenRequests") {
    if (!id) return;
    secProject = id;
    secAsset = "";
    secTabs[10] = "requests";
    page = 10;
    return securityPage();
  }
  if (action === "secOpenSchedule") {
    if (!id && !secProject) return;
    secProject = id || secProject;
    secAsset = "";
    secTabs[9] = "sched";
    page = 9;
    return securityPage();
  }
  if (action === "secDomainInterval" && canEdit()) {
    const interval = +$("#domainInterval")?.value;
    if (!secProject || !interval) return;
    await api("projects", { project: secProject, interval, edit: true });
    await reload();
    toast("已保存「" + secProject + "」的检查周期");
    return;
  }
  if (action === "secTierSave" && (intelEdit() || canEdit())) {
    const names = { hourly: "基础检查", daily: "CVE全量", deep: "白帽交叉" };
    const kinds = { hourly: "baseline", daily: "cve_global", deep: "combo" };
    if (!secProject || !kinds[id]) return;
    if (intelEdit()) {
      const on = $("#tierOn-" + id);
      const iv = $("#tierIv-" + id);
      await api("scan-schedule", {
        project: secProject,
        tiers: { [id]: { enabled: !!(on && on.checked), interval_hours: +(iv && iv.value) || 1 } },
      });
    }
    if (canEdit()) {
      const draft = readAlertDraft();
      if (id === "daily") draft.whitehat = JSON.parse(JSON.stringify(draft.cve_global));
      const saved = await api("baseline-scan", { rules: draft });
      secAlertDraft = null;
      secTierDraft = null;
      if (secData) secData.alertRules = saved;
    }
    toast("已保存「" + names[id] + "」");
    return securityPage();
  }
  if (action === "secProjectInterval" && canEdit()) {
    const period = state.projects.find((p) => p.name === secProject);
    modal(
      "定期检查 · " + secProject,
      '<label>检查周期<select name="interval">' +
        Object.entries(intervals)
          .map(
            ([v, t]) =>
              '<option value="' +
              v +
              '" ' +
              (+v === (period?.interval || 300) ? "selected" : "") +
              ">" +
              t +
              "</option>",
          )
          .join("") +
        "</select></label><p class=\"note\">到点检查这个项目里已授权域名的健康路径，请求记在检查记录里。</p>",
      "保存",
      async (v) => {
        await api("projects", { project: secProject, interval: +v.interval, edit: true });
        dlg.close();
        await reload();
        toast("已保存「" + secProject + "」的定期检查周期");
      },
    );
    return;
  }
  if (action === "secScanHome") {
    secProject = "";
    secAsset = "";
    Object.assign(scanView, { run: 0, tab: "", level: "" });
    return securityPage();
  }
  if (action === "secOpenProject") {
    if (!id) return;
    secProject = id;
    secAsset = "";
    secTabs[9] = "layers";
    Object.assign(scanView, { run: 0, tab: "", level: "" });
    return securityPage();
  }
  if (action === "secOpenTarget") {
    const asset = state.assets.find((r) => r.id === id);
    if (!asset) return;
    secProject = asset.project || secProject;
    secAsset = asset.id;
    secTabs[9] = "layers";
    page = 9;
    Object.assign(scanView, { run: 0, tab: "report", level: "" });
    return render();
  }
  if (action === "secScanProject") {
    const project = id || secProject;
    const ids = state.assets
      .filter(
        (r) => r.managed && r.approved && r.enabled && r.project === project,
      )
      .map((r) => r.id);
    if (!ids.length) throw Error("该项目暂无已授权域名，请先登记并授权");
    const message = await startScans(ids, "all");
    secProject = project;
    secAsset = "";
    secTabs[9] = "layers";
    page = 9;
    toast(message);
    return securityPage();
  }
  if (action === "secTab") {
    const order = pageViews[page] || [];
    const prev = order.indexOf(secTabs[page]);
    const next = order.indexOf(id);
    secSlide = next >= 0 && prev >= 0 && next !== prev ? (next > prev ? 1 : -1) : 0;
    secTabs[page] = id;
    syncHash();
    if (page === 0) return redrawOverview();
    if (page === 15) return pentestPage();
    if (page < 9) return render();
    patch($("#secBody"), securityBody());
    secSlide = 0;
    drawLive();
    return;
  }
  if (action === "secRequests") {
    dlg.close();
    const asset = state.assets.find((r) => r.id === id);
    openPage(10, "requests");
    secProject = asset?.project || "";
    secAsset = asset?.id || "";
    secLogView = "issues";
    return render();
  }
  if (action === "secPoolOpen") {
    dlg.close();
    openPage(10, "cdn");
    return render();
  }
  async function loadJournal(view, mark, opts = {}) {
    if (view !== "scan") secLogMark = "";
    else if (mark !== undefined) secLogMark = mark;
    if (view === "scan" && !opts.keepOffset) secProbe.offset = 0;
    const node = $("#requestRows"),
      query = view === "scan" ? probeQuery() : { ...secLogQuery, view, mark: secLogMark || "" };
    const data = await api("requests?" + new URLSearchParams(query));
    if (node?.isConnected) {
      secLogView = view;
      patch(node, requestRows(data, query));
    } else await reload();
  }
  if (action === "secLogView") return loadJournal(id);
  if (action === "secLogMark") return loadJournal("scan", id);
  if (action === "secProbeLens") {
    secProbe.lens = id === "risks" ? "risks" : "requests";
    const node = $("#requestRows");
    if (node && secLog) patch(node, requestRows(secLog, secLogQuery, false));
    return;
  }
  if (action === "secProbeHours") {
    secProbe.hours = +id || 168;
    secProbe.since = 0;
    secProbe.until = 0;
    return loadJournal("scan");
  }
  if (action === "secProbeStatus") {
    secProbe.status = secProbe.status === id ? "" : id;
    secProbe.lens = "requests";
    return loadJournal("scan");
  }
  if (action === "secProbeLevel") {
    secProbe.level = secProbe.level === id ? "" : id;
    return loadJournal("scan");
  }
  if (action === "secProbeSort") {
    if (secProbe.sort === id) secProbe.dir = secProbe.dir === "asc" ? "desc" : "asc";
    else {
      secProbe.sort = id;
      secProbe.dir = id === "path" ? "asc" : "desc";
    }
    secProbe.lens = "requests";
    return loadJournal("scan");
  }
  if (action === "secProbeSize") {
    const n = +id;
    if (![20, 40, 100].includes(n) || n === (secProbe.size || 40)) return;
    secProbe.size = n;
    return loadJournal("scan");
  }
  if (action === "secProbeApply") {
    readProbeInputs();
    secProbe.lens = "requests";
    return loadJournal("scan");
  }
  if (action === "secProbeRisk") {
    const parts = String(id).split("|");
    if (parts[0] === "baseline" && parts.length >= 4) {
      secProbe.q = parts.slice(3).join("|");
      secProbe.lens = "requests";
      secProbe.status = "";
      secProbe.level = "";
      secProbe.since = 0;
      secProbe.until = 0;
      secProbe.hours = 168;
      scanAction("scanReq", "baseline/" + parts[1] + "/" + parts[2]);
      return loadJournal("scan", "baseline");
    }
    secProbe.q = secProbe.q === id ? "" : id;
    secProbe.lens = "requests";
    return loadJournal("scan");
  }
  if ((action === "secAlertAdd" || action === "secAlertDrop") && canEdit()) {
    const draft = readAlertDraft();
    if (!draft) return;
    const kind = action === "secAlertAdd" ? id : String(id).split("/")[0];
    const index = action === "secAlertDrop" ? +String(id).split("/")[1] : -1;
    const item = draft[kind];
    if (!item) return;
    if (action === "secAlertAdd") {
      if (item.rules.length >= 4) {
        toast("每一档最多 4 条条件");
        return;
      }
      item.rules.push({ field: "status", op: "eq", value: "" });
    } else if (item.rules.length <= 1) {
      toast("至少留一条条件");
      return;
    } else item.rules.splice(index, 1);
    secAlertDraft = draft;
    secTierDraft = Object.assign({}, secTierDraft || {}, readTierDraft());
    patch($("#secBody"), securityBody());
    return;
  }
  if (action === "secAlertSave" && canEdit()) {
    const draft = readAlertDraft();
    if (!draft) return;
    const saved = await api("baseline-scan", { rules: draft });
    secAlertDraft = null;
    if (secData) secData.alertRules = saved;
    toast("告警条件已保存，之后的扫描按这个计算");
    return securityPage();
  }
  if (action === "secOpenBatch") {
    const slash = String(id).indexOf("/");
    const kind = String(id).slice(0, slash);
    const scan = +String(id).slice(slash + 1);
    const run = (secData?.scanRuns || []).find((r) => r.kind === kind && r.id === scan);
    const names = { baseline: "基础", whitehat: "白帽", combo: "组合", cve_global: "CVE全量" };
    if (!kind || !scan) return;
    secScanBatch = { kind, id: scan, label: (names[kind] || kind) + " #" + scan + (run?.stateLabel ? " · " + run.stateLabel : "") };
    secAsset = "";
    secLogMark = "";
    secProbe.offset = 0;
    secProbe.hours = 0;
    secProbe.since = 0;
    secProbe.until = 0;
    secProbe.lens = "requests";
    secTabs[9] = "layers";
    return securityPage();
  }
  if (action === "secLeaveBatch") {
    secScanBatch = null;
    secProbe.hours = 168;
    secProbe.offset = 0;
    return loadJournal("scan", "");
  }
  if (action === "secRunAll" && canEdit()) {
    const boxes = [...document.querySelectorAll(".runPick")];
    const on = boxes.some((box) => !box.checked);
    boxes.forEach((box) => {
      box.checked = on;
    });
    return;
  }
  if (action === "secClearRuns" && canEdit()) {
    const scans = [...document.querySelectorAll(".runPick:checked")].map((box) => {
      const [kind, scanId] = box.value.split("/");
      return { kind, id: +scanId };
    });
    if (!scans.length) {
      toast("请先勾选要删除的扫描");
      return;
    }
    modal(
      "删除所选扫描",
      "<p>删除勾选的 <b>" +
        scans.length +
        "</b> 批历史记录和它们的请求。进行中的扫描会跳过，不会一次清空没勾选的记录。</p>" +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认这些记录可以删除。</label>',
      "删除",
      async (v) => {
        if (!v.confirm) throw Error("请先确认");
        const res = await api("baseline-scan", { clear: true, project: secProject, scans });
        if (secScanBatch && scans.some((item) => item.kind === secScanBatch.kind && item.id === secScanBatch.id))
          secScanBatch = null;
        dlg.close();
        toast(
          "已删除 " +
            (res.deleted || 0) +
            " 批、" +
            (res.requests || 0) +
            " 条请求" +
            (res.skipped ? "，跳过 " + res.skipped + " 个进行中" : ""),
        );
        securityPage();
      },
    );
    return;
  }
  if (action === "secClearRange" && canEdit()) {
    const picked = ($("#clearScan") && $("#clearScan").value) || "";
    const slash = picked.indexOf("/");
    const kind = slash > 0 ? picked.slice(0, slash) : "";
    const scanId = slash > 0 ? +picked.slice(slash + 1) : 0;
    const sinceValue = $("#clearSince")?.value || "";
    const untilValue = $("#clearUntil")?.value || "";
    const since = sinceValue ? Math.floor(new Date(sinceValue).getTime() / 1000) : 0;
    const until = untilValue ? Math.floor(new Date(untilValue).getTime() / 1000) + 59 : 0;
    if (!kind && !since && !until) {
      toast("请选择一次扫描，或填写时间范围");
      return;
    }
    const label = $("#clearScan")?.selectedOptions?.[0]?.textContent || "所选时间范围内的请求";
    modal(
      "清除请求记录",
      "<p>删除 <b>" +
        esc(label) +
        "</b>" +
        (since || until ? "，并限制在所选时间里。" : "。") +
        "排队中和正在执行的扫描会保留，不会一次清空全部历史。</p>" +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认这些记录可以删除。</label>',
      "清除",
      async (v) => {
        if (!v.confirm) throw Error("请先确认");
        const res = await api("baseline-scan", {
          clear: true,
          project: secProject,
          kind,
          scan_id: scanId || 0,
          since,
          until,
        });
        dlg.close();
        toast(
          "已删除 " +
            (res.requests || 0) +
            " 条请求" +
            (res.deleted ? "，" + res.deleted + " 次扫描" : ""),
        );
        securityPage();
      },
    );
    return;
  }
  if (action === "secProbeClear") {
    secProbe = {
      lens: "requests",
      hours: 168,
      since: 0,
      until: 0,
      status: "",
      level: "",
      sort: "ts",
      dir: "desc",
      q: "",
      offset: 0,
      size: secProbe.size || 40,
    };
    secLogMark = "";
    secScanBatch = null;
    secProbe.hours = 168;
    return loadJournal("scan", "");
  }
  if (action === "secLogMode" && admin)
    return modal(
      "请求记录方式",
      '<label>记录方式<select name="mode">' +
        selectItems(
          [
            ["issues", "仅异常与安全扫描（默认）"],
            ["debug", "调试：记录每一次检查"],
          ],
          (secLog?.log || state.requestLog).mode,
        ) +
        "</select></label>" +
        '<label>调试时长<select name="hours">' +
        selectItems(
          [
            ["1", "1 小时后自动恢复"],
            ["24", "24 小时后自动恢复"],
            ["168", "7 天后自动恢复"],
            ["0", "直到手动关闭"],
          ],
          "24",
        ) +
        "</select></label><p>手动检查、接口测试与审计证据始终记录。任何方式都不保存正文、Cookie 和凭据，明细保留 7 天。</p>",
      "保存",
      async (v) => {
        state.requestLog = await api("requests/settings", { mode: v.mode, hours: +v.hours });
        dlg.close();
        await loadJournal(secLog?.view || "issues");
        toast(v.mode === "debug" ? "已开启调试记录" : "已改为仅记录异常与安全扫描");
      },
    );
  if (action === "secPoolLookup")
    return modal(
      "查询 IP 归属",
      '<label>IP 地址<input name="ip" required></label><p id="poolHit"></p>',
      "查询",
      async (v) => {
        const r = await api("cdn-pools?ip=" + encodeURIComponent(v.ip.trim()));
        $("#poolHit").textContent = r.vendor
          ? r.ip + " 属于 " + r.label + "（" + r.network + "）"
          : r.ip + " 不在已收录的 CDN 地址池内";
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
    if (action === "secPoolRefresh") toast("已提交更新，通常几秒内完成");
    return securityPage();
  }
  if (action === "secLog") return requestDetail(+id);
  if (action === "secNext" || action === "secPrev") {
    if (secLog?.view === "scan") {
      const step = secProbe.size || 40;
      if (action === "secNext" && secLog.more) secProbe.offset = (secLog.offset || 0) + step;
      else if (action === "secPrev") secProbe.offset = Math.max(0, (secLog.offset || 0) - step);
      else return;
      return loadJournal("scan", undefined, { keepOffset: true });
    }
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
      patch(node, requestRows(data, secLogQuery, false));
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
    const layer = action === "secBaselineLayer" ? id : "all";
    // No single target chosen → scan every authorized domain in the project.
    if (!selected && action !== "secOpen") {
      const ids = secScanTargets();
      if (!ids.length) throw Error("该项目暂无已授权域名，请先登记并授权");
      secTabs[9] = "layers";
      dlg.close();
      toast(await startScans(ids, layer));
      return securityPage();
    }
    const a = state.assets.find((r) => r.id === selected && r.managed);
    if (!a) throw Error("请先登记域名");
    secTabs[9] = "layers";
    dlg.close();
    if (action === "secOpen") return scanStarted(a.id, "");
    return startScan(a.id, layer);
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
    dlg.close();
    // The home page holds a reduced state, which the other pages cannot draw from.
    if (state.compact) {
      state = await api("state");
      openPage(10, "xff");
    }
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
    const cat = (secData.combos && secData.combos.catalog) || { cve: [], layers: [], cross: [] };
    const comboList =
      kind === "cve"
        ? cat.cve
        : kind === "layer"
          ? cat.layers
          : kind === "recon"
            ? cat.recon || []
            : cat.cross || [];
    const combo = comboList.find((c) => c.id === comboId);
    const targets = secScanTargets();
    if (!targets.length) throw Error("该项目暂无已授权域名，请先登记并授权");
    const steps = (combo?.steps || []).map((s) => s.label).join(" → ");
    const scope = secAsset
      ? esc(state.assets.find((r) => r.id === secAsset)?.target || "")
      : "本项目 " + targets.length + " 个已授权域名";
    modal(
      "一键组合扫描 · " + (combo?.name || comboId),
      "<p>目标：<b>" +
        scope +
        "</b></p><p>组合环节：" +
        esc(steps || "—") +
        "</p><p class=\"note\">将在 L2 授权范围内发送只读检测载荷。命中项仅作为<b>候选证据</b>进入复核队列，<b>人工复核后方可确认漏洞</b>；不执行利用、不做真实串联复现。</p>" +
        (kind === "recon"
          ? '<p class="note">只读采集首页/响应头/JS/同站链接及 crt.sh 证书透明子域；发现的子域与端点只作为<b>未审核候选</b>保存，<b>不会自动纳入授权或扫描范围</b>，也不会主动请求这些子域。</p>'
          : "") +
        (kind === "cross"
          ? '<label class="full">附带已核准 CVE 只读载荷（可选，逗号分隔，最多 2 个；例如 CVE-2021-41773）<input name="cve_ids" placeholder="留空则只做边界 × 注入载荷交叉"></label>'
            + '<details class="full"><summary>可选：主动双身份越权差分（仅对绕过成功的边界变体）</summary>' +
              '<p class="note">在绕过变体上，用低/高两个身份对同一授权资源发只读 GET 并对比响应指纹。请求头值必须写环境变量引用（如 <code>Authorization: Bearer ${ATLAS_LOW_TOKEN}</code>、<code>Cookie: ${ATLAS_LOW_COOKIE}</code>），不接受明文凭据，服务端只在执行时于内存解析；未设置的变量会返回 needs_evidence。启用后只升级 1 个绕过变体以控制请求预算。</p>' +
              '<label class="full">低权限身份请求头（每行 Name: value）<textarea name="identity_low" placeholder="Authorization: Bearer ${ATLAS_LOW_TOKEN}"></textarea></label>' +
              '<label class="full">高权限身份请求头（每行 Name: value）<textarea name="identity_high" placeholder="Authorization: Bearer ${ATLAS_HIGH_TOKEN}"></textarea></label>' +
              '<label class="full">待对比资源路径（每行一个，最多 8 个，以 / 开头）<textarea name="identity_resources" placeholder="/api/admin/users"></textarea></label>' +
              '<label class="check"><input name="identity_same_tenant" type="checkbox" checked>两个身份属于同一租户（同租户低权限获得高权限响应记为越权候选）</label>' +
              "</details>"
          : "") +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认上述目标已获书面授权，且仅发送非破坏性检测请求。</label>',
      "确认并开始组合扫描",
      async (v) => {
        if (!v.confirm) throw Error("请先确认授权");
        let planned = 0,
          ok = 0,
          fail = 0,
          reason = "";
        const cveIds = (v.cve_ids || "")
          .split(/[,\s，]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        const parseHeaderLines = (text) => {
          const out = {};
          for (const line of String(text || "").split(/\r?\n/)) {
            const at = line.indexOf(":");
            if (at < 1) continue;
            const name = line.slice(0, at).trim(),
              value = line.slice(at + 1).trim();
            if (name && value) out[name] = value;
          }
          return out;
        };
        const identityLow = parseHeaderLines(v.identity_low);
        const identityHigh = parseHeaderLines(v.identity_high);
        const identityResources = String(v.identity_resources || "")
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        const identityTest =
          kind === "cross" &&
          (Object.keys(identityLow).length ||
            Object.keys(identityHigh).length ||
            identityResources.length)
            ? {
                low: { label: "低权限", headers: identityLow },
                high: { label: "高权限", headers: identityHigh },
                resources: identityResources,
                same_tenant: v.identity_same_tenant === "on",
              }
            : undefined;
        for (const aid of targets) {
          try {
            const res = await api("cve-poc/combos/run", {
              kind,
              combo_id: comboId,
              asset_id: aid,
              confirmed: true,
              ...(kind === "cross" && cveIds.length ? { cve_ids: cveIds } : {}),
              ...(identityTest ? { identity_test: identityTest } : {}),
            });
            planned += res.planned || 0;
            ok++;
          } catch (e) {
            fail++;
            reason = e.message || reason;
          }
        }
        if (!ok) throw Error(reason || "组合扫描未启动");
        dlg.close();
        toast(
          "已提交组合扫描 " +
            ok +
            " 个域名" +
            (fail ? "（" + fail + " 个未启动）" : "") +
            "（计划 " +
            planned +
            " 个请求）",
        );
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
      reconInfoBlock(r.info) +
      '<p class="muted">命中项已进入「报告与复核」队列，请在那里人工复核后确认漏洞或标记误报。</p>',
  );
}
function reconInfoBlock(info) {
  if (!info || !info.counts) return "";
  const c = info.counts || {},
    root = info.root || {};
  const parts = [
    "<h3>横向信息侦察（候选线索，需人工审核；不自动扩面）</h3>",
    "<p>首页 HTTP " +
      esc(root.status == null ? "—" : root.status) +
      " · 标题 " +
      esc(root.title || "—") +
      " · Server " +
      esc(root.server || "—") +
      " · 类型 " +
      esc(root.content_type || "—") +
      "</p>",
    "<p>端点 " +
      esc(c.endpoints ?? 0) +
      " · 横向候选主机 " +
      esc(c.related_hosts ?? 0) +
      " · JS " +
      esc(c.js_files ?? 0) +
      " · 表单 " +
      esc(c.forms ?? 0) +
      " · 技术线索 " +
      esc(c.tech ?? 0) +
      " · CT " +
      esc((info.ct && info.ct.state) || "not_tested") +
      "</p>",
    "<p>技术线索：" +
      esc((info.tech || []).map((t) => t.name).join("、") || "—") +
      "</p>",
  ];
  if ((info.endpoints || []).length)
    parts.push(
      table(
        ["发现的端点（未审核）", "来源"],
        info.endpoints.map((p) => [
          esc(p),
          esc(((info.endpoint_sources || {})[p] || []).join("、") || "—"),
        ]),
      ),
    );
  if ((info.related_hosts || []).length)
    parts.push(
      table(
        ["横向候选主机（未审核，未主动请求）", "来源", "状态"],
        info.related_hosts.map((h) => [
          esc(h.host),
          esc((h.sources || []).join("、")),
          esc(h.state || "unreviewed"),
        ]),
      ),
    );
  if ((info.forms || []).length)
    parts.push(
      table(
        ["表单路径", "方法", "参数名"],
        info.forms.map((f) => [
          esc(f.action || "/"),
          esc(f.method || "get"),
          esc((f.params || []).join("、") || "—"),
        ]),
      ),
    );
  if ((info.js_files || []).length)
    parts.push(
      table(
        ["JS 静态文件", "状态", "字节", "新端点"],
        info.js_files.map((f) => [
          esc(f.path),
          esc(f.status == null ? "—" : f.status),
          esc(f.bytes ?? 0),
          esc(f.endpoint_count ?? 0),
        ]),
      ),
    );
  return parts.join("");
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

function cveCombineView(d) {
    const admin = me.role === 'admin';
    if (!admin) return '<p class="muted">主动验证功能仅管理员可用</p>';
    
    // Payload 类型快速查看
    window.PAYLOAD_QUICK_VIEW = {
        'sqli': 'SQL注入: 单引号"/布尔盲注/时间盲注',
        'xss': 'XSS: HTML/JSON/DOM 反射型',
        'ssti': 'SSTI: 模板表达式求值',
        'lfi': 'LFI: 路径遍versal',
        'cmdi': '命令注入: atlasCmd9359/sleep',
        'ip_spoof': 'IP伪造: XFF/Real-IP/CF-Connecting-IP'
    };
    
    let html = '<div class="info line"><span>CVE 组合快速验证（基于已授权 lab-probes.json）</span></div>';
    html += '<div class="grid">';
    
    // 显示可用 payload 类型概览
    html += '<div style="background: #f5f5f5; padding: 8px; margin-bottom: 12px; border-radius: 4px;">';
    html += '<strong>Payload 类型概览:</strong>';
    html += '<div style="margin-top: 4px; font-size: 85%;">';
    html += '<span title="SQL Injection">🔵 SQL</span> '
    html += '<span title="Cross Site Scripting">🟢 XSS</span> '
    html += '<span title="Server Side Template Injection">🟣 SSTI</span> '
    html += '<span title="Local File Inclusion">🟤 LFI</span> '
    html += '<span title="Command Injection">🟧 CMDI</span> '
    html += '<span title="IP Spoofing">🟠 IP-Spoof</span>';
    html += '</div>';
    html += '</div>';
    
    html += '<div>';
    
    window.CVE_COMBINE_BUTTONS.forEach((btn, idx) => {
        html += '<div style="margin-bottom: 16px;">';
        html += '<h4>' + btn.name + '</h4>';
        html += '<p>' + btn.desc + '</p>';
        // 显示该组合将要使用的 payload 类型
        var payloadTypes = [];
        if (btn.id.includes('2023_0001')) payloadTypes.push('SQL注入 + IP伪造');
        if (btn.id.includes('2021_0002')) payloadTypes.push('XSS + CDN Host');
        if (btn.id.includes('2020_0003')) payloadTypes.push('SSTI + SQL注入');
        if (btn.id.includes('2022_0001')) payloadTypes.push('XSS + SQL链');
        if (btn.id.includes('2021_0003')) payloadTypes.push('SSTI + LFI');
        if (btn.id.includes('2020_0004')) payloadTypes.push('IP伪造 + CMDI');
        html += '<p><small>将要使用: ' + payloadTypes.join(' / ') + '</small></p>';
        html += '<button type="button" class="btn primary" data-cve-id="' + btn.id + '" style="width: 100%; margin-top: 8px;">开始验证</button>';
        html += '</div>';
    });
    
    html += '</div>';
    html += '<p class="muted" style="margin-top: 10px;">注：1. 所有探测串行进行，每秒约1次；2. 结果仅作为证据候选，需人工复核；3. 自动停止于30分钟或160次请求上限。</p>';
    
    html += '<div style="margin-top: 12px; padding: 8px; background: #e8f4fd; border-radius: 4px; font-size: 85%;">';
    html += '<strong>本次探测不进行真正入侵：</strong>';
    html += '仅发送探测 payload 并分析响应特征（错误码、状态变化、响应长度、延迟、回显）。';
    html += '永不执行漏洞利用、提权或写入生产配置。结果仅作为证据候选。';
    html += '</div>';
    
    return html;
}
