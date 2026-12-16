"use strict";
let reportProject = "",
  hours = 1,
  tabIndex = 0,
  reportSeq = 0,
  reportData = null;
const sections = [
  "概览",
  "安全事件",
  "业务负载",
  "接口流量",
  "系统负载",
  "封禁 IP 管理",
  "站点访问量",
  "服务器存活",
  "请求链路",
];
const riskLabels = {
  high: "高风险",
  medium: "中风险",
  low: "低风险",
  unknown: "未分级",
};
const riskColors = {
  high: "#e45659",
  medium: "#efa52d",
  low: "#396ce9",
  unknown: "#96a3b7",
};
const statusMap = {
  block: "已拦截",
  observe: "观察",
  allow: "放行",
  challenge: "验证",
  pending: "待复核",
  reviewed: "已复核",
  rejected: "已驳回",
  closed: "已关闭",
};
const numberLabel = (v) =>
  v == null ? "—" : Number(v.toFixed(2)).toLocaleString("zh-CN");
const shortTime = (t) =>
  new Date(t * 1000).toLocaleTimeString("zh-CN", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
function noData(msg) {
  return '<div class="noData">' + icon(9, 28) + "<p>" + esc(msg) + "</p></div>";
}
function donut(risk) {
  const total = Object.values(risk).reduce((a, b) => a + b, 0);
  let off = 0;
  return (
    '<div class="riskChart"><svg viewBox="0 0 142 142" role="img" aria-label="风险分布"><circle cx="71" cy="71" r="57" fill="none" stroke="#edf1f6" stroke-width="15"/>' +
    Object.entries(riskLabels)
      .map(([k, v]) => {
        const share = total ? (risk[k] / total) * 100 : 0;
        const segment =
          '<circle cx="71" cy="71" r="57" transform="rotate(-90 71 71)" stroke="' +
          riskColors[k] +
          '" stroke-width="15" fill="none" pathLength="100" stroke-dasharray="' +
          share +
          " " +
          (100 - share) +
          '" stroke-dashoffset="-' +
          off +
          '"><title>' +
          v +
          " " +
          risk[k] +
          "</title></circle>";
        off += share;
        return share ? segment : "";
      })
      .join("") +
    '<text x="71" y="70" font-size="21" fill="#182640" font-weight="600" text-anchor="middle">' +
    (total ? numberLabel(total) : "—") +
    '</text><text x="71" y="88" text-anchor="middle" font-size="10" fill="#74839c">' +
    (total ? "安全事件" : "暂无事件") +
    "</text></svg><div>" +
    Object.keys(riskLabels)
      .filter((k) => k !== "unknown" || risk.unknown)
      .map(
        (k) =>
          '<div class="legend"><i class="' +
          k +
          '"></i>' +
          riskLabels[k] +
          "<b>" +
          risk[k] +
          "</b><span>" +
          (total ? fmt((risk[k] / total) * 100, "%") : "—") +
          "</span></div>",
      )
      .join("") +
    "</div></div>"
  );
}
function barChart(items) {
  if (!items.length) return noData("所选时间段内暂无事件");
  const peak = items[0][1];
  return (
    '<div class="hbars">' +
    items
      .slice(0, 8)
      .map(
        ([title, count]) =>
          '<div class="hbar"><span title="' +
          esc(title) +
          '">' +
          esc(title) +
          '</span><svg viewBox="0 0 100 10" preserveAspectRatio="none"><rect width="100" height="10" rx="2" fill="#edf1f9"/><rect width="' +
          (100 * count) / peak +
          '" height="10" rx="2" fill="#4977e8"/></svg><b>' +
          numberLabel(count) +
          "</b></div>",
      )
      .join("") +
    "</div>"
  );
}
function trend(d, names, labels, scale = 1) {
  const colors = ["#3569e7", "#0ba788", "#d99d29"];
  const series = d.series,
    values = series
      .flatMap((row) => names.map((k) => row[k]))
      .filter((v) => v != null);
  if (!values.length)
    return noData(
      state.telemetry ? "所选范围暂无对应流量样本" : "未接入业务流量数据",
    );
  const max = Math.max(0.01, ...values.map((n) => n * scale));
  const start = Math.floor(d.start / d.step) * d.step;
  const x = (t) => 48 + ((t - start) / (d.end - start)) * 375;
  const y = (v) => 146 - ((v * scale) / max) * 124;
  let s =
    '<div class="plot"><div class="plotLegend">' +
    labels
      .map(
        (l, i) =>
          '<span><svg width="14" height="10"><path d="M1 5H13" stroke-width="3" stroke="' +
          colors[i] +
          '"/></svg>' +
          esc(l) +
          "</span>",
      )
      .join("") +
    '</div><svg viewBox="0 0 445 175" role="img" aria-label="' +
    esc(labels.join(" · ")) +
    '">';
  for (let i = 0; i <= 4; i++) {
    const h = 146 - i * 31;
    s +=
      '<path d="M48 ' +
      h +
      'H425" stroke="#e7ecf3"/><text x="43" y="' +
      (h + 4) +
      '" text-anchor="end">' +
      Number(((max * i) / 4).toPrecision(3)) +
      "</text>";
  }
  for (let i = 0; i <= 4; i++) {
    const t = start + Math.floor(((d.end - start) * i) / 4);
    s +=
      '<text x="' +
      x(t) +
      '" y="166" text-anchor="middle">' +
      (hours === 168
        ? new Date(t * 1000).toLocaleDateString("zh-CN", {
            month: "numeric",
            day: "numeric",
          })
        : shortTime(t)) +
      "</text>";
  }
  names.forEach((key, i) => {
    let previous = null,
      path = "",
      points = "";
    for (const row of series) {
      const value = row[key];
      if (value == null) {
        previous = null;
        continue;
      }
      const px = x(row.bucket),
        py = y(value);
      path +=
        (previous != null && row.bucket - previous === d.step ? " L" : " M") +
        px +
        " " +
        py;
      points +=
        '<circle cx="' +
        px +
        '" cy="' +
        py +
        '" r="2.5" fill="' +
        colors[i] +
        '"><title>' +
        tm(row.bucket) +
        " · " +
        labels[i] +
        " " +
        numberLabel(value * scale) +
        "</title></circle>";
      previous = row.bucket;
    }
    if (path)
      s +=
        '<path d="' +
        path +
        '" fill="none" stroke="' +
        colors[i] +
        '" stroke-width="2.3"/>' +
        points;
  });
  return s + "</svg></div>";
}
let logSearch = "",
  logRisk = "";
function normalizedRisk(e) {
  return (
    { critical: "high", warning: "medium", info: "low" }[e.severity] ||
    e.severity
  );
}
function eventFilters() {
  return (
    '<div class="filters"><select id="eventLevel" aria-label="风险级别"><option value="">全部级别</option>' +
    Object.entries(riskLabels)
      .map(
        ([key, text]) =>
          '<option value="' +
          key +
          '" ' +
          (logRisk === key ? "selected" : "") +
          ">" +
          text +
          "</option>",
      )
      .join("") +
    '</select><input id="eventQuery" type="search" placeholder="搜索事件、域名、IP 或路径…" value="' +
    esc(logSearch) +
    '"></div><div id="logRows"></div>'
  );
}
function bindEventFilters(d) {
  function draw() {
    const events = d.events.filter(
      (e) =>
        (!logRisk ||
          logRisk ===
            (Object.hasOwn(riskLabels, normalizedRisk(e))
              ? normalizedRisk(e)
              : "unknown")) &&
        [e.target, e.server, e.client, e.category, e.path, e.project]
          .join(" ")
          .toLowerCase()
          .includes(logSearch.trim().toLowerCase()),
    );
    $("#logRows").innerHTML = reportEvents({ events });
  }
  $("#eventLevel").onchange = (e) => {
    logRisk = e.target.value;
    draw();
  };
  $("#eventQuery").oninput = (e) => {
    logSearch = e.target.value;
    draw();
  };
  draw();
}
function reportEvents(d, compact = false) {
  const selected = compact ? d.events.slice(0, 12) : d.events;
  return selected.length
    ? table(
        [
          "开始时间",
          "事件类型",
          "风险",
          "项目",
          "服务器 IP",
          ...(compact ? [] : ["客户端 IP"]),
          "目标 URL",
          "处理",
          "来源",
        ],
        selected.map((e) => {
          const level = normalizedRisk(e);
          let url = e.target;
          if (e.path)
            try {
              url = new URL(e.target).origin + e.path;
            } catch {
              url = e.target + e.path;
            }
          return [
            tm(e.ts),
            esc(e.category),
            badge(
              riskLabels[level] || "未分级",
              level === "high" ? "red" : level === "medium" ? "amber" : "blue",
            ),
            esc(e.project || "未分组"),
            esc(e.server || "—"),
            ...(compact ? [] : [esc(e.client || "—")]),
            '<span title="' + esc(url) + '">' + esc(url) + "</span>",
            esc(statusMap[e.action] || e.action),
            esc(e.source),
          ];
        }),
      )
    : noData("没有匹配的安全事件。可接入 WAF 日志、代理链异常与漏洞报告。");
}
function siteTable(d) {
  return d.sites.length
    ? table(
        [
          "项目",
          "站点",
          "访问次数",
          "请求数",
          "事务",
          "新建连接",
          "错误请求",
          "入站 MB",
          "出站 MB",
          "分钟样本",
        ],
        d.sites.map((r) => [
          esc(r.project || "未分组"),
          esc(r.target),
          ...[
            r.visits,
            r.requests,
            r.transactions,
            r.connections,
            r.errors,
            r.bytes_in == null ? null : r.bytes_in / 1e6,
            r.bytes_out == null ? null : r.bytes_out / 1e6,
            r.samples,
          ].map(numberLabel),
        ]),
      )
    : noData("未收到对应站点的分钟汇总数据");
}
function uptimeTable(d) {
  const samples = new Map(d.uptime.map((s) => [s.id, s]));
  return d.assets.length
    ? table(
        [
          "项目",
          "服务 / 实例",
          "存活状态",
          "HTTP",
          "可用率",
          "样本数",
          "平均延迟",
          "峰值延迟",
          "上次采集",
        ],
        d.assets.map((a) => {
          const s = samples.get(a.id),
            asset = state.assets.find((x) => x.id === a.id) || a;
          return [
            esc(a.project || "未分组"),
            link(a.target, "detail", a.id),
            projectHealth(asset),
            esc(a.status ?? "—"),
            s ? fmt((100 * s.good) / s.n, "%") : "—",
            s?.n ?? "—",
            fmt(s?.avg_ms, " ms"),
            fmt(s?.max_ms, " ms"),
            tm(a.ts),
          ];
        }),
      )
    : noData("请在项目中添加域名或接入已有监控");
}
function systemTable() {
  const nodes = state.assets.filter(
    (r) => r.kind === "node" && (!reportProject || r.project === reportProject),
  );
  return nodes.length
    ? table(
        ["节点", "采集状态", "CPU 占用", "内存占用", "1 分钟负载", "更新时间"],
        nodes.map((r) => [
          esc(r.target),
          health(r),
          fmt(r.cpu, "%"),
          fmt(r.memory, "%"),
          fmt(r.load),
          tm(r.ts),
        ]),
      )
    : noData("没有对应项目的 Node Exporter 样本。可选择全部项目查看共享节点。");
}
function ipPanel(d) {
  const write = ["admin", "security_analyst"].includes(me.role);
  return (
    panel(
      "WAF 已拦截请求",
      d.blocks.length
        ? table(
            ["项目", "客户端 IP", "拦截次数", "最后一次", "操作"],
            d.blocks.map((r, i) => [
              esc(r.project),
              esc(r.client),
              r.n,
              tm(r.last),
              write ? link("提请复核", "ipFrom", i) : "—",
            ]),
          )
        : noData("暂无含客户端 IP 的拦截记录"),
    ) +
    panel(
      "IP 封禁复核",
      '<p class="pad">这里只记录封禁建议和复核结论。请求被拦截不代表该 IP 已加入生产黑名单。</p>' +
        (d.ip.length
          ? table(
              [
                "项目",
                "IP 地址",
                "理由",
                "状态",
                "有效期至",
                "提出人",
                "复核人",
                "操作",
              ],
              d.ip.map((r) => {
                const can =
                    ["admin", "approver"].includes(me.role) &&
                    me.actor !== r.actor,
                  expired = r.expires <= d.end;
                return [
                  esc(r.project),
                  esc(r.address),
                  esc(r.reason),
                  badge(
                    expired ? "已到期" : statusMap[r.status],
                    r.status === "pending" ? "amber" : "",
                  ),
                  tm(r.expires),
                  esc(r.actor),
                  esc(r.reviewer || "—"),
                  !can || expired
                    ? "—"
                    : r.status === "pending"
                      ? link("通过", "ipPass", r.id) +
                        "　" +
                        link("驳回", "ipReject", r.id)
                      : r.status === "reviewed"
                        ? link("关闭", "ipClose", r.id)
                        : "—",
                ];
              }),
            )
          : noData("暂无封禁复核记录")),
      write ? btn("提交 IP 复核", "ipNew") : "",
    )
  );
}
function ipForm(record = {}) {
  if (!projectChoices().length) throw Error("请先新建项目");
  modal(
    "提交 IP 封禁复核",
    '<div class="grid"><label>项目<select name="project">' +
      options(projectChoices(), record.project || reportProject) +
      '</select></label><label>有效期（小时）<input name="hours" type="number" min="1" max="720" value="24" required></label><label class="full">IP 地址<input name="address" required value="' +
      esc(record.client) +
      '"></label><label class="full">复核理由<input required name="reason" maxlength="180"></label><p class="full">提交后由另一位审批人复核，不下发封禁。</p></div>',
    "提交",
    (v) => save("ip-review", v),
  );
}
function summaryCharts(d) {
  const engine =
    d.summary.transactions != null || d.summary.connections != null;
  return (
    (engine ? '<div class="chartGrid">' : '<div class="duo">') +
    panel("事件风险分布", donut(d.risk)) +
    panel("事件类型排行", barChart(d.categories)) +
    (engine
      ? panel(
          "引擎 TPS / CPS",
          trend(d, ["transactions", "connections"], ["TPS", "CPS"]),
        )
      : "") +
    "</div>"
  );
}
function reportPageBody(d) {
  const total = Object.values(d.risk).reduce((a, b) => a + b, 0);
  const kpis =
    '<div class="cards reportCards">' +
    card(
      "安全事件",
      numberLabel(total),
      "高风险 " + d.risk.high + " 项",
      2,
      "red",
    ) +
    (d.summary.visits == null
      ? card(
          "未关闭风险",
          d.risks.active,
          "当前确认 " + d.risks.confirmed + " 条",
          2,
          "blue",
        )
      : card(
          "站点访问次数",
          numberLabel(d.summary.visits),
          "由接入端上报访问次数",
          8,
          "blue",
        )) +
    (d.summary.requests == null
      ? card(
          "IP 待复核",
          outcomeTotal(d.addresses, "review"),
          "证据不足 " + outcomeTotal(d.addresses, "unknown") + " 条",
          1,
          "amber",
        )
      : card(
          "业务请求",
          numberLabel(d.summary.requests),
          "错误请求 " + numberLabel(d.summary.errors),
          0,
          "amber",
        )) +
    card(
      "有样本的目标",
      d.uptime.length,
      "可用性样本 " +
        d.uptime.reduce((n, r) => n + r.n, 0) +
        " 条 · 最多 24 小时",
      1,
      "green",
    ) +
    "</div>";
  let out = "";
  const server = () => panel("服务器存活 · 最多 24 小时样本", uptimeTable(d));
  const traffic = () =>
    panel(
      "接口吞吐量 · Mbps",
      trend(d, ["bytes_in", "bytes_out"], ["入站", "出站"], 8 / 1e6),
    );
  const business = () =>
    panel(
      "业务负载 · 每秒",
      trend(d, ["requests", "errors"], ["请求数", "错误数"]),
    );
  if (page === 7) {
    out =
      '<p class="reportScope">' +
      esc(d.project || "全部项目") +
      "　·　" +
      tm(d.start) +
      " — " +
      tm(d.end) +
      "</p>" +
      kpis +
      '<div class="info line"><span>当前未关闭资产风险　<b>' +
      d.risks.active +
      "</b>　　已确认 " +
      d.risks.confirmed +
      "　　关联 KEV " +
      d.risks.exploited +
      "</span>" +
      link("查看项目风险", "intelProject") +
      "</div>" +
      summaryCharts(d) +
      secReport(d) +
      (d.access.stats.length ? accessPanel(d.access, true) : "") +
      (d.summary.samples
        ? '<div class="duo">' +
          (d.summary.requests != null || d.summary.errors != null
            ? business()
            : "") +
          (d.summary.bytes_in != null || d.summary.bytes_out != null
            ? traffic()
            : "") +
          "</div>" +
          panel("站点访问量汇总", siteTable(d))
        : "") +
      server() +
      panel("安全日志 · 最近 300 条", reportEvents(d));
  } else if (tabIndex === 1)
    out = panel("安全事件 · 最近 300 条", eventFilters());
  else if (tabIndex === 2)
    out =
      '<div class="duo">' +
      business() +
      panel(
        "引擎负载 · 每秒",
        trend(d, ["transactions", "connections"], ["事务", "新建连接"]),
      ) +
      "</div>" +
      panel("业务汇总", siteTable(d));
  else if (tabIndex === 3) out = traffic() + panel("站点流量", siteTable(d));
  else if (tabIndex === 4) out = panel("系统负载 · 最新采集", systemTable());
  else if (tabIndex === 5) out = ipPanel(d);
  else if (tabIndex === 6)
    out =
      panel(
        "站点访问次数",
        barChart(
          d.sites
            .filter((r) => r.visits != null && r.visits > 0)
            .sort((a, b) => b.visits - a.visits)
            .map((r) => [r.target, r.visits]),
        ),
      ) + panel("访问明细", siteTable(d));
  else if (tabIndex === 8) out = accessPanel(d.access);
  else out = server();
  return (
    out +
    '<div class="reportFoot"><span>最近刷新 ' +
    tm(d.end) +
    "　·　每 30 秒刷新</span><span>" +
    (d.summary.last ? "业务流量样本 " + tm(d.summary.last) : "") +
    "　·　缺失值显示为 —</span></div>"
  );
}
function reportQuery() {
  return new URLSearchParams({ hours, project: reportProject }).toString();
}
function reportShell() {
  const tabs =
    page === 0
      ? '<div class="subtabs">' +
        sections
          .map((s, i) => btn(s, "section", i, tabIndex === i ? "chosen" : ""))
          .join("") +
        "</div>"
      : "";
  if (page === 0 && tabIndex === 0) {
    return (
      tabs +
      '<div class="line reportControls"><div class="actions">' +
      projectMenu(reportProject) +
      '</div><div class="actions">' +
      link("查看历史报表", "page", 7) +
      '</div></div><div id="reportBody">' +
      panel(
        '当前待处理　<small id="liveCount"></small>',
        '<div id="liveIssues"></div>',
        link("告警中心", "page", 3),
      ) +
      "</div>"
    );
  }
  return (
    tabs +
    '<div class="line reportControls"><div class="actions">' +
    projectMenu(reportProject) +
    '<div class="periods">' +
    [1, 24, 168]
      .map((h, i) =>
        btn(
          ["近 1 小时", "近 24 小时", "近 7 天"][i],
          "hours",
          h,
          h === hours ? "chosen" : "",
        ),
      )
      .join("") +
    '</div></div><div class="actions">' +
    (page === 7
      ? btn("打印报表", "printReport")
      : link("历史报表", "page", 7)) +
    link("数据接入", "telemetry") +
    (page === 7
      ? '<a class="button" href="/api/report?' +
        esc(reportQuery()) +
        '&amp;format=csv">导出 CSV</a>'
      : "") +
    '</div></div><div id="reportBody"></div>'
  );
}
function bindProjectFilter() {
  $("#projectSelect").onchange = (e) => {
    reportProject = e.target.value;
    logRisk = logSearch = "";
    filters = {};
    render();
  };
}
async function loadReport() {
  const seq = ++reportSeq,
    container = $("#reportBody");
  if (!container) return;
  bindProjectFilter();
  container.innerHTML = '<div class="muted">正在读取报表…</div>';
  try {
    const d = await api("report?" + reportQuery());
    if (seq !== reportSeq || !container.isConnected) return;
    reportData = d;
    container.innerHTML = reportPageBody(d);
    if ($("#eventQuery")) bindEventFilters(d);
  } catch (e) {
    if (container.isConnected)
      container.innerHTML = '<p class="info">' + esc(e.message) + "</p>";
  }
}
