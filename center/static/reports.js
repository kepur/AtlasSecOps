"use strict";
let reportProject = "",
  hours = 24,
  assetView = "",
  assetQuery = "",
  todoAll = false,
  reportData = null;
const riskLabels = {
  high: "高风险",
  medium: "中风险",
  low: "低风险",
  unknown: "未分级",
};
const riskColors = {
  high: "#d8484f",
  medium: "#e09a22",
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
// Table cells: the time alone today, the date as well before that.
const when = (t) => {
  if (!t) return "—";
  const at = new Date(t * 1000),
    today = at.toDateString() === new Date().toDateString();
  return (
    '<span title="' + esc(tm(t)) + '">' +
    (today ? "今天 " : at.getMonth() + 1 + "/" + at.getDate() + " ") +
    shortTime(t) +
    "</span>"
  );
};
function noData(msg) {
  return '<div class="noData">' + icon(9, 28) + "<p>" + esc(msg) + "</p></div>";
}
const barRow = (label, count, peak, color, action, id) =>
  '<button type="button" class="hbar" data-do="' +
  action +
  '" data-id="' +
  esc(id) +
  '" title="查看 ' +
  esc(label) +
  '"><span>' +
  esc(label) +
  '</span><svg viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="10" rx="2" fill="#edf1f9"/><rect width="' +
  (count ? Math.max(1, (100 * count) / peak) : 0) +
  '" height="10" rx="2" fill="' +
  color +
  '"/></svg><b>' +
  numberLabel(count) +
  "</b></button>";
function riskBars(risk) {
  const keys = Object.keys(riskLabels).filter((k) => k !== "unknown" || risk.unknown),
    peak = Math.max(1, ...keys.map((k) => risk[k]));
  return (
    '<div class="hbars riskBars">' +
    keys
      .map((k) => barRow(riskLabels[k], risk[k], peak, riskColors[k], "eventRisk", k))
      .join("") +
    "</div>"
  );
}
function barChart(items) {
  const peak = items[0]?.[1] || 1;
  return (
    '<div class="hbars">' +
    items
      .slice(0, 8)
      .map(([title, count]) => barRow(title, count, peak, "#4977e8", "eventType", title))
      .join("") +
    "</div>"
  );
}
/* Availability over time. Failed slots are taller as well as red, so the
   picture does not depend on colour, and the share is written next to it. */
function uptimeStrip(d, id) {
  const { start, step, size, rows } = d.strip,
    cells = new Map((rows[id] || []).map((c) => [c[0], c])),
    total = (rows[id] || []).reduce((a, c) => [a[0] + c[1], a[1] + c[2]], [0, 0]);
  if (!total[0]) return '<span class="muted">暂无样本</span>';
  let out = "";
  for (let i = 0; i < size; i++) {
    const c = cells.get(i),
      bad = c ? c[1] - c[2] : 0,
      tone = !c ? "none" : !bad ? "good" : c[2] ? "some" : "bad",
      height = { none: 6, good: 12, some: 17, bad: 22 }[tone];
    out +=
      '<rect class="' +
      tone +
      '" x="' +
      i * 4 +
      '" y="' +
      (22 - height) +
      '" width="3" height="' +
      height +
      '"><title>' +
      tm(start + i * step) +
      " · " +
      (c ? c[1] + " 次检查，失败 " + bad + " 次" + (c[3] == null ? "" : "，平均 " + fmt(c[3], " ms")) : "无样本") +
      "</title></rect>";
  }
  return (
    '<span class="uptime"><svg viewBox="0 0 ' +
    size * 4 +
    ' 22" preserveAspectRatio="none" role="img" aria-label="可用率 ' +
    fmt((100 * total[1]) / total[0], "%") +
    '">' +
    out +
    "</svg><b>" +
    fmt((100 * total[1]) / total[0], "%") +
    "</b></span>"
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
  logRisk = "",
  logType = "";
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
    '">' +
    (logType ? badge(logType, "blue") : "") +
    (logRisk || logType || logSearch ? link("清除筛选", "eventRisk", "") : "") +
    "</div>" +
    keep("logRows")
  );
}
function bindEventFilters(d) {
  function draw() {
    const events = d.events.filter(
      (e) =>
        (!logType || e.category === logType) &&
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
    patch($("#logRows"), reportEvents({ events }));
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
function reportEvents(d) {
  const servers = d.events.some((e) => e.server),
    clients = d.events.some((e) => e.client);
  return d.events.length
    ? table(
        [
          "开始时间",
          "事件类型",
          "风险",
          "项目",
          ...(servers ? ["服务器 IP"] : []),
          ...(clients ? ["客户端 IP"] : []),
          "目标 URL",
          "处理",
          "来源",
        ],
        d.events.map((e) => {
          const level = normalizedRisk(e),
            asset = state.assets.find((a) => a.target === e.target && a.project === e.project);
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
            ...(servers ? [esc(e.server || "—")] : []),
            ...(clients ? [esc(e.client || "—")] : []),
            asset ? link(url, "detail", asset.id) : '<span title="' + esc(url) + '">' + esc(url) + "</span>",
            esc(statusMap[e.action] || e.action),
            esc(eventSources[e.source] || e.source),
          ];
        }),
      )
    : '<p class="note">没有匹配的安全事件。</p>';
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
    : '<p class="note">未收到对应站点的分钟汇总数据。</p>';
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
        : '<p class="note">所选时段没有含客户端 IP 的拦截记录。</p>',
    ) +
    panel(
      "IP 封禁复核",
      '<p class="note">这里只记录封禁建议和复核结论。请求被拦截不代表该 IP 已加入生产黑名单。</p>' +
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
          : '<p class="note">暂无封禁复核记录。</p>'),
      write ? btn("提交 IP 复核", "ipNew") : "",
    )
  );
}
/* ---------- overview ---------- */
const scopeAssets = () =>
  state.assets.filter((r) => !reportProject || r.project === reportProject);
const isDown = (r) => r.enabled !== false && (r.ok === 0 || r.up === 0);
const certSoon = (r) =>
  r.enabled !== false && r.expiry && !r.stale && days(r) <= 30;
const assetViews = {
  "": ["全部", () => true],
  bad: ["异常", isDown],
  cert: ["证书 30 天内到期", certSoon],
  scan: ["扫描有风险", (r) => reportData?.posture[r.id]?.fail > 0],
  unseen: ["尚未检查", (r) => r.enabled !== false && !r.ts],
};
const kpi = (name, value, foot, tone, action, id = "") =>
  '<button type="button" class="card kpi ' +
  tone +
  '" data-do="' +
  action +
  '" data-id="' +
  esc(id) +
  '"><span>' +
  name +
  "</span><b>" +
  value +
  "</b><p>" +
  foot +
  "</p></button>";
function overviewKpis(d, rows) {
  const enabled = rows.filter((r) => r.enabled !== false),
    ok = enabled.filter((r) => r.ok === 1).length,
    bad = enabled.filter(isDown).length,
    certs = rows.filter(certSoon),
    scans = Object.values(d.posture),
    fails = scans.reduce((n, r) => n + r.fail, 0),
    critical = d.alerts.filter((a) => a.severity === "critical").length,
    managed = enabled.filter((r) => r.managed).length;
  return (
    '<div class="cards">' +
    kpi("在线目标", ok + "<small> / " + enabled.length + "</small>", enabled.length - ok - bad ? "未判定 " + (enabled.length - ok - bad) + " 个" : "全部已判定", "good", "assetView") +
    kpi("当前异常", bad, bad ? "点击查看异常目标" : "没有异常目标", bad ? "bad" : "good", "assetView", "bad") +
    kpi("证书提醒", certs.length, certs.length ? "最近 " + Math.min(...certs.map(days)) + " 天后到期" : "30 天内无到期证书", certs.length ? "warn" : "good", "assetView", "cert") +
    kpi("未恢复告警", d.alerts.length, critical ? "严重 " + critical + " 条" : "无严重告警", critical ? "bad" : d.alerts.length ? "warn" : "good", "openAlerts") +
    kpi("未关闭漏洞风险", d.risks.active, "已确认 " + d.risks.confirmed + " · KEV " + d.risks.exploited, d.risks.confirmed ? "bad" : d.risks.active ? "warn" : "good", "intelProject") +
    kpi("扫描风险项", fails, "已扫描 " + scans.length + " / " + managed + " 个域名", fails ? "bad" : scans.length ? "good" : "", "assetView", "scan") +
    "</div>"
  );
}
function overviewTodo(d, rows) {
  const items = [];
  for (const r of rows) {
    if (isDown(r)) {
      const run = d.failures.find((f) => f.asset_id === r.id && f.ongoing);
      items.push([
        0, r.ts, badge(r.up === 0 ? "采集失败" : "访问异常", "red"), r,
        esc(r.error || "HTTP " + r.status) + (run?.n > 1 ? "，已连续 " + run.n + " 次" : ""),
        r.managed ? link("请求记录", "secRequests", r.id) : "",
      ]);
    }
    if (certSoon(r))
      items.push([
        days(r) <= 7 ? 0 : 1, r.ts, badge("证书", days(r) <= 7 ? "red" : "amber"), r,
        "剩余 " + days(r) + " 天，" + tm(r.expiry) + " 到期", "",
      ]);
    const p = d.posture[r.id];
    if (p?.fail)
      items.push([
        1, p.ts, badge("扫描", "amber"), r,
        p.fail + " 项风险、" + p.warn + " 项警告", link("查看结论", "secOpen", r.id),
      ]);
  }
  for (const a of d.alerts) {
    const r = rows.find((x) => x.target === a.target && x.project === a.project);
    // The target itself is already listed above with its current state.
    if (a.source === "atlas" && r && (isDown(r) || certSoon(r))) continue;
    items.push([
      a.severity === "critical" ? 0 : 1, a.ts, badge("告警", a.severity === "critical" ? "red" : "amber"),
      r || { target: a.target }, esc(a.summary), link("事件", "event", a.id),
    ]);
  }
  const review = outcomeTotal(d.addresses, "review");
  if (review)
    items.push([1, 0, badge("代理链", "amber"), null, review + " 条代理链记录待复核", link("核验", "secXffReport")]);
  const pending = d.ip.filter((r) => r.status === "pending" && r.expires > d.end).length;
  if (pending)
    items.push([1, 0, badge("封禁", "amber"), null, pending + " 条 IP 封禁建议待复核", link("复核", "secTab", "blocks")]);
  items.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const shown = todoAll ? items : items.slice(0, 8);
  return panel(
    "需要处理　<small>" + items.length + " 项</small>",
    items.length
      ? table(
          ["类型", "目标", "说明", "时间", "操作"],
          shown.map(([, ts, tag, r, text, action]) => [
            tag,
            r ? (r.id ? link(healthTarget(r), "detail", r.id) : esc(r.target)) : "—",
            '<div class="wrap">' + text + "</div>",
            when(ts),
            action || (r?.id ? link("详情", "detail", r.id) : "—"),
          ]),
        ) +
          (items.length > 8
            ? '<div class="pad">' + link(todoAll ? "收起" : "显示全部 " + items.length + " 项", "todoAll") + "</div>"
            : "")
      : '<p class="note">当前范围没有需要处理的事项。</p>',
  );
}
function overviewTargets(d, rows) {
  const count = (k) => rows.filter(assetViews[k][1]).length;
  return (
    '<section class="panel" id="targets"><div class="bar"><h2>域名与目标</h2><div class="actions">' +
    (rows.some((r) => r.managed) ? link("管理域名", "page", 1) : "") +
    (canEdit() && rows.some(canProbe) ? btn("立即检查", "probePicker") : "") +
    '</div></div><div class="filters"><div class="chips">' +
    Object.entries(assetViews)
      .filter(([k]) => !k || k === assetView || count(k))
      .map(([k, [label]]) =>
        btn(label + " <i>" + count(k) + "</i>", "assetView", k, k === assetView ? "chosen" : ""),
      )
      .join("") +
    '</div><input id="assetSearch" type="search" placeholder="搜索域名、项目、备注…" value="' +
    esc(assetQuery) +
    '"></div>' +
    keep("assetRows", overviewRows(d, rows)) +
    "</section>"
  );
}
function overviewRows(d, rows) {
  const word = assetQuery.trim().toLowerCase(),
    list = rows
      .filter(assetViews[assetView][1])
      .filter((r) =>
        [r.target, r.health_path, r.name, r.project, r.category, r.idc, r.env]
          .join(" ")
          .toLowerCase()
          .includes(word),
      )
      .sort((a, b) => isDown(b) - isDown(a));
  if (!list.length)
    return state.assets.length
      ? '<p class="note">没有符合条件的目标。</p>'
      : empty(
          "还没有监控目标",
          "添加域名并授权后，会自动检查可用性、证书与响应头。",
          canEdit() ? btn("添加域名", "addDomain", "", "primary") : "",
        );
  const cdn = rows.some((r) => r.cdn),
    scans = rows.some((r) => r.managed),
    projects = !reportProject && new Set(rows.map((r) => r.project)).size > 1;
  return table(
    [
      "目标",
      ...(projects ? ["项目"] : []),
      "状态",
      "可用率（" + (hours === 1 ? "近 1 小时" : "近 24 小时") + "）",
      "响应",
      "证书",
      ...(cdn ? ["CDN"] : []),
      ...(scans ? ["最近扫描"] : []),
      "最近检查",
      ...(scans ? ["操作"] : []),
    ],
    list.map((r) => {
      const p = d.posture[r.id];
      return [
        link(healthTarget(r), "detail", r.id) +
          (r.name ? "<br><small>" + esc(r.name) + "</small>" : ""),
        ...(projects ? [r.project ? link(r.project, "pickProject", r.project) : "未分组"] : []),
        projectHealth(r) +
          '<div class="scanSlot" data-keep="slot-' + esc(r.id) + '" data-asset="' + esc(r.id) + '"></div>',
        uptimeStrip(d, r.id),
        r.status
          ? statusBadge(r) +
            (r.ms == null ? "" : ' <span class="muted">' + fmt(Math.round(r.ms), " ms") + "</span>") +
            (r.status === 404 && r.ok === 1 ? "<br><small>已连通，路径未找到</small>" : "")
          : r.error
            ? '<div class="wrap">' + esc(r.error) + "</div>"
            : "—",
        cert(r),
        ...(cdn ? [r.cdn ? link(poolNames[r.cdn] || r.cdn, "secPoolOpen", r.cdn) : "—"] : []),
        ...(scans
          ? [
              p
                ? '<button type="button" class="link" data-do="secOpen" data-id="' +
                  esc(r.id) +
                  '">' +
                  (p.fail ? badge("风险 " + p.fail, "red") : "") +
                  (p.warn ? badge("警告 " + p.warn, "amber") : "") +
                  (!p.fail && !p.warn ? badge("通过 " + p.passed, "green") : "") +
                  "</button>"
                : r.managed
                  ? '<span class="muted">未扫描</span>'
                  : "—",
            ]
          : []),
        when(r.ts),
        ...(scans
          ? [
              r.managed
                ? link("请求记录", "secRequests", r.id) +
                  "　" +
                  (canEdit() && r.approved && r.enabled !== false
                    ? link("扫描", "secStart", r.id)
                    : link("扫描", "secOpen", r.id))
                : link("详情", "detail", r.id),
            ]
          : []),
      ];
    }),
    list.map((r) => r.id),
  );
}
function overviewFailures(d) {
  return d.failures.length
    ? panel(
        "异常请求 · " + periodNames[hours],
        table(
          ["目标", "结果", "次数", "状态", "最近出现", "操作"],
          d.failures.slice(0, 12).map((f) => [
            link(f.target, "detail", f.asset_id),
            f.status ? badge("HTTP " + f.status, f.status >= 500 ? "red" : "amber") : esc(f.error || "无响应"),
            f.n,
            f.ongoing ? badge("持续中", "red") : badge("已恢复或单次"),
            tm(f.last),
            link("查看记录", "secRequests", f.asset_id),
          ]),
        ),
      )
    : "";
}
function overviewNodes(rows) {
  const nodes = rows.filter((r) => r.kind === "node");
  return nodes.length
    ? panel(
        "主机资源",
        table(
          ["节点", "状态", "CPU", "内存", "1 分钟负载", "更新时间"],
          nodes.map((r) => [
            link(r.target, "detail", r.id),
            health(r),
            fmt(r.cpu, "%"),
            fmt(r.memory, "%"),
            fmt(r.load),
            tm(r.ts),
          ]),
        ),
      )
    : "";
}
function overviewCharts(d) {
  return d.categories.length
    ? '<div class="duo">' +
        panel("安全事件 · 风险级别", riskBars(d.risk)) +
        panel("安全事件 · 类型", barChart(d.categories)) +
        "</div>"
    : "";
}
const periodNames = { 1: "近 1 小时", 24: "近 24 小时", 168: "近 7 天" };
let poolNames = {};
// A view without data is not offered at all. 系统与采集 → 可选接入 lists what is missing.
const reportViews = {
  overview: ["概览", () => true, (d) => {
    const rows = scopeAssets();
    return (
      overviewKpis(d, rows) +
      overviewTodo(d, rows) +
      overviewTargets(d, rows) +
      overviewFailures(d) +
      overviewCharts(d) +
      overviewNodes(rows)
    );
  }],
  events: ["安全事件与风险", (d) => d.events.length || d.assessments.length, (d) =>
    overviewCharts(d) +
    (d.events.length ? panel("安全事件 · 最近 300 条", eventFilters()) : "") +
    (d.assessments.length
      ? panel("资产漏洞风险", riskList(d.assessments), link("漏洞情报库", "intelProject"))
      : "") +
    (d.coverage.length
      ? panel(
          "按类别统计 · 同一公告可跨类",
          table(
            ["分类", "评估数", "待判断", "未关闭", "最近评估"],
            d.coverage.map((c) => [esc(c.label), c.assessed, c.unknown, c.active, tm(c.latest)]),
          ),
        )
      : "")],
  access: ["请求链路", (d) => d.access.stats.length, (d) => accessPanel(d.access)],
  traffic: ["业务流量", (d) => d.summary.samples, trafficView],
  blocks: ["拦截与封禁", (d) => d.blocks.length || d.ip.length, ipPanel],
};
function trafficView(d) {
  const s = d.summary,
    plots = [
      s.requests != null || s.errors != null
        ? panel("业务负载 · 每秒", trend(d, ["requests", "errors"], ["请求数", "错误数"]))
        : "",
      s.bytes_in != null || s.bytes_out != null
        ? panel("接口吞吐量 · Mbps", trend(d, ["bytes_in", "bytes_out"], ["入站", "出站"], 8 / 1e6))
        : "",
      s.transactions != null || s.connections != null
        ? panel("引擎负载 · 每秒", trend(d, ["transactions", "connections"], ["事务", "新建连接"]))
        : "",
    ].filter(Boolean);
  return (
    (plots.length > 1 ? '<div class="duo">' + plots.join("") + "</div>" : plots.join("")) +
    panel("站点流量", siteTable(d))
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
function overviewBody(d) {
  const shown = Object.entries(reportViews).filter(([, [, has]]) => has(d));
  if (!shown.some(([k]) => k === secTabs[0])) secTabs[0] = "overview";
  return (
    (shown.length > 1
      ? tabsBar(shown.map(([k, [label]]) => [k, label]), secTabs[0], "secTab")
      : "") +
    '<div data-key="' +
    secTabs[0] +
    '">' +
    reportViews[secTabs[0]][2](d) +
    '</div><div class="reportFoot"><span>' +
    esc(d.project || "全部项目") +
    "　·　" +
    tm(d.start) +
    " — " +
    tm(d.end) +
    "　·　每 30 秒刷新</span></div>"
  );
}
const reportQuery = () =>
  new URLSearchParams({ hours, project: reportProject }).toString();
function bindOverview() {
  const search = $("#assetSearch");
  if (search)
    search.oninput = (e) => {
      assetQuery = e.target.value;
      drawTargets();
    };
  if ($("#eventQuery")) bindEventFilters(reportData);
  drawSlots();
}
function drawTargets() {
  const root = $("#assetRows");
  if (!root) return;
  patch(root, overviewRows(reportData, scopeAssets()));
  drawSlots();
}
function redrawOverview() {
  const root = $("#reportBody");
  if (!root || !reportData) return;
  patch(root, overviewBody(reportData));
  drawTargets();
  bindOverview();
}
async function overviewPage() {
  titleActions(
    canEdit()
      ? btn("新建项目", "newProject") + btn(icon(7, 16) + " 添加域名", "addDomain", "", "primary")
      : "",
  );
  if (reportProject && !projectChoices().includes(reportProject)) reportProject = "";
  mount(
    $("#content"),
    "0",
    '<div class="line reportControls"><div class="actions">' +
      projectMenu(reportProject) +
      '<div class="periods">' +
      Object.entries(periodNames)
        .map(([h, label]) => btn(label, "hours", h, +h === hours ? "chosen" : ""))
        .join("") +
      '</div></div><div class="actions">' +
      btn("请求记录与导出", "deliveryOpen", "requests") +
      btn("打印", "printReport") +
      '<a class="button" download href="/api/report?' +
      esc(reportQuery()) +
      '&amp;format=csv">导出 CSV</a></div></div>' +
      keep("reportBody", skeleton()),
  );
  $("#projectSelect").onchange = (e) => pickProject(e.target.value);
  const done = await fillFrom(
    $("#reportBody"),
    reportQuery(),
    () => api("report?" + reportQuery()),
    (d) => {
      reportData = d;
      poolNames = d.cdnNames || {};
      return overviewBody(d);
    },
  );
  if (!done || page !== 0) return;
  drawTargets();
  bindOverview();
  syncHash();
}
function pickProject(name) {
  reportProject = name;
  logRisk = logType = logSearch = assetView = assetQuery = "";
  todoAll = false;
  render();
}
function overviewAction(action, id) {
  if (action === "pickProject") return pickProject(id);
  if (action === "todoAll") todoAll = !todoAll;
  if (action === "assetView") {
    assetView = id;
    secTabs[0] = "overview";
  }
  if (action === "eventRisk" || action === "eventType") {
    logRisk = action === "eventRisk" ? id : "";
    logType = action === "eventType" ? id : "";
    logSearch = "";
    secTabs[0] = "events";
  }
  redrawOverview();
  syncHash();
  if (action === "assetView") $("#targets")?.scrollIntoView({ block: "start" });
  if (action === "eventRisk" || action === "eventType")
    $("#eventQuery")?.closest(".panel").scrollIntoView({ block: "start" });
}
