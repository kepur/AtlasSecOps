"use strict";
const $ = (s) => document.querySelector(s),
  all = (s) => Array.from(document.querySelectorAll(s));
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const tm = (t) =>
  t ? new Date(t * 1000).toLocaleString("zh-CN", { hour12: false }) : "—";
const fmt = (v, s = "") => (v == null ? "—" : Number(v.toFixed(2)) + s);
// Server time decides freshness: a wrong clock on this device must not matter.
const nowAt = () => state?.now || Date.now() / 1000;
const workerLive = () => nowAt() - (state?.worker || 0) < 15;
const days = (r) =>
  r.expiry == null ? null : Math.floor((r.expiry - nowAt()) / 86400);
const badge = (s, c = "") =>
  '<span class="badge ' + c + '">' + esc(s) + "</span>";
const btn = (s, action, id = "", c = "") =>
  '<button type="button" class="' +
  c +
  '" data-do="' +
  action +
  '" data-id="' +
  esc(id) +
  '">' +
  s +
  "</button>";
const link = (s, action, id) =>
  btn(esc(s), action, id, "link").replace(
    "<button",
    String(s).length > 24 ? '<button title="' + esc(s) + '"' : "<button",
  );
const paths = [
  "M3 12h4l3-8 4 16 3-8h4",
  "M3 5h18v6H3zM3 15h18v5H3zM7 8h1m-1 10h1",
  "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6",
  "M4 17h16l-2-3V9a6 6 0 1 0-12 0v5zM10 20q2 2 4 0",
  "M3 6h18M3 12h18M3 18h18M7 4v4m10 2v4M9 16v4",
  "M4 4h16v16H4zM8 8h8M8 12h8M8 16h4",
  "M20 7v5h-5M4 17v-5h5M5 9a8 8 0 0 1 14-2l1 5M4 12l1 5a8 8 0 0 0 14-2",
  "M3 12h18M12 3v18",
  "M3 6a2 2 0 0 1 2-2h5l3 3h6a2 2 0 0 1 2 2v10H3zM3 10h18",
  "M3 3v18h18M7 16v-5m5 5V5m5 11V8",
  "M3 5h18v5H3zM3 14h18v5H3zM6 7.5h2M6 16.5h2",
  "M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
  "M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM12 8v4m0 4h.01",
  "M7 7l-5 5 5 5M17 7l5 5-5 5M14 4l-4 16",
];
const icon = (i, n = 18) =>
  '<svg width="' +
  n +
  '" height="' +
  n +
  '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="' +
  paths[i] +
  '"/></svg>';
all(".logo").forEach((el) => (el.innerHTML = $("#mark").innerHTML));
let orb =
  '<g transform="translate(270 190) rotate(-19)" fill="none" stroke="#609aff" stroke-opacity=".39">';
for (let i = -8; i <= 8; i++) {
  const y = i * 17;
  orb +=
    '<ellipse cy="' +
    y +
    '" rx="' +
    Math.sqrt(148 ** 2 - y * y) +
    '" ry="12"/><ellipse rx="' +
    Math.max(1, Math.abs(i) * 18.5) +
    '" ry="148"/>';
}
orb +=
  '<ellipse rx="225" ry="68" stroke="#8ddfff" stroke-opacity="1"/><ellipse rx="195" ry="178" stroke-dasharray="2 9"/>';
for (let i of [0.45, 1.9, 3.6, 5.5]) {
  const x = 225 * Math.cos(i),
    y = 68 * Math.sin(i);
  orb +=
    '<circle cx="' +
    x +
    '" cy="' +
    y +
    '" r="13" fill="#65c8ff33"/><circle cx="' +
    x +
    '" cy="' +
    y +
    '" r="4" fill="#b6efff"/>';
}
$("#globe").innerHTML = orb + "</g>";
// Page numbers are kept for old links. Merged pages point at the view that took over.
const pages = {
  0: "监控总览",
  1: "项目与域名",
  3: "告警与通知",
  6: "系统与采集",
  8: "漏洞情报库",
  9: "分层扫描",
  10: "接口与防伪造",
  13: "企业架构",
  14: "交付与探测",
  15: "渗透测试",
};
const desc = {
  0: "可用性、证书、告警、风险与扫描结论集中在一处，点击任意数字或目标查看关联信息",
  1: "按项目管理域名、备注与定期检查",
  3: "告警事件、处理建议、投递记录与通知设置",
  6: "采集方式、服务状态、配置版本与操作审计",
  8: "跟踪公开漏洞、厂商零日预警和项目处置进度",
  9: "按项目批量扫描。先看项目报告里哪些目标有高危、中危，再进入目标查看扫描记录和请求明细",
  10: "接口请求记录、客户端地址核验、可信代理与 CDN 地址池",
  13: "授权台账、任务编排、复现验证、边界评估与发布配置",
  14: "项目批量接入、XFF 专项指标、可解释 CVE 匹配、复测处置、请求记录与导出、调度限额、真实探测与容量验收",
  15: "授权绑定的分阶段渗透任务：信息收集、指纹识别、漏洞探测、横向入侵、PoC 验证与不可变报告；发现须证据支撑",
};
const pageMoved = {
  2: [0, "overview"],
  4: [3, "rules"],
  5: [6, "status"],
  7: [0, "overview"],
  11: [10, "trials"],
  12: [10, "lab"],
};
// The first view of each page is the one it opens with.
var pageViews = {
  0: ["overview", "events", "access", "traffic", "blocks"],
  3: ["events", "plans", "deliveries", "rules"],
  6: ["sources", "status", "audit", "extras", "identity"],
  9: ["layers", "domains", "tiers", "combo", "sched", "reports"],
  10: ["requests", "xff", "policy", "cdn", "trials", "lab"],
  14: ["onboard", "xff", "intel", "cases", "requests", "ops", "probe", "acceptance"],
  15: ["engagements", "findings", "lateral"],
};
const navGroups = [
  ["nav.monitor", [0, 1, 3]],
  // 接口与防伪造(10)并入交付与探测(14)：导航只留一个入口，页内用分段开关切换。
  ["nav.security", [9, 14, 8]],
  ["nav.platform", [6, 13, 15]],
];
const navIcons = [0, 8, 2, 3, 4, 5, 10, 9, 5, 11, 12, 13, 13, 1, 3, 2];
const slugs = [
  "overview",
  "projects",
  "certificates",
  "alerts",
  "routes",
  "system",
  "sources",
  "reports",
  "intel",
  "scan",
  "client-ip",
  "api-tests",
  "lab",
  "platform",
  "delivery",
  "pentest",
  "home",
];
let state,
  me,
  page = 0,
  filters = {},
  pending,
  submitter,
  timer,
  readAt = 0;
const dlg = $("dialog");
function toast(msg) {
  if (locale === "zh-TW") msg = s2t(msg);
  if (dlg.open) {
    $("#modal .error").textContent = msg;
    return;
  }
  clearTimeout(timer);
  $("#toast").textContent = msg;
  $("#toast").hidden = false;
  timer = setTimeout(() => ($("#toast").hidden = true), 5200);
}
async function api(name, data) {
  const resp = await fetch(
    "/api/" + name,
    data === undefined
      ? {}
      : {
          method: "POST",
          body: JSON.stringify(data),
          headers: { "Content-Type": "application/json", "X-Atlas": "1" },
        },
  );
  const obj = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    if (resp.status === 401) {
      dlg.close();
      $("#shell").hidden = true;
      $("#login").hidden = false;
      resetAssessment();
      me = null;
    }
    throw Error(
      obj.error ||
        {
          400: t("err.input"),
          401: t("err.auth"),
          403: t("err.forbidden"),
          409: t("err.conflict"),
          429: t("err.rate"),
        }[resp.status] ||
        t("err.fail"),
    );
  }
  return obj;
}
function modal(title, html, submit = "", callback = null, size = "") {
  dlg.className = size;
  if (locale === "zh-TW") {
    title = s2t(title);
    html = s2tHtml(html);
  }
  $("dialog h2").textContent = title;
  $("#fields").innerHTML = html + '<div class="error" role="alert"></div>';
  $("dialog footer").innerHTML =
    btn(submit ? t("chrome.cancel") : t("chrome.close"), "close") +
    (submit ? '<button class="primary">' + submit + "</button>" : "");
  submitter = callback;
  // The form is shared: work left over from the previous dialog must not block this one.
  delete $("#modal").dataset.busy;
  if (!dlg.open) dlg.showModal();
  $("#fields").scrollTop = 0;
}
function values(form) {
  return Object.fromEntries(new FormData(form));
}
function bind(el, handler) {
  el.onsubmit = async (ev) => {
    ev.preventDefault();
    if (el.dataset.busy) return;
    el.dataset.busy = "1";
    try {
      await handler(values(el));
    } catch (e) {
      toast(e.message);
    } finally {
      delete el.dataset.busy;
    }
  };
}
bind($("#auth"), async (v) => {
  await api("login", v);
  $("#auth").reset();
  await enter();
});
bind($("#rotate"), async (v) => {
  if (v.password !== v.confirm) throw Error(t("err.password"));
  await api("password", v);
  $("#rotate").reset();
  await enter();
});
$("#modal").onsubmit = async (ev) => {
  ev.preventDefault();
  const form = ev.currentTarget;
  if (form.dataset.busy) return;
  form.dataset.busy = "1";
  const err = form.querySelector(".error");
  if (err) err.textContent = "";
  try {
    await submitter?.(values(form));
  } catch (e) {
    const message = e.message || t("err.action");
    if (err) err.textContent = message;
    else toast(message);
  } finally {
    delete form.dataset.busy;
  }
};
async function enter() {
  me = await api("me");
  $("#auth").hidden = me.rotate;
  $("#rotate").hidden = !me.rotate;
  $("#login").hidden = !me.rotate;
  $("#shell").hidden = me.rotate;
  if (me.rotate) return;
  $("#identity").innerHTML =
    "<div><strong>" +
    esc(me.actor) +
    "</strong><p>" +
    esc(roleNames[me.role] || me.role) +
    "</p></div>" +
    btn("退出登录", "logout");
  const [asked, view] = fromHash();
  state = await api(asked < 0 || asked === HOME ? "state?view=home" : "state");
  readAt = Date.now();
  openPage(asked >= 0 ? asked : HOME, view);
  render();
  followScans();
}
const roleNames = {
  admin: "管理员",
  operator: "运维员",
  security_analyst: "安全分析员",
  approver: "审批人",
  viewer: "只读",
};
async function reload() {
  const origin = page;
  const data = await api(origin === HOME ? "state?view=home" : "state");
  if (origin !== page || !me) return;
  state = data;
  readAt = Date.now();
  await render();
}
const panel = (name, html, action = "") =>
  '<section class="panel"><div class="bar"><h2>' +
  name +
  "</h2>" +
  (action ? '<div class="actions">' + action + "</div>" : "") +
  "</div>" +
  html +
  "</section>";
const empty = (name, note = "", action = "") =>
  '<div class="empty">' +
  icon(navIcons[page] ?? 2, 30) +
  "<h3>" +
  name +
  "</h3><p>" +
  note +
  "</p>" +
  action +
  "</div>";
// Long plain text is cut by the column, so the full value goes in its tooltip.
const table = (cols, rows, keys) =>
  '<div class="scroll"><table><thead><tr>' +
  cols
    .map((c) => "<th" + (c === "操作" ? ' class="ops"' : "") + ">" + c + "</th>")
    .join("") +
  "</tr></thead><tbody>" +
  rows
    .map(
      (r, i) =>
        "<tr" +
        (keys ? ' data-key="' + esc(keys[i]) + '"' : "") +
        ">" +
        r
          .map((c, j) => {
            const v = c === "" || c == null ? "—" : String(c);
            return (
              "<td" +
              (cols[j] === "操作"
                ? ' class="ops"'
                : v.length > 24 && !v.includes("<")
                  ? ' title="' + v.replaceAll('"', "&quot;") + '"'
                  : "") +
              ">" +
              v +
              "</td>"
            );
          })
          .join("") +
        "</tr>",
    )
    .join("") +
  "</tbody></table></div>";
const card = (name, value, foot, i, c) =>
  '<div class="card"><div class="line"><span>' +
  name +
  '</span><span class="ico ' +
  c +
  '">' +
  icon(i, 16) +
  "</span></div><b>" +
  value +
  "</b><p>" +
  foot +
  "</p></div>";
const options = (data, value) =>
  data
    .map(
      (x) =>
        "<option " +
        (x === value ? "selected" : "") +
        ' value="' +
        esc(x) +
        '">' +
        esc(x) +
        "</option>",
    )
    .join("");
const names = {
  company: "公司",
  project: "项目",
  category: "分类",
  env: "环境",
  job: "Job",
  name: "名称",
  idc: "机房",
  severity: "级别",
  status: "状态",
  source: "来源",
  target: "目标",
  interval: "周期（秒）",
};
function filterBox(rows, keys) {
  return (
    '<div class="filters">' +
    // A select with a single choice narrows nothing.
    keys
      .map((k) => [k, [...new Set(rows.map((r) => r[k]).filter(Boolean))].sort()])
      .filter(([k, found]) => found.length > 1 || filters[k])
      .map(
        ([k, found]) =>
          '<select aria-label="' +
          names[k] +
          '" data-k="' +
          k +
          '"><option value="">全部' +
          names[k] +
          "</option>" +
          selectItems(
            found.map((v) => [v, choiceNames[k]?.[v] || v]),
            filters[k],
          ) +
          "</select>",
      )
      .join("") +
    '<input id="search" placeholder="搜索目标、项目、摘要…" value="' +
    esc(filters.q) +
    '">' +
    (Object.values(filters).some(Boolean) ? btn("清空", "clear") : "") +
    "</div>"
  );
}
function matched(r) {
  return Object.entries(filters).every(
    ([k, v]) =>
      !v ||
      (k === "q"
        ? [r.target, r.health_path, r.name, r.project, r.idc, r.summary]
            .join(" ")
            .toLowerCase()
            .includes(v.toLowerCase())
        : r[k] === v),
  );
}
const health = (r) =>
  r.enabled === false
    ? badge("停用")
    : !r.ts
      ? badge("未采集")
      : r.stale
        ? badge("数据过期", "amber")
        : r.up === 0
          ? badge("采集失败", "amber")
          : r.ok === 1
            ? badge("● 在线", "green")
            : r.ok === 0
              ? badge("● 异常", "red")
              : r.up === 1
                ? badge("采集正常", "blue")
                : badge("未知");
const cert = (r) =>
  r.expiry
    ? badge(
        days(r) + " 天",
        r.stale ? "" : days(r) <= 7 ? "red" : days(r) <= 30 ? "amber" : "green",
      )
    : "—";
const canEdit = () => ["admin", "operator"].includes(me.role);
const canProbe = (r) =>
  r.id?.startsWith("a-") &&
  r.enabled !== false &&
  ((r.managed && r.approved && state.siteChecks) ||
    (!r.managed && r.kind !== "observe" && state.checks));
const severityNames = {
  critical: ["严重", "red"],
  warning: ["警告", "amber"],
  info: ["信息", "blue"],
};
const channelNames = {
  telegram: "Telegram",
  whatsapp: "WhatsApp",
};
const routeName = (v) =>
  v
    ? v
        .split(",")
        .map((k) => Object.hasOwn(channelNames, k) ? channelNames[k] : "已停用渠道")
        .join(" + ")
    : "未投递";
function eventRows(rows) {
  const envs = rows.some((r) => r.env);
  const pick = me.role === "admin";
  return rows.length
    ? table(
        [
          "时间",
          "项目",
          "分类",
          ...(envs ? ["环境"] : []),
          "状态",
          "级别",
          "目标",
          "摘要",
          "投递渠道",
          "操作",
          ...(pick ? ["选择"] : []),
        ],
        rows.map((r) => [
          tm(r.ts),
          esc(r.project),
          esc(r.category),
          ...(envs ? [esc(r.env)] : []),
          badge(
            r.status === "firing" ? "告警" : "恢复",
            r.status === "firing" ? "red" : "green",
          ),
          badge(...(severityNames[r.severity] || [r.severity, ""])),
          assetLink(r),
          link(r.summary, "event", r.id),
          routeName(r.route),
          r.status === "firing" &&
          ["admin", "security_analyst"].includes(me.role)
            ? link("生成建议", "plan", r.id)
            : "—",
          ...(pick
            ? [
                r.status === "firing"
                  ? '<span class="muted">未恢复</span>'
                  : '<input type="checkbox" class="eventPick" value="' +
                    r.id +
                    '" aria-label="选择这条告警记录">',
              ]
            : []),
        ]),
        rows.map((r) => r.id),
      )
    : '<p class="note">没有符合条件的告警事件。</p>';
}
const choiceNames = {
  severity: { critical: "严重", warning: "警告", info: "信息" },
  status: { firing: "告警", resolved: "恢复" },
  get source() {
    return eventSources;
  },
};
const assetOf = (r) =>
  state.assets.find(
    (a) => a.id === r.asset_id || (a.target === r.target && (a.project || "") === (r.project || "")),
  );
const assetLink = (r) => {
  const a = assetOf(r);
  return a ? link(r.target, "detail", a.id) : esc(r.target);
};
// The latest state per alert: what is still open right now.
const openAlerts = () => {
  const seen = new Set();
  return state.events.filter(
    (e) =>
      e.source !== "inventory" &&
      !seen.has(e.fingerprint) &&
      seen.add(e.fingerprint) &&
      e.status === "firing",
  );
};
function refreshRows() {
  const data = eventView === "open" ? openAlerts() : state.events,
    rows = data.filter(matched);
  $("#count").textContent = rows.length + " / " + data.length;
  patch($("#list"), eventRows(rows));
}
const deliveryNames = {
  pending: ["待发送", "blue"],
  sending: ["发送中", "blue"],
  sent: ["已发送", "green"],
  mock: ["已模拟", "blue"],
  held: ["已暂停", "amber"],
  quota: ["超出每日上限", "amber"],
  disabled: ["渠道已关闭", ""],
  failed: ["发送失败", "red"],
};
const deliveryState = (v) => badge(...(deliveryNames[v] || [v, ""]));
function drawNav() {
  const count = {
    0: [state.assets.filter(isDown).length, "red"],
    3: [openAlerts().length, "amber"],
    9: [live.active.filter((r) => r.kind === "baseline").length, "blue"],
    14: [live.active.filter((r) => r.kind !== "baseline").length, "blue"],
    15: [state.pentest?.running || 0, "blue"],
  };
  patch(
    $("nav"),
    navGroups
      .map(
        ([title, list]) =>
          "<div><small>" +
          t(title) +
          "</small>" +
          list
            .map((i) =>
              btn(
                icon(navIcons[i]) +
                  "<span>" +
                  t("page." + i) +
                  "</span>" +
                  (count[i]?.[0] ? badge(count[i][0], count[i][1]) : ""),
                "page",
                i,
                i === page || (i === 14 && page === 10) ? "active" : "",
              ),
            )
            .join("") +
          "</div>",
      )
      .join(""),
  );
}
// Actions belong to the page title; pages that load data fill them themselves.
const titleActions = (html) => patch($("#title .actions"), html);
// 交付与探测(14) 与 接口与防伪造(10) 合并为一个菜单后，页内用这个分段开关互相切换。
function probeSwitch(active) {
  return (
    '<div class="chips subnav" role="tablist">' +
    btn(t("page.14"), "page", 14, active === 14 ? "chosen" : "") +
    btn(t("page.10"), "page", 10, active === 10 ? "chosen" : "") +
    "</div>"
  );
}
function render() {
  const s = state,
    admin = me.role === "admin",
    running = workerLive();
  syncHash();
  $("#shell").classList.toggle("simple", page === HOME);
  if (page === HOME) return homePage();
  document.title = t("page." + page) + " · AtlasSecOps";
  drawNav();
  const group = navGroups.find(([, list]) => list.includes(page)) ||
    navGroups.find(([, list]) => list.includes(page === 10 ? 14 : page));
  patch(
    $("#crumb"),
    btn(homeText("返回首页", "Home"), "page", HOME, "link") +
    t(group ? group[0] : "nav.security") +
      "<i>/</i><b>" +
      t("page." + page) +
      "</b>",
  );
  patch(
    $("#tools"),
    keep("scanPill") +
      badge(
        running ? t("chrome.scheduler.on") : t("chrome.scheduler.off"),
        running ? "green" : "amber",
      ) +
      badge(s.live ? t("chrome.live") : t("chrome.mock"), s.live ? "amber" : "blue") +
      langSelect("langTools") +
      btn(icon(6, 16) + "<span>" + t("chrome.refresh") + "</span>", "refresh"),
  );
  drawPill();
  patch(
    $("#title"),
    "<div><h1>" +
      t("page." + page) +
      "</h1><p>" +
      t("desc." + page) +
      '</p></div><div class="actions" data-keep="actions' +
      page +
      '"></div>',
  );
  if (page === 0) return overviewPage();
  if (page === 1) return projectPage();
  if (page === 8) return intelPage();
  if (page === 13) return v3Page();
  if (page === 14) return deliveryPage();
  if (page === 15) return pentestPage();
  if (page === 9 || page === 10) return securityPage();
  const view = secTabs[page],
    tabs = page === 3 ? alertTabs(s) : systemTabs(s, admin);
  titleActions("");
  mount(
    $("#content"),
    page + view,
    tabsBar(
      tabs.filter(([k, , count]) => count !== 0 || k === view),
      view,
      "secTab",
    ) + (page === 3 ? alertBody(s, view, admin) : systemBody(s, view, admin, running)),
  );
  if (page === 3 && view === "events") {
    refreshRows();
    all("[data-k]").forEach(
      (el) =>
        (el.onchange = () => {
          filters[el.dataset.k] = el.value;
          render();
        }),
    );
    $("#search").oninput = (e) => {
      filters.q = e.target.value;
      refreshRows();
    };
  }
}
let eventView = "open";
// A count of 0 hides the tab: there is nothing to show in it yet.
const alertTabs = (s) => [
  ["events", t("tab.alert.events")],
  ["plans", t("tab.alert.plans"), s.plans.length],
  ["deliveries", t("tab.alert.deliveries"), s.deliveries.length],
  ["rules", t("tab.alert.rules")],
];
const systemTabs = (s, admin) => [
  ["sources", t("tab.system.sources")],
  ["status", t("tab.system.status")],
  ["audit", t("tab.system.audit"), admin ? undefined : 0],
  ["extras", t("tab.system.extras")],
  ["identity", t("tab.system.identity"), admin ? undefined : 0],
];
function alertBody(s, view, admin) {
  if (view === "events") {
    const open = openAlerts().length;
    return panel(
      '告警事件　<small id="count"></small>',
      '<div class="chips">' +
        [
          ["open", "未恢复", open],
          ["all", "全部记录", s.events.length],
        ]
          .map(([k, label, n]) =>
            btn(label + " <i>" + n + "</i>", "eventView", k, eventView === k ? "chosen" : ""),
          )
          .join("") +
        "</div>" +
        filterBox(s.events, ["project", "category", "env", "severity", "source"]) +
        (me.role === "admin"
          ? '<div class="line pad"><span>勾选右边「选择」列，可一次删除多条已恢复的历史告警；未恢复的记录不能删除。</span><span class="actions">' +
            btn("全选", "eventPickAll") +
            btn("删除所选", "eventClearPicked") +
            "</span></div>"
          : "") +
        keep("list"),
      link("漏洞情报库", "page", 8),
    );
  }
  if (view === "plans")
    return panel(
      "修复建议 · 仅供复核",
      s.plans.length
        ? table(
            ["事件", "建议", "提出人", "状态", "复核"],
            s.plans.map((p) => [
              "#" + p.event_id,
              esc(p.action),
              esc(p.author),
              esc(p.status),
              p.status === "待复核" && ["admin", "approver"].includes(me.role)
                ? link("通过", "approve", p.id) +
                  "　" +
                  link("驳回", "reject", p.id)
                : "—",
            ]),
          )
        : '<p class="note">可从告警事件生成建议。复核不会执行线上变更。</p>',
    );
  if (view === "deliveries")
    return panel(
      "投递记录",
      s.deliveries.length
        ? table(
            ["序号", "首条事件", "渠道", "状态", "尝试次数"],
            s.deliveries.map((x) => [
              x.id,
              x.event_id ? "#" + x.event_id : "周报",
              routeName(x.channel),
              deliveryState(x.state),
              x.tries,
            ]),
          )
        : '<p class="note">暂无投递记录。</p>',
    );
  let html = "";
  {
    const sup = s.suppression || {
      enabled: true,
      repeat_minutes: 60,
      max_repeats: 3,
      backoff_hours: 12,
      active_backoff: 0,
      push_min_severity: "",
      active_start: 0,
      active_end: 0,
      max_per_day: 0,
      urgent_bypass: true,
    };
    const sevText = {
      "": "全部严重度",
      low: "低及以上",
      medium: "中及以上",
      high: "高及以上（命中/高危）",
      critical: "仅紧急",
    };
    const windowText =
      (sup.active_start || 0) === (sup.active_end || 0)
        ? "全天"
        : sup.active_start + ":00–" + sup.active_end + ":00";
    const capText = sup.max_per_day ? "每天最多 " + sup.max_per_day + " 次/问题" : "不限次数";
    const pushLine =
      "<p>推送策略：<b>" +
      (sevText[sup.push_min_severity || ""] || "全部严重度") +
      "</b> 才推送渠道（低于阈值只记后台提示）　·　开启时段 <b>" +
      windowText +
      "</b>　·　" +
      capText +
      (sup.urgent_bypass !== false ? "　·　紧急命中立即推送不受限" : "") +
      "。</p>";
    html += panel(
      "告警与推送策略",
      '<div class="pad line"><p>' +
        (sup.enabled
          ? "常规重复间隔：每 <b>" +
            sup.repeat_minutes +
            "</b> 分钟 1 次　·　连续告警达到 <b>" +
            sup.max_repeats +
            "</b> 次后，自动退避为每 <b>" +
            sup.backoff_hours +
            "</b> 小时 1 次（恢复后立即通知并重置计数）。"
          : "分级退避已关闭，当前仅按每 <b>" +
            sup.repeat_minutes +
            "</b> 分钟去重。") +
        "</p>" +
        pushLine +
        '<div class="actions">' +
        badge(
          sup.enabled ? "分级抑制已启用" : "仅基础去重",
          sup.enabled ? "green" : "amber",
        ) +
        (sup.enabled
          ? badge(
              "当前长周期抑制中：" + (sup.active_backoff || 0) + " 项",
              sup.active_backoff ? "amber" : "blue",
            )
          : "") +
        "</div></div>",
      admin ? btn("配置告警与推送", "cfgSuppression") : "",
    );
  }
  {
    const cc = s.channelConfig || { telegram: {}, whatsapp: {} };
    const tg = cc.telegram || {},
      wa = cc.whatsapp || {};
    html += panel(
      "渠道接口与凭据",
      '<div class="pad"><p>Telegram 与 WhatsApp 的接口地址及 API Token 均保存在本地数据库中，无需配置环境变量，保存后立即生效。</p><div class="grid"><div class="sourcebox"><b>Telegram Bot</b><p>' +
        (admin
          ? "接口：" +
            esc(tg.api_base || "https://api.telegram.org") +
            "<br>Chat ID：" +
            esc(tg.chat_id || "未设置") +
            "<br>Bot Token：" +
            esc(tg.has_token ? tg.token_masked : "未设置")
          : "仅管理员可查看与修改接口凭据") +
        "</p><div class=\"actions\">" +
        badge(
          tg.configured ? "已配置" : "未配置",
          tg.configured ? "green" : "amber",
        ) +
        (admin ? btn("配置 Telegram", "cfgTelegram") : "") +
        '</div></div><div class="sourcebox"><b>WhatsApp 网关</b><p>' +
        (admin
          ? "接口：" +
            esc(wa.url || "未设置") +
            "<br>目标群：" +
            esc(wa.group || "未设置") +
            "<br>Token / Cookie：" +
            esc(wa.has_token ? wa.token_masked : "未设置") +
            "<br>成功字段：" +
            esc(wa.success_field || "success")
          : "仅管理员可查看与修改接口凭据") +
        "</p><div class=\"actions\">" +
        badge(
          wa.configured ? "已配置" : "未配置",
          wa.configured ? "green" : "amber",
        ) +
        (admin ? btn("配置 WhatsApp", "cfgWhatsapp") : "") +
        "</div></div></div></div>",
    );
    const wh = s.webhookConfig || {};
    const endpoint = webhookEndpoint(wh);
    const srcLabel =
      wh.source === "db"
        ? "数据库"
        : wh.source === "env"
          ? "环境变量"
          : "未设置";
    html += panel(
      "入站 Webhook 接入（Alertmanager）",
      '<div class="pad"><p>用于接收 Alertmanager 分组告警 JSON（<code>POST ' +
        esc(endpoint) +
        "</code>），鉴权令牌可直接保存在数据库中，无需配置 <code>WEBHOOK_TOKEN</code> 环境变量。</p>" +
        '<div class="actions">' +
        badge(wh.enabled ? "入站已启用" : "入站已停用", wh.enabled ? "green" : "amber") +
        badge(
          wh.anonymous ? "无认证" : wh.has_token ? "Token 已配置（" + srcLabel + "）" : "未配置 Token",
          wh.anonymous || wh.has_token ? "green" : "amber",
        ) +
        (wh.listen_port ? badge("额外端口 " + wh.listen_port, "blue") : "") +
        "</div>" +
        (admin
          ? "<p>当前 Bearer Token：<code>" +
            esc(wh.has_token ? wh.token_masked : "未设置") +
            "</code></p><p>路由是 <code>POST /webhook</code>，成功时正文为 <code>done</code>。无认证时 Alertmanager 可以不带 Token 直接 POST。改默认渠道请用上面的默认渠道，不再提供 GET /set-channel。</p><pre>" +
            esc(webhookSnippet(endpoint, wh, "<YOUR_WEBHOOK_TOKEN>")) +
            "</pre>"
          : "") +
        "</div>",
      admin
        ? btn("配置入站 Webhook", "cfgWebhook") +
            btn("一键生成 / 轮换 Token", "rotateWebhook")
        : "",
    );
    html += panel(
      "默认渠道",
      '<div class="pad"><p>按匹配条件数量优先，其次优先项目、分类与最新规则。未匹配时使用默认渠道。取消全部默认渠道将全局停发。</p>' +
        badge(
          s.channels.length ? routeName(s.channels.join(",")) : "全局停发",
          "blue",
        ) +
        "</div>",
      admin ? btn("修改默认渠道", "channels") : "",
    );
    html += panel(
      "项目与分类路由",
      s.routes.length
        ? table(
            ["项目", "分类", "环境", "级别", "渠道", "静默至", "操作"],
            s.routes.map((r) => [
              ...["project", "category", "env", "severity"].map((k) =>
                esc(r[k] || "全部"),
              ),
              routeName(r.channels),
              tm(r.muted),
              admin
                ? link("编辑", "route", r.id) +
                  "　" +
                  link("删除", "drop", r.id)
                : "—",
            ]),
          )
        : empty(
            "暂无自定义路由",
            "所有项目沿用默认渠道。",
            admin ? btn("新增路由", "route") : "",
          ),
    );
  }
  return html;
}
function systemBody(s, view, admin, running) {
  let html = "";
  if (view === "sources") return sourcePanel(s);
  if (view === "extras") return extrasPanel(s);
  if (view === "identity") return identityPanel(s, admin);
  if (view === "audit")
    return panel(
      "操作审计",
      table(
        ["时间", "操作者", "记录"],
        s.audit.map((r) => [tm(r.ts), esc(r.actor), esc(r.action)]),
      ),
    );
  html += panel(
    "服务状态",
    factsView([
      [
        "调度服务",
        badge(running ? "运行中" : "未连接", running ? "green" : "amber") +
          "<br><small>心跳 " +
          tm(s.worker) +
          "</small>",
      ],
      [
        "配置版本",
        "v" +
          s.revision +
          "<br><small>" +
          (s.revision === s.ack ? "调度已读取" : "调度当前使用 v" + s.ack) +
          "</small>",
      ],
      [
        "Prometheus",
        !s.configured
          ? "未接入"
          : s.prom.error
            ? badge(s.prom.error, "red")
            : "更新于 " + tm(s.prom.ts),
      ],
      ["缺失查询", esc(s.prom.warnings?.join("、") || "无")],
      [
        "通知队列",
        s.queue
          .map(
            (q) =>
              routeName(q.channel) + " " + deliveryState(q.state) + " " + q.n,
          )
          .join("<br>") || "空",
      ],
      ["投递方式", s.live ? "真实投递" : "模拟投递，不会发出消息"],
    ]),
    btn("接入说明", "guide"),
  );
  const log = s.requestLog || {};
  html += panel(
      "请求记录方式",
      factsView([
        [
          "当前方式",
          log.mode === "debug"
            ? badge("调试：记录全部检查", "amber")
            : badge("仅记录异常与安全扫描", "green"),
        ],
        ["结束时间", log.until ? tm(log.until) : log.mode === "debug" ? "手动关闭" : "—"],
        ["保留时间", "7 天"],
      ]),
      admin ? btn("修改", "secLogMode") : "",
    );
  html += panel(
    "配置版本",
    table(
      ["版本", "发布时间", "操作者", "操作"],
      s.revisions.map((r) => [
        "v" + r.id,
        tm(r.ts),
        esc(r.actor),
        r.id !== s.revision && canEdit()
          ? link("回滚预览", "rollback", r.id)
          : "—",
      ]),
    ),
  );
  return html;
}
// Everything that needs outside data is listed here, so pages only show what works.
function identityPayload() {
  const lines = $("#idGroups")?.value || "";
  const password = $("#idPass")?.value || "";
  const key = $("#idKey")?.value || "";
  const ldap = {
    enabled: !!$("#idLdap")?.checked,
    host: $("#idHost")?.value.trim() || "",
    port: +$("#idPort")?.value || 636,
    tls: $("#idTls")?.value || "ldaps",
    verify: !!$("#idVerify")?.checked,
    bind_dn: $("#idBind")?.value.trim() || "",
    base_dn: $("#idBase")?.value.trim() || "",
    user_filter: $("#idFilter")?.value.trim() || "(uid={username})",
    group_attr: $("#idAttr")?.value.trim() || "memberOf",
    group_lines: lines,
  };
  if (password) ldap.bind_password = password;
  const sso = {
    enabled: !!$("#idSso")?.checked,
    issuer: $("#idIssuer")?.value.trim() || "",
    audience: $("#idAud")?.value.trim() || "",
  };
  if (key.trim()) sso.public_key = key.trim();
  return { local_login: !!$("#idLocal")?.checked, ldap, sso };
}
function identityPanel(s, admin) {
  if (!admin) return panel("登录配置", '<p class="note">只有管理员可以配置登录。</p>');
  const idn = s.identity || {};
  const ldap = idn.ldap || {};
  const sso = idn.sso || {};
  const lines = Object.entries(ldap.groups || {})
    .map(([name, role]) => name + "=" + role)
    .join("\n");
  const box = (id, on, label) =>
    '<label class="check"><input id="' + id + '" type="checkbox"' + (on ? " checked" : "") + ">" + label + "</label>";
  return panel(
    "登录配置",
    '<p class="note">目录账号用登录框的用户名和密码，这不是跨应用单点登录。企业 SSO 由认证代理在请求里带上签名断言；这里保存验签公钥、issuer、audience 和组映射，不会弹出公司登录页。</p>' +
      '<div class="grid">' +
      '<div class="full">' +
      box("idLocal", idn.local_login !== false, "允许本地应急账号 ainerops") +
      (idn.local_env === false ? " " + badge("进程已关闭本地登录", "amber") : "") +
      "</div>" +
      '<div class="full"><h3>目录登录 LDAP / AD</h3></div>' +
      '<div class="full">' +
      box("idLdap", ldap.enabled, "开启目录登录") +
      " " +
      box("idVerify", ldap.verify !== false, "校验 TLS 证书") +
      "</div>" +
      '<label>主机<input id="idHost" value="' +
      esc(ldap.host || "") +
      '" placeholder="ldap.example.com"></label>' +
      '<label>端口<input id="idPort" type="number" min="1" max="65535" value="' +
      esc(ldap.port || 636) +
      '"></label>' +
      '<label>连接<select id="idTls"><option value="ldaps"' +
      (ldap.tls !== "starttls" ? " selected" : "") +
      '>LDAPS</option><option value="starttls"' +
      (ldap.tls === "starttls" ? " selected" : "") +
      ">StartTLS</option></select></label>" +
      '<label>组属性<input id="idAttr" value="' +
      esc(ldap.group_attr || "memberOf") +
      '"></label>' +
      '<label class="full">Bind DN<input id="idBind" value="' +
      esc(ldap.bind_dn || "") +
      '" placeholder="cn=atlas,ou=services,dc=example,dc=com"></label>' +
      '<label class="full">Bind 密码<input id="idPass" type="password" autocomplete="new-password" placeholder="' +
      (ldap.has_bind_password ? "已保存，留空则不修改" : "专用只读账号密码") +
      '"></label>' +
      '<label class="full">Base DN<input id="idBase" value="' +
      esc(ldap.base_dn || "") +
      '" placeholder="dc=example,dc=com"></label>' +
      '<label class="full">用户过滤器<input id="idFilter" value="' +
      esc(ldap.user_filter || "(uid={username})") +
      '"></label>' +
      '<label class="full">组映射<textarea id="idGroups" rows="5">' +
      esc(lines) +
      "</textarea><small>一行一个，例如 atlas-admins=admin。未列出的组不能登录。</small></label>" +
      '<div class="full"><h3>企业 SSO</h3><p class="muted">' +
      (sso.env_configured
        ? "进程环境已配置认证代理（" + esc(sso.env_issuer || "issuer") + " / " + esc(sso.env_audience || "audience") + "）。页面里再开启时，以这里保存的公钥为准。"
        : "进程环境还没有 SSO_KEY_FILE。可以在下面保存公钥，或由部署注入环境变量。") +
      (sso.has_public_key ? " 已保存一把公钥。" : "") +
      "</p></div>" +
      '<div class="full">' +
      box("idSso", sso.enabled, "用下面的公钥校验企业断言") +
      "</div>" +
      '<label>Issuer<input id="idIssuer" value="' +
      esc(sso.issuer || "") +
      '"></label>' +
      '<label>Audience<input id="idAud" value="' +
      esc(sso.audience || "") +
      '"></label>' +
      '<label class="full">RSA 公钥<textarea id="idKey" rows="4" placeholder="' +
      (sso.has_public_key ? "已保存，留空则不修改" : "-----BEGIN PUBLIC KEY-----") +
      '"></textarea></label>' +
      "</div>" +
      '<div class="tierFoot">' +
      btn("测试目录连接", "identityTest") +
      btn("保存登录配置", "identitySave", "", "primary") +
      "</div>",
  );
}
function extrasPanel(s) {
  const admin = me.role === "admin",
    row = (name, on, note, use, ops) => [
      "<b>" + name + "</b>",
      badge(on ? "已接入" : "未接入", on ? "green" : "") + (note ? "<br><small>" + note + "</small>" : ""),
      '<div class="wrap">' + use + "</div>",
      ops,
    ];
  return (
    panel(
      "可选接入",
      '<p class="note">没有数据的功能不显示在菜单和标签中，接入后自动出现。</p>' +
        table(
          ["功能", "状态", "用途", "操作"],
          [
            row("Prometheus 指标", s.configured, "", "读取已有的主机、端口与证书指标，显示主机资源", admin ? link("配置", "configure") : "—"),
            row("业务流量", s.feeds?.traffic, s.telemetry && !s.feeds?.traffic ? "令牌已配置，尚未收到数据" : "", "网关上报每分钟请求数、错误数与吞吐量，显示「业务流量」", link("接入说明", "telemetry")),
            row("请求链路日志", s.feeds?.access, "", "按请求编号关联客户端、CDN、网关与应用日志", link("说明", "accessHelp") + (intelEdit() ? "　" + link("导入日志", "accessImport") : "")),
            row("代理日志（XFF）", s.feeds?.edge, "", "逐条核对转发链与应用取得的客户端地址", link("接入说明", "edge")),
            row("漏洞与组件报告", s.feeds?.findings, "", "接收资产清单或审计系统的漏洞结果", link("接入说明", "findings")),
            row("接口测试", s.feeds?.routes, "", "对登记的隔离测试接口低频采样，显示「接口测试」", link("登记方法", "secExample")),
          ],
        ),
    )
  );
}

const field = (k, v = "", attr = "") =>
  "<label>" +
  names[k] +
  '<input maxlength="100" name="' +
  k +
  '" value="' +
  esc(v) +
  '" ' +
  attr +
  "></label>";
const channels = (selected) =>
  '<div class="actions full">' +
  ["whatsapp", "telegram"]
    .map(
      (c) =>
        '<label class="check"><input type="checkbox" name="' +
        c +
        '" ' +
        (selected.includes(c) ? "checked" : "") +
        ">" +
        routeName(c) +
        "</label>",
    )
    .join("") +
  "</div>";
const selected = (v) => ["whatsapp", "telegram"].filter((k) => v[k]);
async function save(path, data) {
  await api(path, data);
  dlg.close();
  await reload();
  toast("已保存");
}
async function preview(data) {
  data.revision = state.revision;
  const p = await api("preview", data);
  if (!p.diff.length) throw Error("配置没有变化，已忽略重复项");
  modal(
    "发布预览 · " + p.diff.length + " 项",
    "<p>当前版本 v" +
      data.revision +
      "，本次只更新 Atlas 本地配置。</p><pre>" +
      esc(JSON.stringify(p.diff, null, 2)) +
      "</pre>",
    "确认发布",
    () => save("publish", { ...data, stamp: p.stamp }),
  );
}
function edit(a = {}) {
  const remote = a.id?.startsWith("p-");
  let html =
    '<div class="grid"><label class="full">目标地址<input name="target" required maxlength="512" placeholder="https://example.org/health" value="' +
    esc(a.target) +
    '" ' +
    (remote ? "readonly" : "") +
    "></label>";
  html += ["company", "project", "env", "category", "name", "idc"]
    .map((k) => field(k, a[k]))
    .join("");
  if (!remote)
    html +=
      '<label>检查方式<select name="kind">' +
      ["observe", "http", "tcp", "dns"]
        .map(
          (k, i) =>
            '<option value="' +
            k +
            '" ' +
            (a.kind === k ? "selected" : "") +
            ">" +
            ["仅登记", "HTTP / HTTPS", "TCP", "DNS"][i] +
            "</option>",
        )
        .join("") +
      "</select></label>" +
      field(
        "interval",
        a.interval || 60,
        'type="number" min="30" max="86400" required',
      );
  html +=
    '</div><p class="info">' +
    (remote
      ? "仅更新本地标签，保留原采集任务。"
      : "主动检查仅允许独立授权清单内的完整目标，默认仅登记。") +
    "</p>";
  modal(
    remote ? "设置项目与分类" : a.id ? "编辑资产" : "添加资产",
    html,
    "预览变更",
    (v) =>
      preview({
        id: a.id,
        asset: { ...v, job: a.job || "", enabled: a.enabled !== false },
      }),
  );
}
function editRoute(r = {}) {
  modal(
    "项目告警路由",
    '<div class="grid">' +
      ["project", "category", "env", "severity"]
        .map((k) =>
          field(k, r[k], r.id ? "readonly" : 'placeholder="留空匹配全部"'),
        )
        .join("") +
      channels(r.channels?.split(",") || state.channels) +
      '<label class="full">静默时长（分钟）<input type="number" name="minutes" min="0" max="43200" value="' +
      Math.max(0, Math.ceil(((r.muted || 0) - Date.now() / 1000) / 60)) +
      '"></label><p class="full">相同匹配条件会更新原有路由。静默期间只记录事件。</p></div>',
    "保存路由",
    (v) => save("route", { ...v, channels: selected(v) }),
  );
}
async function runProbe(ids) {
  const r = await api("probe-now", { ids });
  trackProbes(ids, r.ts);
  toast("已提交健康检查，完成后自动更新结果");
}
function probePicker() {
  const ready = state.assets.filter(canProbe);
  if (!ready.length) {
    modal(
      "指定域名立即探测",
      "<p>当前没有可立即探测的已授权域名。</p><p>请先在「项目与域名」中添加域名并由管理员勾选「允许定期检查」，同时确认部署已开启 <code>ATLAS_SITE_CHECKS=1</code>。</p>",
      "前往添加域名",
      () => {
        dlg.close();
        domainModal(false);
      },
    );
    return;
  }
  modal(
    "指定域名立即探测",
    '<div class="grid"><label class="full">选择已授权域名<select name="id" required>' +
      ready
        .map(
          (r) =>
            '<option value="' +
            esc(r.id) +
            '">' +
            esc(
              (r.project ? "[" + r.project + "] " : "") +
                r.target +
                (r.name ? " · " + r.name : ""),
            ) +
            "</option>",
        )
        .join("") +
      '</select></label><p class="full">执行非侵入式安全探测：检查 DNS、HTTP/HTTPS 连通性、TLS 证书有效期、HTTPS/HSTS/CSP 安全响应头基线，不进行主动漏洞利用。CVE 漏洞请前往「漏洞情报库」比对或接入可信扫描报告。</p></div>',
    "立即开始探测",
    async (v) => {
      dlg.close();
      await runProbe([v.id]);
    },
  );
}
function webhookEndpoint(wh) {
  if (wh && wh.listen_port) {
    return location.protocol + "//" + location.hostname + ":" + wh.listen_port + "/webhook";
  }
  return location.origin + "/webhook";
}
function webhookSnippet(endpoint, wh, token) {
  const head =
    "receivers:\n  - name: atlas-secops\n    webhook_configs:\n      - url: '" +
    endpoint +
    "'\n        send_resolved: true";
  if (wh && wh.anonymous) return head;
  return (
    head +
    "\n        http_config:\n          authorization:\n            type: Bearer\n            credentials: '" +
    token +
    "'"
  );
}
function configWebhook() {
  const wh = state.webhookConfig || { enabled: true };
  modal(
    "配置入站 Webhook",
    '<div class="grid"><label class="full check"><input type="checkbox" name="enabled" ' +
      (wh.enabled !== false ? "checked" : "") +
      '>启用 POST /webhook 入站告警接收</label><label class="full check"><input type="checkbox" name="anonymous" ' +
      (wh.anonymous ? "checked" : "") +
      '>允许无认证（旧 Alertmanager 直接 POST，不带 Token）</label><label class="full">额外监听端口<input name="listen_port" inputmode="numeric" placeholder="留空＝只用控制台 ' +
      esc(location.port || "4186") +
      '" value="' +
      (wh.listen_port ? esc(wh.listen_port) : "") +
      '"></label><p class="full">本机已映射 4187。留空则跟控制台同端口。填其它端口只会在容器内监听，宿主机还要另做端口映射。</p><label class="full">入站 Webhook Bearer Token<input type="password" name="token" maxlength="256" autocomplete="new-password" placeholder="' +
      esc(
        wh.has_token
          ? "已配置（" + wh.token_masked + "），留空保持不变"
          : "输入 12–256 位令牌，或使用外部一键生成",
      ) +
      '"></label>' +
      (wh.source === "db"
        ? '<label class="full check"><input type="checkbox" name="clear_token">清除数据库中的 Webhook Token</label>'
        : "") +
      '<p class="full">令牌保存在本地数据库中，优先级高于环境变量。保存后立即对 POST /webhook 生效。</p></div>',
    "保存配置",
    (v) =>
      save("webhook-config", {
        enabled: !!v.enabled,
        anonymous: !!v.anonymous,
        listen_port: v.listen_port,
        token: v.token,
        clear_token: !!v.clear_token,
      }),
  );
}
async function rotateWebhook() {
  const res = await api("webhook-config", {
    enabled: true,
    generate_token: true,
  });
  await reload();
  const tok = res.generated?.token || "";
  const endpoint = webhookEndpoint(state.webhookConfig || {});
  modal(
    "已生成新的 Webhook Token",
    '<p>请立即复制保存，关闭后页面不再显示明文（后续仅展示脱敏掩码）：</p><pre>' +
      esc(tok) +
      "</pre><p>Alertmanager 配置示例：</p><pre>" +
      esc(webhookSnippet(endpoint, state.webhookConfig || {}, tok)) +
      "</pre>",
  );
}
function configSuppression() {
  const sup = state.suppression || {
    enabled: true,
    repeat_minutes: 60,
    max_repeats: 3,
    backoff_hours: 12,
    push_min_severity: "",
    active_start: 0,
    active_end: 0,
    max_per_day: 0,
    urgent_bypass: true,
  };
  const sevLabel = {
    "": "全部推送",
    low: "低及以上",
    medium: "中及以上",
    high: "高及以上（命中/高危才推送）",
    critical: "仅紧急",
  };
  const sevOptions = ["", "low", "medium", "high", "critical"]
    .map(
      (x) =>
        '<option value="' +
        x +
        '"' +
        ((sup.push_min_severity || "") === x ? " selected" : "") +
        ">" +
        sevLabel[x] +
        "</option>",
    )
    .join("");
  modal(
    "告警与推送策略",
    '<div class="grid"><label class="full check"><input type="checkbox" name="enabled" ' +
      (sup.enabled ? "checked" : "") +
      '>启用分级抑制（达到连续告警次数后自动拉长提醒间隔）</label><label class="full">常规重复告警间隔（分钟）<input type="number" name="repeat_minutes" min="1" max="1440" required value="' +
      sup.repeat_minutes +
      '"></label><label>连续告警触发抑制次数<input type="number" name="max_repeats" min="1" max="50" required value="' +
      sup.max_repeats +
      '"></label><label>抑制后长周期告警间隔（小时）<input type="number" name="backoff_hours" min="1" max="168" required value="' +
      sup.backoff_hours +
      '"></label><label class="full">推送严重度阈值<select name="push_min_severity">' +
      sevOptions +
      "</select></label><label>告警开启时段·起（时）<input type=\"number\" name=\"active_start\" min=\"0\" max=\"24\" value=\"" +
      (sup.active_start || 0) +
      '"></label><label>告警开启时段·止（时）<input type="number" name="active_end" min="0" max="24" value="' +
      (sup.active_end || 0) +
      '"></label><label>每天最多推送（次/问题，0=不限）<input type="number" name="max_per_day" min="0" max="1000" value="' +
      (sup.max_per_day || 0) +
      '"></label><label class="full check"><input type="checkbox" name="urgent_bypass" ' +
      (sup.urgent_bypass !== false ? "checked" : "") +
      '>紧急（critical）命中立即推送，不受开启时段与每日上限限制</label><p class="full">低于阈值的发现只在后台记录、不推送渠道（后台提示）；命中/高危才推送。开启时段相同（如都填 0）表示全天；时段外的非紧急推送会顺延到下一个开启时刻。</p></div>',
    "保存策略",
    (v) =>
      save("suppression", {
        enabled: !!v.enabled,
        repeat_minutes: Number(v.repeat_minutes),
        max_repeats: Number(v.max_repeats),
        backoff_hours: Number(v.backoff_hours),
        push_min_severity: v.push_min_severity || "",
        active_start: Number(v.active_start),
        active_end: Number(v.active_end),
        max_per_day: Number(v.max_per_day),
        urgent_bypass: !!v.urgent_bypass,
      }),
  );
}
function configTelegram() {
  const tg = state.channelConfig?.telegram || {};
  modal(
    "配置 Telegram 接口",
    '<div class="grid"><label class="full">API 接口地址<input name="api_base" maxlength="256" placeholder="https://api.telegram.org" value="' +
      esc(tg.api_base || "https://api.telegram.org") +
      '"></label><label class="full">Chat ID<input name="chat_id" maxlength="128" placeholder="-1001234567890" value="' +
      esc(tg.chat_id || "") +
      '"></label><label class="full">Bot API Token<input type="password" name="token" maxlength="256" autocomplete="new-password" placeholder="' +
      esc(
        tg.has_token
          ? "已保存（" + tg.token_masked + "），留空保持不变"
          : "例如 123456789:ABCdef...",
      ) +
      '"></label>' +
      (tg.has_token
        ? '<label class="full check"><input type="checkbox" name="clear_token">清除已保存的 Bot Token</label>'
        : "") +
      '<p class="full">配置写入本地数据库，不读取环境变量。</p></div>',
    "保存配置",
    (v) =>
      save("channel-config", {
        telegram: {
          api_base: v.api_base,
          chat_id: v.chat_id,
          token: v.token,
          clear_token: !!v.clear_token,
        },
      }),
  );
}
function configWhatsapp() {
  const wa = state.channelConfig?.whatsapp || {};
  modal(
    "配置 WhatsApp 接口",
    '<div class="grid"><label class="full">网关接口地址（HTTPS）<input name="url" maxlength="256" placeholder="https://gw.example.org" value="' +
      esc(wa.url || "") +
      '"></label><label class="full">目标群名<input name="group" maxlength="128" placeholder="例如 OPS-ALERT" value="' +
      esc(wa.group || "") +
      '"></label><label class="full">API Token / Cookie<input type="password" name="token" maxlength="1024" autocomplete="new-password" placeholder="' +
      esc(
        wa.has_token
          ? "已保存（" + wa.token_masked + "），留空保持不变"
          : "输入 Cookie 或以 Bearer 开头的 Token",
      ) +
      '"></label><label class="full">成功判定字段<input name="success_field" maxlength="64" placeholder="success" value="' +
      esc(wa.success_field || "success") +
      '"></label>' +
      (wa.has_token
        ? '<label class="full check"><input type="checkbox" name="clear_token">清除已保存的 Token / Cookie</label>'
        : "") +
      '<p class="full">支持填写网关根地址（自动拼接 /api/v1/message/send/whatsapp）或完整 HTTPS 路径。以 Bearer 开头时按 Authorization 头发送，否则按 Cookie 头发送。</p></div>',
    "保存配置",
    (v) =>
      save("channel-config", {
        whatsapp: {
          url: v.url,
          group: v.group,
          token: v.token,
          success_field: v.success_field,
          clear_token: !!v.clear_token,
        },
      }),
  );
}
const rawView = (value) =>
  '<details class="raw"><summary>原始数据</summary><pre>' +
  esc(JSON.stringify(value, null, 2)) +
  "</pre></details>";
async function detail(a) {
  if (!a) throw Error("该目标已不在清单中，请刷新后重试");
  const [samples, rel] = await Promise.all([
    api("history/" + a.id),
    api("related/" + a.id),
  ]);
  const node = a.kind === "node",
    p = rel.posture;
  let chart =
    '<p class="muted">暂无历史样本。只有 Atlas 自身的定期检查会写入耗时曲线。</p>';
  if (samples.length) {
    const peak = Math.max(1, ...samples.map((s) => s.ms || 0)),
      width = 500 / Math.max(60, samples.length);
    chart =
      '<p class="line"><span>近 7 天可用率</span>' +
      uptimeStrip(rel, a.id) +
      '</p><svg class="chart" viewBox="0 0 500 125" preserveAspectRatio="none" role="img" aria-label="最近 24 小时检查耗时">' +
      samples
        .map((s, i) => {
          const h = (100 * (s.ms || 0)) / peak + 3;
          return (
            '<rect x="' + i * width + '" y="' + (118 - h) + '" width="' + Math.max(0.5, width - 0.3) +
            '" height="' + h + '" class="' + (s.ok ? "good" : "bad") + '"><title>' +
            tm(s.ts) + " · " + (s.ok ? "" : "失败 · ") + fmt(s.ms, " ms") + "</title></rect>"
          );
        })
        .join("") +
      "</svg><p>近 24 小时耗时：" +
      tm(samples[0].ts) + " 至 " + tm(samples.at(-1).ts) +
      " · 峰值 " + fmt(peak, " ms") + " · 红色为失败</p>";
  }
  const lines = [
    ...rel.failures.map((f) => [
      badge("异常请求", "amber"),
      (f.status ? "HTTP " + f.status : esc(f.error || "无响应")) +
        "，" + f.n + " 次，最近 " + tm(f.last) + (f.ongoing ? " " + badge("持续中", "red") : ""),
      link("请求记录", "secRequests", a.id),
    ]),
    ...rel.alerts.map((e) => [
      badge("告警", e.severity === "critical" ? "red" : "amber"),
      esc(e.summary) + "，" + tm(e.ts),
      link("事件", "event", e.id),
    ]),
    ...(p
      ? [[
          badge("扫描", p.fail ? "red" : p.warn ? "amber" : "green"),
          "风险 " + p.fail + "、警告 " + p.warn + "、通过 " + p.passed + "，" + tm(p.ts),
          link("扫描结论", "secOpen", a.id),
        ]]
      : []),
    ...rel.risks.map((r) => [
      badge("漏洞", r.status === "confirmed" ? "red" : "amber"),
      esc(r.ref + " · " + r.component + " · " + (intelStates[r.status] || r.status)),
      link("公告", "intelDetail", r.ref),
    ]),
  ];
  modal(
    "目标详情",
    '<p class="requestLine"><code>' +
      esc(healthTarget(a)) +
      "</code></p><p>" +
      esc([a.project || "未分组", a.name, a.category].filter(Boolean).join(" · ")) +
      "　" +
      projectHealth(a) +
      "</p>" +
      (a.error || a.notes?.length
        ? '<div class="verdict ' +
          (a.error ? "fail" : "warn") +
          '">' +
          badge(a.error ? "异常" : "提示", a.error ? "red" : "amber") +
          "<span>" +
          esc(a.error || a.notes.join("、")) +
          "</span></div>"
        : "") +
      factsView([
        ...(node
          ? [
              ["CPU", fmt(a.cpu, "%")],
              ["内存", fmt(a.memory, "%")],
              ["1 分钟负载", fmt(a.load)],
            ]
          : [
              ...(a.managed ? [["健康检查路径", "<code>" + esc(a.health_path || "/") + "</code>" +
                (canEdit() ? "　" + link("修改路径", "edit", a.id) : "")]] : []),
              ["HTTP 状态", a.status ? statusBadge(a) +
                (a.status === 404 && a.ok === 1 ? " 已连通，路径未找到" : "") : "—"],
              ["响应耗时", fmt(a.ms, " ms")],
              ["DNS 耗时", fmt(a.dns, " ms")],
              ["协议", esc([a.http && "HTTP/" + String(a.http).replace(/^HTTP\//, ""), a.tls].filter(Boolean).join(" · ") || "—")],
              ["证书", a.expiry ? cert(a) + "<br><small>至 " + tm(a.expiry) + "</small>" : "—"],
              ["1 小时可用率", fmt(a.availability, "%")],
              ...(rel.cdn ? [["CDN", link(rel.cdn, "secPoolOpen", a.cdn)]] : []),
            ]),
        ["检查周期", a.interval ? intervals[a.interval] || a.interval + " 秒" : a.id.startsWith("p-") ? "由 Prometheus 采集" : "—"],
        ...(a.env || a.idc ? [["环境 / 机房", esc([a.env, a.idc].filter(Boolean).join(" / "))]] : []),
        ["最近采集", tm(a.ts)],
      ]) +
      "<h3>可用率与耗时</h3>" +
      chart +
      "<h3>关联信息 · 最近 7 天</h3>" +
      (lines.length
        ? table(["类型", "说明", "操作"], lines.map(([k, text, op]) => [k, '<div class="wrap">' + text + "</div>", op]))
        : '<p class="muted">没有异常请求、未恢复告警、扫描结论或漏洞评估。</p>') +
      rawView(a),
    "",
    null,
    "wide",
  );
  if (a.managed)
    footerTools(
      (canEdit() && a.approved && a.enabled !== false ? btn("基础检查", "secStart", a.id) : "") +
        btn("分层扫描", "secOpen", a.id) +
        btn("请求记录", "secRequests", a.id) +
        btn("XFF 核验", "secXffAsset", a.id),
    );
}
function eventDetail(r) {
  if (!r) throw Error("该事件已过期，请刷新后重试");
  modal(
    "告警事件 #" + r.id,
    '<div class="verdict ' +
      (r.status === "firing" ? "fail" : "pass") +
      '">' +
      badge(r.status === "firing" ? "告警" : "恢复", r.status === "firing" ? "red" : "green") +
      "<span>" +
      esc(r.summary) +
      "</span></div>" +
      factsView([
        ["发生时间", tm(r.ts)],
        ["级别", badge(...(severityNames[r.severity] || [r.severity, ""]))],
        ["目标", r.target ? assetLink(r) : "—"],
        ["项目 / 环境", esc([r.project || "未分组", r.env].filter(Boolean).join(" / "))],
        ["分类", esc(r.category || "—")],
        ["来源", esc(eventSources[r.source] || r.source)],
        ["计划渠道", routeName(r.route)],
      ]) +
      rawView(r),
  );
}
const eventSources = {
  alertmanager: "Alertmanager 推送",
  inventory: "漏洞报告",
  edge: "代理链日志",
  atlas: "Atlas 检查与扫描",
  waf: "WAF 日志",
};
document.addEventListener("click", async (e) => {
  const el = e.target.closest("[data-do]");
  if (!el) return;
  const { do: action, id } = el.dataset;
  try {
    if (action === "close") dlg.close();
    if (action === "sso") {
      await api("sso", {});
      await enter();
    }
    if (action === "identitySave" && me.role === "admin") {
      await api("identity", identityPayload());
      await reload();
      toast("登录配置已保存");
    }
    if (action === "identityTest" && me.role === "admin") {
      await api("identity/test", identityPayload());
      toast("目录连接成功");
    }
    if (action === "assess") return await runAssessment();
    if (action === "printAssessment") return await printAssessment();
    if (action === "assessOpen") return await openReport(+id);
    if (action === "assessMore") return await moreRows(id);
    if (action === "assessDismiss") return await dismissIssue(id);
    if (action === "logout") {
      resetAssessment();
      await api("logout", {});
      location.reload();
    }
    if (action === "page" || action === "clear") {
      filters = {};
      if (action === "page") {
        if (state.compact && +id !== HOME) state = await api("state");
        openPage(+id);
      }
      render();
    }
    if (action === "menu") $("#shell").classList.toggle("menuOpen");
    if (action === "refresh") {
      await reload();
      toast(t("chrome.refreshed"));
    }
    if (action === "configure") configureSource();
    if (action === "scan") {
      await api("discover", {});
      await reload();
      toast("已请求只读发现");
      for (let i = 0; i < 10 && page === 6 && state.source.pending; i++) {
        await new Promise((done) => setTimeout(done, 1100));
        if (page === 6 && !dlg.open) await reload();
      }
    }
    if (action === "register") {
      const ids = all("[name=candidate]:checked").map((x) => x.value);
      if (!ids.length) throw Error("请先勾选需要登记的目标");
      await preview({
        discovered: ids,
        snapshot: state.source.discovery.stamp,
      });
    }
    if (action === "sync") {
      await api("refresh", {});
      toast("已请求调度器同步，结果以更新时间为准");
    }
    if (action === "guide")
      modal(
        "接入监控数据",
        "<p>前往「系统与采集 → 数据源」配置运行模式。API 使用部署时授权的地址。本地配置放入 prom-config 目录，支持只读自动发现，选择需要登记的目标后预览并发布。</p><h3>离线导入</h3><p>项目与域名 → 导入配置，粘贴脱敏的 static_configs 或 file_sd 目标列表。只导入资产标签，无历史数据。</p><h3>启用独立检查</h3><p>选择「项目与域名 → 添加域名」并勾选授权。高级资产检查另需 ATLAS_ALLOW_FILE 和 ATLAS_CHECKS。操作说明见 README。</p>",
      );
    if (action.startsWith("scan") && action !== "scan") await scanAction(action, id);
    if (action.startsWith("intel")) await intelAction(action, id);
    if (action === "findings")
      modal(
        "接入已有安全报告",
        "<p>由授权的资产清单或审计系统向 POST /ingest/findings 提交 records 数组，使用独立 FINDINGS_TOKEN。记录需包含已登记的 asset_id、cve、component、severity 和 status。支持疑似、确认、修复三种状态。可附加已脱敏的 request 摘要，关联审计编号、方法、URI 与响应码。也可在公告详情中「关联资产」并填写请求证据。</p>",
      );
    if (/^sec[A-Z]/.test(action)) await securityAction(action, id);
    if (action.startsWith("heavy")) await heavyAction(action, id);
    if (action.startsWith("v3")) await v3Action(action, id);
    if (action.startsWith("pt")) await ptAction(action, id);
    if (action.startsWith("delivery")) await deliveryAction(action, id);
    if (action === "accessImport") importAccess();
    if (action === "accessHelp") accessHelp();
    if (action === "accessAll") {
      openPage(0, "access");
      render();
    }
    if (action === "openAlerts") {
      eventView = "open";
      filters = {};
      if (reportProject) filters.project = reportProject;
      openPage(3, "events");
      render();
    }
    if (action === "eventView") {
      eventView = id;
      render();
    }
    if (action === "eventPickAll" && me.role === "admin") {
      const boxes = all(".eventPick");
      const on = boxes.some((box) => !box.checked);
      boxes.forEach((box) => {
        box.checked = on;
      });
    }
    if (action === "eventClearPicked" && me.role === "admin") {
      const ids = all(".eventPick:checked").map((box) => +box.value);
      if (!ids.length) throw Error("请先勾选要删除的告警记录");
      modal(
        "删除所选告警记录",
        "<p>删除勾选的 <b>" +
          ids.length +
          "</b> 条已恢复的历史告警及其修复建议。仍在告警中（未恢复）的记录不能删除。</p>" +
          '<label class="check"><input name="confirm" type="checkbox" required>我确认这些记录可以删除。</label>',
        "删除",
        async (v) => {
          if (!v.confirm) throw Error("请先确认");
          const res = await api("alert-events", { ids });
          dlg.close();
          toast(
            "已删除 " +
              (res.deleted || 0) +
              " 条告警记录" +
              (res.skipped ? "，跳过 " + res.skipped + " 条" : ""),
          );
          await reload();
        },
      );
    }
    if (["assetView", "todoAll", "eventRisk", "eventType", "pickProject"].includes(action))
      overviewAction(action, id);
    if (action === "edge")
      modal(
        "代理日志接入",
        "<p>由可信日志采集器向 POST /ingest/edge 提交 records 数组，使用独立 EDGE_TOKEN。每条记录含 asset_id、原始直连地址 peer、xff，可选 real_ip 和 client_ip。服务端配置 TRUSTED_PROXIES 后再判断异常。结果仅为线索。</p>",
      );
    if (action === "batchGrant") batchGrant();
    if (action === "newProject") newProject();
    if (action === "projectSettings") newProject(true);
    if (page === HOME && action === "addDomain") currentProject = homeScope;
    if (action === "addDomain" || action === "bulkDomain")
      domainModal(action === "bulkDomain");
    if (action === "projectReport") {
      openPage(0);
      pickProject(currentProject);
    }
    if (action === "hours") {
      hours = +id;
      render();
    }
    if (action === "printReport") window.print();
    if (action === "ipNew") ipForm();
    if (action === "ipFrom") ipForm(reportData.blocks[+id]);
    if (["ipPass", "ipReject", "ipClose"].includes(action))
      await save("ip-review", {
        id: +id,
        status: { ipPass: "reviewed", ipReject: "rejected", ipClose: "closed" }[
          action
        ],
      });
    if (action === "telemetry")
      modal(
        "监控数据来源",
        "<h3>站点与服务器存活</h3><p>来自已授权的 Atlas 定期检查和 Prometheus 只读数据，采样最多保留 24 小时。</p><h3>安全事件</h3><p>包含已接收的 WAF 事件、代理链异常、漏洞报告及证书和基线告警。恢复消息不计入事件数。</p><h3>业务与接口流量</h3><p>由授权的网关或日志汇总器向 POST /ingest/telemetry 提交每分钟计数。" +
          (state.telemetry
            ? "接入令牌已配置。"
            : "尚未配置 TELEMETRY_TOKEN。") +
          "缺失数据不会用探测请求填充。</p>",
      );
    if (action === "new") edit();
    if (action === "edit") {
      const asset = state.assets.find((a) => a.id === id);
      if (asset.managed) domainModal(false, asset);
      else edit(asset);
    }
    if (action === "detail")
      await detail(state.assets.find((a) => a.id === id));
    if (action === "event") {
      const open = reportData?.alerts.find((r) => r.id === +id);
      eventDetail(
        state.events.find((r) => r.id === +id) || (open && { ...open, status: "firing" }),
      );
    }
    if (action === "import")
      modal(
        "导入静态目标",
        '<p>粘贴脱敏 YAML 或本地资产 JSON。导入前将展示差异。</p><textarea name="text" required placeholder="- targets: [example.org:443]&#10;  labels: {project: 示例, group: tcp-port, idc: DC01}"></textarea>',
        "预览导入",
        preview,
      );
    if (["delete", "enable", "disable"].includes(action)) {
      const ids = all("[name=selected]:checked").map((x) => x.value);
      if (!ids.length) throw Error("请先选择本地资产");
      await preview({ ids, action });
    }
    if (action === "rollback") await preview({ rollback: +id });
    if (action === "route") editRoute(state.routes.find((r) => r.id === +id));
    if (action === "drop")
      modal(
        "删除路由",
        "删除后将根据剩余规则重新匹配后续事件。",
        "确认删除",
        () => save("route", { delete: +id }),
      );
    if (action === "channels")
      modal(
        "设置默认渠道",
        channels(state.channels) + "<p>全部取消将停止全部路由的新通知。</p>",
        "确认修改",
        (v) => save("channels", { channels: selected(v) }),
      );
    if (action === "cfgTelegram") configTelegram();
    if (action === "cfgWhatsapp") configWhatsapp();
    if (action === "cfgWebhook") configWebhook();
    if (action === "rotateWebhook") await rotateWebhook();
    if (action === "cfgSuppression") configSuppression();
    if (action === "probePicker") probePicker();
    if (action === "probeOne") await runProbe([id]);
    if (action === "plan") await save("plan", { event_id: +id });
    if (["approve", "reject"].includes(action))
      await save("review", {
        id: +id,
        status: action === "approve" ? "已复核" : "已驳回",
      });
  } catch (err) {
    toast(err.message);
  }
});
async function loginOptions() {
  try {
    const opt = await fetch("/api/login-options").then((r) => r.json());
    const hint = $("#loginHint");
    const sso = document.querySelector('#auth [data-do="sso"]');
    if (hint) {
      hint.dataset.i18n = opt.ldap ? "login.hint.ldap" : opt.sso ? "login.hint.sso" : "login.hint.local";
      hint.textContent = t(hint.dataset.i18n);
    }
    if (sso) sso.hidden = !opt.sso;
  } catch {
    /* the login form still works without the options call */
  }
}
enter()
  .catch((e) => {
    if (!e.message.includes("会话")) toast(e.message);
  })
  .finally(loginOptions);
// `view` names a tab of the page. Unknown ones fall back to the page's first view.
function openPage(next, view) {
  const prev = page;
  const shown = $("#content")?.dataset.view;
  const [target, moved] = pageMoved[next] || [next];
  page = target;
  if (prev === HOME && target !== HOME) {
    denialScope = null; // Read again on return: logs may have been imported meanwhile.
    followScans();
  }
  if (pageViews[page]) {
    const wanted = moved || view;
    secTabs[page] = pageViews[page].includes(wanted) ? wanted : pageViews[page][0];
  }
  if (page === 0) assetView = next === 2 ? "cert" : "";
  if (page === 9) {
    secAsset = secProject = "";
    Object.assign(scanView, { run: 0, tab: "", level: "" });
  }
  if (page === 10 && prev !== 10) {
    secAsset = secProject = "";
    Object.assign(xffQuery, { outcome: "", origin: "", unlinked: "", conflict: "", rid: "", page: 1 });
  }
  if (page === 1) domainQuery = "";
  if (shown && prev !== page) {
    const order = navGroups.flatMap(([, list]) => list);
    const from = order.indexOf(prev === 10 ? 14 : prev);
    const to = order.indexOf(page === 10 ? 14 : page);
    document.documentElement.dataset.slide = to < from ? "prev" : "next";
  }
  $("#shell").classList.remove("menuOpen");
}
const pageHash = () =>
  "#" +
  slugs[page] +
  (pageViews[page] && secTabs[page] !== pageViews[page][0] ? "/" + secTabs[page] : "");
function syncHash() {
  if (location.hash === pageHash()) return;
  history[location.hash ? "pushState" : "replaceState"](null, "", pageHash());
}
function fromHash() {
  const [slug, view] = location.hash.slice(1).split("/");
  return [slugs.indexOf(slug), view];
}
addEventListener("popstate", async () => {
  const [next, view] = fromHash();
  if (!me || me.rotate || next < 0 || location.hash === pageHash()) return;
  dlg.close();
  filters = {};
  if (state.compact && next !== HOME) {
    try {
      const full = await api("state");
      if (fromHash()[0] !== next || !me) return;
      state = full;
    } catch (err) {
      toast(err.message);
      return;
    }
  }
  openPage(next, view);
  render();
});
// A dialog holds the version it was opened with, so nothing is reloaded behind it.
const idle = () => me && !me.rotate && state && !dlg.open && !document.hidden;
dlg.addEventListener("close", () => {
  const notes = live.stale;
  live.stale = null;
  if (notes && me) reload().then(() => toast(notes)).catch(() => {});
});
setInterval(() => {
  if (idle()) {
    reload().catch((e) => toast(e.message));
    if (!live.active.length) followScans();
  }
}, 30000);
document.addEventListener("visibilitychange", () => {
  if (!idle()) return;
  if (Date.now() - readAt > 30000) reload().catch(() => {});
  followScans();
});

const modes = {
  standalone: "独立运行",
  linked: "Prometheus 联动",
  hybrid: "混合运行",
};
const methods = {
  off: "关闭自动发现",
  file: "本地配置文件",
  api: "在线 Targets",
  both: "文件与在线 Targets",
};
function sourcePanel(s) {
  const src = s.source,
    o = src.options,
    d = src.discovery,
    candidates = d.candidates || [];
  const admin = me.role === "admin";
  const running = workerLive();
  const tags =
    badge(modes[o.mode], "blue") +
    badge(
      !running
        ? "调度未连接"
        : src.ack === o.version
          ? "配置已生效"
          : "等待调度读取",
      running && src.ack === o.version ? "green" : "amber",
    );
  let out =
    '<div class="info line"><div class="actions">' +
    tags +
    "</div>" +
    (admin ? btn("配置数据源", "configure", "", "primary") : "") +
    "</div>";
  const modeText = {
    standalone: "仅运行 Atlas 本地资产任务，保留配置和历史。",
    linked: "读取 Prometheus 已有数据或目标清单，暂停独立检查。",
    hybrid: "Prometheus 采集与 Atlas 授权检查并行，分别管理。",
  };
  out += panel(
    "采集服务",
    '<div class="pad"><p>' +
      modeText[o.mode] +
      '</p><div class="grid"><div class="sourcebox"><b>Prometheus 指标</b><p>' +
      esc(s.configured ? o.url || "已配置" : "未连接 API") +
      "</p>" +
      (s.configured
        ? badge(
            s.prom.error ||
              (s.prom.ts ? "更新于 " + tm(s.prom.ts) : "等待首次查询"),
            s.prom.error ? "red" : s.prom.ts ? "green" : "amber",
          )
        : badge("未启用")) +
      '</div><div class="sourcebox"><b>Atlas 本地检查</b><p>项目域名 ' +
      (s.siteChecks ? "运行中" : "已暂停") +
      "　·　高级检查 " +
      (s.checks ? "运行中" : "已暂停") +
      "</p>" +
      badge(
        src.local
          ? "按已发布清单运行"
          : !src.allowed
            ? "部署环境未开放独立检查"
            : "已暂停",
        src.local ? "green" : "",
      ) +
      "</div></div></div>",
    s.configured && canEdit() ? btn("同步指标", "sync") : "",
  );
  if (!admin)
    return out + '<p class="muted">数据源设置与清单审核仅管理员可用。</p>';
  let info =
    '<div class="pad"><p>' +
    esc(methods[o.method]) +
    (o.file ? " · " + esc(o.file) : "") +
    (o.method !== "off"
      ? o.auto
        ? " · 每 " + o.period + " 秒"
        : " · 手动触发"
      : "") +
    "</p>";
  if (d.error) info += '<p class="danger">' + esc(d.error) + "</p>";
  if (src.pending) info += "<p>已提交发现请求，等待调度结果…</p>";
  if (d.ts)
    info +=
      "<p>上次成功 " +
      tm(d.ts) +
      "　共 " +
      candidates.length +
      " 个　新增 " +
      d.added +
      "　移出 " +
      d.removed +
      "　重复 " +
      d.duplicates +
      "　跳过 " +
      d.skipped +
      "</p>";
  info +=
    "<p>发现的实例只进入清单。确认导入后只登记资产，源端移除不会删除本地资产。</p></div>";
  if (candidates.length) {
    const mark = d.error || src.pending;
    info += table(
      [
        mark
          ? "状态"
          : '<input type="checkbox" data-own id="select-candidates" aria-label="全选待登记目标">',
        "目标",
        "Job",
        "项目",
        "分类",
        "环境",
        "机房",
      ],
      candidates.map((r) => [
        r.registered
          ? badge("已登记", "green")
          : mark
            ? "—"
            : '<input type="checkbox" data-own name="candidate" aria-label="选择待登记目标" value="' +
              esc(r.id) +
              '">',
        ...[r.target, r.job, r.project, r.category, r.env, r.idc].map((v) =>
          esc(v || "—"),
        ),
      ]),
      candidates.map((r) => r.id),
    );
  } else if (o.method !== "off" && !src.pending && !d.error)
    info += empty(
      d.ts ? "没有可登记的目标" : "尚无发现记录",
      "可点击「立即发现」读取当前配置。",
    );
  const ops =
    (o.method !== "off" && !src.pending ? btn("立即发现", "scan") : "") +
    (candidates.some((x) => !x.registered) && !d.error && !src.pending
      ? btn("预览登记", "register", "", "primary")
      : "");
  out += panel("目标发现", info, ops);
  return out;
}
function configureSource() {
  const src = state.source,
    o = src.options;
  const choices = (map, v) =>
    Object.entries(map)
      .map(
        ([key, label]) =>
          '<option value="' +
          esc(key) +
          '" ' +
          (key === v ? "selected" : "") +
          ">" +
          esc(label) +
          "</option>",
      )
      .join("");
  const field = (title, name, map, value) =>
    '<label class="full">' +
    title +
    '<select name="' +
    name +
    '">' +
    choices(map, value) +
    "</select></label>";
  const select = (list, placeholder) =>
    Object.fromEntries([["", placeholder], ...list.map((v) => [v, v])]);
  modal(
    "配置数据源",
    '<div class="grid" id="sourceform">' +
      field("运行模式", "mode", modes, o.mode) +
      '<label class="full check"><input type="checkbox" name="local" ' +
      (o.local ? "checked" : "") +
      ">运行已独立授权的本地检查</label>" +
      (!src.allowed
        ? '<p class="full">项目域名需开启 ATLAS_SITE_CHECKS，高级资产需配置授权清单和 ATLAS_CHECKS。</p>'
        : "") +
      field(
        "只读 API 地址",
        "url",
        select(src.urls, "不读取 API，仅联动文件"),
        o.url,
      ) +
      '<label class="full">指标刷新周期（秒）<input name="interval" type="number" required min="30" max="3600" value="' +
      o.interval +
      '"></label>' +
      field("目标发现方式", "method", methods, o.method) +
      field(
        "配置入口",
        "file",
        select(src.files, "请选择只读目录中的文件"),
        o.file,
      ) +
      '<label class="check"><input type="checkbox" name="auto" ' +
      (o.auto ? "checked" : "") +
      '>定时发现</label><label>发现周期（秒）<input name="period" type="number" min="60" max="86400" required value="' +
      o.period +
      '"></label>' +
      '<p class="full">仅显示部署时授权的 API 和只读挂载的配置文件。支持 static_configs 和 file_sd_configs。单独读取文件时不产生在线状态。</p></div>',
    "保存配置",
    (v) =>
      save("source", {
        ...v,
        version: o.version,
        auto: !!v.auto,
        local: !!v.local,
      }),
  );
  const f = $("#modal").elements;
  const redraw = () => {
    const independent = f.mode.value === "standalone",
      file = ["file", "both"].includes(f.method.value);
    for (const name of [
      "url",
      "method",
      "file",
      "auto",
      "period",
      "interval",
    ]) {
      f[name].closest("label").hidden =
        independent ||
        (name === "file" && !file) ||
        (name === "interval" && !f.url.value) ||
        (["auto", "period"].includes(name) && f.method.value === "off") ||
        (name === "period" && !f.auto.checked);
    }
    f.local.disabled = !src.allowed || f.mode.value === "linked";
    f.file.required = !independent && file;
  };
  $("#sourceform").onchange = redraw;
  redraw();
}
document.addEventListener("change", (e) => {
  if (e.target.id === "select-candidates")
    all("[name=candidate]").forEach((x) => (x.checked = e.target.checked));
});
