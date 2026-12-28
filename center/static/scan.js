"use strict";
// Live scan progress and complete request details. While a scan runs only the
// progress widgets are updated; the page is refreshed once, when it has ended.
const live = {
  turn: 0,
  timer: 0,
  skew: 0,
  active: [],
  scan: null,
  probes: {},
  checked: [],
  worker: null,
  stale: null,
};
const scanView = { run: 0, tab: "", level: "" };
const scanSort = { key: "", dir: 1 };
const scanLogs = new Map();
const isActive = (r) => ["queued", "running"].includes(r?.state);
const serverNow = () => Date.now() / 1000 + live.skew;
const scanStates = {
  queued: ["排队中", "blue"],
  running: ["扫描中", "blue"],
  done: ["完成", "green"],
  stopped: ["已停止", "amber"],
  error: ["失败", "red"],
};
const scanState = (r) => badge(...(scanStates[r.state] || [r.state, ""]));
const scanLayers = [
  ["network", "L3/L4 网络"],
  ["platform", "L5 系统"],
  ["k8s", "Kubernetes"],
  ["runtime", "L6 框架"],
  ["web", "L7 Web"],
  ["cdn", "CDN / IP 边界"],
];
const layerNames = {
  network: "L3/L4 网络·CDN",
  platform: "L5 系统·K8s",
  runtime: "L6 中间件·框架",
  web: "L7 Web",
};
const levelOrder = { fail: 0, warn: 1, pass: 2 };
function scanLog(kind, id) {
  const key = kind + ":" + id;
  if (!scanLogs.has(key)) {
    if (scanLogs.size > 20) scanLogs.delete(scanLogs.keys().next().value);
    scanLogs.set(key, { items: [], complete: false });
  }
  return scanLogs.get(key);
}
function addRequests(log, items) {
  const last = log.items.at(-1)?.seq || 0;
  log.items.push(...items.filter((r) => r.seq > last));
}

/* ---------- runs of the selected domain ---------- */
function scanRuns() {
  const runs = new Map(
    (secData?.baselineScans || [])
      .filter((r) => r.asset_id === secAsset)
      .map((r) => [r.id, r]),
  );
  for (const r of [...live.active, live.scan])
    if (r?.kind === "baseline" && r.asset_id === secAsset)
      runs.set(r.id, {
        findings: [],
        requests: 0,
        ...runs.get(r.id),
        ...r,
        layerLabel: r.label,
      });
  return [...runs.values()].sort((a, b) => b.id - a.id);
}
const currentRun = (runs = scanRuns()) =>
  runs.find((r) => r.id === scanView.run) || runs[0];
function watched() {
  if (page === 9) {
    const run = currentRun();
    return isActive(run) ? { kind: "baseline", id: run.id } : null;
  }
  const kind = page === 10 && { trials: "trial", lab: "lab" }[secTabs[10]];
  const item = kind && live.active.find((r) => r.kind === kind);
  return item ? { kind, id: item.id } : null;
}

/* ---------- polling ---------- */
async function followScans() {
  clearTimeout(live.timer);
  if (!me || me.rotate || !state || page === HOME) return;
  const turn = ++live.turn,
    watch = watched(),
    probes = Object.keys(live.probes),
    query = new URLSearchParams();
  let log;
  if (watch) {
    log = scanLog(watch.kind, watch.id);
    query.set("kind", watch.kind);
    query.set("id", watch.id);
    query.set("after", log.items.at(-1)?.seq || 0);
  }
  if (probes.length) query.set("probe", probes.slice(0, 50).join(","));
  let d;
  try {
    d = await api("scan-progress?" + query);
  } catch {
    if (turn === live.turn && me && (live.active.length || probes.length))
      live.timer = setTimeout(followScans, 5000);
    return;
  }
  if (turn !== live.turn || !me) return;
  live.skew = d.now - Date.now() / 1000;
  live.worker = d.worker;
  const ended = live.active.filter(
    (o) => !d.active.some((n) => n.kind === o.kind && n.id === o.id),
  );
  live.active = d.active;
  live.scan = d.scan || null;
  if (log) addRequests(log, d.requests);
  const checked = settleProbes(d.observed || {});
  drawLive();
  if (ended.length || checked) await settle(ended, checked);
  if (
    turn === live.turn &&
    (live.active.length || Object.keys(live.probes).length)
  )
    live.timer = setTimeout(followScans, document.hidden ? 5000 : 1200);
}
function trackProbes(ids, ts) {
  for (const id of ids) live.probes[id] = { ts, since: Date.now() };
  live.checked = [];
  followScans();
}
function settleProbes(observed) {
  for (const [id, want] of Object.entries(live.probes)) {
    const got = observed[id];
    if (got?.ts >= want.ts) live.checked.push(got);
    else if (Date.now() - want.since > 90000) live.checked.push(null);
    else continue;
    delete live.probes[id];
  }
  if (!live.checked.length || Object.keys(live.probes).length) return null;
  const done = live.checked;
  live.checked = [];
  return done;
}
async function settle(ended, checked) {
  const notes = [];
  for (const r of ended) {
    // Active verification is judged as a whole at the end: rows read earlier are out of date.
    if (r.kind === "lab") scanLogs.delete("lab:" + r.id);
    else scanLog(r.kind, r.id).complete = false;
  }
  for (const old of ended.slice(0, 3)) {
    const same = live.scan?.kind === old.kind && live.scan.id === old.id;
    const r = same
      ? live.scan
      : (
          await api("scan-progress?kind=" + old.kind + "&id=" + old.id).catch(
            () => ({}),
          )
        ).scan;
    if (r) notes.push(r.target.replace(/^https?:\/\//, "") + "　" + (r.summary || scanStates[r.state]?.[0] || "已结束"));
  }
  if (ended.length > 3) notes.push("另有 " + (ended.length - 3) + " 个任务已结束");
  if (checked) {
    const bad = checked.filter((r) => r && r.ok !== 1).length,
      late = checked.filter((r) => !r).length;
    notes.push(
      "健康检查完成：正常 " +
        (checked.length - bad - late) +
        " · 异常 " +
        bad +
        (late ? " · " + late + " 个尚未返回，请核对调度器" : ""),
    );
  }
  if (dlg.open) live.stale = notes.join("\n");
  else {
    await reload().catch(() => {});
    toast(notes.join("\n"));
  }
}

/* ---------- widgets ---------- */
function progressBlock(item) {
  const p = item.progress || {},
    running = item.state === "running",
    total = p.total || 0,
    done = p.done || 0,
    elapsed = running && p.started ? serverNow() - p.started : 0,
    stage = (p.stages || []).find((s) => s.key === p.stage),
    waiting =
      serverNow() - (live.worker ?? state.worker ?? 0) > 20
        ? "调度器未连接，任务会在恢复后执行"
        : item.ahead
          ? "前面还有 " + item.ahead + " 个扫描任务"
          : "等待调度器领取，通常不超过 3 秒";
  const facts = running
    ? [
        "已用 " + span(elapsed),
        done >= 3 && total > done
          ? "预计剩余 " + span((elapsed / done) * (total - done))
          : "",
        p.errors ? p.errors + " 个请求连接异常" : "",
      ]
    : ["已等待 " + span(serverNow() - (p.queued || item.ts))];
  return (
    '<div class="run" data-key="run-' +
    item.kind +
    item.id +
    '"><div class="runHead"><div><b>' +
    esc(running ? stage?.label || item.label : "排队等待") +
    "</b><p>" +
    (running
      ? (p.step ? "<code>" + esc(p.step) + "</code>　" : "") +
        esc(p.note || "正在准备")
      : waiting) +
    '</p></div><div class="runPct"><b>' +
    (total ? percent(done, total) + "%" : "—") +
    "</b><span>" +
    (total ? done + " / " + total + " 个请求" : "请求数待定") +
    "</span></div></div>" +
    (running ? meter(done, total, "扫描进度") : meter(0, 1, "排队")) +
    '<div class="runFacts"><span>' +
    facts.filter(Boolean).join("　·　") +
    "</span><span>" +
    (item.kind === "baseline" && running
      ? badge("风险 " + item.fail, item.fail ? "red" : "") +
        badge("警告 " + item.warn, item.warn ? "amber" : "") +
        badge("通过 " + item.passed, "green")
      : "") +
    "</span></div>" +
    (p.stages?.length && running
      ? '<ol class="stages">' +
        p.stages
          .map((s) => {
            const status = !s.total
              ? "skip"
              : s.done >= s.total
                ? "done"
                : s.key === p.stage
                  ? "now"
                  : "todo";
            return (
              '<li class="' +
              status +
              '"><span>' +
              esc(s.label) +
              "</span><small>" +
              (s.total ? s.done + " / " + s.total : "无需请求") +
              "</small></li>"
            );
          })
          .join("") +
        "</ol>"
      : "") +
    "</div>"
  );
}
const statusBadge = (r) =>
  r.status
    ? badge(r.status, r.status < 300 ? "green" : r.status < 400 ? "blue" : r.status < 500 ? "" : "amber")
    : badge(r.error || "无响应", "red");
function sortValue(row, key) {
  if (key === "seq") return row.seq || 0;
  if (key === "ts") return row.ts || 0;
  if (key === "req") return (row.method || "") + " " + (row.path || "");
  if (key === "status") return row.status || 0;
  if (key === "level") return levelOrder[row.level] ?? 9;
  if (key === "note") return row.note || "";
  if (key === "ms") return Number(row.ms) || 0;
  if (key === "bytes") return Number(row.bytes) || 0;
  if (key === "type") return row.type || "";
  return "";
}
function sortedRequests(items) {
  if (!scanSort.key) return items;
  const dir = scanSort.dir;
  return [...items].sort((a, b) => {
    const av = sortValue(a, scanSort.key),
      bv = sortValue(b, scanSort.key);
    if (typeof av === "number" && typeof bv === "number") return (av - bv) * dir;
    return String(av).localeCompare(String(bv), "zh") * dir;
  });
}
function sortHead(label, key) {
  const mark = scanSort.key === key ? (scanSort.dir > 0 ? " ↑" : " ↓") : "";
  return btn(label + mark, "scanSort", key, "link");
}
function requestTable(kind, id, items) {
  const rows = sortedRequests(items);
  return table(
    [
      sortHead("#", "seq"),
      sortHead("时间", "ts"),
      sortHead("请求", "req"),
      sortHead("响应", "status"),
      sortHead("判定", "level"),
      sortHead("检查内容", "note"),
      sortHead("耗时", "ms"),
      sortHead("大小", "bytes"),
      sortHead("类型", "type"),
    ],
    rows.map((r) => [
      r.seq,
      clock(r.ts),
      '<span class="method">' +
        esc(r.method) +
        "</span>" +
        link(r.path, "scanReq", kind + "/" + id + "/" + r.seq),
      statusBadge(r),
      r.level ? levelBadge(r.level) : '<span class="muted">—</span>',
      esc(r.note || "—"),
      fmt(r.ms, " ms"),
      size(r.bytes),
      esc(r.type || "—"),
    ]),
  );
}
function levelChips(items) {
  const n = (k) => items.filter((r) => r.level === k).length;
  return (
    '<div class="chips">' +
    [
      ["", "全部", items.length],
      ["fail", "风险", n("fail")],
      ["warn", "警告", n("warn")],
      ["pass", "通过", n("pass")],
    ]
      .map(([k, label, count]) =>
        btn(label + " <i>" + count + "</i>", "scanLevel", k, scanView.level === k ? "chosen" : ""),
      )
      .join("") +
    "</div>"
  );
}
function runFindings(run) {
  const items = run.findings || [];
  if (!items.length)
    return (
      '<p class="note">' +
      (isActive(run) ? "首个响应返回后会在这里逐条显示结论。" : "本次没有产生检查结论。" + esc(run.summary)) +
      "</p>"
    );
  const shown = items
    .filter((f) => !scanView.level || f.level === scanView.level)
    .sort((a, b) => (levelOrder[a.level] ?? 9) - (levelOrder[b.level] ?? 9));
  return (
    levelChips(items) +
    table(
      ["结果", "检查项", "层级 / 分类", "实际响应", "结论与建议", "请求"],
      shown.map((f) => [
        levelBadge(f.level),
        "<b>" + esc(f.item) + "</b>",
        esc(layerNames[f.layer] || f.layer) + "<br><small>" + esc(f.category) + "</small>",
        esc(f.actual),
        '<div class="wrap">' + esc(f.detail) + "</div>",
        f.seq ? link("#" + f.seq, "scanReq", "baseline/" + run.id + "/" + f.seq) : '<span class="muted">本地核对</span>',
      ]),
    )
  );
}
function runRequests(run) {
  const log = scanLog("baseline", run.id);
  if (!log.items.length)
    return (
      '<p class="note">' +
      (isActive(run)
        ? "等待第一个请求…"
        : !log.complete && run.requests
          ? "正在读取请求明细…"
          : "没有保存请求明细。明细保留 7 天，旧版本运行的扫描不含此数据。") +
      "</p>"
    );
  const shown = log.items.filter((r) => !scanView.level || r.level === scanView.level);
  return (
    levelChips(log.items) +
    requestTable("baseline", run.id, isActive(run) ? shown.reverse() : shown) +
    '<p class="note">' +
    (isActive(run) ? "最新请求在前，实时更新。" : "按发送顺序排列。") +
    "点击请求可查看请求头、响应头、连接与分段耗时。正文、Cookie 和凭据不会保存。</p>"
  );
}
function runHistory(runs) {
  const current = currentRun(runs);
  return (
    table(
    ["编号", "时间", "范围", "状态", "风险 / 警告 / 通过", "请求数", "用时", "摘要", "操作"],
    runs.map((r) => {
      const p = r.progress || {};
      return [
        "#" + r.id,
        tm(r.ts),
        esc(r.layerLabel),
        scanState(r),
        r.fail + " / " + r.warn + " / " + r.passed,
        r.requests || p.done || "—",
        p.finished && p.started ? span(p.finished - p.started) : "—",
        '<div class="wrap">' + esc(r.summary) + "</div>",
        (r.id === current?.id ? badge("当前查看", "blue") : link("查看", "scanRun", r.id)) +
          (r.state === "done" && r.findings?.length && intelEdit()
            ? "　" + link("对比复测", "secRetestBaseline", r.id)
            : ""),
      ];
    }),
  )
  );
}
// 报告只给这次扫描的结论：覆盖、高中危数量和风险名称。逐项检查在「检查结论」，每次请求在「请求明细」。
function scanReport(run) {
  const log = scanLog("baseline", run.id),
    findings = run.findings || [],
    p = run.progress || {},
    total = p.total || run.requests || log.items.length || 0,
    done = p.done || run.requests || log.items.length || 0,
    high = findings.filter((f) => f.level === "fail").length,
    mid = findings.filter((f) => f.level === "warn").length,
    pass = findings.filter((f) => f.level === "pass").length,
    cveHits = (secData?.scannerResults || []).filter(
      (r) => (!secAsset || r.asset_id === secAsset) && ["suspected", "confirmed"].includes(r.status),
    ).length,
    xff = findings.filter((f) => f.tag === "xff-bypass").length;
  const names = (level) => {
    const uniq = [...new Set(findings.filter((f) => f.level === level).map((f) => f.item).filter(Boolean))];
    if (!uniq.length) return "";
    return uniq.slice(0, 6).map((n) => esc(n)).join("、") + (uniq.length > 6 ? " 等 " + uniq.length + " 项" : "");
  };
  const overview = panel(
    "扫描报告 · 概览　<small>#" + run.id + "　" + tm(run.ts) + "</small>",
    '<div class="info line"><span>请求覆盖 <b>' +
      (total ? percent(done, total) : 0) +
      "%</b>（" +
      done +
      (total && total !== done ? " / " + total : "") +
      " 个请求）" +
      (p.finished && p.started ? "　·　用时 " + span(p.finished - p.started) : "") +
      (p.errors ? "　·　" + p.errors + " 个连接异常" : "") +
      "</span></div>" +
      '<div class="chips">' +
      badge("高危 " + high, high ? "red" : "") +
      badge("中危 " + mid, mid ? "amber" : "") +
      badge("通过 " + pass, "green") +
      badge("CVE 命中 " + cveHits, cveHits ? "red" : "") +
      (xff ? badge("XFF 伪造越权 " + xff, "red") : "") +
      "</div>" +
      (high || mid
        ? "<p>" +
          (high ? "高危：" + names("fail") + "。" : "") +
          (mid ? (high ? " " : "") + "中危：" + names("warn") + "。" : "") +
          "</p>"
        : "<p>本次没有高危或中危。</p>") +
      '<p class="note">逐项结论在「检查结论」，每次请求在「请求明细」。</p>',
    '<div class="wrap">' + esc(run.summary || "") + "</div>",
  );
  return overview;
}
function scanConsole() {
  const runs = scanRuns(),
    run = currentRun(runs),
    busy = runs.some(isActive),
    target = state.assets.find((r) => r.id === secAsset);
  const start =
    canEdit() && !busy
      ? btn(secAsset ? "基础检查" : "基础检查（全项目）", "secStart", secAsset, "")
      : "";
  const picks =
    canEdit() && !busy
      ? '<div class="chips layerChips"><span>按层扫描</span>' +
        scanLayers.map(([k, v]) => btn(v, "secBaselineLayer", k)).join("") +
        "</div>"
      : "";
  if (!run)
    return panel(
      "分层安全扫描",
      picks +
        empty(
          "尚未运行扫描",
          "全局扫描约 45 个只读请求，覆盖网络与 TLS、系统与容器、框架、Web 防护及 CDN / IP 边界。",
        ),
      start,
    );
  const active = isActive(run),
    tab = scanView.tab || (active ? "requests" : "report"),
    p = run.progress || {},
    log = scanLog("baseline", run.id);
  const tools =
    (active && canEdit() ? btn("停止扫描", "scanStop", "baseline/" + run.id) : "") +
    (!active && (run.requests || log.items.length)
      ? '<a class="button" download href="/api/scan-requests?kind=baseline&amp;id=' +
        run.id +
        '&amp;format=jsonl">导出请求明细</a>'
      : "") +
    start;
  const summary = active
    ? progressBlock({ ...run, kind: "baseline", label: run.layerLabel })
    : '<div class="runDone">' +
      scanState(run) +
      "<b>" +
      esc(run.summary) +
      "</b><span>#" +
      run.id +
      "　" +
      tm(run.ts) +
      (p.finished && p.started ? "　·　用时 " + span(p.finished - p.started) : "") +
      (run.requests ? "　·　" + run.requests + " 个请求" : "") +
      (p.errors ? "　·　" + p.errors + " 个连接异常" : "") +
      "</span></div>";
  return panel(
    "分层安全扫描　<small>" + esc(target?.target || run.target) + "</small>",
    summary +
      picks +
      tabsBar(
        [
          ["report", "报告"],
          ["findings", "检查结论", run.findings?.length || 0],
          ["requests", "请求明细", log.items.length || run.requests || 0],
          ["history", "扫描记录", runs.length],
        ],
        tab,
        "scanTab",
      ) +
      '<div data-key="tab-' +
      tab +
      '">' +
      (tab === "report"
        ? scanReport(run)
        : tab === "findings"
          ? runFindings(run)
          : tab === "requests"
            ? runRequests(run)
            : runHistory(runs)) +
      "</div>",
    tools,
  );
}
const comboConclusion = {
  observed: ["各跳有证据 · 待人工复核", "amber"],
  inferred: ["存在推断环节", "amber"],
  not_reproduced: ["未复现", "green"],
  not_tested: ["未测试", "blue"],
  needs_authorization: ["需额外授权", "red"],
  confirmed: ["需授权复测", "amber"],
};
const comboStepState = {
  observed: ["可达候选", "amber"],
  not_reproduced: ["未复现", "green"],
  not_tested: ["未测试", "blue"],
  inferred: ["推断", "amber"],
};
function comboButtons(list, kind, busy) {
  return list
    .map((c) =>
      btn(
        esc(c.name) +
          '<i>' +
          c.steps.map((s) => esc(s.label)).join(" → ") +
          "</i>",
        busy ? "" : "secComboRun",
        kind + "/" + c.id,
        busy ? "disabled" : "",
      ),
    )
    .join("");
}
function comboHistory(history) {
  if (!history?.length)
    return '<p class="muted">尚未运行一键组合扫描。命中项会进入「报告与复核」队列，经人工复核后方可确认漏洞。</p>';
  return table(
    ["时间", "组合", "类型", "状态", "结论", "已发送", "操作"],
    history.map((r) => [
      tm(r.ts),
      esc(r.title),
      badge(
        r.kind === "cve"
          ? "CVE 组合"
          : r.kind === "cross"
            ? "边界 × 载荷交叉"
            : r.kind === "recon"
              ? "横向信息"
              : "分层组合",
        "blue",
      ),
      badge(
        scanStates[r.state] ? scanStates[r.state][0] : r.state,
        r.state === "done" ? "green" : r.state === "error" ? "red" : r.state === "stopped" ? "amber" : "blue",
      ),
      r.state === "done" && r.conclusion
        ? badge(...(comboConclusion[r.conclusion] || [r.conclusion, "blue"]))
        : esc(r.summary || r.reason || "—"),
      r.sent + " / " + r.planned,
      link("详情", "secComboDetail", r.id) +
        (["queued", "running"].includes(r.state) && intelEdit()
          ? " " + link("停止", "secComboStop", r.id)
          : ""),
    ]),
  );
}
function comboSweepLine(s) {
  if (!s) return "";
  const running = s.state === "active";
  const pct = s.total ? Math.round((s.done / s.total) * 100) : 100;
  const next =
    running && s.next_due
      ? "，下一次约 " + new Date(s.next_due * 1000).toLocaleString()
      : "";
  return (
    '<p class="note">最近深度跨层探测 · 项目 <b>' +
    esc(s.project || "—") +
    "</b>：" +
    badge(
      running ? "进行中" : s.state === "done" ? "已完成" : s.state,
      running ? "blue" : s.state === "done" ? "green" : "amber",
    ) +
    "　组合 " +
    esc(s.done ?? 0) +
    " / " +
    esc(s.total ?? 0) +
    "（" +
    esc(pct) +
    "%）　可达候选 " +
    esc(s.candidates ?? 0) +
    "　跨 " +
    esc(s.depth ?? 2) +
    " 层　边界交叉 " +
    (s.cross_boundary ? "开" : "关") +
    "　窗口 " +
    esc(s.window_hours ?? 0) +
    "h" +
    esc(next) +
    (running && intelEdit() ? " " + link("停止", "secComboSweepStop", s.id) : "") +
    "</p>"
  );
}
function deepComboBlock(d) {
  const can = intelEdit() && !!secAsset;
  return (
    '<div class="info line"><span><b>深度跨层组合（Tier3 · 每周）</b>：系统自动把不同层（L3/L4 × L5 × L6 × L7）的<b>已核准</b> CVE 按高危搭配，在窗口内分布探测；一个组合有 ≥2 个成员命中即作为「跨层可达候选」进复核队列并告警（真实串联复现仍需人工靶场确认）。</span>' +
    (can
      ? '<span class="actions">' +
        btn("一键深度跨层探测", "secComboSweep", "", "primary") +
        "</span>"
      : "") +
    "</div>" +
    comboSweepLine(d.comboSweep)
  );
}
function comboPanel(d) {
  const combos = d.combos || {},
    cat = combos.catalog || { cve: [], layers: [] },
    history = combos.history || [],
    busy = history.some((r) => ["queued", "running"].includes(r.state)),
    can = intelEdit();
  const body =
    deepComboBlock(d) +
    '<p class="note">一键组合扫描在 L2 授权范围内发送只读检测载荷（SQL/XSS/SSTI/LFI/命令注入、XFF/CDN 伪造等），把每一跳命中写入「复核」队列作为<b>候选证据</b>。结论最高为“可达候选”，<b>必须人工复核后方可确认漏洞</b>；真实串联复现仅限 L3 隔离靶场。' +
    (secAsset ? "" : "未选择域名时，对<b>本项目全部已授权域名</b>逐个发起。") +
    "</p>" +
    (can
      ? '<div class="chips layerChips"><span>分层组合</span>' +
        comboButtons(cat.layers, "layer", busy) +
        "</div>" +
        '<div class="chips layerChips"><span>CVE 组合</span>' +
        comboButtons(cat.cve, "cve", busy) +
        "</div>" +
        '<div class="chips layerChips"><span>边界 × 载荷交叉（Host 字典 / CDN 节点 / 内网 XFF）</span>' +
        comboButtons(cat.cross || [], "cross", busy) +
        "</div>" +
        '<div class="chips layerChips"><span>横向信息收集（子域 / 端点 / 技术指纹）</span>' +
        comboButtons(cat.recon || [], "recon", busy) +
        "</div>"
      : '<p class="muted">仅管理员或安全分析员可发起组合扫描。</p>') +
    comboHistory(history);
  return panel(
    "一键组合扫描　<small>CVE 组合 · 分层组合</small>",
    body,
  );
}
function taskLive(kind) {
  return live.active
    .filter((r) => r.kind === kind)
    .map((r) => {
      const items = scanLog(kind, r.id).items;
      return panel(
        (r.state === "running" ? "正在执行" : "等待执行") +
          "　<small>" +
          esc(r.label + " · " + r.target) +
          "</small>",
        progressBlock(r) +
          (items.length ? requestTable(kind, r.id, [...items].reverse()) : ""),
        me.role === "admin" ? btn("停止", "scanStop", kind + "/" + r.id) : "",
      );
    })
    .join("");
}
function drawPill() {
  const el = $("#scanPill");
  if (!el) return;
  const item = live.active.find((r) => r.state === "running") || live.active[0],
    waiting = Object.keys(live.probes).length,
    p = item?.progress || {};
  patch(
    el,
    item
      ? '<button type="button" class="pill" data-do="scanOpen" data-id="' +
          esc(item.kind + "/" + item.asset_id) +
          '" title="查看扫描进度"><i class="pulse"></i><span>' +
          esc(item.target.replace(/^https?:\/\//, "").replace(/\/$/, "")) +
          "</span>" +
          meter(p.done || 0, item.state === "running" ? p.total : 1, "扫描进度") +
          "<b>" +
          (item.state === "queued" ? "排队中" : percent(p.done, p.total) + "%") +
          "</b>" +
          (live.active.length > 1 ? "<span>另有 " + (live.active.length - 1) + " 个</span>" : "") +
          "</button>"
      : waiting
        ? '<span class="pill"><i class="pulse"></i>健康检查中，剩余 ' + waiting + " 个</span>"
        : "",
  );
}
function drawSlots() {
  all(".scanSlot").forEach((el) => {
    const id = el.dataset.asset,
      item = live.active.find((r) => r.kind === "baseline" && r.asset_id === id),
      p = item?.progress || {};
    patch(
      el,
      item
        ? meter(p.done || 0, item.state === "running" ? p.total : 1, "扫描进度") +
            "<small>" +
            (item.state === "queued" ? "排队中" : (p.done || 0) + " / " + (p.total || "—")) +
            "</small>"
        : live.probes[id]
          ? "<small>健康检查中…</small>"
          : "",
    );
  });
}
// Table cells of a task that is still moving: refreshed in place between page loads.
const taskStates = {
  ...scanStates,
  running: ["执行中", "blue"],
};
const taskState = (state) => badge(...(taskStates[state] || [state, ""]));
const taskCell = (kind, id, part, html) =>
  '<span class="taskCell" data-task="' + kind + "/" + id + '" data-part="' + part + '">' + html + "</span>";
function drawTasks() {
  all(".taskCell").forEach((el) => {
    const [kind, id] = el.dataset.task.split("/"),
      item = live.active.find((r) => r.kind === kind && r.id === +id);
    if (item)
      patch(
        el,
        {
          state: () => taskState(item.state),
          count: () => (item.progress.done || 0) + " / " + item.progress.total,
          summary: () => esc(item.summary || "—"),
        }[el.dataset.part](),
      );
  });
}
function drawLive() {
  drawPill();
  drawSlots();
  drawTasks();
  drawNav();
  const root = $("#scanConsole");
  if (root && page === 9) {
    patch(root, scanConsole());
    loadRunLog();
  }
  const wave = $("#projectWave");
  if (wave && page === 9 && secProject && !secAsset) patch(wave, projectWave());
  const tasks = $("#taskLive");
  if (tasks) patch(tasks, taskLive(secTabs[10] === "lab" ? "lab" : "trial"));
}
async function readLog(kind, id) {
  const log = scanLog(kind, id);
  let more = !log.complete;
  while (more) {
    const d = await api(
      "scan-requests?kind=" + kind + "&id=" + id + "&after=" + (log.items.at(-1)?.seq || 0),
    );
    addRequests(log, d.items);
    more = d.more;
  }
  log.complete = !live.active.some((r) => r.kind === kind && r.id === +id);
  return log;
}
function loadRunLog() {
  const run = currentRun();
  if (!run || isActive(run) || !run.requests) return;
  const log = scanLog("baseline", run.id);
  if (log.complete || log.loading) return;
  log.loading = true;
  readLog("baseline", run.id)
    .then(() => page === 9 && drawLive())
    .catch((e) => toast(e.message))
    .finally(() => (log.loading = false));
}

/* ---------- one complete request ---------- */
const timingLabels = {
  dns: "DNS 解析",
  connect: "TCP 连接",
  tls: "TLS 握手",
  ttfb: "等待响应",
  download: "读取响应",
};
function timingView(t = {}) {
  const parts = Object.keys(timingLabels).filter((k) => t[k] != null),
    sum = parts.reduce((n, k) => n + t[k], 0) || 1;
  let offset = 0;
  return parts.length
    ? '<h3>分段耗时</h3><div class="timing">' +
        parts
          .map((k) => {
            const x = (100 * offset) / sum,
              w = Math.max(0.6, (100 * t[k]) / sum);
            offset += t[k];
            return (
              "<span>" +
              timingLabels[k] +
              '</span><svg viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect width="100" height="8"/><rect class="' +
              k +
              '" x="' +
              Math.min(x, 99.4).toFixed(2) +
              '" width="' +
              w.toFixed(2) +
              '" height="8"/></svg><b>' +
              fmt(t[k], " ms") +
              "</b>"
            );
          })
          .join("") +
        "</div>"
    : "";
}
const headerView = (title, headers) =>
  "<section><h3>" +
  title +
  "</h3>" +
  (headers?.length
    ? '<dl class="headers">' +
      headers
        .map(([k, v]) => "<dt>" + esc(k) + "</dt><dd>" + esc(v) + "</dd>")
        .join("") +
      "</dl>"
    : '<p class="muted">没有记录</p>') +
  "</section>";
const factsView = (items) =>
  '<dl class="facts">' +
  items
    .map(([k, v]) => "<div><dt>" + k + "</dt><dd>" + v + "</dd></div>")
    .join("") +
  "</dl>";
function exchangeView(r, x) {
  const resp = x.response,
    tls = x.tls || {},
    total = x.timing?.total ?? r.ms,
    declared = resp?.headers?.find(([k]) => k.toLowerCase() === "content-length")?.[1];
  return (
    '<div class="exchange"><p class="requestLine"><span class="method">' +
    esc(r.method) +
    "</span><code>" +
    esc(
      (x.host ? x.scheme + "://" + x.host : (r.target || "").replace(/\/$/, "")) +
        (x.path || r.path || r.uri || "/"),
    ) +
    "</code></p>" +
    (x.purpose
      ? factsView(
          [
            ["为什么", esc(x.purpose.why || r.note || "—")],
            ["CVE", esc(x.purpose.cve_id || "—")],
            [
              "载荷",
              esc(
                [x.purpose.payload_id, x.purpose.payload_file].filter(Boolean).join(" · ") || "—",
              ),
            ],
            ["组合", esc(x.purpose.combo_name || "—")],
            ["交叉层次", esc(x.purpose.combo_layers || "—")],
            [
              "搭配",
              esc(
                (x.purpose.combo_cves || []).join("、") || x.purpose.combo_steps || "—",
              ),
            ],
          ].filter(([, v]) => v && v !== "—"),
        )
      : r.note
        ? "<p>" + esc(r.note) + "</p>"
        : "") +
    factsView([
      ["响应", statusBadge(r) + (resp?.reason ? " " + esc(resp.reason) : "") + (resp?.http ? " <small>HTTP/" + esc(resp.http) + "</small>" : "")],
      ["总耗时", fmt(total, " ms")],
      [
        "响应大小",
        resp?.bytes != null
          ? size(resp.bytes) + (resp.truncated ? " <small>（只读取前段）</small>" : "")
          : declared
            ? size(+declared) + " <small>（声明值，未读取正文）</small>"
            : "—",
      ],
      ["服务器", x.peer ? esc(x.peer.ip + ":" + x.peer.port) : "—"],
      ["TLS", tls.version ? esc(tls.version) + (tls.cipher ? "<br><small>" + esc(tls.cipher) + "</small>" : "") : x.scheme === "http" ? "未加密" : "—"],
      ["发送时间", tm(r.ts)],
    ]) +
    (r.level && r.verdict
      ? '<div class="verdict ' + r.level + '">' + levelBadge(r.level) + "<span>" + esc(r.verdict) + "</span></div>"
      : r.error && !resp
        ? '<div class="verdict fail">' + badge("未收到响应", "red") + "<span>" + esc(r.error) + "</span></div>"
        : "") +
    timingView(x.timing) +
    '<div class="headerCols">' +
    headerView("请求头", x.request?.headers) +
    headerView("响应头", resp?.headers) +
    "</div>" +
    (tls.issuer || tls.until
      ? "<h3>证书</h3>" +
        factsView([
          ["颁发者", esc(tls.issuer || "—")],
          ["主体", esc(tls.subject || "—")],
          ["有效期", tm(tls.from) + "<br>至 " + tm(tls.until)],
        ])
      : "") +
    (x.request?.bytes ? "<p>请求正文 " + size(x.request.bytes) + "，内容不保存。</p>" : "") +
    (resp?.preview
      ? "<h3>返回正文</h3><pre style=\"white-space:pre-wrap;max-height:240px;overflow:auto\">" +
        esc(resp.preview) +
        "</pre>" +
        (resp.truncated ? '<p class="muted">正文较长，只保留前段。</p>' : "")
      : r.status === 200 && resp?.bytes != null && resp.bytes <= 200
        ? '<p class="note">这次只记下长度 ' +
          resp.bytes +
          " 字节，没有留下正文。不超过 200 字节，是程序默认的 JSON 句式，不记为风险。再跑一次基础检查后，这里会显示返回内容。</p>"
        : '<p class="muted">这次没有留下响应正文。再检查一次后，HTTP 200 的返回内容会记在这里（口令、令牌已去掉）。</p>') +
    "</div>"
  );
}
function footerTools(html) {
  const box = document.createElement("div");
  box.className = "actions footTools";
  box.innerHTML = html;
  $("dialog footer").prepend(box);
}
async function showRequest(kind, id, seq) {
  const r = await api(
    "scan-requests?" + new URLSearchParams({ kind, id, seq }),
  );
  const ref = kind + "/" + id + "/",
    items = scanLog(kind, id).items,
    at = items.findIndex((x) => x.seq === seq);
  modal("请求 #" + seq, exchangeView(r, r.detail || {}), "", null, "wide");
  footerTools(
    (kind === "baseline" ? "" : btn("返回列表", "scanLog", kind + "/" + id)) +
      (at > 0 ? btn("上一条", "scanReq", ref + items[at - 1].seq) : "") +
      (at >= 0 && at < items.length - 1
        ? btn("下一条", "scanReq", ref + items[at + 1].seq)
        : ""),
  );
}
async function scanAction(action, id) {
  const [kind, key, seq] = String(id).split("/");
  if (action === "scanTab") scanView.tab = id;
  if (action === "scanLevel") scanView.level = id;
  if (action === "scanSort") {
    if (scanSort.key === id) scanSort.dir = -scanSort.dir;
    else {
      scanSort.key = id;
      scanSort.dir = ["seq", "ts", "status", "ms", "bytes", "level"].includes(id) ? -1 : 1;
    }
    drawLive();
    return;
  }
  if (action === "scanRun") Object.assign(scanView, { run: +id, tab: "report", level: "" });
  if (["scanTab", "scanLevel", "scanRun"].includes(action)) {
    drawLive();
    if (action === "scanRun") followScans();
    return;
  }
  if (action === "scanReq") return showRequest(kind, key, +seq);
  if (action === "scanLog") {
    const log = await readLog(kind, key).catch((e) => {
      throw e;
    });
    modal(
      (kind === "lab" ? "主动验证" : "接口采样") + " #" + key + " · 请求明细",
      log.items.length
        ? requestTable(kind, key, log.items)
        : '<p class="muted">没有保存请求明细。明细保留 7 天，旧版本运行的任务不含此数据。</p>',
      "",
      null,
      "wide",
    );
    footerTools(
      log.items.length
        ? '<a class="button" download href="/api/scan-requests?kind=' +
            esc(kind) +
            "&amp;id=" +
            esc(key) +
            '&amp;format=jsonl">导出 JSONL</a>'
        : "",
    );
    return;
  }
  if (action === "scanClear" && canEdit()) {
    const [scope, key] = String(id).split("/");
    const whole = scope !== "asset";
    modal(
      "清除历史扫描记录",
      "<p>删除" +
        (whole ? "项目 <b>" + esc(key || secProject) + "</b> " : "当前目标 ") +
        "已完成、已停止或失败的基础检查，以及这些扫描的请求明细。排队中和正在执行的扫描会保留。项目报告会按剩下的记录重算。</p>" +
        '<label class="check"><input name="confirm" type="checkbox" required>我确认这些历史记录可以删除。</label>',
      "清除",
      async (v) => {
        if (!v.confirm) throw Error("请先确认");
        const res = await api(
          "baseline-scan",
          whole
            ? { clear: true, project: key || secProject }
            : { clear: true, asset_id: key },
        );
        dlg.close();
        scanView.run = 0;
        toast("已清除 " + (res.deleted || 0) + " 次扫描记录");
        securityPage();
      },
    );
    return;
  }
  if (action === "scanStop") {
    await api(
      { baseline: "baseline-scan", trial: "trials", lab: "lab-probes" }[kind],
      { cancel: +key },
    );
    return followScans();
  }
  if (action === "scanOpen") {
    const asset = state.assets.find((r) => r.id === key);
    secAsset = key;
    secProject = asset?.project || "";
    Object.assign(scanView, { run: 0, tab: "", level: "" });
    page = kind === "baseline" ? 9 : 10;
    secTabs[page] = { trial: "trials", lab: "lab" }[kind] || "layers";
    return render();
  }
}
function scanStarted(assetId, message) {
  const asset = state.assets.find((r) => r.id === assetId);
  secProject = asset?.project || "";
  secAsset = assetId;
  Object.assign(scanView, { run: 0, tab: "", level: "" });
  page = 9;
  render();
  followScans();
  if (message) toast(message);
}
