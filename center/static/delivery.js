"use strict";
// Delivery v1 console: onboarding jobs, XFF metrics, explainable CVE matching,
// retest/disposition loop, request records & exports, schedules/limits/retention,
// real CDN/domain probe plans and acceptance/capacity.
let dlvState = {
  preview: null,
  selection: null,
  fromFinding: null,
  lifecycle: null,
  plan: null,
  probeResult: null,
  reqView: "runtime",
  exportKind: "project",
  exportFormat: "json",
};
const deliveryTabs = () => [
  ["onboard", t("tab.delivery.onboard")],
  ["xff", t("tab.delivery.xff")],
  ["intel", t("tab.delivery.intel")],
  ["cases", t("tab.delivery.cases")],
  ["requests", t("tab.delivery.requests")],
  ["ops", t("tab.delivery.ops")],
  ["probe", t("tab.delivery.probe")],
  ["acceptance", t("tab.delivery.acceptance")],
];
const deliveryBadge = (state) =>
  badge(
    {
      pass: "通过",
      warn: "需关注",
      fail: "未通过",
      unknown: "待确认",
      no_sample: "无样本",
      partial: "部分",
      uncovered: "未覆盖",
      queued: "排队",
      running: "运行中",
      completed: "已完成",
      failed: "失败",
      cancelled: "已取消",
      skipped: "已跳过",
      active: "启用",
      paused: "暂停",
      planned: "待执行",
      stopped: "已停止",
    }[state] || state || "—",
    {
      pass: "green",
      completed: "green",
      active: "green",
      warn: "amber",
      partial: "amber",
      unknown: "blue",
      queued: "blue",
      running: "blue",
      planned: "blue",
      fail: "red",
      failed: "red",
      uncovered: "amber",
      stopped: "amber",
    }[state] || "",
  );
const dlvProjectSelect = (id) =>
  '<select id="' +
  id +
  '" aria-label="选择项目"><option value="">全部项目</option>' +
  options(projectChoices(), dlvState.project) +
  "</select>";
const dlvProjectBar = (extra = "") =>
  '<div class="filters">' +
  dlvProjectSelect("deliveryProject") +
  extra +
  "</div>";
const dlvQuery = (base, extra = {}) => {
  const params = new URLSearchParams(extra);
  if (dlvState.project) params.set("project", dlvState.project);
  const q = params.toString();
  return base + (q ? "?" + q : "");
};
const dlvTimes = (rows) =>
  rows && rows.length
    ? rows.map((x) => x)
    : [];
function dlvOnboard(d) {
  const p = dlvState.preview,
    sel = dlvState.selection;
  const previewBlock = p
    ? panel(
        "导入预览 #" + esc(p.project) + "　" + badge("共 " + p.total + " 行", "blue"),
        '<div class="cards">' +
          kpi("新增", p.counts.valid, "将保存并排队扫描", "green") +
          kpi("无效", p.counts.invalid, "格式错误，不保存", p.counts.invalid ? "warn" : "") +
          kpi("重复", p.counts.duplicate, "同一批内重复", "") +
          kpi("已存在", p.counts.existing, "项目内已有域名", "") +
          "</div>" +
          '<p class="note">' +
          esc(p.nextStep || "确认后保存并开始扫描；无效行不会保存") +
          "</p>" +
          table(
            ["行", "输入", "状态", "说明"],
            (p.rows || []).slice(0, 80).map((r) => [
              r.line,
              esc(r.raw),
              deliveryBadge(
                { valid: "新增", invalid: "无效", duplicate: "重复", existing: "已存在" }[r.status] ||
                  r.status,
              ),
              esc(r.reason || r.note || ""),
            ]),
          ),
        btn("保存并开始扫描", "deliveryStartScan", "", "primary") +
          btn("清除预览", "deliveryPreviewClear"),
      )
    : panel(
        "批量导入预览（AT-01）",
        '<p class="note">最多 500 行，每行“域名 备注”。先预览新增/无效/重复/已存在数量，确认后一键保存并只对已授权的新域名排队首轮扫描。</p>',
        btn("新建导入预览", "deliveryPreview", "", "primary"),
      );
  const selBlock = panel(
    "按层 / 单项选择执行（AT-02）",
    '<div class="grid"><label>已登记域名<select id="deliveryAsset">' +
      domainOptions(dlvState.project, "", true) +
      '</select></label><label>安全层级<select id="deliveryLayer"><option value="all">全部层级</option><option value="network">网络层</option><option value="platform">平台层</option><option value="web">Web 层</option><option value="cdn">CDN 层</option></select></label>' +
      '<div class="full chips"><label><input type="checkbox" name="deliveryItem" value="xff"> XFF 离线核验</label>　' +
      '<label><input type="checkbox" name="deliveryItem" value="components"> 组件 / SBOM 匹配</label>　' +
      '<label><input type="checkbox" name="deliveryItem" value="audit"> 已有审计报告</label>　' +
      '<label><input type="checkbox" name="deliveryItem" value="baseline"> 分层扫描</label></div></div>' +
      '<p class="note">未选中的检测项不会执行，并在结果中说明未覆盖原因；选择分层扫描才会产生网络访问。</p>' +
      (sel
        ? '<div class="info">已选：' +
          esc((sel.requested || []).join("、")) +
          "；已执行：" +
          esc((sel.executed || []).map((x) => x.type).join("、") || "无") +
          "；未覆盖：" +
          esc((sel.uncoveredReasons || []).join("；") || "无") +
          "；网络访问：" +
          (sel.networkAccess ? "是" : "否") +
          "</div>"
        : ""),
    btn("执行所选范围", "deliverySelection", "", "primary"),
  );
  const jobRows = (d.jobs || []).map((j) => [
    "#" + j.id,
    esc(j.project),
    badge(j.kind === "onboarding_scan" ? "批量首轮扫描" : j.kind === "selection" ? "按项选择" : j.kind),
    deliveryBadge(j.state),
    (j.progress?.percent ?? 0) + "%（" + (j.progress?.done ?? 0) + "/" + (j.progress?.total ?? 0) + "）",
    (j.failed || 0) + " / " + (j.skipped || 0),
    j.paused ? badge("已暂停调度", "amber") : tm(j.updated),
    (j.active
      ? (j.paused
          ? link("恢复", "deliveryJob", j.id + ":resume")
          : link("暂停", "deliveryJob", j.id + ":pause")) + " " + link("取消", "deliveryJob", j.id + ":cancel")
      : j.canRetry
        ? link("重试失败项", "deliveryJob", j.id + ":retry")
        : tm(j.nextRunAt || j.updated)),
  ]);
  const jobs = panel(
    "交付任务（暂停 / 恢复 / 取消 / 重试失败项，AT-11）",
    jobRows.length
      ? table(
          ["任务", "项目", "类型", "状态", "进度", "失败 / 跳过", "时间", "操作"],
          jobRows,
          (d.jobs || []).map((j) => String(j.id)),
        )
      : '<p class="note">暂无交付任务。通过“批量导入预览 → 保存并开始扫描”或“执行所选范围”创建任务。</p>',
  );
  return (
    dlvProjectBar(
      link("按项扫描选区", "deliveryOpen", "onboard") +
        link("XFF 专项报告", "deliveryOpen", "xff"),
    ) +
    previewBlock +
    selBlock +
    jobs +
    '<p class="note">任务限额：采集 ' +
    esc(d.limits?.collect?.concurrency ?? "—") +
    " 并发 / " +
    esc(d.limits?.collect?.budget_per_minute ?? "—") +
    " 次每分钟；保留期：请求摘要 " +
    esc(d.retention?.request_days ?? "—") +
    " 天、风险与复测 " +
    esc(d.retention?.risk_days ?? "—") +
    " 天。</p>"
  );
}
function dlvXff(d) {
  const m = d.metrics || {};
  const cards =
    '<div class="cards">' +
    kpi("唯一请求", m.uniqueRequests ?? 0, "已关联 " + (m.linkedRequests ?? 0) + " · 无编号 " + (m.unlinkedRequests ?? 0), "blue") +
    kpi("边界可判定率", m.boundaryRateText || "无样本", "有 XFF 记录 " + (m.xffPresent ?? 0), "") +
    kpi("应用可对照率", m.appCoverageText || "无样本", "可对照 " + (m.appComparable ?? 0), "") +
    kpi("异常请求", m.abnormal ?? 0, "异常且本层 200：" + (m.abnormal200 ?? 0), (m.abnormal ?? 0) ? "warn" : "") +
    kpi("应用确认接收", m.appReceived ?? 0, "控制失效确认 " + (m.controlFailed ?? 0), "") +
    kpi("无编号请求", m.unlinked ?? 0, "单列，不混入跨层去重", (m.unlinked ?? 0) ? "warn" : "") +
    "</div>";
  const checkRows = (d.checks || []).map((c) => [
    esc(c.code),
    esc(c.name || c.title || ""),
    deliveryBadge(c.status),
    esc(c.summary || ""),
    '<div class="riskText">' + esc(JSON.stringify(c.evidence || {})) + "</div>",
    esc((c.gaps || []).join("；")),
  ]);
  const combos = (d.combos || []).map((c) => [
    esc(c.id),
    esc(c.evidence),
    esc(c.display),
    esc((c.forbidden || []).join("、")),
    c.count,
  ]);
  const unlinked = (d.unlinkedItems || []).map((r) => [
    tm(r.ts),
    esc(r.asset_id),
    deliveryBadge(r.outcome === "review" ? "warn" : r.outcome),
    esc((r.flags || []).join("；")),
    esc(r.note),
  ]);
  const itemRows = (d.items || []).map((r) => [
    tm(r.ts),
    esc(r.target || r.asset_id),
    esc(r.layer),
    esc(r.rid),
    deliveryBadge(r.outcome === "review" ? "warn" : r.outcome === "consistent" ? "pass" : r.outcome),
    esc((r.flags || []).join("；")),
    r.status == null ? "无响应" : r.status,
    esc((r.method || "") + " " + (r.path || "")),
  ]);
  return (
    dlvProjectBar(
      '<span class="note">统计窗口：近 168 小时</span>' +
        link("导入 / 核验日志", "secXffReport"),
    ) +
    (m.noSample
      ? '<div class="info">' + esc(m.noSampleText || "无样本") + "　" + esc(m.nextStep || "") + "</div>"
      : "") +
    cards +
    '<p class="note">数据来源：' +
    esc((m.dataSources || []).join("、") || "暂无") +
    "；缺失字段：" +
    esc((m.missingFields || []).join("、") || "无") +
    "；最近导入：" +
    tm(m.lastIngest) +
    "；策略已配置：" +
    (m.policyConfigured ? "是（" + (m.policyCount || 0) + " 个生效版本）" : "否") +
    "；下一步：" +
    esc(m.nextStep || "—") +
    "</p>" +
    panel(
      "IP-01 ～ IP-09 专项检查",
      checkRows.length
        ? table(["编号", "检查项", "状态", "结论", "证据", "缺口"], checkRows)
        : '<p class="note">暂无检查结果。</p>',
    ) +
    panel(
      "证据组合与禁止结论（六类组合）",
      combos.length
        ? table(["组合", "证据组合", "可展示结论", "禁止结论", "命中"], combos)
        : '<p class="note">暂无组合结果。</p>',
    ) +
    panel(
      "无编号事件（单列）",
      unlinked.length
        ? table(["时间", "资产", "结论", "标记", "说明"], unlinked)
        : '<p class="note">没有无编号事件。</p>',
    ) +
    panel(
      "逐条证据（当前页 " + (d.page || 1) + " / " + (d.pages || 1) + "，共 " + (d.filtered || 0) + " 条）",
      itemRows.length
        ? table(["时间", "目标", "层", "请求编号", "结论", "标记", "状态码", "请求"], itemRows)
        : '<p class="note">当前范围内没有逐条 XFF 证据。</p>',
    )
  );
}
function dlvIntel(d) {
  const s = d.summary || {},
    e = d.explanation || {},
    diff = d.diff || {};
  const matchRows = (d.matches || []).map((m) => [
    esc(m.ref) + (m.advisory_kind === "ADV" ? " " + badge("无 CVE 公告", "blue") : ""),
    "<div>" + esc(m.title || "") + "</div><small>" + esc(m.component + " " + m.actual_version) + "</small>",
    esc(m.target || m.asset_id),
    badge(
      { affected: "受影响", excluded: "已排除", unknown: "待确认" }[m.verdict] || m.verdict,
      m.verdict === "affected" ? "red" : m.verdict === "excluded" ? "green" : "amber",
    ),
    esc(m.cvss_detail?.display || "未评分"),
    badge(m.priority?.level || "P3", m.priority?.level === "P0" ? "red" : m.priority?.level === "P1" ? "amber" : "blue") +
      " " +
      esc(String(m.priority?.score ?? "")),
    '<div class="riskText">' +
      esc(
        [
          ...(m.matched_reasons || []),
          ...(m.unknown_reasons || []),
          ...(m.excluded_reasons || []),
        ].join("；"),
      ) +
      "</div>",
    esc(m.disposition || "未登记"),
  ]);
  const diffBlock =
    '<div class="info">快照键 ' +
    esc(diff.key || "—") +
    " · " +
    (diff.firstSnapshot ? "首次快照（无历史可比）" : "与上次快照对比") +
    "：新增 " +
    (diff.addedCount || 0) +
    " · 移除 " +
    (diff.removedCount || 0) +
    " · 变化 " +
    (diff.changedCount || 0) +
    "</div>" +
    ((diff.added || []).length || (diff.changed || []).length || (diff.removed || []).length
      ? table(
          ["类型", "键", "变化"],
          [
            ...(diff.added || []).slice(0, 20).map((x) => [badge("新增", "blue"), esc(x.key), esc(x.verdict)]),
            ...(diff.changed || []).slice(0, 20).map((x) => [
              badge("变化", "amber"),
              esc(x.key),
              esc((x.old || "") + " → " + (x.new || "")),
            ]),
            ...(diff.removed || []).slice(0, 20).map((x) => [badge("移除", "red"), esc(x.key), esc(x.verdict)]),
          ],
        )
      : "");
  const customRows = (d.customFindings || []).map((c) => [
    esc(c.rule),
    esc(c.name),
    esc(c.severityLabel || c.severity),
    esc(c.target || c.asset_id),
    esc(c.disposition?.state || "未登记"),
    tm(c.ts),
  ]);
  return (
    dlvProjectBar(
      btn("重算并保留差异", "deliveryIntelRecompute") +
        btn("登记自定义策略缺陷", "deliveryIntelCustom") +
        btn("查看公告变更历史", "deliveryIntelHistory"),
    ) +
    '<div class="cards">' +
    kpi("全库公告", s.totalBulletins ?? 0, "候选匹配 " + (s.candidateMatches ?? 0) + " 条", "blue") +
    kpi("已识别组件", s.identifiedComponents ?? 0, "具备版本 " + (s.versionedComponents ?? 0) + " 个", "") +
    kpi("受影响", s.affectedCount ?? 0, "排除 " + (s.excludedCount ?? 0) + " · 待确认 " + (s.unknownCount ?? 0), (s.affectedCount ?? 0) ? "red" : "") +
    kpi("未评分", s.unratedCount ?? 0, "缺少 CVSS 时标记为未评分", (s.unratedCount ?? 0) ? "warn" : "") +
    kpi("KEV 收录", s.kevCount ?? 0, "已知在野利用", (s.kevCount ?? 0) ? "warn" : "") +
    kpi("自定义策略缺陷", s.customPolicyFindings ?? 0, "无 CVE，独立跟踪", "") +
    "</div>" +
    panel(
      "可解释匹配说明",
      '<ul class="note">' +
        (e.statements || []).map((x) => "<li>" + esc(x) + "</li>").join("") +
        "</ul>" +
        '<p class="note">缺失清单 ' +
        esc(e.reasons?.missingInventory ?? 0) +
        " · 版本未知 " +
        esc(e.reasons?.unknownVersion ?? 0) +
        " · 无匹配组件 " +
        esc(e.reasons?.noMatch ?? 0) +
        " · 排除 " +
        esc(e.reasons?.excluded ?? 0) +
        " · 待确认 " +
        esc(e.reasons?.unknown ?? 0) +
        " · 情报源不完整 " +
        (e.reasons?.sourceIncomplete ? badge("是", "amber") : "否") +
        "（" +
        esc((e.reasons?.sourceIncompleteDetail || []).join("；") || "无") +
        "）</p>" +
        '<p class="note">' +
        esc(e.neverZeroOnly || "") +
        "</p>",
      btn("登记自定义策略缺陷", "deliveryIntelCustom"),
    ) +
    panel(
      "匹配结果（CVSS 原始信息 + P0–P3 优先级解释）",
      matchRows.length
        ? table(
            ["公告", "组件 / 版本", "资产", "结论", "CVSS", "优先级", "原因", "处置"],
            matchRows,
          )
        : '<p class="note">当前范围内没有候选匹配。</p>',
    ) +
    panel("与上次快照差异", diffBlock || '<p class="note">暂无快照。</p>') +
    panel(
      "自定义策略缺陷（无 CVE，独立于公告库）",
      customRows.length
        ? table(["规则", "名称", "级别", "资产", "处置", "时间"], customRows)
        : '<p class="note">暂无自定义策略缺陷。</p>',
    )
  );
}
function dlvCases(d) {
  const disp = d.disp || {},
    cards = d.cards || {},
    cov = d.cov || {},
    last = dlvState.fromFinding;
  const coverage =
    '<div class="cards">' +
    kpi("计划适用", cov.plannedApplicable ?? 0, "按资产/发现/类型去重", "blue") +
    kpi("明确结论", cov.explicitConclusion ?? 0, "复测完整项", "green") +
    kpi("复测不完整", cov.incomplete ?? 0, "证据不足项", (cov.incomplete ?? 0) ? "warn" : "") +
    kpi("覆盖率", cov.text || "不适用", "已登记处置 " + (cov.dispositions ?? 0) + " 条", "") +
    "</div>";
  const dispRows = (disp.items || []).map((r) => [
    esc(r.finding_key),
    esc(r.project),
    badge(r.state, r.state === "已修复" ? "green" : r.state === "已接受风险" || r.state === "误报" ? "amber" : "blue"),
    esc(r.owner || "—"),
    r.due_at ? tm(r.due_at) + (r.expired ? " " + badge("已过期", "red") : "") : "—",
    esc(r.reviewer || "—"),
    esc(r.note || ""),
    link("变更处置", "deliveryDisposition", r.finding_key),
  ]);
  const cardRows = (cards.cards || []).map((c) => [
    "#" + c.id,
    esc(c.case_code),
    esc(c.title || c.body?.title || ""),
    "v" + c.version,
    esc(c.asset_id),
    esc(c.state),
    tm(c.ts),
    link("查看", "deliveryCaseDetail", c.id),
  ]);
  return (
    dlvProjectBar(
      btn("从发现点复测", "deliveryFromFinding", "", "primary") +
        btn("登记新用例卡", "deliveryCaseNew"),
    ) +
    coverage +
    (last
      ? panel(
          "最近一次从发现点复测",
          '<div class="info">用例 ' +
            esc(last.case?.case_code || "") +
            " v" +
            esc(last.case?.version ?? "") +
            " · 任务 #" +
            esc(last.job?.id ?? "") +
            " " +
            deliveryBadge(last.job?.state) +
            (last.duplicate ? " · 已合并到进行中的任务" : "") +
            "</div>" +
            '<p class="note">上下文差异：' +
            esc(JSON.stringify(last.diff || {})) +
            "</p>" +
            (last.retest
              ? '<p class="note">复测结论：' +
                esc(last.retest.outcome || "") +
                "（" +
                esc(last.retest.old_verdict || "") +
                " → " +
                esc(last.retest.new_verdict || "") +
                "）</p>"
              : ""),
        )
      : "") +
    panel(
      "处置状态机（已修复 / 已缓解 / 已接受风险 / 误报 / 复发）",
      dispRows.length
        ? table(["发现标识", "项目", "状态", "责任人", "到期", "复核人", "备注", "操作"], dispRows)
        : '<p class="note">暂无处置记录。可先“从发现点复测”，再登记处置结论。状态迁移：' +
          esc(JSON.stringify(disp.transitions || {})) +
          "</p>",
    ) +
    panel(
      "用例卡模板与版本（V-01 ～ V-08）",
      '<p class="note">模板：' +
        (cards.templates || []).map((t) => badge(t.code + " " + t.title, "blue")).join(" ") +
        "</p>" +
        (cardRows.length
          ? table(["编号", "用例", "标题", "版本", "资产", "状态", "记录时间", "操作"], cardRows)
          : '<p class="note">暂无用例卡。从发现点复测会自动生成带上下文的版本化用例卡。</p>'),
    )
  );
}
function dlvRequests(d) {
  const req = d.req || {},
    exp = d.exports || {};
  const viewBtn = (label, key) =>
    btn(label, "deliveryReqView", key, dlvState.reqView === key ? "chosen" : "");
  const rows = (req.items || []).map((r) => [
    "#" + r.id,
    tm(r.ts),
    esc(r.project),
    esc(r.asset_id),
    esc((r.method || "") + " " + (r.uri || "")),
    r.status == null || ["dns", "tls", "connect"].includes(r.error_stage)
      ? badge("未获得 HTTP 响应", "amber")
      : r.status,
    deliveryBadge(r.state),
    badge(r.runtime?.verdict || r.verdict || "—", "blue"),
    badge(r.latest?.verdict || "—", r.latest?.verdict === "expected" ? "green" : "amber"),
    badge(r.activeView?.verdict || "—"),
    (r.findings || []).map((f) => esc(f.findingKey + "（" + f.relationLabel + "）")).join("<br>"),
    link("关联发现", "deliveryLink", r.id),
  ]);
  const exportRows = (exp.items || []).map((r) => [
    "#" + r.id,
    tm(r.ts),
    esc(r.actor),
    esc(r.kind),
    badge(r.format, "blue"),
    esc(r.scope || "—"),
    r.rows,
    esc(String(r.sha256 || "").slice(0, 12)),
    r.truncated ? badge("已截断", "amber") : "完整",
  ]);
  const kindSelect =
    '<label>报告类型<select id="deliveryExportKind">' +
    selectItems(
      [
        ["project", "项目报告"],
        ["domain", "域名报告"],
        ["run", "单次运行报告"],
        ["before_after", "修复前后对比报告"],
      ],
      dlvState.exportKind,
    ) +
    '</select></label><label>格式<select id="deliveryExportFormat">' +
    selectItems(
      [
        ["json", "JSON"],
        ["html", "HTML"],
        ["csv", "CSV"],
        ["jsonl", "JSONL（完整请求，仅管理员/安全分析员）"],
      ],
      dlvState.exportFormat,
    ) +
    '</select></label><label>时间范围（小时）<input id="deliveryExportHours" type="number" min="1" max="2160" value="168"></label>' +
    '<label>时区偏移（小时）<input id="deliveryExportTz" value="8"></label>' +
    '<label>域名资产 ID（域名/单次运行可选）<input id="deliveryExportAsset" placeholder="a-..."></label>' +
    '<label>运行类型<select id="deliveryExportRunKind"><option value="baseline">baseline</option><option value="scan">scan</option></select></label>' +
    '<label>运行 ID<input id="deliveryExportRunId" type="number" min="1"></label>';
  return (
    dlvProjectBar(
      viewBtn("运行时视图（原始快照）", "runtime") +
        viewBtn("最新评估视图（随处置更新）", "latest") +
        btn("登记请求记录", "deliveryReqAdd") +
        btn("关联发现", "deliveryLink", ""),
    ) +
    panel(
      "请求记录（当前视图：" + (req.view === "latest" ? "最新评估" : "运行时快照") + "，共 " + (req.total ?? 0) + " 条）",
      rows.length
        ? table(
            ["编号", "时间", "项目", "资产", "请求", "响应", "状态", "运行时结论", "最新结论", "当前视图", "关联发现", "操作"],
            rows,
          )
        : '<p class="note">暂无请求记录。可由扫描/核验自动产生，或通过“登记请求记录”补充脱敏证据。</p>',
    ) +
    panel(
      "报告导出（项目 / 域名 / 单次运行 / 修复前后）",
      '<div class="grid">' +
        kindSelect +
        '</div><p class="note">导出会记录操作者、范围、行数、SHA-256 与时间窗口；详细证据与 JSONL 仅管理员或安全分析员可导出。敏感头与路径参数自动脱敏。</p>',
      btn("生成导出链接", "deliveryExportGo", "", "primary"),
    ) +
    heavyPanel(d.heavy?.items) +
    panel(
      "导出记录",
      exportRows.length
        ? table(["编号", "时间", "操作者", "类型", "格式", "范围", "行数", "SHA-256", "完整性"], exportRows)
        : '<p class="note">暂无导出记录。</p>',
    )
  );
}
function dlvOps(d) {
  const sch = d.schedules || {},
    lim = d.limits || {},
    ret = d.retention || {},
    lc = dlvState.lifecycle;
  const schRows = (sch.items || []).map((r) => [
    "#" + r.id,
    esc(r.project),
    esc(r.kindLabel || r.kind),
    r.interval ? r.interval + " 秒" : "—",
    deliveryBadge(r.state),
    r.last_run ? tm(r.last_run) + "（" + esc(r.last_state || "") + "）" : "尚未执行",
    tm(r.next_run_at || 0),
    (r.state !== "cancelled"
      ? (r.state === "active" ? link("暂停", "deliverySchedAct", r.id + ":pause") : link("恢复", "deliverySchedAct", r.id + ":resume")) +
        " " +
        link("立即运行", "deliverySchedAct", r.id + ":run") +
        " " +
        link("结束", "deliverySchedAct", r.id + ":cancel")
      : "—"),
  ]);
  const limRows = Object.entries(lim.budget || {}).map(([k, v]) => [
    esc(k),
    v.concurrency,
    v.budget_per_minute,
    v.timeout + " 秒",
    v.used_this_minute ?? 0,
    v.remaining ?? 0,
  ]);
  const retTables = Object.entries(ret.tables || {}).map(([name, t]) => [
    esc(name),
    t.category === "request_summary" ? "请求摘要" : "风险与复测",
    t.rows,
    tm(t.oldest || 0),
    t.retentionDays + " 天",
    tm(t.expiresAt || 0),
  ]);
  return (
    dlvProjectBar(
      btn("新建调度", "deliverySchedNew", "", "primary") +
        btn("修改限额", "deliveryLimitsEdit") +
        btn("修改保留期", "deliveryRetentionEdit") +
        btn("立即执行清理", "deliveryRetentionCleanup") +
        btn("模拟通知生命周期", "deliveryLifecycle"),
    ) +
    (lc
      ? '<div class="info">通知生命周期：' +
        esc(lc.lifecycleLabel || lc.lifecycle || "") +
        " · " +
        (lc.created ? "已入队新通知" : "已按冷却合并") +
        " · 报告链接 " +
        esc(lc.reportLink || "") +
        " · 证据状态 " +
        esc(lc.evidenceStatus || "") +
        "</div>"
      : "") +
    panel(
      "调度任务（首检 / 周期 / 配置变更复核）",
      schRows.length
        ? table(["编号", "项目", "类型", "周期", "状态", "上次", "下次", "操作"], schRows)
        : '<p class="note">暂无调度。项目授权变更或周期任务可在此创建，授权失效后调度会自动停止。</p>',
    ) +
    panel(
      "任务限额与分钟预算",
      limRows.length
        ? table(["类别", "并发", "每分钟预算", "超时", "本分钟已用", "剩余"], limRows)
        : '<p class="note">暂无限额配置。</p>',
    ) +
    panel(
      "保留期与清理（请求摘要 " +
        esc(ret.config?.request_days ?? "—") +
        " 天 / 风险与复测 " +
        esc(ret.config?.risk_days ?? "—") +
        " 天）",
      '<p class="note">磁盘：数据库 ' +
        esc(size(ret.disk?.dbBytes ?? 0)) +
        " · 状态目录 " +
        esc(size(ret.disk?.stateBytes ?? 0)) +
        " · WAL " +
        esc(size(ret.disk?.walBytes ?? 0)) +
        " · 最近清理：" +
        ((ret.cleanupHistory || []).length
          ? esc(
              (ret.cleanupHistory || [])
                .slice(0, 3)
                .map((h) => tm(h.ts) + " 删除 " + (h.deleted || h.total || 0))
                .join("；"),
            )
          : "尚无") +
        "</p>" +
        (retTables.length
          ? table(["表", "类别", "行数", "最早", "保留期", "预计过期"], retTables)
          : ""),
    )
  );
}
function dlvProbe(d) {
  const p = dlvState.plan,
    res = dlvState.probeResult;
  const planBlock = p
    ? panel(
        "探测计划 " + esc(p.plan_id) + "（" + esc(p.mode) + " · " + esc(p.host) + "）",
        '<div class="info">授权 ' +
          esc(p.authorization_id) +
          " · 模式 " +
          esc(p.mode === "cdn" ? "官方 CDN 节点" : "业务域名") +
          " · 目标 " +
          esc(p.target) +
          " · 最大请求 " +
          esc(p.limits?.max_requests ?? "—") +
          " · 请求头 " +
          esc((p.headers || []).join(", ")) +
          "</div>" +
          table(
            ["节点", "厂商", "网段", "来源"],
            (p.edges || []).map((e) => [
              esc(e.ip_masked || e.ip),
              esc(e.vendor || ""),
              esc(e.network || ""),
              esc(e.source || ""),
            ]),
          ) +
          table(
            ["注入头", "注入值（脱敏）"],
            (p.cases || []).map((c) => [esc(c.header), esc(c.injected_masked || c.value)]),
          ) +
          '<p class="note">停止条件：' +
          esc((p.stop_rules || []).join("；")) +
          "；执行前请确认已获书面授权，系统会在每次请求前重验授权。</p>" +
          '<label class="check"><input type="checkbox" id="probeConfirm"> 我已确认授权范围并理解将向真实节点/域名发送探测请求</label>',
        btn("确认并执行真实探测", "deliveryProbeRun", "", "primary"),
      )
    : "";
  const resultBlock = res
    ? panel(
        "最近一次探测结果（运行 #" + esc(res.runId) + "）",
        '<div class="info">状态 ' +
          deliveryBadge(res.state) +
          " · 发送 " +
          esc(res.summary?.requestsSent ?? 0) +
          " · 反射 " +
          esc(res.summary?.reflected ?? 0) +
          " · 应用日志匹配 " +
          esc(res.summary?.appLogMatched ?? 0) +
          " · 结论 " +
          esc(res.summary?.decision || "") +
          " · 停止原因 " +
          esc(res.summary?.stopReason || "无") +
          " · 确认来源 " +
          esc(res.summary?.confirmedSource || "none") +
          "</div>",
      )
    : "";
  const runRows = (d.runs || []).map((r) => [
    "#" + r.id,
    tm(r.ts),
    esc(r.actor),
    esc(r.project),
    badge(r.kind === "domain" ? "业务域名" : "CDN 节点", "blue"),
    esc(r.target),
    deliveryBadge(r.state),
    r.confirm ? "是" : "否",
    r.requestCount,
    esc(r.summary?.decision || "—"),
    link("详情", "deliveryProbeDetail", r.id),
  ]);
  return (
    dlvProjectBar(
      btn("新建探测计划", "deliveryProbePlan", "", "primary") +
        '<span class="note">仅支持已登记业务域名或官方 CDN 地址池节点；遇内网地址立即停止。</span>',
    ) +
    planBlock +
    resultBlock +
    panel(
      "真实探测运行记录",
      runRows.length
        ? table(["编号", "时间", "操作者", "项目", "模式", "目标", "状态", "已确认", "请求数", "结论", "操作"], runRows)
        : '<p class="note">暂无真实探测记录。请先生成计划，确认后执行。</p>',
    )
  );
}
function dlvAcceptance(d) {
  const acc = d.acc || {},
    cap = d.cap || {},
    latest = cap.latest;
  const s = acc.summary || {};
  const rows = (acc.items || []).map((i) => [
    esc(i.code),
    esc(i.name),
    esc(i.expected || ""),
    esc(i.actual || ""),
    deliveryBadge(i.result),
    esc((i.uncovered || []).join("；")),
    esc((i.sampleIds || []).join(", ")),
  ]);
  const tiers = latest?.metrics?.tiers || [];
  const tierRows = tiers.map((t) => [
    t.targets,
    deliveryBadge(t.result),
    t.samples ?? 0,
    esc((t.reasons || []).join("；")),
    t.cpuSeconds ?? "—",
    t.rssMiB ?? "—",
    t.diskGrowthBytes ?? "—",
    t.queueLatencyMs ?? "—",
    t.pageMaxMs ?? "—",
    (t.missedRecords ?? 0) + " / " + (t.duplicateRecords ?? 0),
  ]);
  return (
    '<div class="cards">' +
    kpi("验收项", s.total ?? 0, "AT-01 ～ AT-12", "blue") +
    kpi("通过", s.pass ?? 0, "已满足预期", "green") +
    kpi("部分", s.partial ?? 0, "存在未覆盖原因", (s.partial ?? 0) ? "warn" : "") +
    kpi("未覆盖", s.uncovered ?? 0, "需补充样本", (s.uncovered ?? 0) ? "amber" : "") +
    "</div>" +
    '<p class="note">' +
    esc(acc.order || "") +
    "　·　生成时间 " +
    tm(acc.generatedAt) +
    "</p>" +
    panel(
      "交付验收清单（AT-01 ～ AT-12）",
      rows.length
        ? table(["编号", "验收项", "预期", "当前证据", "结果", "未覆盖原因", "样本"], rows)
        : '<p class="note">暂无验收数据。</p>',
    ) +
    panel(
      "容量验收（100 / 300 / 500 档，最高档需持续 24 小时）",
      latest
        ? '<div class="info">最近运行 #' +
          esc(latest.id) +
          " · " +
          deliveryBadge(latest.state) +
          " · 档位 " +
          esc(latest.targets) +
          " · 持续 " +
          esc(latest.duration_seconds) +
          " 秒 · 漏报 " +
          esc(latest.metrics?.missedRecords ?? 0) +
          " · 重复 " +
          esc(latest.metrics?.duplicateRecords ?? 0) +
          " · 产物 " +
          esc(latest.artifact || "—") +
          "</div>" +
          (tierRows.length
            ? table(
                ["目标数", "结果", "样本", "未达标原因", "CPU 秒", "峰值内存 MiB", "磁盘增长", "队列延迟 ms", "页面响应 ms", "漏报 / 重复"],
                tierRows,
              )
            : "")
        : '<p class="note">尚无容量验收记录。可点击“运行容量验收”执行分档验证；24 小时档请使用 CLI `--hours 24` 在目标机器运行。</p>',
      btn("运行容量验收", "deliveryCapacityRun", "", "primary"),
    )
  );
}
const deliveryLoaders = {
  onboard: {
    fetch: () => api(dlvQuery("delivery/jobs")),
    draw: dlvOnboard,
  },
  xff: {
    fetch: () => api(dlvQuery("delivery/xff", { hours: 168 })),
    draw: dlvXff,
  },
  intel: {
    fetch: () => api(dlvQuery("delivery/intel/explain")),
    draw: dlvIntel,
  },
  cases: {
    fetch: async () => {
      const [disp, cards, cov] = await Promise.all([
        api(dlvQuery("delivery/dispositions")),
        api(dlvQuery("delivery/cases")),
        api(dlvQuery("delivery/coverage")),
      ]);
      return { disp, cards, cov };
    },
    draw: dlvCases,
  },
  requests: {
    fetch: async () => {
      const [req, exports, heavy] = await Promise.all([
        api(dlvQuery("delivery/requests", { view: dlvState.reqView })),
        api("delivery/exports"),
        api("heavy-jobs"),
      ]);
      return { req, exports, heavy };
    },
    draw: dlvRequests,
  },
  ops: {
    fetch: async () => {
      const [schedules, limits, retention] = await Promise.all([
        api(dlvQuery("delivery/schedules")),
        api("delivery/limits"),
        api("delivery/retention"),
      ]);
      return { schedules, limits, retention };
    },
    draw: dlvOps,
  },
  probe: {
    fetch: () => api(dlvQuery("delivery/real-probe/runs")),
    draw: dlvProbe,
  },
  acceptance: {
    fetch: async () => {
      const [acc, cap] = await Promise.all([
        api("delivery/acceptance"),
        api("delivery/capacity"),
      ]);
      return { acc, cap };
    },
    draw: dlvAcceptance,
  },
};
async function deliveryPage() {
  const tab = secTabs[14] || "onboard";
  titleActions(
    btn(icon(6, 16) + " 刷新", "refresh") +
      btn("新建导入预览", "deliveryPreview", "", "primary"),
  );
  mount(
    $("#content"),
    "14",
    probeSwitch(14) +
      tabsBar(deliveryTabs(), tab, "deliveryTab") +
      keep("deliveryBody", skeleton(5)),
  );
  const root = $("#deliveryBody");
  const loader = deliveryLoaders[tab];
  if (!loader) {
    patch(root, '<div class="info">未知视图</div>');
    return;
  }
  await fillFrom(root, tab + "|" + dlvState.project + "|" + dlvState.reqView, loader.fetch, loader.draw);
  const projectSelect = $("#deliveryProject");
  if (projectSelect) {
    projectSelect.onchange = (e) => {
      dlvState.project = e.target.value;
      deliveryPage();
    };
  }
}
async function deliveryRefresh(message) {
  if (message) toast(message);
  await deliveryPage();
}
function deliveryPreviewForm() {
  const admin = me.role === "admin";
  modal(
    "批量导入预览（最多 500 行）",
    '<div class="grid"><label class="full">所属项目<input name="project" required maxlength="100" value="' +
      esc(dlvState.project || projectChoices()[0] || "") +
      '" placeholder="例如 收银台"></label>' +
      '<label class="full">域名列表（每行“域名 备注”）<textarea name="domains" required placeholder="www.example.org 官网&#10;pay.example.org 收银台"></textarea></label>' +
      '<label>默认备注<input name="note" maxlength="100"></label><label>健康检查路径<input name="health_path" value="/"></label>' +
      (admin
        ? '<label class="check full"><input type="checkbox" name="authorize"> 我已获授权，允许定期访问以上域名</label>'
        : "") +
      '</div><p class="note">预览会逐行标注新增、无效、重复、已存在；无效行不保存，重复与已存在不会重复添加。</p>',
    "生成预览",
    async (v) => {
      const payload = {
        project: v.project.trim(),
        domains: v.domains,
        note: v.note || "",
      };
      const res = await api("delivery/import-preview", payload);
      dlvState.preview = {
        ...res,
        raw: v.domains,
        note: v.note || "",
        health_path: v.health_path || "/",
        authorize: !!v.authorize,
      };
      dlg.close();
      await deliveryRefresh("预览完成：" + res.total + " 行，新增 " + res.counts.valid);
    },
  );
}
async function deliveryStartScan() {
  const p = dlvState.preview;
  if (!p) throw Error("请先生成导入预览");
  const res = await api("domains", {
    project: p.project,
    create: !projectChoices().includes(p.project),
    revision: state.revision,
    domains: p.raw,
    note: p.note || "",
    health_path: p.health_path || "/",
    authorize: me.role === "admin" ? p.authorize : undefined,
    preview_token: p.token,
    start_scan: true,
  });
  dlvState.preview = null;
  await reload();
  toast(
    "已保存 " +
      (res.count ?? 0) +
      " 个域名，任务 #" +
      (res.job?.id ?? "—") +
      " " +
      (res.job?.stateLabel || res.job?.state || ""),
  );
}
async function deliverySelectionRun() {
  const asset = $("#deliveryAsset")?.value;
  if (!asset) throw Error("请选择已登记域名");
  const items = all('[name="deliveryItem"]:checked').map((x) => x.value);
  const res = await api("delivery/scan-selection", {
    id: asset,
    layer: $("#deliveryLayer")?.value || "all",
    items,
  });
  dlvState.selection = res;
  await deliveryRefresh("已执行所选范围：" + (res.executed || []).map((x) => x.type).join("、"));
}
async function deliveryJobAction(id) {
  const [jobId, action] = String(id).split(":");
  await api("delivery/jobs/action", { id: +jobId, action });
  await deliveryRefresh("任务 #" + jobId + " 已执行 " + action);
}
function deliveryIntelCustomForm() {
  modal(
    "登记无 CVE 自定义策略缺陷",
    '<div class="grid"><label class="full">资产<select name="asset_id" required>' +
      domainOptions(dlvState.project, "", true) +
      '</select></label><label>缺陷名称<input name="name" required maxlength="200"></label><label>规则编号<input name="rule" value="POLICY-CUSTOM" maxlength="80"></label>' +
      '<label>级别<select name="severity"><option value="critical">严重</option><option value="high">高危</option><option value="warning">中危</option><option value="low">低危</option><option value="info">提示</option></select></label>' +
      '<label class="full">证据摘要<input name="evidence" maxlength="400"></label></div>',
    "登记",
    async (v) => {
      const res = await api("delivery/intel/custom", {
        asset_id: v.asset_id,
        name: v.name.trim(),
        rule: v.rule.trim(),
        severity: v.severity,
        evidence: v.evidence || "",
      });
      dlg.close();
      await deliveryRefresh("已登记自定义策略缺陷 " + res.rule);
    },
  );
}
async function deliveryIntelHistoryForm() {
  modal(
    "公告变更历史",
    '<label>公告编号<input name="ref" required placeholder="CVE-2099-0001"></label>',
    "查询",
    async (v) => {
      const res = await api("delivery/intel/history?ref=" + encodeURIComponent(v.ref.trim()));
      const rows = (res.history || []).map((h) => [
        "#" + h.id,
        tm(h.ts),
        esc(h.action),
        esc(h.actor || "—"),
        '<div class="riskText">' + esc(JSON.stringify(h.before || {})) + " → " + esc(JSON.stringify(h.after || {})) + "</div>",
      ]);
      modal(
        "公告历史 · " + v.ref,
        rows.length
          ? table(["编号", "时间", "动作", "操作者", "前后值"], rows)
          : '<p class="note">暂无该公告的变更历史。</p>',
      );
    },
  );
}
function deliveryFromFindingForm() {
  modal(
    "从发现点发起复测（自动生成版本化用例卡）",
    '<div class="grid"><label class="full">发现标识<input name="finding_key" required placeholder="baseline:... / exposure:... / scanner:..."></label>' +
      '<label>用例编号<select name="case_code"><option value="">按发现类型自动选择</option>' +
      ["V-01", "V-02", "V-03", "V-04", "V-05", "V-06", "V-07", "V-08"]
        .map((c) => '<option value="' + c + '">' + c + "</option>")
        .join("") +
      '</select></label><label>复核人<input name="reviewer" placeholder="选填"></label>' +
      '<label>基线运行 ID（可选）<input name="base_run_id" type="number" min="1"></label>' +
      '<label>复测运行 ID（可选，已存在的后续运行）<input name="retest_run_id" type="number" min="1"></label>' +
      '<label class="full">复测证据<input name="evidence" maxlength="300"></label>' +
      '<label class="check"><input type="checkbox" name="trigger" checked> 尚无后续运行时立即排队复测</label>' +
      '<label class="check"><input type="checkbox" name="evidence_missing"> 标记证据不完整（结论为复测不完整）</label></div>',
    "发起复测",
    async (v) => {
      const payload = {
        finding_key: v.finding_key.trim(),
        case_code: v.case_code || undefined,
        reviewer: v.reviewer || "",
        evidence: v.evidence || "",
        trigger: !!v.trigger,
        evidence_missing: !!v.evidence_missing,
      };
      if (v.base_run_id) payload.base_run_id = +v.base_run_id;
      if (v.retest_run_id) payload.retest_run_id = +v.retest_run_id;
      const res = await api("delivery/retest/from-finding", payload);
      dlvState.fromFinding = res;
      dlg.close();
      await deliveryRefresh("复测任务 #" + (res.job?.id ?? "—") + " " + (res.job?.state || ""));
    },
  );
}
function deliveryDispositionForm(findingKey = "") {
  modal(
    "变更处置状态",
    '<div class="grid"><label class="full">发现标识<input name="finding_key" required value="' +
      esc(findingKey) +
      '"></label><label>项目<select name="project">' +
      options(projectChoices(), dlvState.project || projectChoices()[0] || "") +
      '</select></label><label>资产 ID<input name="asset_id" placeholder="a-..."></label>' +
      '<label>状态<select name="state">' +
      selectItems(
        ["待处理", "处理中", "已修复", "已缓解", "已接受风险", "误报", "复发"],
        "",
      ) +
      '</select></label><label>责任人<input name="owner"></label>' +
      '<label>例外有效期（天，仅接受风险/误报必填）<input name="due_days" type="number" min="1" max="365" value="30"></label>' +
      '<label>复核人<input name="reviewer" placeholder="选填，默认操作者"></label>' +
      '<label class="full">备注<input name="note" maxlength="300"></label>' +
      '<label class="check full"><input type="checkbox" name="only_waf"> 仅 WAF 拦截（“已修复”将记为“已缓解”）</label></div>',
    "保存处置",
    async (v) => {
      const payload = {
        finding_key: v.finding_key.trim(),
        project: v.project || "",
        asset_id: v.asset_id || "",
        state: v.state,
        owner: v.owner || "",
        due_at: v.due_days ? Math.floor(Date.now() / 1000) + Math.max(1, +v.due_days) * 86400 : 0,
        reviewer: v.reviewer || "",
        note: v.note || "",
        only_waf: !!v.only_waf,
      };
      const res = await api("delivery/dispositions", payload);
      dlg.close();
      await deliveryRefresh("处置已更新为「" + res.state + "」");
    },
  );
}
function deliveryCaseNewForm() {
  modal(
    "登记用例卡",
    '<div class="grid"><label>用例编号<select name="case_code" required>' +
      ["V-01", "V-02", "V-03", "V-04", "V-05", "V-06", "V-07", "V-08"]
        .map((c) => '<option value="' + c + '">' + c + "</option>")
        .join("") +
      '</select></label><label>资产<select name="asset_id" required>' +
      domainOptions(dlvState.project, "", true) +
      '</select></label><label class="full">实际观察<input name="actualObservation" maxlength="400"></label>' +
      '<label class="full">关联发现标识<input name="findingKey" maxlength="200"></label></div>' +
      '<p class="note">用例卡按项目/资产/编号递增版本；不保存攻击载荷原文。</p>',
    "登记",
    async (v) => {
      const res = await api("delivery/cases", {
        case_code: v.case_code,
        asset_id: v.asset_id,
        actualObservation: v.actualObservation || "",
        findingKey: v.findingKey || "",
      });
      dlg.close();
      await deliveryRefresh("已登记用例卡 " + (res.case_code || "") + " v" + (res.version || ""));
    },
  );
}
function deliveryRequestAddForm() {
  modal(
    "登记请求记录（脱敏）",
    '<div class="grid"><label>项目<input name="project" required value="' +
      esc(dlvState.project || projectChoices()[0] || "") +
      '"></label><label>资产 ID<input name="asset_id" placeholder="a-..."></label>' +
      '<label>方法<select name="method"><option>GET</option><option>POST</option><option>HEAD</option><option>PUT</option></select></label>' +
      '<label>Host<input name="host"></label><label class="full">URI / 路径<input name="uri" required value="/"></label>' +
      '<label>响应状态码<input name="status" type="number" min="100" max="599"></label>' +
      '<label>执行状态<select name="state">' +
      selectItems(
        [
          ["completed", "已完成"],
          ["failed", "失败"],
          ["queued", "排队"],
          ["skipped", "跳过"],
        ],
        "completed",
      ) +
      '</select></label><label>检测结论<select name="verdict">' +
      selectItems(
        [
          ["insufficient", "证据不足"],
          ["expected", "符合预期"],
          ["abnormal", "异常"],
          ["suspected", "疑似"],
          ["confirmed", "已确认"],
          ["not_applicable", "不适用"],
        ],
        "insufficient",
      ) +
      '</select></label><label>错误阶段<input name="error_stage" placeholder="dns/tls/connect"></label>' +
      '<label>请求编号<input name="rid"></label><label class="full">上游状态序列（逗号或短横线）<input name="upstream"></label>' +
      '<label class="full">请求头 JSON（Authorization/Cookie 等自动脱敏）<textarea name="headers" placeholder=\'[["User-Agent","Atlas"]]\'></textarea></label></div>',
    "登记",
    async (v) => {
      const payload = {
        project: v.project.trim(),
        asset_id: v.asset_id || "",
        method: v.method,
        host: v.host || "",
        uri: v.uri || "/",
        status: v.status ? +v.status : null,
        state: v.state,
        verdict: v.verdict,
        error_stage: v.error_stage || "",
        rid: v.rid || "",
        upstream: v.upstream || "",
      };
      if (v.headers.trim()) payload.headers = JSON.parse(v.headers);
      const res = await api("delivery/requests", payload);
      dlg.close();
      await deliveryRefresh("已登记请求 #" + res.id + " · " + res.httpResponse);
    },
  );
}
function deliveryLinkForm(requestId = "") {
  modal(
    "关联请求与发现",
    '<div class="grid"><label>发现标识<input name="finding_key" required placeholder="baseline:... / exposure:... / scanner:..."></label>' +
      '<label>请求记录编号<input name="request_id" type="number" min="1" value="' +
      esc(requestId) +
      '"></label><label>关联类型<select name="relation">' +
      selectItems(
        [
          ["direct", "直接支持（需同资产）"],
          ["pre_existing", "先前存在"],
          ["similar", "相似线索"],
        ],
        "direct",
      ) +
      '</select></label><label>项目<input name="project" value="' +
      esc(dlvState.project || "") +
      '"></label><label>资产 ID<input name="asset_id"></label>' +
      '<label class="full">备注<input name="note" maxlength="200"></label></div>',
    "关联",
    async (v) => {
      const res = await api("delivery/findings/link", {
        finding_key: v.finding_key.trim(),
        request_id: v.request_id ? +v.request_id : null,
        relation: v.relation,
        project: v.project || "",
        asset_id: v.asset_id || "",
        note: v.note || "",
      });
      dlg.close();
      await deliveryRefresh("已关联：" + res.relationLabel);
    },
  );
}
function deliveryExportLink() {
  const kind = $("#deliveryExportKind")?.value || "project";
  const format = $("#deliveryExportFormat")?.value || "json";
  const params = new URLSearchParams({ kind, format });
  if (dlvState.project) params.set("project", dlvState.project);
  const hours = $("#deliveryExportHours")?.value;
  if (hours) params.set("hours", hours);
  const tz = $("#deliveryExportTz")?.value;
  if (tz) params.set("timezone", tz);
  const asset = $("#deliveryExportAsset")?.value;
  if (asset) params.set("asset", asset);
  if (kind === "run") {
    params.set("run_kind", $("#deliveryExportRunKind")?.value || "baseline");
    const rid = $("#deliveryExportRunId")?.value;
    if (rid) params.set("run_id", rid);
  }
  const url = "/api/delivery/reports/export?" + params.toString();
  modal(
    "报告导出链接",
    '<p class="note">格式 ' +
      esc(format) +
      " · 类型 " +
      esc(kind) +
      "；导出会记录操作审计与 SHA-256。数据较多时转入后台生成。</p><p>" +
      btn("下载导出文件", "heavyStart", heavyLink("delivery_export", params), "primary") +
      "</p><pre>" +
      esc(url) +
      "</pre>",
  );
}
function deliverySchedNewForm() {
  modal(
    "新建调度",
    '<div class="grid"><label>项目<select name="project" required>' +
      options(projectChoices(), dlvState.project || projectChoices()[0] || "") +
      '</select></label><label>类型<select name="kind">' +
      selectItems(
        [
          ["periodic", "周期任务"],
          ["first", "项目首检"],
          ["manual", "手工检查"],
          ["config_change", "配置变更后复核"],
        ],
        "periodic",
      ) +
      '</select></label><label>周期（秒，周期任务 300–604800）<input name="interval" type="number" min="300" max="604800" value="300"></label>' +
      '<label>安全层级<select name="layer"><option value="all">全部层级</option><option value="web">Web 层</option><option value="network">网络层</option></select></label></div>' +
      '<p class="note">调度执行前会校验项目授权；授权被撤销后自动停止后续任务。</p>',
    "创建",
    async (v) => {
      const res = await api("delivery/schedules", {
        project: v.project,
        kind: v.kind,
        interval: +v.interval || 0,
        layer: v.layer || "all",
      });
      dlg.close();
      await deliveryRefresh("已创建调度 #" + res.id);
    },
  );
}
function deliveryLimitsForm() {
  modal(
    "修改任务限额",
    '<div class="grid"><label>类别<select name="category">' +
      selectItems(
        [
          ["collect", "采集"],
          ["intel", "情报"],
          ["audit", "审计"],
          ["export", "导出"],
        ],
        "collect",
      ) +
      '</select></label><label>并发（1–64）<input name="concurrency" type="number" min="1" max="64" value="16" required></label>' +
      '<label>每分钟预算（1–64）<input name="budget_per_minute" type="number" min="1" max="64" value="12" required></label>' +
      '<label>超时（1–3600 秒）<input name="timeout" type="number" min="1" max="3600" value="30" required></label></div>',
    "保存",
    async (v) => {
      await api("delivery/limits", {
        [v.category]: {
          concurrency: +v.concurrency,
          budget_per_minute: +v.budget_per_minute,
          timeout: +v.timeout,
        },
      });
      dlg.close();
      await deliveryRefresh("限额已保存");
    },
  );
}
function deliveryRetentionForm() {
  const ret = dlvState.retention || {};
  modal(
    "修改保留期",
    '<div class="grid"><label>请求摘要保留天数（1–365）<input name="request_days" type="number" min="1" max="365" value="' +
      esc(ret.config?.request_days ?? 7) +
      '" required></label><label>风险与复测保留天数（1–365）<input name="risk_days" type="number" min="1" max="365" value="' +
      esc(ret.config?.risk_days ?? 90) +
      '" required></label></div>',
    "保存",
    async (v) => {
      await api("delivery/retention", {
        config: { request_days: +v.request_days, risk_days: +v.risk_days },
      });
      dlg.close();
      await deliveryRefresh("保留期配置已保存");
    },
  );
}
function deliveryLifecycleForm() {
  modal(
    "模拟通知生命周期事件",
    '<div class="grid"><label>事件指纹<input name="fingerprint" required placeholder="fp-demo-1"></label>' +
      '<label>项目<input name="project" value="' + esc(dlvState.project || "") + '"></label>' +
      '<label>类别<input name="category" value="风险"></label><label>环境<input name="env" placeholder="production"></label>' +
      '<label>级别<select name="severity"><option value="warning">warning</option><option value="critical">critical</option><option value="info">info</option></select></label>' +
      '<label>状态<select name="status"><option value="firing">firing</option><option value="resolved">resolved</option></select></label>' +
      '<label class="full">摘要<input name="summary" maxlength="300"></label>' +
      '<label>目标<input name="target"></label><label>证据状态<input name="evidence_status" value="证据待核对"></label>' +
      '<label class="full">报告链接<input name="report_link" value="#/delivery/acceptance"></label></div>',
    "发送",
    async (v) => {
      const res = await api("delivery/notify/lifecycle", {
        fingerprint: v.fingerprint.trim(),
        project: v.project || "",
        category: v.category || "风险",
        env: v.env || "",
        severity: v.severity,
        status: v.status,
        summary: v.summary || v.fingerprint,
        target: v.target || "",
        evidence_status: v.evidence_status || "",
        report_link: v.report_link || "#/reports",
      });
      dlvState.lifecycle = res;
      dlg.close();
      await deliveryRefresh("生命周期：" + (res.lifecycleLabel || res.lifecycle));
    },
  );
}
function deliveryProbePlanForm() {
  modal(
    "真实探测计划（官方 CDN 节点 / 已登记业务域名）",
    '<div class="grid"><label>模式<select name="mode"><option value="cdn">CDN 节点</option><option value="domain">业务域名直连</option></select></label>' +
      '<label>项目<input name="project" required value="' +
      esc(dlvState.project || projectChoices()[0] || "") +
      '"></label><label>授权编号<input name="authorization_id" required placeholder="AUTH-..."></label>' +
      '<label>目标域名<input name="target" required placeholder="shop.example.org"></label>' +
      '<label>关联资产 ID（业务域名模式必填）<input name="asset_id" placeholder="a-..."></label>' +
      '<label>CDN 节点 IP（逗号，可空，留空从官方地址池选择）<input name="edge_ips"></label>' +
      '<label>CDN 厂商（逗号，可空）<input name="vendors" placeholder="cloudflare"></label>' +
      '<label>路径<input name="path" value="/"></label><label>注入头（逗号，可空）<input name="headers" placeholder="X-Forwarded-For"></label>' +
      '<label>节点上限<input name="limit" type="number" min="1" max="8" value="1"></label></div>' +
      '<p class="note">仅 GET，不跟随重定向；节点必须命中官方 CDN 地址池或已登记业务域名（拒私网/回环/云元数据）；发现内网地址立即停止整批；每次请求前重验授权。</p>',
    "生成计划",
    async (v) => {
      const payload = {
        mode: v.mode,
        project: v.project.trim(),
        authorization_id: v.authorization_id.trim(),
        target: v.target.trim(),
        asset_id: v.asset_id.trim(),
        edge_ips: v.edge_ips
          .split(/[\s,，]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        vendors: v.vendors
          .split(/[\s,，]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        headers: v.headers
          .split(/[\s,，]+/)
          .map((x) => x.trim())
          .filter(Boolean),
        path: v.path.trim() || "/",
        limit: +v.limit || 1,
      };
      const plan = await api("delivery/real-probe/plan", payload);
      dlvState.plan = plan;
      dlvState.probeResult = null;
      dlg.close();
      await deliveryRefresh("已生成探测计划 " + plan.plan_id + "（节点 " + (plan.edges || []).length + "）");
    },
  );
}
async function deliveryProbeExecute() {
  if (!$("#probeConfirm")?.checked)
    throw Error("请先勾选确认已获授权并理解探测影响");
  const plan = dlvState.plan;
  if (!plan) throw Error("请先生成探测计划");
  const res = await api("delivery/real-probe/execute", { plan, confirm: true });
  dlvState.probeResult = res;
  await deliveryRefresh("探测完成：发送 " + (res.summary?.requestsSent ?? 0) + " 次，结论 " + (res.summary?.decision || ""));
}
async function deliveryProbeDetail(rid) {
  const d = await api("delivery/real-probe/runs/" + encodeURIComponent(rid));
  const reqRows = (d.requests || []).map((r) => [
    "#" + r.id,
    esc(r.method || "GET"),
    esc(r.edge_ip || r.host || ""),
    esc(r.host || ""),
    esc(r.path || ""),
    r.status == null ? "无响应" : r.status,
    r.reflected ? badge("反射", "amber") : "否",
    esc(r.error || ""),
    '<div class="riskText">' + esc(JSON.stringify(r.evidence || {})) + "</div>",
  ]);
  modal(
    "真实探测运行 #" + d.id + " · " + d.target,
    '<div class="info">状态 ' +
      deliveryBadge(d.state) +
      " · 授权 " +
      esc(d.authorization_id || "") +
      " · 已确认 " +
      (d.confirm ? "是" : "否") +
      " · 结论 " +
      esc(d.summary?.decision || "") +
      " · 停止原因 " +
      esc(d.summary?.stopReason || "无") +
      " · 确认来源 " +
      esc(d.summary?.confirmedSource || "none") +
      "</div>" +
      (reqRows.length
        ? table(["请求", "方法", "节点", "Host", "路径", "状态", "反射", "错误", "证据"], reqRows)
        : '<p class="note">该计划尚未执行或未发送请求。</p>'),
  );
}
function deliveryCapacityForm() {
  modal(
    "运行容量验收",
    '<div class="grid"><label>档位（逗号分隔）<input name="tiers" value="100,300,500" required></label>' +
      '<label>持续小时（0 表示单轮快速验证）<input name="hours" type="number" min="0" max="24" step="0.01" value="0"></label>' +
      '<label>或持续秒数（可空）<input name="duration_seconds" type="number" min="0" max="86400"></label>' +
      '<label class="check"><input type="checkbox" name="require_24h" checked> 要求最高档持续 24 小时才算通过</label>' +
      '<label class="check"><input type="checkbox" name="isolated" checked> 使用隔离子进程运行</label></div>' +
      '<p class="note">24 小时长跑建议在目标机器使用 CLI `tests/benchmark.py --hours 24`；验收会记录 CPU、内存、磁盘增长、队列延迟、页面响应、漏报与重复记录。</p>',
    "开始运行",
    async (v) => {
      const tiers = v.tiers
        .split(/[\s,，]+/)
        .map((x) => parseInt(x, 10))
        .filter((x) => x > 0);
      const payload = {
        tiers,
        require_24h: !!v.require_24h,
        isolated: !!v.isolated,
      };
      if (v.duration_seconds) payload.duration_seconds = +v.duration_seconds;
      else payload.hours = +v.hours || 0;
      const res = await api("delivery/capacity", payload);
      dlg.close();
      await deliveryRefresh("容量验收完成：" + (res.state || "已记录") + "，未达标 " + ((res.unmet || []).length));
    },
  );
}
async function deliveryAction(action, id) {
  if (action === "deliveryOpen") {
    openPage(14, id || "onboard");
    render();
    return;
  }
  if (action === "deliveryTab") {
    openPage(14, id);
    render();
    return;
  }
  if (action === "deliveryPreview") return deliveryPreviewForm();
  if (action === "deliveryPreviewClear") {
    dlvState.preview = null;
    return deliveryRefresh("已清除预览");
  }
  if (action === "deliveryStartScan") return deliveryStartScan();
  if (action === "deliverySelection") return deliverySelectionRun();
  if (action === "deliveryJob") return deliveryJobAction(id);
  if (action === "deliveryIntelRecompute") {
    const res = await api("delivery/intel/recompute", { project: dlvState.project });
    await deliveryRefresh("已重算匹配快照：新增 " + (res.diff?.addedCount ?? 0) + "，变化 " + (res.diff?.changedCount ?? 0));
    return;
  }
  if (action === "deliveryIntelCustom") return deliveryIntelCustomForm();
  if (action === "deliveryIntelHistory") return deliveryIntelHistoryForm();
  if (action === "deliveryFromFinding") return deliveryFromFindingForm();
  if (action === "deliveryDisposition") return deliveryDispositionForm(id || "");
  if (action === "deliveryCaseNew") return deliveryCaseNewForm();
  if (action === "deliveryCaseDetail") {
    const res = await api("delivery/cases?id=" + encodeURIComponent(id));
    const c = res.card || {};
    const body = c.body || {};
    modal(
      "用例卡 #" + c.id + " · " + (c.case_code || "") + " v" + (c.version || ""),
      '<div class="info">' +
        esc(c.title || body.title || "") +
        " · 资产 " +
        esc(c.asset_id || "") +
        " · 状态 " +
        esc(c.state || "") +
        "</div>" +
        table(
          ["字段", "内容"],
          Object.entries(body).map(([k, v]) => [
            esc(k),
            '<div class="riskText">' +
              esc(typeof v === "string" ? v : JSON.stringify(v)) +
              "</div>",
          ]),
        ),
    );
    return;
  }
  if (action === "deliveryReqView") {
    dlvState.reqView = id === "latest" ? "latest" : "runtime";
    return deliveryRefresh();
  }
  if (action === "deliveryReqAdd") return deliveryRequestAddForm();
  if (action === "deliveryLink") return deliveryLinkForm(id || "");
  if (action === "deliveryExportGo") {
    dlvState.exportKind = $("#deliveryExportKind")?.value || "project";
    dlvState.exportFormat = $("#deliveryExportFormat")?.value || "json";
    return deliveryExportLink();
  }
  if (action === "deliverySchedNew") return deliverySchedNewForm();
  if (action === "deliverySchedAct") {
    const [sid, act] = String(id).split(":");
    await api("delivery/schedules/action", { id: +sid, action: act });
    return deliveryRefresh("调度 #" + sid + " 已执行 " + act);
  }
  if (action === "deliveryLimitsEdit") return deliveryLimitsForm();
  if (action === "deliveryRetentionEdit") {
    const ret = await api("delivery/retention");
    dlvState.retention = ret;
    return deliveryRetentionForm();
  }
  if (action === "deliveryRetentionCleanup") {
    const res = await api("delivery/retention", { cleanup: true });
    return deliveryRefresh("清理完成：删除 " + (res.total ?? 0) + " 条过期记录");
  }
  if (action === "deliveryLifecycle") return deliveryLifecycleForm();
  if (action === "deliveryProbePlan") return deliveryProbePlanForm();
  if (action === "deliveryProbeRun") return deliveryProbeExecute();
  if (action === "deliveryProbeDetail") return deliveryProbeDetail(id);
  if (action === "deliveryCapacityRun") return deliveryCapacityForm();
  throw Error("未知操作：" + action);
}
