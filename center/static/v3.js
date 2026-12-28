"use strict";
// v3 platform console: authorization ledger, engine registry, CVE library,
// recon/CDN-XFF assessment, AI assist, campaigns and config releases.
let v3State = { overview: null, assess: null, recon: null, probe: null, batch: null, cvePayloads: null, cveProbe: null, cveCoverage: null, cveDrafts: [], cveSweep: null, tab: "access" };
const v3Names = {
  pending_review: ["待人工复核", "amber"],
  returned: ["退回补证", "amber"],
  dismissed: ["已排除", ""],
  pending: ["待审批", "amber"],
  approved: ["已批准", "green"],
  rejected: ["已拒绝", "red"],
  planned: ["待启动", "blue"],
  running: ["执行中", "blue"],
  completed: ["已完成", "green"],
  stopped: ["已停止", "amber"],
  needs_authorization: ["需要授权", "amber"],
  reviewed: ["已复核", "green"],
  draft: ["草稿", "amber"],
  published: ["已发布", "green"],
  suggested: ["AI 建议，未验证", "amber"],
  accepted: ["已采纳", "green"],
  production: ["生产", "red"],
  staging: ["预发", "blue"],
  lab: ["隔离靶场", "amber"],
  disabled: ["已禁用", "red"],
  report_import: ["仅导入报告", "amber"],
  sandboxed_active: ["沙箱主动执行", "green"],
  not_tested: ["未测试", ""],
  inferred: ["推断", "blue"],
  observed: ["已观测", "blue"],
  confirmed: ["已确认", "red"],
  not_reproduced: ["未复现", "green"],
  needs_evidence: ["证据不足", "amber"],
  no_evidence: ["没有证据", ""],
  no_differential: ["无差异", "green"],
  observed_differential: ["观测到差异", "amber"],
  xff_spoofable: ["XFF 可被伪造", "red"],
  not_spoofable: ["XFF 不可伪造", "green"],
  xff_reflection_candidate: ["响应反射注入值（待确认）", "amber"],
  verified: ["已验证", "green"],
  insufficient: ["证据不足", "amber"],
  not_covered: ["未覆盖", ""],
  exposed: ["SBOM 命中资产", "red"],
  kev: ["KEV 已知利用", "amber"],
  epss_high: ["高 EPSS", "blue"],
  other: ["其余", ""],
  skipped: ["跳过", ""],
  origin_isolation_candidate: ["源站疑似已隔离", "green"],
  origin_exposure_candidate: ["源站疑似暴露", "red"],
};
const v3Badge = (key) => badge(...(v3Names[key] || [key || "—", ""]));

const v3Role = () => me?.role || "viewer";
const v3Can = (perm) => (v3State.overview?.permissions || []).includes("*") || (v3State.overview?.permissions || []).includes(perm);
const v3Json = (text, label) => {
  try {
    const value = JSON.parse(text || "{}");
    if (!value || typeof value !== "object" || Array.isArray(value)) throw Error("need object");
    return value;
  } catch (e) {
    throw Error(label + " 必须是合法 JSON 对象");
  }
};
function v3ProjectField(selected, required = true) {
  const names = projectChoices();
  const current = names.includes(selected) ? selected : names[0] || "";
  const empty = names.length
    ? options(names, current)
    : '<option value="">还没有项目，请先到「项目与域名」建立</option>';
  return (
    '<label>项目<select name="project"' +
    (required ? " required" : "") +
    ">" +
    (required ? "" : '<option value="">不限项目</option>') +
    empty +
    "</select></label>"
  );
}
const v3Lines = (text) =>
  String(text || "")
    .split(/[\n,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);

function v3AuthTable(d) {
  const rows = (d.authorizations || []).map((a) => [
    esc(a.id),
    esc(a.project),
    v3Badge(a.environment),
    (a.targets || []).join(",") === "*"
      ? "整个项目"
      : '<div class="riskText">' + esc((a.targets || []).join(", ")) + "</div>",
    esc(a.written_ref),
    esc(a.approved_by),
    tm(a.expires_at),
    v3Role() === "admin" ? link("撤销", "v3RevokeAuth", a.id) : "",
  ]);
  const body = rows.length
    ? table(["授权编号", "项目", "环境", "白名单", "书面依据", "审批人", "到期", "操作"], rows)
    : '<p class="note">暂无生效授权。授权按项目生效，覆盖该项目里已登记的全部域名。</p>';
  return panel(
    "授权台账与分级门禁（L1 导入 / L2 授权探测 / L3 复现直接放行）",
    body,
    v3Role() === "admin" ? btn("登记授权", "v3NewAuth", "", "primary") : "",
  );
}

function v3L3Table(d) {
  const items = d.l3_requests || [];
  const canDecide = ["admin", "approver"].includes(v3Role());
  const rows = items.map((r) => [
    "#" + r.id,
    esc(r.authorization_id),
    esc(r.target),
    esc(r.action),
    esc(r.requested_by),
    v3Badge(r.state),
    r.approvers + "/2",
    canDecide && r.state === "pending"
      ? link("同意", "v3L3Approve", r.id) + " " + link("拒绝", "v3L3Reject", r.id)
      : tm(r.expires_at),
  ]);
  return panel(
    "L3 逐次审批（历史与手工请求；双人确认，申请人不得自批）",
    rows.length
      ? table(["请求", "授权", "目标", "动作", "申请人", "状态", "已批准", "操作"], rows)
      : '<p class="note">暂无 L3 审批请求。PoC/组合复现/利用框架均已直接放行；L3 审批请求仅作历史与手工记录。</p>',
  );
}

function v3CampaignPanel(d) {
  const items = d.campaigns || [];
  const role = v3Role();
  const creator = ["admin", "security_analyst"].includes(role);
  const rows = items.map((c) => [
    esc(c.campaign_id),
    esc(c.project),
    c.target === "*" ? "整个项目" : esc(c.target),
    v3Badge(c.state),
    c.review_state === "pending" ? badge("待复核") : v3Badge(c.review_state),
    tm(c.created),
    (creator && c.state === "planned" ? link("启动", "v3CampaignStart", c.campaign_id) + " " : "") +
      (creator && c.state === "running"
        ? link("停止", "v3CampaignStop", c.campaign_id) + " " + link("完成并出报告", "v3CampaignComplete", c.campaign_id)
        : "") +
      (["admin", "approver"].includes(role) && c.state === "completed" && c.review_state === "pending"
        ? link("复核通过", "v3CampaignReview", c.campaign_id)
        : ""),
  ]);
  return panel(
    "完整 Campaign 编排（绑定授权、范围白名单、停止条件与不可变报告）",
    rows.length
      ? table(["编号", "项目", "目标", "状态", "复核", "创建时间", "操作"], rows)
      : '<p class="note">暂无 Campaign。创建前必须存在对应项目的有效授权，目标不在白名单会被拒绝。</p>',
    creator ? btn("创建 Campaign", "v3NewCampaign", "", "primary") : "",
  );
}

function v3ReleasePanel(d) {
  const items = d.releases || [];
  const role = v3Role();
  const drafter = ["admin", "security_analyst", "operator"].includes(role);
  const rows = items.map((r) => [
    "#" + r.id,
    esc(r.kind),
    esc(r.project || "全部"),
    v3Badge(r.state),
    "r" + (r.revision || 0),
    esc(r.author),
    esc(r.approver || "—"),
    tm(r.published_ts || 0),
    (["admin", "approver"].includes(role) && r.state === "draft" ? link("审批", "v3ReleaseApprove", r.id) + " " : "") +
      (["admin", "operator"].includes(role) && r.state === "approved" ? link("发布", "v3ReleasePublish", r.id) + " " : "") +
      (["admin", "operator"].includes(role) && r.state === "published" ? link("回滚", "v3ReleaseRollback", r.id) : ""),
  ]);
  return panel(
    "配置发布与回滚（草稿 → 审批 → 发布快照 → 回滚）",
    rows.length
      ? table(["记录", "类型", "项目", "状态", "版本", "起草", "审批", "发布时间", "操作"], rows)
      : '<p class="note">暂无发布记录。起草人不能自批，发布前必须完成审批。</p>',
    drafter ? btn("新建草稿", "v3NewDraft", "", "primary") : "",
  );
}

function v3RegistryPanel(d) {
  const tools = d.tools || [];
  const audit = d.registry || {};
  const idle = tools.filter((t) => t.effective_mode === "disabled").length;
  const rows = tools.map((t) => [
    esc(t.id),
    esc(t.name),
    esc(v3Names[t.execution_mode]?.[0] || t.execution_mode),
    v3Badge(t.effective_mode),
    esc(t.gate),
    esc((t.capabilities || []).join(", ")),
    t.verification_issues?.length ? badge("待核验版本/摘要", "amber") : badge("已核验", "green"),
  ]);
  const summary =
    '<p class="note">注册表共 ' +
    esc(audit.tools ?? tools.length) +
    " 款引擎，能力矩阵 " +
    esc(audit.capabilities ?? 0) +
    " 项，其中 " +
    idle +
    " 款当前禁用；未核验版本锁/制品摘要的主动引擎自动降级或禁用（fail-closed）。</p>";
  return panel(
    "引擎注册表与能力矩阵",
    summary + table(["引擎", "名称", "声明模式", "生效模式", "门禁", "能力", "核验"], rows),
    btn("技能组合复现", "v3Tab", "replay"),
  );
}

const canReplay = () => ["admin", "security_analyst"].includes(v3Role());
const replayAssetOptions = () => state.assets.map((a) =>
  '<option value="' + esc(a.id) + '"' + ">" +
  esc([a.project, a.env, a.target, a.job].filter(Boolean).join(" · ")) + "</option>").join("");

function v3ReplayPanel(d) {
  const runs = (d.replays || []).map((r) => [
    "#" + r.id, tm(r.ts), esc(r.project), esc(r.target), esc(r.title), v3Badge(r.conclusion), esc(r.actor),
    link("查看", "v3ReplayDetail", r.id) + (canReplay() ? link("重新回放", "v3ReplayAgain", r.id) : ""),
  ]);
  const presets = (d.chains || []).map((c) => [
    esc(c.title), '<div class="riskText">' + esc(c.steps.map((k) => d.replay_skills[k] || k).join(" → ")) + "</div>",
    (canReplay() ? btn("选择资产回放", "v3ReplayNew", c.id) : "只读") + reviewButtons(d, c.id),
  ]);
  return panel("技能组合复现",
    '<p class="note">按顺序回放同一资产的本地证据，不向资产发送请求。各步独立核对，缺少记录会标为未测试。</p>' +
    (presets.length ? table(["预设组合", "回放顺序", "操作"], presets) : ""),
    canReplay() ? btn("自定义组合", "v3ReplayNew", "", "primary") : "") +
    panel("最近 30 次回放", runs.length ?
      table(["编号", "回放时间", "项目", "资产", "组合", "结论", "操作人", "操作"], runs) :
      '<p class="note">暂无记录。完成回放后可在这里查看每一步的依据，或用最新数据重新回放。</p>');
}

function v3ReplayResult(r) {
  const steps = r.steps.map((s, i) => [
    i + 1, esc(s.label), ...(r.previous_id ? [v3Badge(s.previous_state)] : []), v3Badge(s.state), esc(s.evidence_refs.join(", ")), tm(s.ts),
    '<div class="riskText">' + esc(s.note) + "</div>",
  ]);
  modal("离线回放 #" + r.run_id,
    "<p>" + esc([r.project, r.target, tm(r.ts), r.actor].join(" · ")) + "</p>" +
    "<p>" + v3Badge(r.conclusion) + " " + esc(r.statement) + "</p>" +
    '<div class="replayFlow">' + r.steps.map((s, i) =>
      (i ? '<span aria-hidden="true">→</span>' : "") + badge(s.label, s.state === "observed" ? "blue" : "amber")
    ).join("") + "</div>" +
    table(["步骤", "技能", ...(r.previous_id ? ["上次 #" + r.previous_id] : []), "本次结果", "证据编号", "记录时间", "说明"], steps) +
    "<p>仅核对本地记录。本次未执行扫描或漏洞利用。</p>", "", null, "wide");
}

function v3ReplayForm(chain, previous) {
  if (!state.assets.length) throw Error("请先在「项目与域名」中登记资产");
  const skills = v3State.overview.replay_skills;
  const refs = previous ? previous.steps.map((s) => s.ref) : chain ? [...chain.steps] : ["baseline", "xff_log"];
  const fixed = !!(previous || chain);
  if (previous && !state.assets.some((a) => a.id === previous.asset_id &&
      a.target === previous.target && a.project === previous.project)) throw Error("原资产已经移除或变更");
  modal(previous ? "重新回放 #" + previous.run_id : chain ? "预设组合回放" : "自定义技能组合",
    (previous ? "<p>" + esc(previous.project + " · " + previous.target) + "</p>" :
      '<label>项目与资产<select name="asset_id" required><option value="">请选择资产</option>' +
      replayAssetOptions() + "</select></label>") +
    "<p>" + (fixed ? "按原顺序读取最新记录，保留历史回放。" : "选择 2 至 8 个不同的技能，可调整回放顺序。") +
    "全程只读本地证据。</p>" +
    '<div id="replaySteps"></div>', "开始回放", async (v) => {
      const payload = previous ? {previous_id: previous.run_id}
        : chain ? {asset_id: v.asset_id, chain_id: chain.id} : {asset_id: v.asset_id, steps: refs};
      const result = await api("cve-poc/chains/replay", payload);
      v3State.tab = "replay";
      v3ReplayResult(result);
      await v3Page();
    });
  const host = $("#replaySteps");
  function draw() {
    const control = (key, title) => '<button type="button" data-move="' + key + '">' + title + "</button>";
    host.innerHTML = refs.map((ref, i) =>
      '<div class="replayRow" data-index="' + i + '"><b>' + (i + 1) + "</b>" +
      (fixed ? "<span>" + esc(skills[ref] || ref) + "</span>" :
        '<select aria-label="技能 ' + (i + 1) + '">' + Object.entries(skills)
          .filter(([k]) => k === ref || !refs.includes(k))
          .map(([k, label]) => '<option value="' + esc(k) + '"' + (k === ref ? " selected" : "") + ">" + esc(label) + "</option>")
          .join("") + "</select>" + (i ? control("up", "上移") : "") +
        (i < refs.length - 1 ? control("down", "下移") : "") +
        (refs.length > 2 ? control("remove", "移除") : "")) + "</div>"
    ).join("") + (!fixed && refs.length < Math.min(8, Object.keys(skills).length) ? control("add", "添加步骤") : "");
  }
  host.onchange = (e) => {
    refs[+e.target.closest(".replayRow").dataset.index] = e.target.value;
    draw();
  };
  host.onclick = (e) => {
    const move = e.target.dataset.move;
    if (!move) return;
    if (move === "add") refs.push(Object.keys(skills).find((k) => !refs.includes(k)));
    else {
      const i = +e.target.closest(".replayRow").dataset.index;
      const [ref] = refs.splice(i, 1);
      if (move !== "remove") refs.splice(i + (move === "up" ? -1 : 1), 0, ref);
    }
    draw();
  };
  draw();
}

function v3CvePanel(d) {
  const cve = d.cve || {};
  const items = cve.items || [];
  const rows = items.map((c) => [
    esc(c.id),
    esc(c.title || c.component),
    esc(c.gate),
    esc(c.verification_level || "—"),
    badge(c.poc_available ? "PoC 可用" : "仅 L2 检测", c.poc_available ? "amber" : "blue"),
    c.complete ? badge("结构完整", "green") : badge("缺: " + (c.missing || []).join(","), "red"),
    '<span class="mono">' + esc(c.payload_count ?? 0) + '</span> ' + btn("探测载荷", "v3CvePayloads", c.id),
    reviewButtons(d, c.id, true) || "只读",
  ]);
  const chains = (d.chains || []).map((c) => [
    esc(c.id),
    esc(c.title),
    '<div class="riskText">' + esc((c.steps || []).join(" → ")) + "</div>",
    (canReplay() ? btn("离线回放", "v3ReplayNew", c.id) : "只读") + reviewButtons(d, c.id),
  ]);
  const integrity = cve.integrity || {};
  return panel(
    "CVE 复现库与组合链",
    '<p class="note">已收录 ' +
      esc(cve.count ?? items.length) +
      " 条 CVE，完整性校验 " +
      (integrity.ok ? badge("索引可读", "green") : badge("索引异常", "red")) +
      "。整库不再在这一页逐条展开。</p>" +
      (d.chain_errors || []).map(e=>'<p class="info danger">已跳过无效组合 '+esc(e)+'</p>').join("") +
      (rows.length
        ? table(["CVE", "标题/组件", "门禁", "验证级别", "PoC", "目录完整性", "探测载荷", "操作"], rows)
        : '<p class="note">复现库 ' + esc(cve.count ?? 0) + " 条。打开本页不再扫描和渲染全部 CVE，页面可以正常进入。</p>") +
      v3CveCoveragePanel() +
      v3CvePayloadPanel() +
      "<h3 class=\"inset\">组合链（离线证据回放）</h3>" +
      (chains.length ? table(["链", "标题", "步骤", "操作"], chains) : '<p class="note">暂无组合链。</p>'),
  ) + (labOptions(d).length ? labPanel(d) : "");
}

function v3CveCoveragePanel() {
  const cov = v3State.cveCoverage;
  const drafts = v3State.cveDrafts || [];
  const canManage = ["admin", "security_analyst"].includes(v3Role());
  let html = "";
  if (cov) {
    const intel = cov.intel || {};
    const lib = cov.library || {};
    const d = cov.drafts || {};
    const gapRows = (cov.gaps || []).slice(0, 20).map((g) => [
      esc(g.cve),
      '<div class="riskText">' + esc(g.title || "") + "</div>",
      v3Badge(g.priority),
      esc(g.kev ? "是" : "否"),
      esc(g.epss ?? 0),
      g.in_library ? badge("已收录", "green") : badge("未收录", ""),
      g.draft_pending ? badge("待复核草稿", "amber") : badge("无模板", ""),
    ]);
    const draftRows = drafts.map((item) => [
      "#" + item.id,
      esc(item.cve_id),
      '<div class="riskText">' + esc(item.title || item.template_id) + "</div>",
      '<div class="riskText mono">' + esc(item.template_path || "") + "</div>",
      esc(item.severity || "—"),
      item.lab_status ? badge(item.lab_status, item.lab_status === "passed" ? "green" : "amber") : "",
      canManage
        ? btn("批准", "v3CveReviewApprove", item.id, "primary") + " " + btn("拒绝", "v3CveReviewReject", item.id)
        : "只读",
    ]);
    html +=
      '<div class="pad"><h3>模板复用与 CVE 覆盖率（§5.2）</h3>' +
      '<p class="note">漏洞情报 CVE ' +
      esc(intel.total ?? 0) +
      " 条，已批准只读探测载荷覆盖 " +
      esc(intel.with_approved_payload ?? 0) +
      " 条（" +
      esc(((intel.coverage_ratio || 0) * 100).toFixed(1)) +
      "%）；KEV " +
      esc(intel.kev ?? 0) +
      "，命中资产 SBOM " +
      esc(intel.exposed ?? 0) +
      "；复现库 " +
      esc(lib.cves ?? 0) +
      " 条；待复核草稿 " +
      esc(d.draft ?? 0) +
      " 条。</p>" +
      (gapRows.length
        ? "<h4>未覆盖缺口（按 SBOM 命中 → KEV → 高 EPSS 排序，共 " +
          esc(cov.gap_total ?? 0) +
          " 条）</h4>" +
          table(["CVE", "标题", "优先级", "KEV", "EPSS", "复现库", "草稿"], gapRows)
        : '<p class="note">情报库暂无未覆盖 CVE（或尚未同步情报）。</p>') +
      (draftRows.length
        ? "<h4>待人工复核的 Nuclei 模板草稿（" + esc(draftRows.length) + "）</h4>" +
          table(["草稿", "CVE", "模板标题", "模板路径", "严重度", "靶场回归", "操作"], draftRows)
        : '<p class="note">暂无待复核草稿。导入的 Nuclei 模板先作为草稿保存，经人工复核 + 靶场回归后才写入复现库并允许执行。</p>') +
      "</div>";
  }
  const buttons =
    (canManage ? btn("导入 Nuclei 模板", "v3CveImportOpen", "", "primary") + " " : "") +
    (canManage && drafts.length ? btn("一键批量核准草稿", "v3CveApproveAll", "") + " " : "") +
    (canManage ? btn("CVE全量", "v3CveSweep", "", "primary") + " " : "") +
    btn("加载覆盖率与草稿", "v3CveCoverage", "");
  return (
    '<div class="pad"><h3>Nuclei 模板复用（人工复核 + 靶场回归）</h3>' +
    '<p class="note">复用已核验的开源 Nuclei 模板：只接受只读 GET/HEAD/OPTIONS、无 OOB 回调、无攻击载荷列表的模板；AI 与代码不自动生成利用 payload，不为凑数造脚本。<b>一键批量核准</b>把只读检测草稿经人工确认后批量写入复现库，<b>CVE全量</b>按项目把已核准 CVE 分布探测，不附带基础检查。白帽交叉在分层扫描的项目页单独发起。</p>' +
    v3SweepStatus() +
    buttons +
    "</div>" +
    html
  );
}

async function v3LoadCveCoverage() {
  const cov = await api("cve-poc/coverage?gap_limit=20");
  const drafts = await api("cve-poc/import/drafts?state=draft&limit=30");
  v3State.cveCoverage = cov;
  v3State.cveDrafts = drafts.drafts || [];
  try {
    v3State.cveSweep = (await api("cve-poc/sweep/status")).sweep || null;
  } catch (e) {
    v3State.cveSweep = null;
  }
}

function v3SweepStatus() {
  const s = v3State.cveSweep;
  if (!s) return "";
  const running = s.state === "active";
  const pct = s.total ? Math.round((s.done / s.total) * 100) : 100;
  const next =
    running && s.next_due
      ? "，下一次约 " + new Date(s.next_due * 1000).toLocaleString()
      : "";
  return (
    '<p class="note">最近一次一键探测 · 项目 <b>' +
    esc(s.project || "—") +
    "</b>：" +
    badge(
      running ? "进行中" : s.state === "done" ? "已完成" : s.state,
      running ? "blue" : s.state === "done" ? "green" : "amber",
    ) +
    "　CVE 探测 " +
    esc(s.done ?? 0) +
    " / " +
    esc(s.total ?? 0) +
    "（" +
    esc(pct) +
    "%）　观测候选 " +
    esc(s.observed ?? 0) +
    "　窗口 " +
    esc(s.window_hours ?? 0) +
    "h" +
    esc(next) +
    (running && ["admin", "security_analyst"].includes(v3Role())
      ? " " + link("停止", "v3CveSweepStop", s.id)
      : "") +
    "</p>"
  );
}

function v3CvePayloadPanel() {
  const data = v3State.cvePayloads;
  const probe = v3State.cveProbe;
  let html = "";
  if (data) {
    const items = (data.payloads || []).map((p) => [
      esc(p.id),
      esc(p.kind),
      esc(p.gate + " / " + p.mode),
      p.safe ? badge("安全", "green") : badge("需 L3", "amber"),
      '<div class="riskText">' + esc(p.description || "") + "</div>",
      (p.validation?.ok ? badge("校验通过", "green") : badge("校验失败: " + (p.validation?.errors || []).join(","), "red")) +
        " " + esc(p.source || ""),
    ]);
    html +=
      '<div class="pad"><h3>每个 CVE 对应的探测载荷 · ' +
      esc(data.cve || "") +
      "</h3>" +
      (items.length
        ? table(["载荷编号", "类型", "门禁/模式", "安全性", "说明", "校验"], items)
        : '<p class="note">该 CVE 暂无可用的探测载荷。</p>') +
      '<p class="note">载荷均携带 atlasec-&lt;token&gt; 唯一安全标记；L2 仅执行只读探测（GET/HEAD/OPTIONS 或 TLS ClientHello），不执行利用、不自动确认，命中只记为 observed 候选。</p>' +
      (["admin", "security_analyst"].includes(v3Role())
        ? btn("生成探测计划", "v3CveProbePlan", data.cve || "", "primary")
        : "") +
      "</div>";
  }
  if (probe) {
    const plan = probe.plan || {};
    const result = probe.result;
    const rows = (plan.payloads || []).map((p) => [
      esc(p.id),
      esc(p.kind),
      esc(p.gate + " / " + p.mode),
      '<div class="riskText mono">' + esc(p.marker || "") + "</div>",
      '<div class="riskText">' + esc(JSON.stringify(p.request || {}).slice(0, 160)) + "</div>",
    ]);
    html +=
      '<div class="pad"><h3>探测计划 · ' +
      esc(plan.cve || "") +
      " · " +
      esc(plan.target || "") +
      "</h3><p>门禁 " +
      esc(plan.gate || "") +
      "，授权 " +
      (plan.allowed ? badge("允许", "green") : badge("拒绝: " + (plan.reasons || []).join(","), "red")) +
      "，载荷 " +
      esc(plan.payload_count ?? (plan.payloads || []).length) +
      " 条。</p>" +
      (rows.length ? table(["载荷", "类型", "门禁/模式", "安全标记", "请求模板"], rows) : "") +
      (result
        ? "<p>执行结果：" +
          v3Badge(result.state) +
          "，发送 " +
          esc(result.sent ?? 0) +
          " 次，观测候选 " +
          esc(result.observed ?? 0) +
          "，停止原因 " +
          esc(result.stop_reason || "—") +
          "</p>"
        : plan.allowed
          ? btn("执行 L2 探测（需确认）", "v3CveProbeRun", "", "primary")
          : "") +
      "</div>";
  }
  return html;
}

function v3AssessPanel(d) {
  const routes = d.routes || [];
  const rec = v3State.recon;
  const assess = v3State.assess;
  let html =
    '<div class="pad"><p>发现与边界评估基于离线观测：不发起真实请求，不自动扩面，发现内部地址即停止。' +
    "子域与接口候选默认待审核。</p></div>";
  if (routes.length)
    html += table(
      ["项目", "目标", "候选路由", "待审核"],
      routes.map((r) => [esc(r.project), esc(r.target), esc(r.total), esc(r.pending)]),
    );
  else html += '<p class="note">暂无接口发现记录。使用「多级接口发现」生成候选或按观测分类。</p>';
  if (rec)
    html +=
      '<div class="pad"><h3>最近发现规划（' +
      esc(rec.target || "") +
      "）</h3><p>L0–L" +
      esc(rec.max_level ?? "") +
      " 种子 " +
      esc((rec.seeds || []).length) +
      " 条，子域候选 " +
      esc((rec.subdomains || []).length) +
      " 条；自动扩面：" +
      (rec.auto_expanded ? "是" : "否") +
      "。</p></div>";
  if (assess)
    html +=
      '<div class="pad"><h3>最近边界评估（' +
      esc(assess.asset || "") +
      "）</h3><p>源站：" +
      v3Badge(assess.origin?.conclusion || "not_tested") +
      " XFF：" +
      v3Badge(assess.xff?.conclusion || "not_tested") +
      " 综合：" +
      v3Badge(assess.boundary?.conclusion || "not_tested") +
      "</p>" +
      rawView(assess.report || {}) +
      "</div>";
  const probe = v3State.probe;
  if (probe) {
    const plan = probe.plan || {};
    html +=
      '<div class="pad"><h3>伪造 XFF 主动探测（' +
      esc(plan.target || "") +
      "）</h3><p>计划 " +
      esc(plan.plan_id || "") +
      "：节点 " +
      esc((plan.edges || []).length) +
      " 个，探测头 " +
      esc((plan.cases || []).length) +
      " 项，上限 " +
      esc(plan.limits?.max_requests ?? "") +
      " 次请求；门禁 " +
      (plan.gate?.allowed ? badge("L2 已授权", "green") : badge("已拒绝", "red")) +
      "。</p>" +
      ((plan.edges || []).length
        ? table(
            ["CDN 厂商", "官方网段", "节点（脱敏）"],
            plan.edges.map((e) => [esc(e.label || e.vendor), esc(e.network), esc(e.ip_masked)]),
          )
        : "") +
      (probe.result
        ? "<p>执行结果：" +
          v3Badge(probe.result.conclusion) +
          "，发送 " +
          esc(probe.result.requests_sent) +
          " 次，停止：" +
          (probe.result.stop ? "是（" + esc(probe.result.stop_reason || "") + "）" : "否") +
          "；" +
          esc(probe.result.statement || "") +
          "</p>" +
          rawView({ results: probe.result.results || [] })
        : "") +
      "</div>";
  }
  const batch = v3State.batch || d.xff_batch;
  if (batch) {
    const s = batch.summary || {};
    const rows = (batch.items || []).map((it) => [
      esc(it.domain || ""),
      v3Badge(it.status),
      esc(it.reason_label || it.reason || ""),
      esc(it.cname || "—"),
      esc(it.cdn_vendor || "—"),
      esc((it.edge_nodes || []).length),
      v3Badge(it.conclusion || "not_tested"),
      it.app_adopted === true ? "是" : it.app_adopted === false ? "否" : "未知",
      it.access_decision?.affected === true
        ? badge("已确认影响", "red")
        : it.access_decision?.suspected
        ? badge("疑似影响", "yellow")
        : it.access_decision?.affected === false
        ? badge("未观察到影响", "green")
        : badge("待确认", ""),
      esc(it.requests_sent ?? 0),
    ]);
    html +=
      '<div class="pad"><h3>项目批量真实链路核验（' +
      esc(batch.project || "") +
      " · " +
      esc(batch.batch_id || "") +
      "）</h3><p>已验证 " +
      esc(s.verified ?? 0) +
      " / 证据不足 " +
      esc(s.insufficient ?? 0) +
      " / 未覆盖 " +
      esc(s.not_covered ?? 0) +
      " / 跳过 " +
      esc(s.skipped ?? 0) +
      "，发送 " +
      esc(s.requests_sent ?? 0) +
      " 次；应用采信 " +
      esc(s.spoofable_confirmed ?? 0) +
      "，访问决策确认受影响 " +
      esc(s.access_decision_confirmed ?? 0) +
      "。</p><p class=\"note\">解析归属、历史日志和离线回放不计入真实链路验证；仅「已验证」表示真实 CDN 节点 Host 绑定探测并具备应用证据。</p>" +
      (rows.length
        ? table(["域名", "状态", "原因", "CNAME", "CDN", "节点", "结论", "应用采信", "访问决策", "请求"], rows)
        : '<p class="note">该项目暂无域名。</p>') +
      "</div>";
  }
  return panel(
    "多级接口发现与 CDN / XFF 边界评估",
    html,
    btn("多级接口发现", "v3RunRecon") +
      btn("CDN/XFF 评估", "v3RunAssess", "", "primary") +
      (["admin", "security_analyst"].includes(v3Role()) ? btn("伪造探测（需授权）", "v3ProbePlan") : "") +
      (["admin", "security_analyst"].includes(v3Role()) ? btn("批量真实链路核验", "v3BatchRun", "", "primary") : "") +
      (probe?.plan && !probe.result && ["admin", "security_analyst"].includes(v3Role())
        ? btn("确认执行探测", "v3ProbeRun", "", "primary")
        : ""),
  );
}

function v3AiPanel(d) {
  const configs = d.ai_configs || [];
  const annotations = d.ai_annotations || [];
  const role = v3Role();
  const cfgRows = configs.map((c) => [
    esc(c.project),
    badge(c.enabled ? "已启用" : "已关闭", c.enabled ? "green" : ""),
    esc(c.provider),
    esc(c.model),
    c.allow_external ? "允许外网" : "仅本机",
    esc(c.budget_tokens),
  ]);
  const annRows = annotations.map((a) => [
    "#" + a.id,
    esc(a.project),
    esc(a.task),
    esc(a.model),
    v3Badge(a.status),
    tm(a.ts),
    ["admin", "approver"].includes(role) && a.status === "suggested"
      ? link("采纳", "v3AiAccept", a.id) + " " + link("拒绝", "v3AiReject", a.id)
      : "",
  ]);
  let html =
    '<div class="pad"><p>AI 仅作只读分析助手：外发前脱敏，输出经固定 JSON Schema 校验，建议与正式发现分表存储并标注「AI 建议，未验证」，可完全关闭。</p></div>';
  html += cfgRows.length
    ? table(["项目", "状态", "提供方", "模型", "出网", "Token 预算"], cfgRows)
    : '<p class="note">尚未配置 AI 辅助（默认关闭）。</p>';
  html += "<h3 class=\"inset\">AI 建议与人工审核</h3>";
  html += annRows.length
    ? table(["编号", "项目", "任务", "模型", "状态", "时间", "操作"], annRows)
    : '<p class="note">暂无 AI 建议。</p>';
  return panel(
    "AI 辅助（只读 / 脱敏 / 人工审核 / 可关闭）",
    html,
    ["admin", "security_analyst"].includes(role) ? btn("配置 AI", "v3AiConfig", "", "primary") : "",
  );
}

function v3WeeklyPanel(d) {
  const w = d.weekly || {};
  const days = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
  const last = w.last_result || {};
  return panel(
    "周期报告（周报）",
    '<div class="pad"><p>告警与周报仅支持 WhatsApp 和 Telegram。周报只向「通知路由」中选作默认渠道的接收方入队。关闭实发时仅模拟投递。</p><p>状态：' +
      badge(w.enabled ? "已启用" : "已关闭", w.enabled ? "green" : "") +
      " 模式：" +
      esc(w.mode || "simple") +
      " 时间：" +
      esc(days[w.weekday] || "周一") +
      " " +
      esc(String(w.hour ?? 9).padStart(2, "0") + ":" + String(w.minute ?? 0).padStart(2, "0")) +
      " 渠道：" +
      routeName((w.channels || []).join(",")) +
      " 上次：" +
      esc(last.ts ? tm(last.ts) + "（" + (last.state || "") + "）" : "尚未生成") +
      "</p></div>",
    v3Role() === "admin"
      ? btn("配置周报", "v3Weekly", "", "primary") + " " + btn("立即生成", "v3WeeklyRun", "")
      : "",
  );
}

const v3Panels = {
  access: (d) => v3AuthTable(d) + v3L3Table(d),
  campaign: v3CampaignPanel,
  cve: v3CvePanel,
  replay: v3ReplayPanel,
  lab: labPanel,
  assess: v3AssessPanel,
  release: v3ReleasePanel,
  ai: v3AiPanel,
  notify: v3WeeklyPanel,
  tools: v3RegistryPanel,
};
// Related panels share a tab. v3State.tab may name any panel; its group opens.
const v3Groups = [
  ["access", "tab.v3.access", ["access", "campaign"], (d) => d.authorizations?.length],
  ["cve", "tab.v3.cve", ["cve", "replay", "lab"], (d) => d.cve?.count],
  ["assess", "tab.v3.assess", ["assess"], (d) => d.routes?.length],
  ["release", "tab.v3.release", ["release", "ai", "notify"], (d) => d.releases?.length],
  ["tools", "tab.v3.tools", ["tools"], (d) => d.tools?.length],
];
const v3Group = () => v3Groups.find(([, , list]) => list.includes(v3State.tab)) || v3Groups[0];
function v3Body(d) {
  const down = d.registry?.downgraded?.length || 0,
    [current, , list] = v3Group();
  return (
    '<div class="cards">' +
    kpi("生效授权", d.authorizations?.length || 0, "主动任务必须绑定授权", "", "v3Tab", "access") +
    kpi("任务编排", d.campaigns?.length || 0, "进行中 " + (d.campaigns || []).filter((c) => c.state === "running").length + " 个", "", "v3Tab", "campaign") +
    kpi("CVE 复现库", d.cve?.count ?? 0, "组合链 " + (d.chains || []).length + " 条", "", "v3Tab", "cve") +
    kpi("扫描引擎", d.registry?.tools ?? 0, "待核验或已降级 " + down + " 款", down ? "warn" : "", "v3Tab", "tools") +
    "</div>" +
    tabsBar(
      v3Groups.map(([k, label, , count]) => [k, t(label), count(d) || null]),
      current,
      "v3Tab",
    ) +
    '<div data-key="' +
    current +
    '">' +
    list.map((k) => '<div id="v3-' + k + '">' + (v3Panels[k](d) || "") + "</div>").join("") +
    "</div>"
  );
}
async function v3Page() {
  titleActions(btn(t("page.14"), "deliveryOpen", "probe"));
  mount($("#content"), "13", keep("v3Body", skeleton()));
  await fillFrom($("#v3Body"), "v3", () => api("v3/overview"), (d) => {
    v3State.overview = d;
    return v3Body(d);
  });
}

async function v3Refresh(message) {
  if (message) toast(message);
  await v3Page();
}

async function v3Action(action, id) {
  const role = v3Role();
  const admin = role === "admin";
  if (action.startsWith("v3Lab")) return labAction(action,id);
  if (action === "v3Tab") {
    v3State.tab = id;
    patch($("#v3Body"), v3Body(v3State.overview));
    if (id !== v3Group()[0]) $("#v3-" + id).scrollIntoView({ block: "start" });
    return;
  }
  if (action === "v3ReplayNew" && canReplay())
    return v3ReplayForm(v3State.overview.chains.find((c) => c.id === id));
  if (action === "v3ReplayDetail" || action === "v3ReplayAgain") {
    const result = await api("cve-poc/chains/replay/" + id);
    if (action === "v3ReplayAgain" && canReplay()) return v3ReplayForm(null, result);
    return v3ReplayResult(result);
  }
  if (action === "v3NewAuth" && admin) {
    return modal(
      "登记授权台账",
      '<div class="grid"><label>授权编号<input name="id" required pattern="[A-Za-z0-9][A-Za-z0-9_.:-]{1,63}" value="AUTH-' +
        Date.now().toString(36).toUpperCase() +
        '"></label>' +
        v3ProjectField(secProject) +
        '<label>环境<select name="environment"><option value="production">production</option><option value="staging">staging</option><option value="lab">lab</option></select></label><label>审批人（不得与登记人相同）<input name="approved_by" required></label><label>书面授权依据<input name="written_ref" required placeholder="合同/工单/邮件编号"></label><label>有效天数<input name="days" type="number" min="1" max="366" value="30" required></label></div><p class="note">按项目授权，覆盖这个项目里已经登记的全部域名，不用再逐个填写域名。</p>',
      "登记",
      async (v) => {
        const item = await api("authorizations", {
          id: v.id.trim(),
          project: v.project.trim(),
          environment: v.environment,
          approved_by: v.approved_by.trim(),
          written_ref: v.written_ref.trim(),
          project_scope: true,
          expires_at: Math.floor(Date.now() / 1000) + Math.max(1, Math.min(366, +v.days || 30)) * 86400,
        });
        dlg.close();
        await v3Refresh("已登记授权 " + item.id);
      },
    );
  }
  if (action === "v3RevokeAuth" && admin) {
    await api("authorizations/revoke", { id });
    return v3Refresh("已撤销授权 " + id);
  }
  if (action === "v3L3Approve" || action === "v3L3Reject") {
    await api("l3/decide", { id: +id, approve: action === "v3L3Approve" });
    return v3Refresh(action === "v3L3Approve" ? "已同意 L3 请求" : "已拒绝 L3 请求");
  }
  if (action === "v3RunRecon") {
    return modal(
      "多级接口发现规划",
      '<div class="grid">' +
      v3ProjectField(secProject) +
      '<label>目标域名<input name="target" required placeholder="shop.example.org"></label><label>最大层级<select name="max_level"><option value="1">L1</option><option value="2">L2</option><option value="3">L3</option></select></label><label class="full">观测分类（可选 JSON 数组，仅离线分类，不发请求）<textarea name="observations" placeholder=\'[{"path":"/api/","response":{"status":200,"length":20,"content_type":"application/json","body_hash":"x"}}]\'></textarea></label></div>',
      "生成规划",
      async (v) => {
        const payload = { project: v.project.trim(), target: v.target.trim(), max_level: +v.max_level };
        if (v.observations.trim()) payload.observations = JSON.parse(v.observations);
        const res = await api("recon/discover", payload);
        v3State.recon = { ...res, target: payload.target, max_level: payload.max_level };
        dlg.close();
        await v3Refresh("发现规划完成：种子 " + (res.seeds || []).length + "，候选 " + (res.candidates || []).length);
      },
    );
  }
  if (action === "v3RunAssess") {
    modal(
      "CDN / XFF 边界评估（离线观测）",
      '<div class="grid"><label class="full">关联资产（用于组合回放）<select name="asset_id"><option value="">仅临时评估</option>' + replayAssetOptions() + '</select></label><label>资产<input name="asset" required placeholder="abc.example"></label><label>可信代理 CIDR（逗号）<input name="trusted" value="10.0.0.0/8"></label><label class="full">源站观测地址（逗号，内部地址将按边界纪律停止并脱敏）<textarea name="origin"></textarea></label><label>XFF 对端地址<input name="peer"></label><label>注入值<input name="injected"></label><label>应用实际取值<input name="app_client"></label></div>',
      "评估",
      async (v) => {
        const payload = {
          asset_id: v.asset_id,
          asset: v.asset.trim(),
          trusted_networks: v3Lines(v.trusted),
          origin_observations: v3Lines(v.origin).map((a) => ({ source: "host_binding", host: v.asset.trim(), addresses: [a] })),
          xff_observations: v.peer || v.injected
            ? [{ peer: v.peer.trim(), injected: v.injected.trim(), app_client: v.app_client.trim() }]
            : [],
        };
        const res = await api("cdn-xff/assess", payload);
        v3State.assess = { ...res, asset: payload.asset };
        dlg.close();
        await v3Refresh("评估完成：" + res.boundary.conclusion);
      },
    );
    const target = $('#fields [name="asset"]');
    $('#fields [name="asset_id"]').onchange = (e) => {
      const asset = state.assets.find((a) => a.id === e.target.value);
      target.value = asset?.target || "";
      target.readOnly = !!asset;
    };
    return;
  }
  if (action === "v3NewCampaign") {
    const allAuths = v3State.overview?.authorizations || [];
    const authScope = (a) => {
      const targets = a?.targets || [];
      if (!a) return "请选择授权台账";
      return targets.length === 1 && targets[0] === "*"
        ? "范围：整个项目（覆盖该项目已登记的全部域名）"
        : "范围：" + targets.join(", ");
    };
    const authOptions = (project, selected) => {
      const list = allAuths
        .filter((a) => !project || a.project === project)
        .sort((a, b) => (((b.targets || []).join(",") === "*") ? 1 : 0) - (((a.targets || []).join(",") === "*") ? 1 : 0));
      if (!list.length) return '<option value="">（该项目无生效授权，请先登记）</option>';
      return list
        .map((a) => {
          const targets = a.targets || [];
          const scope = targets.length === 1 && targets[0] === "*" ? "整个项目" : targets.join(",");
          return '<option value="' + esc(a.id) + '"' + (a.id === selected ? " selected" : "") + ">" + esc(a.id + " · " + a.project + " · " + scope) + "</option>";
        })
        .join("");
    };
    modal(
      "创建完整 Campaign",
      '<div class="grid">' + v3ProjectField(secProject) + '<label class="full">授权台账<select name="authorization_id" required></select></label><div class="full note" id="campaignScope"></div><label class="full">能力（逗号分隔：recon, fingerprint, xff_boundary, cdn_origin, cve_detect, web_audit, api_lab）<input name="capabilities" value="recon"></label><label>最大请求数<input name="max_requests" type="number" min="1" max="100000" value="120"></label><label>WAF 拦截即停<select name="waf_block_stop"><option value="true">是</option><option value="false">否</option></select></label></div><p class="note">无需填写目标域名：默认跟随授权台账范围，项目级授权覆盖整个项目内已登记的全部域名。</p>',
      "创建",
      async (v) => {
        const item = await api("campaigns", {
          project: v.project.trim(),
          authorization_id: v.authorization_id,
          capabilities: v3Lines(v.capabilities),
          stop_conditions: { max_requests: +v.max_requests || 120, waf_block_stop: v.waf_block_stop === "true" },
        });
        dlg.close();
        await v3Refresh("已创建 " + item.campaign_id);
      },
    );
    const projSel = $('#fields [name="project"]');
    const authSel = $('#fields [name="authorization_id"]');
    const scopeEl = $('#campaignScope');
    const syncScope = () => {
      scopeEl.textContent = authScope(allAuths.find((a) => a.id === authSel.value));
    };
    const syncAuth = (selected) => {
      authSel.innerHTML = authOptions(projSel.value, selected || "");
      syncScope();
    };
    projSel.onchange = () => syncAuth("");
    authSel.onchange = syncScope;
    syncAuth("");
    return;
  }
  if (action === "v3CampaignStart") {
    await api("campaigns/start", { campaign_id: id });
    return v3Refresh("已启动 " + id);
  }
  if (action === "v3CampaignStop") {
    await api("campaigns/stop", { campaign_id: id, reason: "manual_stop" });
    return v3Refresh("已停止 " + id);
  }
  if (action === "v3CampaignComplete") {
    return modal(
      "完成 Campaign 并生成不可变报告",
      '<p>填写各步骤验证状态 JSON（未提供步骤记为未测试；无证据不得标记 confirmed）。</p><label class="full">步骤结果<textarea name="results" rows="5">{"recon":{"state":"observed","evidence_refs":["recon:manual"]}}</textarea></label>',
      "完成",
      async (v) => {
        const item = await api("campaigns/complete", { campaign_id: id, step_results: v3Json(v.results, "步骤结果") });
        dlg.close();
        await v3Refresh("报告已生成：" + item.report.conclusion + "（覆盖率 " + item.report.coverage.covered + "/" + item.report.coverage.total + "）");
      },
    );
  }
  if (action === "v3CampaignReview") {
    await api("campaigns/review", { campaign_id: id, decision: "reviewed" });
    return v3Refresh("已复核 " + id);
  }
  if (action === "v3NewDraft") {
    return modal(
      "新建配置发布草稿",
      '<div class="grid"><label>类型<select name="kind"><option value="config">config（完整资产配置快照）</option><option value="policy">policy</option></select></label>' + v3ProjectField("", false) + '<label class="full">快照内容 JSON 对象<textarea name="body" rows="6" required>{}</textarea></label><label class="full">备注<input name="note" maxlength="300"></label></div>',
      "保存草稿",
      async (v) => {
        const item = await api("config-releases", {
          kind: v.kind,
          project: v.project.trim(),
          body: v3Json(v.body, "快照内容"),
          note: v.note,
        });
        dlg.close();
        await v3Refresh("草稿 #" + item.id + " 已保存，差异 " + item.diff.length + " 项");
      },
    );
  }
  if (action === "v3ReleaseApprove") {
    await api("config-releases/approve", { id: +id });
    return v3Refresh("已审批 #" + id);
  }
  if (action === "v3ReleasePublish") {
    await api("config-releases/publish", { id: +id });
    return v3Refresh("已发布 #" + id);
  }
  if (action === "v3ReleaseRollback") {
    await api("config-releases/rollback", { id: +id });
    return v3Refresh("已创建回滚发布");
  }
  if (action === "v3AiConfig") {
    return modal(
      "配置 AI 辅助（默认关闭）",
      '<div class="grid">' + v3ProjectField() + '<label>提供方<select name="provider"><option value="openai_compatible">openai_compatible</option><option value="azure_openai">azure_openai</option><option value="anthropic_compatible">anthropic_compatible</option><option value="local">local</option></select></label><label class="full">Base URL<input name="base_url" placeholder="https://api.example.com/v1"></label><label>模型<input name="model"></label><label>API Key（写专用，留空保持不变，__clear__ 清除）<input name="api_key" autocomplete="off"></label><label>允许外网<select name="allow_external"><option value="false">否（仅本机端点）</option><option value="true">是（HTTPS）</option></select></label><label>启用<select name="enabled"><option value="false">关闭</option><option value="true">启用</option></select></label><label>Token 预算<input name="budget_tokens" type="number" min="0" max="2000000" value="0"></label></div>',
      "保存",
      async (v) => {
        await api("ai/config", {
          project: v.project.trim(),
          provider: v.provider,
          base_url: v.base_url.trim(),
          model: v.model.trim(),
          api_key: v.api_key,
          allow_external: v.allow_external === "true",
          enabled: v.enabled === "true",
          budget_tokens: +v.budget_tokens || 0,
        });
        dlg.close();
        await v3Refresh("AI 配置已保存");
      },
    );
  }
  if (action === "v3AiAccept" || action === "v3AiReject") {
    await api("ai/review", { id: +id, decision: action === "v3AiAccept" ? "accepted" : "rejected" });
    return v3Refresh("已复核 AI 建议 #" + id);
  }
  if (action === "v3Weekly" && admin) {
    const w = (v3State.overview && v3State.overview.weekly) || {};
    const sel = (val, cur) => (String(val) === String(cur) ? " selected" : "");
    const modes = ["simple", "complex"]
      .map((m) => '<option value="' + m + '"' + sel(m, w.mode || "simple") + ">" + (m === "simple" ? "简约" : "复杂") + "</option>")
      .join("");
    const days = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]
      .map((name, i) => '<option value="' + i + '"' + sel(i, w.weekday ?? 0) + ">" + name + "</option>")
      .join("");
    return modal(
      "周报配置",
      '<div class="grid"><label>启用<select name="enabled"><option value="false"' +
        sel("false", String(!!w.enabled)) +
        '>关闭</option><option value="true"' +
        sel("true", String(!!w.enabled)) +
        '>启用</option></select></label><label>模式<select name="mode">' +
        modes +
        '</select></label><label>星期<select name="weekday">' +
        days +
        '</select></label><label>小时<input name="hour" type="number" min="0" max="23" value="' +
        esc(w.hour ?? 9) +
        '"></label><label>分钟<input name="minute" type="number" min="0" max="59" value="' +
        esc(w.minute ?? 0) +
        '"></label><label>时区偏移（分钟，480=UTC+8）<input name="tz_minutes" type="number" min="-720" max="840" value="' +
        esc(w.tz_minutes ?? 480) +
        '"></label><label>Top N<input name="top_n" type="number" min="1" max="10" value="' +
        esc(w.top_n ?? 3) +
        '"></label><div class="full">接收渠道</div>' +
        channels(w.channels || []) + '</div>',
      "保存",
      async (v) => {
        await api("notify/weekly", {
          enabled: v.enabled === "true",
          mode: v.mode,
          weekday: +v.weekday || 0,
          hour: +v.hour || 0,
          minute: +v.minute || 0,
          tz_minutes: +v.tz_minutes || 0,
          top_n: +v.top_n || 3,
          channels: selected(v),
        });
        dlg.close();
        await v3Refresh("周报配置已保存");
      },
    );
  }
  if (action === "v3WeeklyRun" && admin) {
    const r = await api("notify/weekly/run", {});
    return v3Refresh("周报任务：" + (r.state || "已执行") + "，入队 " + ((r.channels || []).join(", ") || "无"));
  }
  if (action === "v3ProbePlan" && ["admin", "security_analyst"].includes(role)) {
    const auths = (v3State.overview?.authorizations || [])
      .map((a) => '<option value="' + esc(a.id) + '">' + esc(a.id + " · " + (a.targets || []).join(",")) + "</option>")
      .join("");
    modal(
      "伪造 XFF 主动探测计划（仅限授权范围内、官方 CDN 地址池节点）",
      '<div class="grid"><label>授权编号<input name="authorization_id" required list="v3ProbeAuths" placeholder="AUTH-..."><datalist id="v3ProbeAuths">' +
        auths +
        '</datalist></label><label>目标域名<input name="target" required placeholder="shop.example.org"></label><label>CDN 节点 IP（逗号，可空）<input name="edge_ips" placeholder="留空则从资产解析或厂商地址池选择"></label><label>关联资产 ID（可空）<input name="asset_id"></label><label>CDN 厂商（逗号，可空）<input name="vendors" placeholder="cloudflare"></label><label>路径<input name="path" value="/"></label></div><p class="note">仅 GET，不跟随重定向；节点必须属于官方 CDN 地址池；发现内网地址立即停止。执行前会再次校验授权。</p>',
      "生成计划",
      async (v) => {
        const payload = {
          authorization_id: v.authorization_id.trim(),
          target: v.target.trim(),
          edge_ips: v3Lines(v.edge_ips),
          vendors: v3Lines(v.vendors),
          asset_id: v.asset_id.trim(),
          path: v.path.trim() || "/",
        };
        const plan = await api("cdn-xff/probe/plan", payload);
        v3State.probe = { plan };
        dlg.close();
        await v3Refresh("探测计划已生成：" + plan.plan_id + "（节点 " + (plan.edges || []).length + "）");
      },
    );
    return;
  }
  if (action === "v3ProbeRun" && ["admin", "security_analyst"].includes(role)) {
    const plan = v3State.probe?.plan;
    if (!plan) return;
    const result = await api("cdn-xff/probe/execute", { plan, confirm: true });
    v3State.probe = { plan, result };
    return v3Refresh("探测完成：" + result.conclusion + "（发送 " + result.requests_sent + " 次）");
  }
  if (action === "v3CveCoverage") {
    await v3LoadCveCoverage();
    return v3Refresh("已加载 CVE 覆盖率与待复核草稿");
  }
  if (action === "v3CveImportOpen" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "导入 Nuclei 模板（只读检测模板 → 草稿 → 人工复核）",
      '<div class="grid"><label class="full">模板目录（默认 state/nuclei-templates/http/cves）<input name="source_dir" placeholder="例如 /opt/nuclei-templates/http/cves"></label><label class="full">或上传模板<input id="cveUpload" type="file" accept=".yml,.yaml,.txt" multiple></label><label>最多导入条数<input name="limit" type="number" min="1" value="200"></label><label>仅预览（不写库）<select name="dry_run"><option value="false">否</option><option value="true">是</option></select></label><label class="full">仅指定 CVE（逗号分隔，可空）<input name="cve_ids" placeholder="CVE-2021-41773,CVE-2000-0760"></label></div><p class="note">目录导入和上传都会先存成草稿，不会直接变成可执行载荷。只翻译只读 GET/HEAD/OPTIONS 且无 interactsh/OOB、无攻击载荷列表的模板。上传多个文件，或在一个文件里用单独一行 --- 分隔。</p>',
      "开始导入",
      async (v) => {
        const files = [...($("#cveUpload")?.files || [])];
        let content = "";
        if (files.length) {
          const parts = [];
          for (const file of files) parts.push(await file.text());
          content = parts.join("\n---\n");
        }
        const payload = {
          source_dir: content ? "" : v.source_dir.trim(),
          content,
          limit: +v.limit || undefined,
          dry_run: v.dry_run === "true",
          cve_ids: v3Lines(v.cve_ids),
        };
        const summary = (res) =>
          (res.dry_run ? "预览" : "导入") +
          "完成：扫描 " +
          res.scanned +
          "，可翻译 " +
          res.eligible_templates +
          "，" +
          (res.dry_run ? "可导入 " : "新增草稿 ") +
          res.imported +
          "，重复 " +
          res.duplicates;
        if (!content) {
          // A template directory can hold thousands of files, so it always runs in the background.
          const here = page;
          return heavyStart("nuclei_import", payload, async (j) => {
            const waiting = $("#heavyJob")?.dataset.id === String(j.id);
            if (dlg.open && waiting) dlg.close();
            if (page !== here || dlg.open) return toast(summary(j.result));
            await v3LoadCveCoverage();
            await v3Refresh(summary(j.result));
          });
        }
        const res = await api("cve-poc/import/nuclei", payload);
        dlg.close();
        await v3LoadCveCoverage();
        await v3Refresh(summary(res));
      },
    );
    return;
  }
  if (action === "v3CveReviewApprove" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "批准 Nuclei 模板载荷（人工复核 + 靶场回归）",
      '<div class="grid"><label>靶场回归结果<select name="lab_status"><option value="passed">passed（已通过）</option><option value="not_applicable">not_applicable（不适用，需说明）</option></select></label><label>回归记录编号<input name="lab_ref" placeholder="LAB-..."></label><label class="full">复核说明<input name="note" placeholder="not_applicable 时必填：说明为何无需靶场回归"></label></div><p class="note">批准后载荷写入 cve_poc/&lt;CVE&gt;/payloads/ 并登记到 _index.yml，成为 L2 只读探测载荷；仍不执行 L3 PoC。</p>',
      "批准",
      async (v) => {
        const res = await api("cve-poc/import/review", {
          ids: [+id],
          decision: "approve",
          lab_status: v.lab_status,
          lab_ref: v.lab_ref.trim(),
          note: v.note.trim(),
        });
        dlg.close();
        await v3LoadCveCoverage();
        const first = (res.results || [])[0] || {};
        await v3Refresh(first.ok ? "已批准并写入复现库" : "批准失败：" + (first.error || "unknown"));
      },
    );
    return;
  }
  if (action === "v3CveReviewReject" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "拒绝 Nuclei 模板载荷草稿",
      '<div class="grid"><label class="full">拒绝原因<input name="note" placeholder="例如：请求含破坏性参数 / 签名易误报"></label></div>',
      "拒绝",
      async (v) => {
        const res = await api("cve-poc/import/review", {
          ids: [+id],
          decision: "reject",
          note: v.note.trim(),
        });
        dlg.close();
        await v3LoadCveCoverage();
        await v3Refresh("已拒绝草稿（" + (res.rejected || 0) + " 条）");
      },
    );
    return;
  }
  if (action === "v3CveApproveAll" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "一键批量核准草稿（人工复核）",
      '<div class="grid"><label class="full">复核说明（必填）<input name="note" maxlength="500" value="只读检测模板（GET/HEAD/OPTIONS、无利用动作），靶场回归不适用，经人工复核批量上线"></label><label class="full">仅指定 CVE（逗号分隔，可空=全部草稿）<input name="cve_ids" placeholder="留空＝核准全部待复核草稿"></label></div><p class="note">批量核准即由你作为复核人确认：这些均为只读检测模板，无攻击动作，靶场回归不适用（lab_status=not_applicable）。核准后写入复现库，成为 L2 只读探测载荷，仍不执行 L3 PoC。</p>',
      "确认批量核准",
      async (v) => {
        const res = await api("cve-poc/import/review-all", {
          note: v.note.trim(),
          cve_ids: v3Lines(v.cve_ids),
        });
        dlg.close();
        await v3LoadCveCoverage();
        await v3Refresh(
          "批量核准完成：批准 " + (res.approved || 0) + " / " + (res.total || 0) + (res.failed ? "，失败 " + res.failed : ""),
        );
      },
    );
    return;
  }
  if (action === "v3CveSweep" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "CVE 全量扫描",
      '<div class="grid">' + v3ProjectField(secProject) + '<label>分布窗口（小时，1–72）<input name="window_hours" type="number" min="1" max="72" value="24"></label></div><p class="note">只排已核准 CVE 的只读检测，不跑基础检查，也不跑白帽交叉。未复核草稿不探测。命中进复核队列，只作为候选。</p>',
      "启动一键探测",
      async (v) => {
        const res = await api("cve-poc/sweep", {
          project: v.project.trim(),
          window_hours: +v.window_hours || 24,
        });
        dlg.close();
        await v3LoadCveCoverage();
        await v3Refresh(
          "已启动 CVE 全量：项目 " + res.project + "，授权域名 " + res.assets + " 个，排程 " + res.tasks + " 个（窗口 " + res.window_hours + "h，不含基础检查）",
        );
      },
    );
    return;
  }
  if (action === "v3CveSweepStop" && ["admin", "security_analyst"].includes(role)) {
    await api("cve-poc/sweep/stop", { sweep_id: +id });
    await v3LoadCveCoverage();
    return v3Refresh("已停止该项目的 CVE 全量");
  }
  if (action === "v3CvePayloads") {
    const data = await api("cve-poc/payloads?cve_id=" + encodeURIComponent(id));
    v3State.cvePayloads = { cve: id, payloads: data.payloads || [] };
    v3State.cveProbe = null;
    return v3Refresh("已加载 " + (data.payloads || []).length + " 条探测载荷");
  }
  if (action === "v3CveProbePlan" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "生成 CVE 探测载荷计划（L2 授权探测，非破坏）",
      '<div class="grid"><label>CVE<input name="cve_id" required value="' +
        esc(id || v3State.cvePayloads?.cve || "") +
        '"></label><label>授权编号<input name="authorization_id" required placeholder="AUTH-..."></label><label>目标域名<input name="target" required placeholder="shop.example.org"></label>' + v3ProjectField("", false) + '<label>关联资产 ID（可空）<input name="asset_id"></label></div><p class="note">仅生成计划并渲染对应载荷；执行前会再次校验 L2 授权台账与目标白名单。</p>',
      "生成计划",
      async (v) => {
        const plan = await api("cve-poc/probe/plan", {
          cve_id: v.cve_id.trim(),
          authorization_id: v.authorization_id.trim(),
          target: v.target.trim(),
          project: v.project.trim(),
          asset_id: v.asset_id.trim(),
        });
        v3State.cveProbe = { plan };
        dlg.close();
        await v3Refresh("探测计划已生成：" + (plan.payload_count ?? 0) + " 条载荷");
      },
    );
    return;
  }
  if (action === "v3CveProbeRun" && ["admin", "security_analyst"].includes(role)) {
    const plan = v3State.cveProbe?.plan;
    if (!plan) return;
    modal(
      "确认执行 CVE 探测载荷（仅 L2 只读探测）",
      '<p>目标：' +
        esc(plan.target || "") +
        "，CVE：" +
        esc(plan.cve || "") +
        "，载荷 " +
        esc(plan.payload_count ?? 0) +
        ' 条。请求将携带唯一安全标记，命中只记为 observed 候选，不自动确认漏洞。</p><label class="check"><input type="checkbox" name="confirm" value="true"> 我已确认目标在授权台账白名单内，并同意发送只读探测请求</label>',
      "执行探测",
      async (v) => {
        if (v.confirm !== "true") throw Error("必须勾选确认后才能执行");
        const result = await api("cve-poc/probe/execute", {
          cve_id: plan.cve,
          authorization_id: plan.authorization?.authorization_id || "",
          target: plan.target,
          confirm: true,
        });
        v3State.cveProbe = { plan, result };
        dlg.close();
        await v3Refresh("探测完成：" + result.state + "（发送 " + result.sent + "，观测候选 " + result.observed + "）");
      },
    );
    return;
  }
  if (action === "v3BatchRun" && ["admin", "security_analyst"].includes(role)) {
    modal(
      "项目批量真实链路核验（IP-10）",
      '<div class="grid">' + v3ProjectField(secProject) + '<label>仅预览计划<select name="dry_run"><option value="false">否（发送真实探测）</option><option value="true">是（不发送请求）</option></select></label><label>每域名节点数<input name="edges_per_domain" type="number" min="1" max="8" value="1"></label><label>单批域名上限<input name="limit" type="number" min="1" max="100" value="50"></label><label>单批请求预算<input name="max_total_requests" type="number" min="1" max="1000" value="200"></label><label>路径<input name="path" value="/"></label></div><p class="note">仅对项目内已授权域名发起；节点必须属于官方 CDN 地址池；绑定目标 Host/SNI，仅 GET，不跟随重定向，遇内网地址即停。解析归属、历史日志和离线回放不计入真实链路验证。</p>',
      "开始核验",
      async (v) => {
        const payload = {
          project: v.project.trim(),
          dry_run: v.dry_run === "true",
          edges_per_domain: +v.edges_per_domain || 1,
          limit: +v.limit || 50,
          max_total_requests: +v.max_total_requests || 200,
          path: v.path.trim() || "/",
        };
        if (!payload.dry_run) payload.confirm = true;
        const res = await api("cdn-xff/batch-verify", payload);
        v3State.batch = res;
        dlg.close();
        const s = res.summary || {};
        await v3Refresh(
          "批量核验完成：已验证 " + (s.verified ?? 0) + "，证据不足 " + (s.insufficient ?? 0) + "，未覆盖 " + (s.not_covered ?? 0) + "，跳过 " + (s.skipped ?? 0),
        );
      },
    );
    return;
  }
}
