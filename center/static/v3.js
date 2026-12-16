"use strict";
// v3 platform console: authorization ledger, engine registry, CVE library,
// recon/CDN-XFF assessment, AI assist, campaigns and config releases.
let v3State = { overview: null, assess: null, recon: null, tab: "access" };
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
    '<div class="riskText">' + esc((a.targets || []).join(", ")) + "</div>",
    esc(a.written_ref),
    esc(a.approved_by),
    tm(a.expires_at),
    v3Role() === "admin" ? link("撤销", "v3RevokeAuth", a.id) : "",
  ]);
  const body = rows.length
    ? table(["授权编号", "项目", "环境", "白名单", "书面依据", "审批人", "到期", "操作"], rows)
    : '<p class="note">暂无生效授权。未取得书面授权与目标白名单的域名不可创建主动 Campaign。</p>';
  return panel(
    "授权台账与分级门禁（L1 导入 / L2 授权探测 / L3 靶场复现）",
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
    "L3 逐次审批（双人确认，申请人不得自批）",
    rows.length
      ? table(["请求", "授权", "目标", "动作", "申请人", "状态", "已批准", "操作"], rows)
      : '<p class="note">暂无 L3 审批请求。L3 仅允许 sandbox=true 的隔离靶场或书面授权同构环境。</p>',
  );
}

function v3CampaignPanel(d) {
  const items = d.campaigns || [];
  const role = v3Role();
  const creator = ["admin", "security_analyst"].includes(role);
  const rows = items.map((c) => [
    esc(c.campaign_id),
    esc(c.project),
    esc(c.target),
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
    (canReplay() ? btn("选择资产回放", "v3ReplayNew", c.id) : "只读") + labButton(c.id),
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
    v3Role()==="admin" ? btn("验证证据","v3LabSingle",c.id) : "只读",
  ]);
  const chains = (d.chains || []).map((c) => [
    esc(c.id),
    esc(c.title),
    '<div class="riskText">' + esc((c.steps || []).join(" → ")) + "</div>",
    (canReplay() ? btn("离线回放", "v3ReplayNew", c.id) : "只读") + labButton(c.id),
  ]);
  const integrity = cve.integrity || {};
  return panel(
    "CVE 复现库与组合链",
    '<p class="note">已收录 ' +
      esc(cve.count ?? items.length) +
      " 条 CVE，完整性校验 " +
      (integrity.ok ? badge("通过", "green") : badge("异常: " + (integrity.errors || []).join("; "), "red")) +
      "。可在漏洞情报库勾选更多 CVE 进行组合核对。</p>" +
      (d.chain_errors || []).map(e=>'<p class="info danger">已跳过无效组合 '+esc(e)+'</p>').join("") +
      table(["CVE", "标题/组件", "门禁", "验证级别", "PoC", "目录完整性","操作"], rows) +
      "<h3 class=\"inset\">组合链（离线证据回放）</h3>" +
      (chains.length ? table(["链", "标题", "步骤", "操作"], chains) : '<p class="note">暂无组合链。</p>'),
  ) + labPanel(d);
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
  return panel(
    "多级接口发现与 CDN / XFF 边界评估",
    html,
    btn("多级接口发现", "v3RunRecon") + btn("CDN/XFF 评估", "v3RunAssess", "", "primary"),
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

const v3Tabs = {
  access: ["授权与审批", (d) => d.authorizations?.length, (d) => v3AuthTable(d) + v3L3Table(d)],
  lab: ["隔离证据验证", (d) => d.lab_checks?.filter(r=>r.state==="pending_review").length, labPanel],
  replay: ["技能组合复现", (d) => d.chains?.length, v3ReplayPanel],
  campaign: ["Campaign", (d) => d.campaigns?.length, v3CampaignPanel],
  release: ["配置发布", (d) => d.releases?.length, v3ReleasePanel],
  assess: ["发现与边界评估", (d) => d.routes?.length, v3AssessPanel],
  ai: ["AI 辅助", (d) => d.ai_annotations?.length, v3AiPanel],
  notify: ["周报与通知", () => null, v3WeeklyPanel],
  tools: ["引擎注册表", (d) => d.tools?.length, v3RegistryPanel],
  cve: ["CVE 复现库", (d) => d.cve?.count, v3CvePanel],
};
function v3Body(d) {
  const down = d.registry?.downgraded?.length || 0;
  return (
    '<div class="cards">' +
    card("生效授权", d.authorizations?.length || 0, "主动任务必须绑定授权", 2, "green") +
    card("扫描引擎", d.registry?.tools ?? 0, "待核验或已降级 " + down + " 款", 11, down ? "amber" : "blue") +
    card("CVE 复现库", d.cve?.count ?? 0, "组合链 " + (d.chains || []).length + " 条", 5, "blue") +
    card("AI 批注", (d.ai_annotations || []).length, "数据库版本 v" + esc(d.schema_version), 13, "") +
    "</div>" +
    tabsBar(
      Object.entries(v3Tabs).map(([k, [label, count]]) => [k, label, count(d) ?? 0 ? count(d) : null]),
      v3State.tab,
      "v3Tab",
    ) +
    '<div data-key="' +
    v3State.tab +
    '">' +
    v3Tabs[v3State.tab][2](d) +
    "</div>"
  );
}
async function v3Page() {
  titleActions("");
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
    return patch($("#v3Body"), v3Body(v3State.overview));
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
        '"></label><label>项目<input name="project" required maxlength="100"></label><label>环境<select name="environment"><option value="production">production</option><option value="staging">staging</option><option value="lab">lab</option></select></label><label>审批人（不得与登记人相同）<input name="approved_by" required></label><label>书面授权依据<input name="written_ref" required placeholder="合同/工单/邮件编号"></label><label>有效天数<input name="days" type="number" min="1" max="366" value="30" required></label><label class="full">目标白名单（逗号或换行，支持 *.example.org）<textarea name="targets" required placeholder="shop.example.org"></textarea></label></div>',
      "登记",
      async (v) => {
        const item = await api("authorizations", {
          id: v.id.trim(),
          project: v.project.trim(),
          environment: v.environment,
          approved_by: v.approved_by.trim(),
          written_ref: v.written_ref.trim(),
          targets: v3Lines(v.targets),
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
      '<div class="grid"><label>项目<input name="project" required value="' +
        esc(secProject || "") +
        '"></label><label>目标域名<input name="target" required placeholder="shop.example.org"></label><label>最大层级<select name="max_level"><option value="1">L1</option><option value="2">L2</option><option value="3">L3</option></select></label><label class="full">观测分类（可选 JSON 数组，仅离线分类，不发请求）<textarea name="observations" placeholder=\'[{"path":"/api/","response":{"status":200,"length":20,"content_type":"application/json","body_hash":"x"}}]\'></textarea></label></div>',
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
    const auths = (v3State.overview?.authorizations || [])
      .map((a) => '<option value="' + esc(a.id) + '">' + esc(a.id + " · " + a.project + " · " + a.targets.join(",")) + "</option>")
      .join("");
    return modal(
      "创建完整 Campaign",
      '<div class="grid"><label>项目<input name="project" required></label><label>目标域名<input name="target" required></label><label class="full">授权台账<select name="authorization_id" required>' +
        (auths || '<option value="">（无生效授权，请先登记）</option>') +
        '</select></label><label class="full">能力（逗号分隔：recon, fingerprint, xff_boundary, cdn_origin, cve_detect, web_audit, api_lab）<input name="capabilities" value="recon"></label><label>最大请求数<input name="max_requests" type="number" min="1" max="100000" value="120"></label><label>WAF 拦截即停<select name="waf_block_stop"><option value="true">是</option><option value="false">否</option></select></label></div>',
      "创建",
      async (v) => {
        const item = await api("campaigns", {
          project: v.project.trim(),
          target: v.target.trim(),
          authorization_id: v.authorization_id,
          capabilities: v3Lines(v.capabilities),
          stop_conditions: { max_requests: +v.max_requests || 120, waf_block_stop: v.waf_block_stop === "true" },
        });
        dlg.close();
        await v3Refresh("已创建 " + item.campaign_id);
      },
    );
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
      '<div class="grid"><label>类型<select name="kind"><option value="config">config（完整资产配置快照）</option><option value="policy">policy</option></select></label><label>项目（可留空）<input name="project" maxlength="100"></label><label class="full">快照内容 JSON 对象<textarea name="body" rows="6" required>{}</textarea></label><label class="full">备注<input name="note" maxlength="300"></label></div>',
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
      '<div class="grid"><label>项目<input name="project" required></label><label>提供方<select name="provider"><option value="openai_compatible">openai_compatible</option><option value="azure_openai">azure_openai</option><option value="anthropic_compatible">anthropic_compatible</option><option value="local">local</option></select></label><label class="full">Base URL<input name="base_url" placeholder="https://api.example.com/v1"></label><label>模型<input name="model"></label><label>API Key（写专用，留空保持不变，__clear__ 清除）<input name="api_key" autocomplete="off"></label><label>允许外网<select name="allow_external"><option value="false">否（仅本机端点）</option><option value="true">是（HTTPS）</option></select></label><label>启用<select name="enabled"><option value="false">关闭</option><option value="true">启用</option></select></label><label>Token 预算<input name="budget_tokens" type="number" min="0" max="2000000" value="0"></label></div>',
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
}
