"use strict";
const HOME = 16;
document.addEventListener("change", e => {
  if (e.target.matches("select.lang")) setLocale(e.target.value);
});
const homeText = (cn, en) => locale === "en" ? en : s2t(cn);
const REPORT_PAGE = 50, REPORT_PRINT = 500;
// loadedScope: the scope whose stored reports were requested. null means not yet.
let homeScope = "", snapshot = null, reportList = [], loadedScope = null, assessing = false, assessmentTurn = 0;
// Logged 403s of the scope. Shown only when there are any.
let denialData = null, denialScope = null;
const canStoreReport = () => ["admin", "operator", "security_analyst"].includes(me?.role);

function resetAssessment(scope = "") {
  assessmentTurn++;
  homeScope = scope;
  snapshot = null;
  reportList = [];
  loadedScope = null;
  assessing = false;
  denialData = denialScope = null;
}

async function loadDenials() {
  const scope = denialScope = homeScope, user = me;
  try {
    const d = await api("denials?project=" + encodeURIComponent(scope));
    if (scope !== homeScope || denialScope !== scope || me !== user || !me) return;
    denialData = d;
    if (page === HOME) homePage();
  } catch { /* The report above does not depend on it. */ }
}

// Every answer is dropped when the scope, the session or the report changed meanwhile.
async function forReport(work, apply) {
  const turn = ++assessmentTurn;
  const data = await work();
  if (turn !== assessmentTurn || !me) return false;
  apply(data);
  if (page === HOME) homePage();
  return true;
}

async function runAssessment() {
  if (page !== HOME || assessing) return;
  const scope = homeScope;
  assessing = true;
  denialScope = null;
  snapshot = null;
  loadedScope = scope;
  homePage();
  const turn = assessmentTurn + 1;
  try {
    await forReport(
      () => canStoreReport() ? api("assessment/reports", { project: scope }) :
        api("assessment?project=" + encodeURIComponent(scope)),
      d => {
        if (d.project !== scope) return;
        snapshot = d;
        if (d.id) reportList = [{ id: d.id, at: d.at, totals: { issues: d.parts.issues.total } },
          ...reportList.filter(r => r.id !== d.id)].slice(0, 10);
        // Checked before the earlier reports arrived: ask for them again.
        if (d.previous && reportList.length < 2) loadedScope = null;
      });
  } catch (e) {
    if (turn === assessmentTurn) loadedScope = null;  // Bring the last stored report back.
    throw e;
  } finally {
    if (turn === assessmentTurn) {
      assessing = false;
      if (page === HOME && me) homePage();
    }
  }
}

function loadReports() {
  const scope = loadedScope = homeScope;
  forReport(() => api("assessment/reports?project=" + encodeURIComponent(scope)), d => {
    if (d.project !== scope) return;
    reportList = d.items;
    snapshot = d.latest;
  }).catch(e => { if (me) toast(e.message); });
}

const openReport = id => forReport(() => api("assessment/reports/" + id), d => { snapshot = d; });

async function fetchRows(d, part, limit) {
  const box = d.parts[part];
  const more = await api(`assessment/reports/${d.id}?part=${part}&offset=${box.rows.length}&limit=${limit}`);
  return more.rows;
}

function moreRows(part) {
  const d = snapshot;
  if (!d?.id || !d.parts[part] || assessing) return;
  return forReport(() => fetchRows(d, part, REPORT_PAGE), rows => { d.parts[part].rows.push(...rows); });
}

// Paper has no "show more", so the whole report is loaded first.
async function printAssessment() {
  const d = snapshot;
  if (!d || assessing) return;
  const ready = await forReport(async () => {
    const full = {};
    for (const part of Object.keys(d.parts)) {
      const copy = { id: d.id, parts: { [part]: { total: d.parts[part].total, rows: [...d.parts[part].rows] } } };
      const box = copy.parts[part];
      while (d.id && box.rows.length < box.total) {
        const rows = await fetchRows(copy, part, REPORT_PRINT);
        if (!rows.length) break;
        box.rows.push(...rows);
      }
      full[part] = box;
    }
    return full;
  }, full => { d.parts = full; });
  if (ready) window.print();
}

async function dismissIssue(key) {
  const scope = homeScope;
  await api("assessment/dismiss", { project: scope, key });
  if (scope === homeScope && me) await runAssessment();
}

function homePage() {
  const h = homeText;
  clearTimeout(live.timer);
  live.turn++;
  document.title = h("安全检查", "Security review") + " · AtlasSecOps";
  patch($("#crumb"), '<div class="logo">' + $("#mark").innerHTML + '</div>');
  $("#tools").querySelector("#scanPill")?.remove();
  patch($("#tools"), langSelect("langTools") + btn(h("高级管理", "Advanced"), "page", 0) +
    btn(h("退出", "Sign out"), "logout", "", "link"));
  patch($("#title"), "");
  const names = projectChoices();
  if (homeScope && !names.includes(homeScope)) resetAssessment();
  if (loadedScope !== homeScope) loadReports();
  if (denialScope !== homeScope) loadDenials();
  // Counted by the database. The full page state, loaded elsewhere, holds the targets instead.
  const count = state.compact
    ? state.projects.reduce((n, p) => n + (!homeScope || p.name === homeScope ? p.targets : 0), homeScope ? 0 : state.unassigned)
    : state.assets.filter(a => (!homeScope || a.project === homeScope) && a.enabled !== false).length;
  const add = canEdit() ? btn(h("添加域名", "Add domain"), "addDomain", "", count ? "link" : "primary") : "";
  const label = assessing ? h("正在核对记录…", "Checking records…") :
    snapshot ? h("重新检查", "Check again") : h("一键检查并生成报告", "Check and generate report");
  mount($("#content"), "home", `
    <section class="homeBox">
      <div class="homeIntro"><span>${icon(2, 28)}</span><div>
        <h1>${h("安全检查", "Security review")}</h1>
        <p>${h("核对已有监控、证书、基线和组件风险记录，不向网站发起请求。", "Review stored monitoring, certificate, baseline and component records offline.")}</p>
      </div></div>
      <div class="homeLine">
        <select id="homeScope" aria-label="${h("项目", "Project")}"><option value="">${h("全部项目", "All projects")}</option>${options(names,homeScope)}</select>
        <span>${count} ${h("个启用目标", "enabled targets")}</span>${add}
        ${count ? '<button class="primary" data-do="assess" '+(assessing ? "disabled" : "")+'>'+label+'</button>' : ""}
      </div>
      ${count ? "" : "<p>"+h("没有启用的目标。请添加域名或在高级管理中启用已有目标。","Add a domain or enable a target in Advanced.")+"</p>"}
    </section>
    <div aria-live="polite" id="homeResult">${snapshot ? assessmentReport(snapshot) : ""}</div>
    ${denialAny(denialData) ? '<section class="homeBox denials" id="homeDenials"><details><summary>'+h("403 是谁返回的 · 最近 7 天","Who returned the 403s · last 7 days")+"</summary>"+denialBody(denialData,true)+"</details></section>" : ""}`);
  $("#homeScope").onchange = (e) => {
    resetAssessment(e.target.value);
    homePage();
  };
}

// [text, English, page where it is done]. Every missing state offers exactly one step.
const nextSteps = {
  authorize: ["请管理员在「项目与域名」中授权检查", "Ask an admin to authorize the check", 1],
  allowlist: ["请管理员把目标加入授权清单文件", "Ask an admin to add the target to the allow list"],
  enable: ["在「项目与域名」中启用目标", "Enable the target", 1],
  enable_site: ["请管理员在配置中开启站点检查并重启", "Ask an admin to turn on site checks and restart"],
  enable_local: ["在「系统与采集」中开启本地检查", "Turn on local checks", 6],
  connect: ["把它添加为域名，或接入监控数据", "Add it as a domain or connect monitoring data", 1],
  wait: ["已在排队，稍后重新检查", "Queued. Check again later"],
  worker: ["后台检查没有运行，请重启服务", "Background checks are not running. Restart the service"],
  probe: ["在「项目与域名」中立即检查一次", "Run one check now", 1],
  source: ["核对监控数据源的连接", "Check the monitoring source", 6],
  tls: ["恢复访问后核对网站证书", "Restore access, then verify the certificate"],
  baseline: ["运行一次基线核查", "Run a baseline check", 9],
  sbom: ["导入组件清单", "Import a component list", 8],
  intel: ["更新漏洞情报", "Update vulnerability data", 8],
};
const stateNames = {
  unauthorized: ["未授权", "Not authorized"], paused: ["已暂停", "Paused"], stale: ["数据过期", "Out of date"],
  none: ["未接入", "No data yet"], failed: ["最近一次失败", "Last attempt failed"],
  running: ["进行中", "In progress"], na: ["不适用", "Not applicable"],
};
const signalNames = {
  monitor: ["监控", "Monitoring"], certificate: ["证书", "Certificate"],
  baseline: ["基线", "Baseline"], components: ["组件清单", "Component list"],
};
const basisNames = {
  site: ["域名检查", "site check"], local: ["本地检查", "local check"], source: ["监控数据源", "monitoring source"],
  scan: ["基线核查", "baseline check"], inventory: ["组件清单", "component list"], asset: ["资产设置", "asset settings"],
  plain: ["未使用 HTTPS", "no HTTPS"], managed_only: ["仅适用于已添加的域名", "added domains only"],
};
const pick = (map, key) => map[key] ? homeText(map[key][0], map[key][1]) : esc(key || "");
function stepText(step) {
  const s = nextSteps[step];
  return !s ? "" : s[2] == null ? homeText(s[0], s[1]) : btn(homeText(s[0], s[1]), "page", s[2], "link step");
}

function signalLine(name, s) {
  const h = homeText, bits = [];
  if (s.state !== "known") bits.push(pick(stateNames, s.state));
  if (name === "monitor" && s.state === "known") bits.push(s.ok ? h("在线", "Online") : h("异常", "Down"));
  if (name === "certificate" && s.expiry) bits.push(h("到期 ", "Expires ") + tm(s.expiry));
  if (name === "baseline" && s.until) bits.push(s.fail + h(" 未通过，", " failed, ") + s.warn + h(" 提醒", " warnings"),
    h("版本 ", "Version ") + (s.version ? esc(s.version) : h("未记录", "not recorded")),
    h("有效期至 ", "Valid until ") + tm(s.until));
  bits.push(h("依据：", "Source: ") + pick(basisNames, s.basis) + (s.run ? " #" + s.run : "") + (s.ts ? " · " + tm(s.ts) : ""));
  const step = stepText(s.step);
  return "<b>" + pick(signalNames, name) + "</b> " + bits.join(" · ") + (step ? "<br>" + step : "");
}

function issueText(i, at) {
  const h = homeText;
  if (i.kind === "down") return h("服务异常", "Service down") +
    (i.error ? " · " + esc(i.error) : i.status ? " · HTTP " + esc(i.status) : "") +
    h("。先核对健康检查路径和最近响应。", ". Check the health path and latest response.");
  if (i.kind === "certificate") return (i.expired ? h("证书已过期，立即续签", "Certificate expired. Renew now") :
    h("证书即将到期，请安排续签", "Certificate expires soon. Renew it")) + " · " + tm(i.expiry);
  if (i.kind === "baseline") return h("历史基线需复核", "Review previous baseline") + " · " +
    i.fail + h(" 未通过，", " failed, ") + i.warn + h(" 提醒", " warnings") +
    " · " + h("版本 ", "version ") + (i.version ? esc(i.version) : h("未记录", "not recorded")) +
    " · " + (i.stale || i.until < at ? h("已过有效期 ", "expired ") : h("有效期至 ", "valid until ")) + tm(i.until);
  const status = { confirmed: h("已确认", "Confirmed"), suspected: h("待确认", "Unconfirmed"), mitigated: h("已缓解，待复核", "Mitigated, review pending") };
  return esc([status[i.status], i.ref, i.component].join(" · "));
}

function assessmentReport(d) {
  const h = homeText, p = d.parts;
  const line = (a, text) => '<li><strong>'+esc([a.project,a.target].filter(Boolean).join(" · "))+'</strong><span>'+text+'</span></li>';
  const list = rows => '<ul>'+rows.join("")+'</ul>';
  const more = part => p[part].rows.length < p[part].total ?
    '<p class="homeMore">'+btn(h("显示更多","Show more")+" ("+p[part].rows.length+" / "+p[part].total+")","assessMore",part,"link")+"</p>" : "";
  const latest = !d.id || d.id === reportList[0]?.id;
  const issue = i => {
    const tag = i.change === "new" ? "<em>"+h("新增","New")+"</em> " : i.change === "unverified" ? "<em>"+h("未能复核","Not re-checked")+"</em> " : "";
    const seen = h("记录时间 ","Recorded ")+tm(i.ts)+(i.since < d.at ? " · "+h("首次出现 ","First seen ")+tm(i.since) : "");
    const drop = i.change === "unverified" && latest && d.id && canStoreReport() ?
      "<br>"+btn(h("确认不再跟踪","Stop tracking"),"assessDismiss",i.key,"link step") : "";
    return line(i, tag+issueText(i,d.at)+"<br><small>"+seen+"</small>"+drop);
  };
  const n = p.issues.total, gaps = p.gaps.total;
  const title = n ? n + h(" 条记录需要处理"," records need attention") :
    !d.targets || gaps ? h("资料不完整","Incomplete evidence") : h("现有记录未见提醒","No alerts in available records");
  const c = d.changes, compared = d.previousAt ? "<p>"+h("与上次相比（","Since the last report (")+tm(d.previousAt)+h("）：","): ")+
    [c.new+h(" 条新增"," new"), c.resolved+h(" 条已恢复"," resolved"), c.same+h(" 条仍存在"," still open"),
      c.unverified+h(" 条未能复核"," not re-checked")].join(h("，",", "))+"</p>" : "";
  // Many targets usually miss the same thing, so the step is shown once with a count.
  const group = g => '<li><strong>'+g.count+" "+(g.signal === "components" ? h("个项目","projects") : h("个目标","targets"))+" · "+
    pick(signalNames,g.signal)+" · "+pick(stateNames,g.state)+'</strong><span>'+stepText(g.step)+'</span></li>';
  const gap = g => line(g, g.signals.map(s => pick(signalNames,s)).join(" / ")+" · "+pick(stateNames,g.state)+
    (g.total ? " · "+h("已覆盖 ","covered ")+g.covered+" / "+g.total : "")+(g.ts ? " · "+tm(g.ts) : ""));
  const item = a => line(a, ["monitor","certificate","baseline"].map(k => signalLine(k,a[k])).join("<br>"));
  const older = reportList.length > 1 || (reportList.length && !latest);
  return `<section class="homeBox">
    <div class="homeReport"><h2>${title}</h2>${btn(h("打印 / 保存 PDF","Print / Save PDF"),"printAssessment")}</div>
    <p>${latest ? "" : "<em>"+h("以往报告","Earlier report")+"</em> "}${esc(d.project || h("全部项目","All projects"))} · ${tm(d.at)} · ${d.targets} ${h("个目标","targets")} · ${d.disabled} ${h("个停用目标未计入","disabled targets excluded")}</p>
    ${compared}
    ${n ? list(p.issues.rows.map(issue))+more("issues") : ""}
    ${p.resolved.total ? "<details><summary>"+h("已恢复","Resolved")+" · "+p.resolved.total+"</summary>"+list(p.resolved.rows.map(i => line(i,issueText(i,d.at))))+more("resolved")+"</details>" : ""}
    ${gaps ? "<h3>"+h("缺少的资料和下一步","Missing evidence and next step")+"</h3>"+list(d.groups.map(group))+
      "<details><summary>"+h("查看缺少资料的目标","Targets with missing evidence")+" · "+gaps+"</summary>"+list(p.gaps.rows.map(gap))+more("gaps")+"</details>" : ""}
    <p>${h("仅汇总已有记录，不能证明网站安全，也不包含实时渗透测试。未授权、暂停、过期或缺失的资料不计为通过。","Stored records only. This does not prove a site is safe and includes no live penetration test. Missing, paused or expired evidence is never counted as a pass.")}</p>
    ${p.items.total ? '<details><summary>'+h("查看每个目标的记录","Target records")+" · "+p.items.total+'</summary>'+list(p.items.rows.map(item))+more("items")+'</details>' : ""}
    ${older ? '<details class="noPrint"><summary>'+h("以往报告","Earlier reports")+'</summary><ul>'+reportList.map(r =>
      '<li><strong>'+tm(r.at)+'</strong><span>'+r.totals.issues+h(" 条需要处理"," need attention")+" "+(r.id === d.id ? "" : btn(h("打开","Open"),"assessOpen",r.id,"link step"))+'</span></li>').join("")+'</ul></details>' : ""}
    <p><small>${d.id ? h("报告","Report")+" #"+d.id : h("未保存的报告","Report not saved")} · ${h("资产配置","asset revision")} v${d.revision} · AtlasSecOps ${esc(d.version)}</small></p>
  </section>`;
}
