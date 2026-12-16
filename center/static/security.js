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
  const body = scans.length
    ? table(
        ["时间", "目标", "状态", "摘要", "通过 / 警告 / 风险", "操作"],
        scans.map((r, idx) => [
          tm(r.ts),
          esc(r.target),
          badge(
            { queued: "排队中", running: "核查中", done: "完成", error: "失败" }[r.state] || r.state,
            r.state === "done" ? (r.fail ? "red" : "green") : r.state === "error" ? "amber" : "blue",
          ),
          esc(r.summary),
          `${r.passed} / ${r.warn} / ${r.fail}`,
          r.findings?.length ? link("查看明细", "secBaselineDetail", idx) : "—",
        ]),
      )
    : '<p class="muted">尚未运行基线核查。点击右上角「基线与暴露面核查」可逐项验证 /.git、/.env、/actuator、/swagger、.sql、TRACE 方法及安全响应头。</p>';
  return panel(
    "敏感路径 / 危险方法 / 安全头基线核查",
    body,
    canEdit() && a ? btn("立即核查", "secBaselineRun", a.id, "primary") : "",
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
    link("防伪造 IP", "page", 10) +
    link("接口测试", "page", 11) +
    (canEdit() ? btn("基线与暴露面核查", "secBaselineRun", a.id) : "") +
    (canEdit() ? btn("开始扫描", "secStart", a.id, "primary") : "") +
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
              "首页解析与 TLS 实测，端口按已有记录核对",
              "按系统清单和配置审计记录核对",
              "按组件与补丁审计记录核对",
              "首页响应头实测，漏洞按审计记录核对",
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
            link("核对本层关联", "secScope", k) +
            link("查看全库", "secCatalog", k) +
            "</div>",
        ),
      )
      .join("") +
    "</div>" +
    baselinePanel(d, a) +
    panel("当前资产评估", riskList(d.risks), link("接入报告", "findings"))
  );
}
function ipView(d) {
  return (
    '<div class="info line"><span>' +
    esc(d.proxyError || "已配置 " + d.proxyCount + " 个可信代理网段") +
    "　·　" +
    (d.edge ? "已配置采集令牌" : "未配置采集令牌") +
    '</span><div class="actions">' +
    (me.role === "admin" ? btn("可信代理", "secTrust") : "") +
    (intelEdit() ? btn("Nginx / ip.map 审计", "secNginxAudit") : "") +
    btn("规则自测", "secTest", "", "primary") +
    "</div></div>" +
    '<div class="cards">' +
    card(
      "待复核",
      outcomeTotal(d.addresses, "review"),
      "最近 7 天",
      2,
      "amber",
    ) +
    card(
      "取值一致",
      outcomeTotal(d.addresses, "consistent"),
      "按提供的日志字段判断",
      0,
      "green",
    ) +
    card(
      "证据不足",
      outcomeTotal(d.addresses, "unknown"),
      "需补充代理或应用记录",
      5,
      "blue",
    ) +
    card("核验字段", "XFF", "Real-IP、CDN、URI 与应用 IP", 1, "blue") +
    "</div>" +
    panel(
      "防伪造 IP · 日志核验",
      "<p>只分析现有请求日志。规则自测使用内置样本，不向域名发送伪造请求。</p>" +
        addressTable(d.addresses),
      link("请求链路", "accessAll") +
        link("日志接入", "edge") +
        (intelEdit() ? btn("导入日志", "secImport") : ""),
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
    securityPage();
  };
  $("#secAsset").onchange = (e) => {
    secAsset = e.target.value;
    securityPage();
  };
  const root = $("#secBody"),
    query = { project: secProject, asset: secAsset },
    args = new URLSearchParams(query);
  try {
    const [d, log] = await Promise.all([
      api("security?" + args),
      view === 10 ? null : api("requests?" + args),
    ]);
    if (!root.isConnected) return;
    secData = d;
    root.innerHTML =
      (view === 9 ? layerView(d, a) : view === 10 ? ipView(d) : trialView(d)) +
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
        d.trials.some((t) => ["queued", "running"].includes(t.state)))
    ) {
      secTimer = setTimeout(() => {
        if (root.isConnected && !dlg.open)
          reload().catch((e) => toast(e.message));
      }, 3500);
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
    openScan(true);
    toast("已提交首页扫描，正在等待调度器返回结果");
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
  if (action === "secImport")
    return modal(
      "导入代理日志",
      '<label>目标<select name="asset" required>' +
        domainOptions(secProject, secAsset) +
        '</select></label><label>JSON 数组<textarea name="records" required></textarea></label><p>提供 peer、xff、client_ip，按需附加 real_ip、cdn_client_ip、uri_client_ip、request_id、ts。只保留核验结果，手工导入不发告警。</p>',
      "核验",
      async (v) => {
        const arr = JSON.parse(v.records);
        if (!Array.isArray(arr)) throw Error("需要 JSON 数组");
        const result = await api("ip-audit/import", {
          records: arr.map((r) => ({ ...r, asset_id: v.asset })),
        });
        dlg.close();
        secAsset = v.asset;
        securityPage();
        toast("已核验 " + result.saved + " 条");
      },
    );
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
