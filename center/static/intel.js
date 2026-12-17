"use strict";
let intelQuery = { project: "", q: "", tab: "all", page: 1 },
  intelSnapshot,
  intelDetail;
const intelStates = {
  unknown: "未知",
  suspected: "疑似受影响",
  confirmed: "已确认",
  mitigated: "已缓解",
  fixed: "已修复",
  false_positive: "误报",
};
const intelTabs = {
  all: "全部情报",
  zero: "零日预警",
  kev: "在野利用 · KEV",
  open: "未关闭风险",
  linked: "已关联资产",
  pending: "待匹配",
};
const intelEdit = () => ["admin", "security_analyst"].includes(me.role);
const epssLabel = (v) =>
  v == null ? "—" : v > 0 && v < 0.0001 ? "<0.01%" : (v * 100).toFixed(2) + "%";
function intelTags(a) {
  return (
    (a.zero_day ? badge("零日预警", "amber") : "") +
      (a.kev_date ? badge("KEV", "red") : "") +
      (a.withdrawn ? badge("已撤回") : "") ||
    badge(a.nvd_at ? "NVD" : a.url ? "厂商公告" : "审计报告", "blue")
  );
}
function feedLabels(sync) {
  const t = nowAt();
  return Object.entries({ kev: "CISA KEV", nvd: "NVD", epss: "FIRST EPSS" })
    .map(([k, v]) => {
      const f = sync.feeds[k],
        late =
          f.last && t - f.last > { kev: 7200, nvd: 14400, epss: 172800 }[k];
      const label =
        f.running > t
          ? "同步中"
          : f.pending
            ? "等待同步"
            : f.errors
              ? "同步失败"
              : late
                ? "数据过期"
                : f.last
                  ? tm(f.last)
                  : "尚未同步";
      return (
        "<span>" +
        v +
        " " +
        badge(label, f.errors || late ? "amber" : f.last ? "green" : "") +
        "</span>"
      );
    })
    .join("");
}
async function intelPage() {
  titleActions(
    link("分层扫描", "secIntel") +
      link("可解释匹配", "deliveryOpen", "intel") +
      link("报告接入", "findings") +
      (me.role === "admin" ? btn("一键核验所选", "secReviewSelected") + link("隔离报告", "v3LabSelect") : "") +
      (me.role === "admin" ? btn("同步设置", "intelSettings") : "") +
      (intelEdit() ? btn(icon(7, 16) + " 登记预警", "intelAdd", "", "primary") : ""),
  );
  mount($("#content"), "8", keep("intelList", skeleton(5)));
  const query = new URLSearchParams(intelQuery);
  const done = await fillFrom(
    $("#intelList"),
    String(query),
    () => api("intel?" + query),
    intelBody,
  );
  if (!done || page !== 8) return;
  const form = $("#intelFilters");
  form.onsubmit = (e) => {
    e.preventDefault();
    Object.assign(intelQuery, values(form), { page: 1 });
    intelPage();
  };
  form.elements.project.onchange = () => {
    form.elements.asset.value = "";
    form.requestSubmit();
  };
  form.elements.layer.onchange = () => {
    form.elements.tag.value = "";
    form.requestSubmit();
  };
  form.elements.tag.onchange = form.elements.asset.onchange = () =>
    form.requestSubmit();
}
function intelBody(d) {
    intelSnapshot = d;
    intelQuery.page = d.page;
    const stats = d.stats,
      s = d.sync;
    const tags = Object.assign({}, ...d.layers.map((x) => x[2])),
      available = intelQuery.layer
        ? d.layers.find((x) => x[0] === intelQuery.layer)?.[2] || {}
        : tags,
      archive = s.archive;
    const list = d.items.length
      ? table(
          [
            "编号 / 公告摘要",
            "情报标记",
            "CVSS",
            "EPSS · 30 天",
            "未关闭 / 关联",
            "最近更新",
          ],
          d.items.map((a) => [
            '<div class="intelBrief">' +
              (me.role === "admin" && !a.withdrawn && /^CVE-\d{4}-\d{4,}$/.test(a.ref)
                ? '<input type="checkbox" data-own name="labCve" aria-label="选择 ' + esc(a.ref) + '" value="' + esc(a.ref) + '"> ' : "") +
              link(a.ref, "intelDetail", a.ref) +
              " " +
              a.tags.map((t) => badge(tags[t], "blue")).join(" ") +
              "<p>" +
              esc(
                a.title ||
                  a.kev_title ||
                  a.nvd_title ||
                  "已接收资产报告，暂无公开摘要",
              ) +
              "</p></div>",
            intelTags(a),
            cvssLabel(a.cvss),
            esc(epssLabel(a.epss)),
            a.linked
              ? badge(a.active + " / " + a.linked, a.active ? "amber" : "green")
              : "待匹配",
            tm(a.updated),
          ]),
          d.items.map((a) => a.ref),
        )
      : empty(
          stats.total || intelQuery.project || intelQuery.q
            ? "当前条件没有匹配的情报"
            : "尚未接入漏洞情报",
          "可同步公开情报、登记厂商预警，或接入已有审计报告。没有记录时，资产风险仍待核实。",
          me.role === "admin" && s.allowed
            ? btn("立即同步", "intelSync", "", "primary")
            : link("查看接入方式", "findings"),
        );
    const projects = [
      ...new Set([...projectChoices(), ...d.projects, intelQuery.project]),
    ].filter(Boolean);
    // All categories together fill a screen: list the matching ones first.
    const counts = d.layerCounts?.tags || {},
      chips = Object.entries(available).sort(
        (a, b) => (counts[b[0]] || 0) - (counts[a[0]] || 0),
      ),
      chip = ([tk, tv]) =>
        btn(
          esc(tv) + " <i>" + (counts[tk] || 0) + "</i>",
          "intelTagChip",
          tk,
          intelQuery.tag === tk ? "chosen" : "",
        ),
      used = chips.filter(([k]) => counts[k] || k === intelQuery.tag),
      first = used.filter(([k], i) => i < 12 || k === intelQuery.tag),
      more = used.filter((x) => !first.includes(x)),
      // Nothing to count or browse until the library holds its first entry.
      stocked = s.total > 0 || intelQuery.layer || intelQuery.tag;
    return (
      (stocked ? '<div class="cards">' +
      card(
        "筛选结果",
        stats.total,
        "全库共 " + s.total + " 条公告",
        5,
        "blue",
      ) +
      card("零日预警", stats.zero, "按公告人工标记", 2, "amber") +
      card("已知在野利用", stats.kev, "CISA KEV 收录", 3, "red") +
      card("待处置条目", stats.affected, "存在未关闭的资产风险", 8, "blue") +
      "</div>" : "") +
      '<div class="info line"><div class="actions">' +
      feedLabels(s) +
      "</div><span>" +
      (!s.allowed ? "离线模式" : s.auto ? "定时同步已开启" : "手动同步") +
      "</span></div>" +
      (archive.anchor
        ? '<p class="archiveLine">NVD 历史回填　' +
          (archive.errors
            ? "失败，等待重试"
            : archive.active
              ? "进行中"
              : "已完成") +
          "　·　已处理 " +
          (archive.count || 0) +
          " 条　·　完整窗口回填至 " +
          tm(archive.end) +
          "　·　目标 " +
          tm(archive.floor) +
          "</p>"
        : "") +
      (stocked ? tabsBar(Object.entries(intelTabs), intelQuery.tab, "intelTab") +
      panel(
        "安全分层导航",
        '<div class="chips pad">' +
          btn(
            "全部层级 <i>" + s.total + "</i>",
            "intelLayer",
            "",
            !intelQuery.layer ? "chosen" : "",
          ) +
          d.layers
            .map(([k, title]) =>
              btn(
                esc(title) + " <i>" + (d.layerCounts?.layers?.[k] || 0) + "</i>",
                "intelLayer",
                k,
                intelQuery.layer === k ? "chosen" : "",
              ),
            )
            .join("") +
          '</div><div class="secTags">' +
          first.map(chip).join("") +
          "</div>" +
          (more.length
            ? '<details class="pad"><summary>其余 ' +
              more.length +
              ' 个类别</summary><div class="secTags">' +
              more.map(chip).join("") +
              "</div></details>"
            : ""),
        canEdit()
          ? btn(
              "按层发起扫描",
              "intelScanLayer",
              intelQuery.layer || "all",
              "primary",
            )
          : "",
      ) : "") +
      panel(
        "情报清单　<small>" + d.total + " 条</small>",
        '<form id="intelFilters" class="filters"><select aria-label="项目" name="project"><option value="">全部项目</option>' +
          options(projects, intelQuery.project) +
          '</select><select name="asset" aria-label="域名"><option value="">全部目标</option>' +
          domainOptions(intelQuery.project, intelQuery.asset) +
          '</select><select name="layer" aria-label="层级"><option value="">全部层级</option>' +
          selectItems(
            [...d.layers.map(([k, v]) => [k, v]), ["other", "未分类"]],
            intelQuery.layer,
          ) +
          '</select><select name="tag" aria-label="类别"><option value="">全部类别</option>' +
          selectItems(Object.entries(available), intelQuery.tag) +
          '</select><input aria-label="搜索情报" name="q" maxlength="100" value="' +
          esc(intelQuery.q) +
          '" placeholder="搜索 CVE、公告编号或摘要"><button>搜索</button>' +
          link("重置", "intelReset") +
          "</form>" +
          list +
          '<div class="line pad"><p>仅有公告时，项目是否受影响仍需核实。</p><div class="actions">' +
          (d.page > 1 ? btn("上一页", "intelPage", d.page - 1) : "") +
          "第 " +
          d.page +
          " / " +
          Math.max(1, Math.ceil(d.total / 40)) +
          " 页" +
          (d.total > d.page * 40
            ? btn("下一页", "intelPage", d.page + 1)
            : "") +
          "</div></div>",
        me.role === "admin" && s.allowed ? link("立即同步", "intelSync") : "",
      ) +
      sbomPanel(d)
    );
}
function intelForm(a = {}) {
  modal(
    a.ref ? "编辑公告 · " + a.ref : "登记厂商预警",
    '<div class="grid">' +
      '<label class="full">公告标题<input name="title" maxlength="240" required value="' +
      esc(a.title || a.kev_title) +
      '"></label>' +
      '<label class="full">厂商公告链接<input type="url" placeholder="https://" name="url" required maxlength="600" value="' +
      esc(a.url) +
      '"></label>' +
      '<label class="full">CVE 编号（未分配可留空）<input name="cve" placeholder="CVE-YYYY-NNNN" ' +
      (a.ref?.startsWith("CVE-") ? 'readonly value="' + esc(a.ref) + '"' : "") +
      "></label>" +
      '<label class="full check"><input type="checkbox" name="zero_day" ' +
      (a.zero_day ? "checked" : "") +
      ">公告明确披露为零日漏洞</label>" +
      '<div class="full"><p>补充分类 · 保留自动标签</p><div class="secTags">' +
      intelSnapshot.layers
        .map(([, , t]) =>
          Object.entries(t)
            .map(
              ([key, label]) =>
                '<label class="check"><input type="checkbox" name="intelTag" value="' +
                key +
                '" ' +
                (a.manualTags?.includes(key) ? "checked" : "") +
                ">" +
                esc(label) +
                "</label>",
            )
            .join(""),
        )
        .join("") +
      "</div></div>" +
      '<label class="full">受影响版本范围（可选，如 < 2.17.1）<input name="affected_range" maxlength="120" value="' +
      esc(a.affected_range) +
      '"></label><label class="full">修复版本（可选，如 2.17.1）<input name="fixed_version" maxlength="60" value="' +
      esc(a.fixed_version) +
      '"></label>' +
      '<label class="full">修复版本或缓解建议<textarea name="fix" maxlength="400">' +
      esc(a.fix) +
      "</textarea></label></div>",
    "保存公告",
    async (v) => {
      const r = await api("intel", {
        ...v,
        ref: a.ref,
        tags: all("#fields [name=intelTag]:checked").map((t) => t.value),
        zero_day: !!v.zero_day,
      });
      dlg.close();
      intelQuery = { page: 1, q: r.ref, project: "", tab: "all" };
      await intelPage();
    },
  );
}
function intelAssess(old = {}) {
  const a = intelDetail.item;
  const choices = state.assets.filter(
    (r) =>
      (!intelQuery.project || intelQuery.project === r.project) &&
      (!intelQuery.asset || r.id === intelQuery.asset),
  );
  if (
    !choices.length ||
    (old.asset_id && !choices.some((r) => r.id === old.asset_id))
  )
    throw Error("此范围没有可用目标，请先核对项目资产");
  const opts = (labels, current) =>
    Object.entries(labels)
      .map(
        ([key, v]) =>
          '<option value="' +
          esc(key) +
          '" ' +
          (key === current ? "selected" : "") +
          ">" +
          esc(v) +
          "</option>",
      )
      .join("");
  modal(
    "资产评估 · " + a.ref,
    '<div class="grid">' +
      '<label class="full">项目 / 已登记资产<select required name="asset_id"><option value="">选择资产</option>' +
      opts(
        Object.fromEntries(
          choices
            .filter((r) => !old.asset_id || r.id === old.asset_id)
            .map((r) => [
              r.id,
              (r.project || "未分组") + " / " + r.target + " " + (r.name || ""),
            ]),
        ),
        old.asset_id,
      ) +
      "</select></label>" +
      '<label class="full">组件名称<input name="component" maxlength="100" required value="' +
      esc(old.component) +
      '" ' +
      (old.asset_id ? "readonly" : "") +
      "></label>" +
      '<label>评估状态<select name="status">' +
      opts(intelStates, old.status || "unknown") +
      "</select></label>" +
      '<label>告警级别<select name="severity">' +
      opts(
        { critical: "严重", warning: "警告", info: "信息" },
        old.severity || "warning",
      ) +
      "</select></label>" +
      '<label class="full">负责人<input name="owner" maxlength="80" value="' +
      esc(old.owner) +
      '"></label>' +
      '<label class="full">评估依据或复测记录<textarea name="evidence" maxlength="400" required placeholder="填写版本、补丁状态与审计依据，不填密钥">' +
      esc(old.evidence) +
      '</textarea></label><details class="full requestEvidence"><summary>附加已脱敏的请求证据（可选，仅限已登记域名）</summary><div class="grid"><label>原审计编号<input name="rid" maxlength="80"></label><label>发生时间（本地，7 天内）<input type="datetime-local" name="when"></label><label>方法<select name="method">' +
      options(
        ["GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH", "DELETE"],
        "GET",
      ) +
      '</select></label><label>HTTP 状态码<input type="number" name="code" min="100" max="599"></label><label class="full">URI 路径模板<input name="uri" maxlength="200" placeholder="/orders/{id}"></label><label>耗时 ms<input name="latency" type="number" min="0" step="any"></label><label>响应类型<input name="mime" placeholder="application/json"></label></div><p>只保存已有审计证据，去除账号、参数和密钥。相同编号与组件的同一公告保留首条请求摘要。</p></details><p class="full">状态变更会按项目路由生成告警或恢复。' +
      (state.live ? "当前为真实投递。" : "当前为模拟投递。") +
      "</p></div>",
    "保存评估",
    async (v) => {
      const { rid, when, method, code, uri, latency, mime, ...assessment } = v;
      if (rid || when || code || uri || latency || mime) {
        if (!rid || !when || !code || !uri)
          throw Error("需要完整的审计编号、时间、状态码与路径模板");
        assessment.request = {
          request_id: rid,
          ts: Math.floor(new Date(when).getTime() / 1000),
          status: +code,
          method,
          uri,
          ...(latency ? { ms: +latency } : {}),
          ...(mime ? { type: mime } : {}),
        };
      }
      await api("assessment", { ...assessment, cve: a.ref });
      dlg.close();
      await reload();
      await showIntel(a.ref);
    },
  );
}
async function showIntel(ref) {
  const d = await api(
    "intel/detail?" +
      new URLSearchParams({
        ref,
        project: intelQuery.project,
        asset: intelQuery.asset || "",
      }),
  );
  if (page !== 8) return;
  intelDetail = d;
  const a = d.item;
  const source = (url, label) =>
    '<a class="link" rel="noreferrer noopener" target="_blank" href="' +
    esc(url) +
    '">' +
    esc(label) +
    " ↗</a>";
  modal(
    a.ref,
    '<div class="intelDetails"><div class="actions">' +
      intelTags(a) +
      (a.url ? source(a.url, "原始公告") : "") +
      (a.ref.startsWith("CVE-")
        ? source("https://nvd.nist.gov/vuln/detail/" + a.ref, "NVD")
        : "") +
      (me.role === "admin" && !a.withdrawn && /^CVE-\d{4}-\d{4,}$/.test(a.ref)
        ? btn("一键核验","secReviewCve",a.ref) + link("隔离报告","v3LabSingle",a.ref) : "") +
      (intelEdit() ? link("编辑公告", "intelEdit") : "") +
      "</div>" +
      "<h3>" +
      esc(a.title || a.kev_title || a.ref) +
      "</h3><p>" +
      esc(a.nvd_title || "暂无 NVD 摘要") +
      "</p>" +
      '<div class="info">CVSS ' +
      cvssLabel(a.cvss) +
      "　·　EPSS " +
      esc(epssLabel(a.epss)) +
      "　" +
      esc(a.epss_date) +
      "</div>" +
      (a.kev_date
        ? "<p>KEV 收录于 " + esc(a.kev_date) + "　" + esc(a.kev_action) + "</p>"
        : "") +
      (a.fix ? "<h3>修复与缓解</h3><p>" + esc(a.fix) + "</p>" : "") +
      '<div class="line"><h3>项目资产评估 · ' +
      d.items.length +
      "</h3>" +
      (intelEdit() ? btn("关联资产", "intelAssess") : "") +
      "</div>" +
      (d.items
        .map(
          (r, i) =>
            '<div class="sourcebox"><div class="line"><b>' +
            esc(r.project) +
            " / " +
            esc(r.component) +
            "</b>" +
            badge(
              intelStates[r.status],
              r.status === "confirmed"
                ? "red"
                : r.status === "fixed"
                  ? "green"
                  : "amber",
            ) +
            "</div><p>" +
            esc(r.target) +
            "</p><p>" +
            esc(r.evidence || "来源为已有审计报告") +
            '</p><div class="line"><small>' +
            esc(r.owner || "未指派") +
            " · " +
            tm(r.updated) +
            "</small>" +
            (intelEdit() ? link("更新评估", "intelAssess", i) : "") +
            "</div></div>",
        )
        .join("") || "<p>暂无关联，请根据软件清单、补丁或审计证据核实。</p>") +
      "</div>",
  );
}
async function intelAction(action, id) {
  if (action === "intelProject") {
    intelQuery = { page: 1, tab: "open", q: "", project: reportProject };
    page = 8;
    render();
    return;
  }
  if (action === "intelAdd") return intelForm();
  if (action === "intelEdit") return intelForm(intelDetail.item);
  if (action === "intelDetail") return showIntel(id);
  if (action === "intelAssess")
    return intelAssess(id === "" ? {} : intelDetail.items[+id]);
  if (action === "intelSettings") {
    const s = intelSnapshot.sync;
    modal(
      "公开情报同步",
      "<p>仅从固定公开来源读取公告元数据。不会上传项目、域名或软件清单。</p>" +
        Object.entries({
          kev: "CISA KEV · 每小时",
          nvd: "NVD · 每 2 小时",
          epss: "FIRST EPSS · 每天",
        })
          .map(([k, v]) => {
            const f = s.feeds[k];
            return (
              "<h3>" +
              v +
              "</h3><p>上次成功 " +
              tm(f.last) +
              "　最近一批 " +
              (f.count ?? "—") +
              " 条</p>" +
              (f.errors
                ? '<p class="danger">同步失败，保留上次数据。下次允许重试 ' +
                  tm(f.retry) +
                  "</p>"
                : "")
            );
          })
          .join("") +
        (s.allowed
          ? '<label class="check"><input type="checkbox" name="auto" ' +
            (s.auto ? "checked" : "") +
            '>开启定时同步</label><label>历史回填范围<select name="days"><option value="">保持当前范围</option><option value="365">近一年</option><option value="1095">近三年</option><option value="1825">近五年</option><option value="0">1999 年起</option></select></label><p>首次同步默认回填一年。选定范围后提交后台任务，仅扩展已有范围，按页断点续传。历史库会占用额外磁盘。</p>'
          : "<p>请在 Web 和 Worker 设置 ATLAS_INTEL=1 后重启。</p>") +
        "<p>未公开的零日漏洞无法通过订阅获知。EPSS 表示未来 30 天的利用概率。KEV 表示已有在野利用记录。</p><p>本产品使用 NVD API，未经 NVD 认可或认证。</p>",
      s.allowed ? "保存设置" : "",
      async (v) => {
        if (v.days) await api("intel/sync", { days: +v.days });
        await api("intel/sync", { auto: !!v.auto });
        dlg.close();
        await intelPage();
      },
    );
    return;
  }
  if (action === "intelSync") {
    await api("intel/sync", { sync: true });
    toast("已提交同步请求，结果以各源更新时间为准");
  }
  if (action === "intelTab") {
    intelQuery.tab = id;
    intelQuery.page = 1;
  }
  if (action === "intelLayer") {
    intelQuery.layer = id;
    intelQuery.tag = "";
    intelQuery.page = 1;
  }
  if (action === "intelTagChip") {
    intelQuery.tag = intelQuery.tag === id ? "" : id;
    intelQuery.page = 1;
  }
  if (action === "intelScanLayer") {
    secProject = intelQuery.project || "";
    secAsset = intelQuery.asset || "";
    secTabs[9] = "layers";
    page = 9;
    return render();
  }
  if (action === "intelReset")
    intelQuery = { page: 1, project: "", q: "", tab: "all" };
  if (action === "intelSbomAdd") return sbomModal();
  if (action === "intelSbomDel") {
    await api("sbom", { delete: +id });
    toast("已移除组件");
  }
  if (action === "intelSbomDetail") {
    const m = (intelSnapshot.sbom?.matches || [])[+id];
    if (!m) return;
    return modal(
      "漏洞风险 · " + m.ref,
      '<p><b>风险等级：</b>' +
        sbomSevBadge(m) +
        "</p><p><b>这是什么漏洞：</b>" +
        esc(m.title || m.ref) +
        "</p><p><b>受影响组件：</b>" +
        esc(m.component + " " + m.actual_version) +
        "</p><p><b>如何处置：</b>" +
        esc(sbomFix(m)) +
        "</p><p><b>目标：</b>" +
        esc(m.project + " · " + m.target) +
        "</p><hr><h3>技术判定依据</h3><p><b>公告条件：</b>" +
        esc(m.advisory_condition) +
        "</p><h4>满足项</h4><p>" +
        esc(m.matched_reasons.join("；") || "无") +
        "</p><h4>排除项</h4><p>" +
        esc(m.excluded_reasons.join("；") || "无") +
        "</p><h4>未知项 / 缺口</h4><p>" +
        esc(m.unknown_reasons.join("；") || "无") +
        "</p>",
    );
  }
  if (action === "intelRetest") {
    const [ref, asset_id, component] = id.split("|");
    const r = await api("retest", { kind: "exposure", ref, asset_id, component });
    toast(`CVE 复测结论：${r.outcome}（${r.old_verdict} → ${r.new_verdict}）`);
    return;
  }
  if (action === "intelPage") intelQuery.page = +id;
  await intelPage();
}
const SBOM_SEV_COLOR = { critical: "red", high: "red", medium: "amber", low: "blue", none: "", unknown: "" };
// 风险等级徽标：严重度 + 在野利用/利用概率，小白一眼看懂“有多严重”
function sbomSevBadge(m) {
  let out = badge(m.severityLabel || m.severity || "未知", SBOM_SEV_COLOR[m.severity] || "amber");
  if (m.kev_date) out += " " + badge("已知在野利用", "red");
  else if (m.epss != null && m.epss >= 0.1) out += ' <span class="muted">利用概率 ' + Math.round(m.epss * 100) + "%</span>";
  return out;
}
// 把“公告条件”翻译成一句处置建议
function sbomFix(m) {
  const c = m.advisory_condition || "";
  const mm = c.match(/修复版本\s*([\d.]+)/);
  if (mm) return "升级到 " + mm[1] + " 及以上";
  if (/^\s*</.test(c)) return "升级到 " + c.replace(/^\s*<\s*/, "≥ ").replace(/\s*\(.*\)$/, "") + " 及以上";
  return "参见公告修复建议";
}
function sbomPanel(d) {
  const sbom = d.sbom || { components: [], matches: [], summary: {} };
  const sm = sbom.summary || {};
  const body =
    '<div class="cards inset">' +
    card("全库公告 / 资产覆盖", `${sm.totalBulletins || 0} / ${sm.assetsWithSbom || 0}`, `缺 SBOM 清单资产 ${sm.missingInventoryAssets || 0} 个`, 5, "blue") +
    card("组件 / 含精确版本", `${sm.identifiedComponents || 0} / ${sm.versionedComponents || 0}`, "无版本号不得直接定性", 1, "blue") +
    card("可解释受影响", sm.affectedCount || 0, `已排除 ${sm.excludedCount || 0} 项`, 3, sm.affectedCount ? "red" : "green") +
    card("版本或范围未知", sm.unknownCount || 0, "缺条件或版本号时保持待核", 2, "amber") +
    "</div>" +
    (sbom.matches.length
      ? table(
          ["资产 / 组件", "风险等级", "漏洞说明 (CVE)", "当前版本 → 处置", "结论", "操作"],
          sbom.matches.map((m, i) => [
            esc(m.project + " · " + m.component),
            sbomSevBadge(m),
            esc(m.ref) + '<br><span class="muted">' + esc(m.title || "") + "</span>",
            esc(m.actual_version) + " → <b>" + esc(sbomFix(m)) + "</b>",
            badge(
              { affected: "确认受影响", excluded: "已排除", unknown: "待核实" }[m.verdict] || m.verdict,
              m.verdict === "affected" ? "red" : m.verdict === "excluded" ? "green" : "amber",
            ),
            link("解释明细", "intelSbomDetail", i),
          ]),
        )
      : '<p class="note">尚未登记组件版本或暂无可解释匹配。请登记资产 SBOM/软件版本，缺清单时不可判定为零漏洞。</p>') +
    (sbom.components.length
      ? "<h3 class=\"inset\">已登记软件组件 · " +
        sbom.components.length +
        "</h3>" +
        table(
          ["资产", "组件", "版本", "生态", "补丁备注", "操作"],
          sbom.components.map((c) => [
            esc(c.project + " · " + c.target),
            esc(c.name),
            esc(c.version || "未知"),
            esc(c.ecosystem || "—"),
            esc(c.patch_note || "—"),
            intelEdit() ? link("移除", "intelSbomDel", c.id) : "—",
          ]),
        )
      : "");
  return panel(
    "SBOM 软件清单与 CVE 匹配",
    body,
    canEdit() || intelEdit() ? btn("登记 / 导入 SBOM", "intelSbomAdd", "", "primary") : "",
  );
}
function sbomModal() {
  modal(
    "登记或导入软件清单 (SBOM)",
    '<div class="grid"><label class="full">所属资产<select name="asset_id" required>' +
      domainOptions(intelQuery.project, intelQuery.asset) +
      '</select></label><label>单个组件名（或下方批量导入）<input name="name" maxlength="100" placeholder="如 vue / laravel/framework / django"></label><label>版本号<input name="version" maxlength="60" placeholder="如 3.4.21"></label><label>技术栈 / 生态（可选）<select name="ecosystem"><option value="">自动识别</option><option value="npm">npm（Vue / React / Vite / Node）</option><option value="packagist">packagist（PHP / Laravel / ThinkPHP）</option><option value="pypi">pypi（Python / Django / Flask / FastAPI）</option><option value="maven">maven（Java / Spring）</option><option value="golang">golang（Go）</option></select></label><label>发行版补丁备注（可选，有回移补丁则自动排除）<input name="patch_note" maxlength="200" placeholder="如 Backported RHEL-8.10"></label><label class="full">批量粘贴清单（CycloneDX / SPDX / package.json / composer.json / requirements.txt / 文本列表）<textarea name="text" rows="5" placeholder="@vue/runtime-core@3.4.0&#10;laravel/framework@10.1.0&#10;django==4.2.1&#10;或直接粘贴 package.json / composer.json / CycloneDX JSON"></textarea></label></div>',
    "保存清单",
    async (v) => {
      const r = await api("sbom", v);
      dlg.close();
      await intelPage();
      toast("已保存 " + r.saved + " 条组件记录");
    },
  );
}
