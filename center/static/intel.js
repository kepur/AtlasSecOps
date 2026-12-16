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
  const t = Date.now() / 1000;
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
  const root = $("#content");
  root.innerHTML = '<div id="intelList"><p>正在读取漏洞情报…</p></div>';
  const el = $("#intelList");
  $("#title .actions").innerHTML =
    link("报告接入", "findings") +
    (me.role === "admin" ? btn("同步设置", "intelSettings") : "") +
    (intelEdit() ? btn(icon(7) + " 登记预警", "intelAdd", "", "primary") : "");
  try {
    const d = await api("intel?" + new URLSearchParams(intelQuery));
    if (!el.isConnected) return;
    intelSnapshot = d;
    intelQuery.page = d.page;
    const stats = d.stats,
      s = d.sync;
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
              link(a.ref, "intelDetail", a.ref) +
              "<p>" +
              esc(
                a.title ||
                  a.kev_title ||
                  a.nvd_title ||
                  "已接收资产报告，暂无公开摘要",
              ) +
              "</p></div>",
            intelTags(a),
            a.cvss == null
              ? "—"
              : badge(
                  a.cvss.toFixed(1),
                  a.cvss >= 9 ? "red" : a.cvss >= 7 ? "amber" : "blue",
                ),
            esc(epssLabel(a.epss)),
            a.linked
              ? badge(a.active + " / " + a.linked, a.active ? "amber" : "green")
              : "待匹配",
            tm(a.updated),
          ]),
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
    el.innerHTML =
      '<div class="cards">' +
      card("情报条目", stats.total, "当前项目与搜索范围", 5, "blue") +
      card("零日预警", stats.zero, "按公告人工标记", 2, "amber") +
      card("已知在野利用", stats.kev, "CISA KEV 收录", 3, "red") +
      card("待处置条目", stats.affected, "存在未关闭的资产风险", 8, "blue") +
      "</div>" +
      '<div class="info line"><div class="actions">' +
      feedLabels(s) +
      "</div><span>" +
      (!s.allowed ? "离线模式" : s.auto ? "定时同步已开启" : "手动同步") +
      "</span></div>" +
      '<div class="subtabs">' +
      Object.entries(intelTabs)
        .map(([k, v]) =>
          btn(v, "intelTab", k, intelQuery.tab === k ? "chosen" : ""),
        )
        .join("") +
      "</div>" +
      panel(
        "情报清单　<small>" + d.total + " 条</small>",
        '<form id="intelFilters" class="filters"><select aria-label="项目" name="project"><option value="">全部项目</option>' +
          options(projects, intelQuery.project) +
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
      );
    const form = $("#intelFilters");
    form.onsubmit = (e) => {
      e.preventDefault();
      Object.assign(intelQuery, values(form), { page: 1 });
      intelPage();
    };
    form.elements.project.onchange = () => form.requestSubmit();
  } catch (e) {
    if (el.isConnected) el.textContent = e.message;
  }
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
      '<label class="full">修复版本或缓解建议<textarea name="fix" maxlength="400">' +
      esc(a.fix) +
      "</textarea></label></div>",
    "保存公告",
    async (v) => {
      const r = await api("intel", {
        ...v,
        ref: a.ref,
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
    (r) => !intelQuery.project || intelQuery.project === r.project,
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
      '</textarea></label><p class="full">状态变更会按项目路由生成告警或恢复。' +
      (state.live ? "当前为真实投递。" : "当前为模拟投递。") +
      "</p></div>",
    "保存评估",
    async (v) => {
      await api("assessment", { ...v, cve: a.ref });
      dlg.close();
      await reload();
      await showIntel(a.ref);
    },
  );
}
async function showIntel(ref) {
  const d = await api(
    "intel/detail?" + new URLSearchParams({ ref, project: intelQuery.project }),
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
      (intelEdit() ? link("编辑公告", "intelEdit") : "") +
      "</div>" +
      "<h3>" +
      esc(a.title || a.kev_title || a.ref) +
      "</h3><p>" +
      esc(a.nvd_title || "暂无 NVD 摘要") +
      "</p>" +
      '<div class="info">CVSS ' +
      (a.cvss ?? "—") +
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
            ">开启定时同步</label>"
          : "<p>请在 Web 和 Worker 设置 ATLAS_INTEL=1 后重启。</p>") +
        "<p>未公开的零日漏洞无法通过订阅获知。EPSS 表示未来 30 天的利用概率。KEV 表示已有在野利用记录。</p><p>本产品使用 NVD API，未经 NVD 认可或认证。</p>",
      s.allowed ? "保存设置" : "",
      async (v) => {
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
  if (action === "intelReset")
    intelQuery = { page: 1, project: "", q: "", tab: "all" };
  if (action === "intelPage") intelQuery.page = +id;
  await intelPage();
}
