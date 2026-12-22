"use strict";
let currentProject = "",
  domainQuery = "";
const projectChoices = () => state.projects.map((p) => p.name);
const intervals = {
  60: "1 分钟",
  300: "5 分钟",
  900: "15 分钟",
  1800: "30 分钟",
  3600: "1 小时",
  21600: "6 小时",
  86400: "24 小时",
};
function projectMenu(current, allLabel = "全部项目") {
  return (
    '<select aria-label="选择项目" id="projectSelect"><option value="">' +
    allLabel +
    "</option>" +
    options(projectChoices(), current) +
    "</select>"
  );
}
function newProject(editing = false) {
  const p = editing
    ? state.projects.find((p) => p.name === currentProject)
    : null;
  modal(
    editing ? "项目设置" : "新建项目",
    '<div class="grid"><label class="full">项目名称<input name="project" maxlength="100" required placeholder="例如 收银台" value="' +
      esc(p?.name) +
      '" ' +
      (editing ? "readonly" : "") +
      "></label>" +
      '<label class="full">域名检查周期<select name="interval">' +
      Object.entries(intervals)
        .map(
          ([v, t]) =>
            '<option value="' +
            v +
            '" ' +
            (+v === (p?.interval || 300) ? "selected" : "") +
            ">每 " +
            t +
            "</option>",
        )
        .join("") +
      '</select></label><p class="full">仅应用于该项目中通过「添加域名」登记的站点。已有 Prometheus 任务保持原样。</p></div>',
    editing ? "保存设置" : "创建并添加域名",
    async (v) => {
      const result = await api("projects", {
        project: v.project,
        interval: +v.interval,
        edit: editing,
      });
      currentProject = result.project;
      domainQuery = "";
      page = 1;
      dlg.close();
      await reload();
      if (!editing) domainModal(false);
      else toast("检查周期已保存");
    },
  );
}
function healthTarget(a) {
  return a.managed ? a.target.replace(/\/$/, "") + (a.health_path || "/") : a.target;
}
function healthField(value, locked = false, batch = false) {
  return '<label class="full">' + (batch ? "统一健康检查路径" : "健康检查路径") +
    '<input name="health_path" maxlength="512" autocomplete="off" list="healthPaths" placeholder="/health 或 /version.txt" value="' +
    esc(value) + '"' + (locked ? " readonly" : "") + '></label>' +
    '<datalist id="healthPaths"><option value="/">根路径</option><option value="/health">后端健康接口</option><option value="/version.txt">前端版本文件</option></datalist>' +
    '<p class="full muted">' + (locked ? "已授权的路径需由管理员修改。" :
      "填写以 / 开头的路径，例如 /health 或 /version.txt。留空使用 /。") +
    "HTTP 2xx 和 404 均计为在线，保留实际状态码。</p>";
}
function domainModal(batch = false, asset = null) {
  const names = projectChoices(),
    selected =
      asset?.project ||
      (page === 0 ? reportProject : currentProject) ||
      names[0] ||
      "";
  const admin = me.role === "admin";
  let html = '<div class="grid">';
  if (asset)
    html +=
      '<div class="full"><p>' +
      esc(asset.project) +
      "</p><b>" +
      esc(asset.target) +
      "</b></div>";
  else {
    html +=
      '<label class="full">所属项目<select name="project">' +
      options(names, selected) +
      '<option value="">＋ 新建项目</option></select></label>' +
      '<label class="full" id="createInline">新项目名称<input name="newName" maxlength="100" placeholder="例如 支付前端"></label>';
    html += batch
      ? '<label class="full">域名列表<textarea name="domains" placeholder="www.example.org  官网&#10;pay.example.org  收银台&#10;api.example.org" required></textarea></label><p class="full" id="lineCount">每行一个域名，域名与备注用空格、Tab 或逗号分隔。每次最多 500 行。</p>'
      : '<label class="full">域名<input name="domains" placeholder="www.example.org" required autocomplete="off" maxlength="300"></label>';
  }
  html +=
    '<label class="full">' +
    (batch ? "默认备注" : "备注") +
    '<input name="note" maxlength="100" placeholder="' +
    (batch ? "仅用于没有单独备注的行" : "选填，例如 主站") +
    '" value="' +
    esc(asset?.name) +
    '"></label>';
  html += healthField(asset?.health_path || "/", !admin && asset?.approved, batch);
  if (admin)
    html +=
      '<label class="check full enrollment"><input type="checkbox" name="authorize" ' +
      (asset?.approved ? "checked" : "") +
      ">我已获授权，允许定期访问以上域名的健康检查路径</label>" +
      (asset
        ? ""
        : page === HOME ? "" : '<label class="check full"><input type="checkbox" name="start_scan"> 保存后立即开始扫描（仅对已授权的新域名创建可追踪任务）</label>');
  const hint = !admin
    ? "运维员可登记域名，定期检查需管理员授权。"
    : !state.siteAllowed
      ? "此部署未开放域名检查。保存后将等待部署启用。"
      : !state.siteChecks
        ? "当前采集模式已暂停独立检查，可在「数据源与采集」中开启。"
        : "未勾选仅登记。勾选后按项目周期检查可用性、TLS 证书和响应头。";
  html +=
    '<p class="full muted">' +
    hint +
    (asset ? "" : " 裸域名默认使用 HTTPS。") +
    "</p></div>";
  modal(
    asset ? "编辑域名" : batch ? "批量导入域名" : "添加域名",
    html,
    asset ? "保存" : batch ? "导入域名" : "保存域名",
    async (v) => {
      const result = await api("domains", {
        project: asset?.project || v.project || v.newName,
        create: !asset && !v.project,
        revision: state.revision,
        id: asset?.id,
        domains: v.domains,
        health_path: v.health_path,
        note: v.note,
        authorize: admin ? !!v.authorize : undefined,
        start_scan: admin && !asset && !!v.start_scan ? true : undefined,
      });
      currentProject = result.project;
      if (page === HOME) resetAssessment(result.project);
      else page = 1;
      domainQuery = "";
      dlg.close();
      await reload();
      const started =
        v.authorize && state.siteChecks && asset?.enabled !== false
          ? "，已设置健康检查 " + (v.health_path || "/")
          : "";
      toast(
        (asset ? "已保存" : "已添加 " + result.count + " 个域名") +
          (result.skipped ? "，跳过 " + result.skipped + " 个重复项" : "") +
          started,
      );
    },
  );
  if (!asset) {
    const grant = $("#modal").elements.authorize;
    if (grant && state.siteChecks) {
      grant.onchange = () => {
        $("#modal footer .primary").textContent = grant.checked
          ? "保存并检查"
          : batch
            ? "仅导入域名"
            : "仅保存域名";
      };
      grant.onchange();
    }
    if (!batch) {
      const switcher = document.createElement("button");
      switcher.type = "button";
      switcher.className = "link";
      switcher.textContent = "切换为批量导入";
      switcher.onclick = () => {
        const v = values($("#modal"));
        domainModal(true);
        for (const name of ["project", "newName", "domains", "note", "health_path"])
          $("#modal").elements[name].value = v[name] || "";
        $("#modal").elements.project.onchange();
        if (v.authorize && $("#modal").elements.authorize) {
          $("#modal").elements.authorize.checked = true;
          $("#modal").elements.authorize.onchange?.();
        }
        $("#modal").elements.domains.oninput({
          target: $("#modal").elements.domains,
        });
        $("#modal").elements.domains.focus();
      };
      $("#modal footer").prepend(switcher);
    }
    const select = $("#fields [name=project]"),
      inline = $("#createInline");
    select.onchange = () => {
      inline.hidden = !!select.value;
      inline.querySelector("input").required = !select.value;
    };
    select.onchange();
    if (batch)
      $("#fields textarea").oninput = (e) =>
        ($("#lineCount").textContent =
          "已输入 " +
          e.target.value.split(/\r?\n/).filter((x) => x.trim()).length +
          " 行，最多 500 行。相同项目内自动去重。");
  }
}
function projectHealth(r) {
  if (r.enabled === false) return badge("已停用");
  if (!r.managed) return health(r);
  if (!r.approved) return badge("仅登记");
  if (!state.siteAllowed) return badge("部署未启用", "amber");
  if (!state.siteChecks) return badge("采集已暂停", "amber");
  if (!workerLive()) return badge("等待调度", "amber");
  return !r.ts ? badge("等待首检", "blue") : health(r);
}
// Scans run one after another, so each batch is limited and the rest reported.
async function startScans(ids, layer) {
  const batch = ids.slice(0, 50),
    r = await api("baseline-scan", { ids: batch, layer });
  if (r.accepted.length)
    api("probe-now", r.accepted.length === 1 ? { id: r.accepted[0].asset_id } : { ids: r.accepted.map((x) => x.asset_id) })
      .then((p) => trackProbes(r.accepted.map((x) => x.asset_id), p.ts))
      .catch(() => {});
  followScans();
  const name = (id) =>
    state.assets.find((a) => a.id === id)?.target.replace(/^https?:\/\/|\/$/g, "") || id;
  return (
    "已加入扫描队列 " +
    r.accepted.length +
    " 个" +
    (r.rejected.length
      ? "，未启动 " +
        r.rejected.length +
        " 个（" +
        r.rejected
          .slice(0, 2)
          .map((x) => name(x.asset_id) + "：" + x.error)
          .join("；") +
        (r.rejected.length > 2 ? " 等" : "") +
        "）"
      : "") +
    (ids.length > batch.length
      ? "，每批最多 50 个，其余 " + (ids.length - batch.length) + " 个请稍后再提交"
      : "")
  );
}
function showDomains() {
  const list = state.assets.filter(
    (r) =>
      (!currentProject || r.project === currentProject) &&
      [r.target, r.health_path, r.name, r.project, r.idc]
        .join(" ")
        .toLowerCase()
        .includes(domainQuery.toLowerCase()),
  );
  $("#domainCount").textContent = list.length + " 条";
  const write = canEdit();
  patch($("#list"), list.length
    ? table(
        [
          ...(write
            ? [
                '<input type="checkbox" data-own id="allDomains" aria-label="全选本地资产">',
              ]
            : []),
          "域名 / 实例",
          "健康检查路径",
          "项目",
          "状态",
          "检查周期",
          "证书剩余",
          "最近检查",
          ...(write ? ["操作"] : []),
        ],
        list.map((r) => [
          ...(write
            ? [
                r.id.startsWith("a-")
                  ? '<input type="checkbox" data-own name="selected" aria-label="选择域名" value="' +
                    r.id +
                    '">'
                  : "—",
              ]
            : []),
          link(
            r.managed
              ? r.target.replace(/^https:\/\//, "").replace(/\/$/, "")
              : r.target,
            "detail",
            r.id,
          ) + (r.name ? "<br><small>" + esc(r.name) + "</small>" : ""),
          r.managed ? (write ? link(r.health_path || "/", "edit", r.id) : esc(r.health_path || "/")) : "—",
          esc(r.project || "未分组"),
          projectHealth(r) +
            '<div class="scanSlot" data-keep="slot-' +
            esc(r.id) +
            '" data-asset="' +
            esc(r.id) +
            '"></div>',
          r.managed && !r.approved
            ? "—"
            : r.kind === "observe"
              ? "仅登记"
              : r.interval
                ? intervals[r.interval] || r.interval + " 秒"
                : "Prometheus",
          cert(r),
          when(r.ts),
          ...(write
            ? [
                '<div class="rowOps">' +
                  (r.managed
                    ? (canProbe(r) ? link("立即检查", "probeOne", r.id) : "") +
                      btn("基础检查", "secStart", r.id, "small") +
                      '<select class="layerPick" aria-label="指定层扫描" data-asset-id="' +
                      esc(r.id) +
                      '"><option value="">按层…</option>' +
                      selectItems(scanLayers, "") +
                      "</select>"
                    : canProbe(r)
                      ? link("立即探测", "probeOne", r.id)
                      : "") +
                  link(r.id.startsWith("p-") ? "分组" : "编辑", "edit", r.id) +
                  "</div>",
              ]
            : []),
        ]),
        list.map((r) => r.id),
      )
    : empty(
        domainQuery
          ? "没有匹配的域名"
          : currentProject
            ? "这个项目还没有域名"
            : "先创建项目，再添加域名",
        domainQuery
          ? "试试其他域名或备注。"
          : "可以直接输入域名，也可以一次粘贴多行。",
        write && !domainQuery
          ? currentProject
            ? btn("添加域名", "addDomain", "", "primary")
            : btn("新建项目", "newProject", "", "primary")
          : "",
      ));
  drawSlots();
  if ($("#allDomains"))
    $("#allDomains").onchange = (e) =>
      all("[name=selected]").forEach((x) => (x.checked = e.target.checked));
  all(".layerPick").forEach((sel) => {
    sel.onchange = () => {
      const layer = sel.value;
      sel.value = "";
      if (layer)
        startScan(sel.dataset.assetId, layer).catch((e) => toast(e.message));
    };
  });
}
function projectPage() {
  if (currentProject && !projectChoices().includes(currentProject))
    currentProject = "";
  const selected = state.projects.find((p) => p.name === currentProject);
  const entries = state.assets.filter(
    (r) => !currentProject || r.project === currentProject,
  );
  const managed = entries.filter((r) => r.managed && r.approved && r.enabled);
  const actions =
    (canEdit()
      ? btn("新建项目", "newProject") +
        btn("批量导入", "bulkDomain") +
        btn(icon(7) + " 添加域名", "addDomain", "", "primary")
      : "") + btn("交付任务", "deliveryOpen", "onboard");
  titleActions(actions);
  mount($("#content"), "1",
    '<section class="panel projectBar"><div class="line"><div class="actions">' +
    icon(8, 23) +
    projectMenu(currentProject) +
    (canEdit() && selected
      ? link("定期检查 · 每 " + intervals[selected.interval], "secOpenSchedule", currentProject)
      : "") +
    '</div><div class="actions">' +
    badge("共 " + state.projects.length + " 个项目", "blue") +
    btn("查看项目总览", "projectReport") +
    "</div></div>" +
    '<div class="projectStats">' +
    [
      ["域名与实例", entries.length],
      ["已授权定期检查", managed.length],
      ["当前异常", entries.filter((r) => r.ok === 0).length],
      [
        "证书 30 天内到期",
        entries.filter((r) => r.expiry && !r.stale && days(r) <= 30).length,
      ],
    ]
      .map(([k, v]) => "<div><p>" + k + "</p><b>" + v + "</b></div>")
      .join("") +
    "</div></section>" +
    (managed.length && !state.siteChecks
      ? '<div class="info line">已授权的域名正在等待独立检查启用。' +
        link("查看采集配置", "page", 6) +
        "</div>"
      : "") +
    panel(
      '项目域名　<small id="domainCount"></small>',
      '<div class="filters"><input id="domainSearch" placeholder="搜索域名、备注…" value="' +
        esc(domainQuery) +
        '">' +
        (canEdit()
          ? (managed.length ? btn("扫描选中或全部已授权", "secBatchScan", "", "primary") : "") +
            (me.role === "admin" ? link("定期检查", "batchGrant") : "") +
            link("批量启用", "enable") +
            link("停用", "disable") +
            link("删除", "delete")
          : "") +
        "</div>" + keep("list"),
      (canEdit() ? link("高级资产", "new") + link("导入配置", "import") : "") +
        '<a href="/api/export" class="link">导出配置</a>',
    ) +
    '<div class="line muted"><span>配置 v' +
    state.revision +
    " · " +
    (state.revision === state.ack ? "调度已读取" : "等待调度读取") +
    "</span><span>域名检查 · " +
    (state.siteChecks ? "已开启" : "已暂停") +
    "</span></div>");
  $("#projectSelect").onchange = (e) => {
    currentProject = e.target.value;
    domainQuery = "";
    projectPage();
  };
  $("#domainSearch").oninput = (e) => {
    domainQuery = e.target.value;
    showDomains();
  };
  showDomains();
}
function batchGrant() {
  const ids = all("[name=selected]:checked").map((el) => el.value);
  const records = state.assets.filter((a) => ids.includes(a.id));
  const project = records[0]?.project;
  if (
    !ids.length ||
    ids.length > 500 ||
    records.some((a) => !a.managed || a.project !== project)
  )
    throw Error("请勾选同一项目下的 1 至 500 个项目域名");
  modal(
    "定期检查 · " + project,
    "<p>已选 " +
      ids.length +
      " 个域名。默认保留各自的健康检查路径，已停用的域名需另行启用。</p><pre>" +
      records.map((a) => esc(healthTarget(a))).join("\n") +
      '</pre><label>统一修改健康检查路径（选填）<input name="health_path" maxlength="512" placeholder="留空保留原路径，例如 /health"></label>' +
      '<label>操作<select name="permission" required><option value="">请选择</option><option value="grant">我已获授权，允许定期检查</option><option value="remove">撤销授权，仅登记</option></select></label>',
    "确认",
    (v) =>
      save("domains", {
        project,
        revision: state.revision,
        ids,
        authorize: v.permission === "grant",
        health_path: v.permission === "grant" && v.health_path ? v.health_path : undefined,
      }),
  );
}
