"use strict";
let xffQuery = {
  outcome: "",
  origin: "",
  unlinked: "",
  conflict: "",
  rid: "",
  page: 1,
  size: 20,
};
const xffFieldNames = {
  ts: "时间",
  rid: "请求编号",
  domain: "域名",
  project: "项目",
  env: "环境",
  entry: "入口",
  peer: "原始连接对端",
  xff: "XFF 转发链",
  nginx: "Nginx 取值",
  app: "应用取值",
  gateway: "网关取值",
  real_ip: "Real-IP",
  cdn: "CDN 客户端地址",
  uri_ip: "URI 地址",
  method: "方法",
  uri: "URI",
  status: "本层状态",
  upstream: "上游状态",
  cache: "缓存结果",
  auth: "授权决策",
  policy_expected: "策略预期动作",
  decision_source: "决策来源",
  business: "业务结果",
};
function xffTable(rows) {
  return table(
    [
      "记录时间 / 来源",
      "项目 / 目标",
      "方法与路径模板",
      "本层响应",
      "上游记录",
      "应用接收",
      "授权决策 / 业务结果",
      "地址链 / Nginx / 网关",
      "可信边界与策略",
      "核验结果与缺口",
    ],
    rows.map((r) => {
      const c = r.conclusions || {};
      const prior = r.prior;
      return [
        tm(r.ts) +
          (r.timeInferred ? "（导入时间）" : "") +
          "<br>" +
          (r.origin === "edge" ? "采集" : "手工") +
          " · #" +
          r.id,
        esc(r.project) + "<br>" + esc(r.target),
        esc((r.method || "—") + " " + (r.path || "—")),
        esc((c.response || {}).text || r.status || "无记录"),
        esc((c.upstream || {}).text || r.upstream || "无上游状态记录"),
        esc((c.app || {}).text || "未知") +
          (r.conflict ? "<br>" + badge("跨层记录冲突", "amber") : ""),
        esc((c.auth || {}).text || "未提供授权决策记录") +
          "<br>" +
          esc((c.business || {}).text || "未提供业务审计证据"),
        '<div class="riskText">' +
          esc(r.shape || "缺 XFF") +
          "<br>Nginx：" +
          esc(r.nginx || "未知") +
          (r.first ? "（与首项相同）" : "") +
          "<br>网关：" +
          esc(r.gateway || "未知") +
          "</div>",
        badge(r.boundary ? "可判定" : "未知", r.boundary ? "blue" : "") +
          "<br>策略 " +
          esc(r.policy) +
          (r.policyVersion ? " v" + r.policyVersion : "") +
          (r.policyScopeLabel ? "<br>" + esc(r.policyScopeLabel) : "") +
          (r.offlineRecomputed
            ? "<br>" + badge("离线复算", "amber")
            : "") +
          (r.recomputable === false
            ? "<br>" + badge("旧记录需重新导入", "amber")
            : ""),
        '<div class="riskText">' +
          ipLabel(r.outcome) +
          " " +
          esc([...r.review, ...r.gaps].join(" · ")) +
          (r.evidenceConflict
            ? "<br>" + badge("同编号证据冲突，并列保留", "amber")
            : "") +
          (prior
            ? "<br><small>原始判定：" +
              esc(prior.outcome + " / 策略 " + (prior.policy || "—")) +
              "</small>"
            : "") +
          (r.recomputeNote
            ? "<br><small>" + esc(r.recomputeNote) + "</small>"
            : "") +
          "</div>",
      ];
    }),
  );
}
function xffPanel(x, report = false) {
  if (!x || (!x.total && report)) return "";
  const eff = x.effective || {};
  const ratio = (n) =>
    x.present
      ? n + " / " + x.present + " · " + ((100 * n) / x.present).toFixed(1) + "%"
      : "无样本";
  const params = new URLSearchParams(
    report
      ? { project: reportProject, hours }
      : { project: secProject, asset: secAsset, hours: 168 },
  );
  const download = x.total
    ? '<a class="button" download href="/api/ip-audit/export?' +
      esc(params.toString()) +
      '">导出全部 XFF 明细</a>'
    : "";
  const filterBtn = (label, key, value, on = xffQuery[key] === value) =>
    btn(label, "secXffFilter", key + ":" + value, on ? "chosen" : "");
  const filters = report
    ? ""
    : '<div class="pad chips">' +
      filterBtn("全部结果", "outcome", "") +
      filterBtn("待复核", "outcome", "review") +
      filterBtn("证据不足", "outcome", "unknown") +
      filterBtn("取值一致", "outcome", "consistent") +
      "<i></i>" +
      filterBtn("全部来源", "origin", "") +
      filterBtn("手工", "origin", "manual") +
      filterBtn("采集", "origin", "edge") +
      "<i></i>" +
      filterBtn(
        "仅无编号",
        "unlinked",
        xffQuery.unlinked === "1" ? "" : "1",
        xffQuery.unlinked === "1",
      ) +
      filterBtn(
        "仅证据冲突",
        "conflict",
        xffQuery.conflict === "1" ? "" : "1",
        xffQuery.conflict === "1",
      ) +
      "</div>";
  const pager =
    !report && x.total
      ? '<div class="line pad"><span>筛选结果 ' +
        x.filtered +
        " 条 · 第 " +
        x.page +
        " / " +
        x.pages +
        " 页</span><div class=\"actions\">" +
        (x.page > 1 ? link("上一页", "secXffPage", x.page - 1) : "") +
        (x.page < x.pages ? link("下一页", "secXffPage", x.page + 1) : "") +
        "</div></div>"
      : "";
  const originRows = (x.byOrigin || []).length
    ? table(
        ["来源", "总数", "有 XFF", "边界可判定", "可对照应用地址", "待复核", "异常且本层 200", "无编号"],
        x.byOrigin.map((r) => [
          r.origin === "edge" ? "采集" : "手工",
          r.total,
          r.present,
          r.boundary,
          r.compared,
          r.flagged,
          r.review200,
          r.unlinked,
        ]),
      )
    : "";
  const unlinkedBlock =
    !report && (x.unlinkedItems || []).length
      ? '<h3 class="inset">无编号事件（单列，不并入跨层去重统计）</h3>' +
        '<p class="note">以下记录缺少可信请求编号，无法做跨层关联，按日志记录单列计数。</p>' +
        xffTable(x.unlinkedItems)
      : "";
  const effectiveLine = eff.scopeLabel
    ? '<div class="info inset">当前生效策略：' +
      esc(eff.scopeLabel) +
      " · " +
      (eff.scope === "policy" ? "v" + eff.version + "（#" + eff.id + "）" : "兼容全局设置") +
      " · " +
      eff.networkCount +
      " 个网段" +
      (eff.conflict
        ? "<br>" +
          badge("策略冲突", "amber") +
          " " +
          esc((eff.conflicts || []).join("；"))
        : "") +
      "</div>"
    : "";
  const metrics =
    '<div class="cards xffStats">' +
    card(
      "有 XFF 的记录",
      x.present,
      "共 " + x.total + " 条 · 无请求编号 " + x.unlinked,
      5,
      "blue",
    ) +
    card("边界可判定", x.boundary, ratio(x.boundary), 2, "blue") +
    card("应用地址可对照", x.compared, ratio(x.compared), 1, "green") +
    card(
      "异常记录",
      x.flagged,
      "其中本层 200 共 " + x.review200 + " 条",
      3,
      "amber",
    ) +
    card(
      "应用确认接收",
      x.received || 0,
      "控制失效确认 " + (x.controlFailed || 0) + " 条",
      0,
      "blue",
    ) +
    "</div>" +
    '<p class="note">缺失计数：缺原始对端 ' +
    (x.missingPeer || 0) +
    " · 缺策略 " +
    (x.missingPolicy || 0) +
    " · 缺应用日志 " +
    (x.missingApp || 0) +
    " · 旧记录无法复算 " +
    (x.legacy || 0) +
    "</p>";
  return panel(
    "XFF 核验 · " + (report ? "所选时段" : "最近 7 天"),
    effectiveLine +
      metrics +
      filters +
      pager +
      (x.total
        ? (x.filtered !== undefined
            ? '<p class="note">共 ' + x.total + " 条，当前筛选 " + x.filtered + " 条。按日志记录计数，缺少请求编号的记录无法跨层确认。上游无记录时，应用接收状态以关联日志为准。</p>"
            : '<p class="note">最近 ' + x.items.length + " 条 · 按日志记录计数。</p>") +
          (x.items.length
            ? xffTable(x.items)
            : '<p class="note">当前筛选条件下没有记录。</p>') +
          unlinkedBlock
        : '<p class="note">当前没有逐条证据。可导入 Nginx 或 Elastic 日志，原始对端与可信代理缺失时仍会识别回环异常。规则自测不计入域名结果。</p>') +
      (originRows ? '<h3 class="inset">分来源统计</h3>' + originRows : ""),
    download +
      (report
        ? link("查看核验", "secXffReport")
        : (intelEdit() && x.total ? btn("离线复算", "secXffRecompute") : "") +
          (intelEdit()
            ? btn("导入并核验 XFF", "secImport", "", "primary")
            : "")),
  );
}
function xffImport() {
  modal(
    "导入并核验 XFF",
    '<div class="grid"><label class="full">项目与目标<select required name="asset">' +
      selectItems(
        state.assets
          .filter((r) => !secProject || r.project === secProject)
          .map((r) => [r.id, (r.project || "未分组") + " · " + r.target]),
        secAsset,
      ) +
      '</select></label><label class="full">选择已脱敏文件<input name="file" type="file" accept=".csv,.json,.ndjson,.jsonl,.txt"></label>' +
      '<label class="full">或粘贴 CSV、JSON、NDJSON<textarea name="text" rows="5" placeholder="支持 Elastic 的 _source、fields 或普通 Nginx 日志字段"></textarea></label>' +
      '<label class="full">无时区日期的 UTC 偏移（分钟，可留空）<input type="number" min="-840" max="840" name="offset" placeholder="例如北京时间为 480"></label>' +
      '<label class="full">字段映射覆盖（可选 JSON，如 {"peer":"realip_remote_addr"}）<textarea name="mapping" rows="2" placeholder="留空按默认字段名自动识别"></textarea></label>' +
      '<p class="full">限最近 7 天，最多 5000 条。上传前请移除凭据及业务数据。识别 http_x_forwarded_for、real_user_ip、status、upstream_status、request_uri，以及 gateway_client_ip、auth_decision、business_result 等可选证据。原始对端用 peer 或 realip_remote_addr。无时间时按导入时间记录。</p>' +
      '<div class="full" id="xffPreview"></div></div>',
    "预览核验",
    async (v) => {
      const input = $("#fields [name=file]").files[0];
      if (input && v.text.trim()) throw Error("请选择文件或粘贴文本中的一种");
      if (input && input.size > 1900000) throw Error("文件过大，请分批导入");
      const text = input ? await input.text() : v.text;
      let mapping;
      if (v.mapping && v.mapping.trim()) {
        try {
          mapping = JSON.parse(v.mapping);
        } catch {
          throw Error("字段映射需为 JSON 对象");
        }
      }
      const payload = {
        text,
        asset: v.asset,
        offset: v.offset === "" ? null : Number(v.offset),
        mapping: mapping || null,
      };
      if (new Blob([JSON.stringify(payload)]).size > 1999000)
        throw Error("编码后超过 2 MB，请分批导入");
      const preview = !checked;
      const target = $("#xffPreview");
      const version = revision;
      const r = await api("ip-audit/import", { ...payload, preview });
      if (!target.isConnected || !dlg.open || version !== revision) return;
      const counts =
        "共 " +
        r.total +
        " 条，" +
        (preview ? "可保存 " : "已保存 ") +
        r.saved +
        " 条，重复 " +
        r.duplicates +
        " 条，无效 " +
        r.rejected +
        " 条" +
        (r.conflicts ? "，同编号证据冲突保留 " + r.conflicts + " 条" : "");
      if (!preview) {
        dlg.close();
        secAsset = v.asset;
        xffQuery.page = 1;
        page = 10;
        secTabs[10] = "xff";
        render();
        toast(counts);
        return;
      }
      const mappingRows = Object.entries(r.mapping || {});
      target.innerHTML =
        '<div class="info">' +
        counts +
        "<br>待复核 " +
        r.review +
        " · 证据不足 " +
        r.unknown +
        " · 取值一致 " +
        r.consistent +
        "</div>" +
        (mappingRows.length
          ? "<h3>字段映射预览</h3>" +
            table(
              ["标准字段", "来源列"],
              mappingRows.map(([key, src]) => [
                esc(xffFieldNames[key] || key),
                "<code>" + esc(src) + "</code>",
              ]),
            )
          : "") +
        (r.sample.length
          ? table(
              ["数据行", "请求", "本层响应", "上游记录", "授权决策", "业务结果", "结果"],
              r.sample.map((s) => [
                s.line,
                esc(s.method + " " + s.path),
                esc(s.response || s.status || "—"),
                esc(s.upstream || "无上游状态记录"),
                esc(s.auth || "未提供"),
                esc(s.business || "未提供"),
                ipLabel(s.state) + " " + esc(s.summary),
              ]),
            )
          : "") +
        r.errors
          .map((e) => "<p>第 " + e.line + " 条 · " + esc(e.message) + "</p>")
          .join("") +
        (r.rejected > 20 ? "<p>仅列出前 20 个错误。</p>" : "");
      checked = !!r.saved;
      $("#modal footer .primary").textContent = checked
        ? "保存有效记录"
        : "重新预览";
    },
  );
  let checked = false,
    revision = 0;
  const reset = () => {
    revision++;
    checked = false;
    $("#xffPreview").innerHTML = "";
    $("#modal footer .primary").textContent = "预览核验";
  };
  all("#fields input,#fields select,#fields textarea").forEach((el) => {
    el.oninput = reset;
    el.onchange = reset;
  });
}
