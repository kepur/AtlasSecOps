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
    ? btn("导出全部 XFF 明细", "heavyStart", heavyLink("xff_export", params))
    : "";
  const filterBtn = (label, key, value, on = xffQuery[key] === value) =>
    btn(label, "secXffFilter", key + ":" + value, on ? "chosen" : "");
  const filters = report || !x.total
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
  // Seven zeros and a filter bar over nothing say less than one sentence.
  const metrics = !x.total
    ? ""
    : '<div class="cards xffStats">' +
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
            ? btn("补充日志", "secImport")
            : "")) +
      link("专项指标报告", "deliveryOpen", "xff"),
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

// Batch review reads existing monitor and log evidence. It never queues a probe.
function reviewEdge(e) {
  const lines = [];
  if (e.dns) {
    lines.push("地址池命中 " + e.matched + " / " + e.checked);
    if (e.checked < e.dns) lines.push("共解析 " + e.dns + " 个地址，快照已截断");
    if (e.vendors.length) lines.push(e.vendors.join("、"));
  } else lines.push(e.error || "暂无 DNS 快照");
  if (e.canonical)
    lines.push("规范名 " + e.canonical + (e.aliases.length ? " · " + e.aliases.join("、") : ""));
  if (e.peer) lines.push("最近识别的对端 · " + e.peer);
  if (e.hint) lines.push("响应头线索 · " + e.hint);
  if (e.ts) lines.push((e.stale ? "快照已过期 · " : "") + tm(e.ts));
  return '<div class="riskText">' + lines.map(esc).join("<br>") + "</div>";
}

function reviewLog(log) {
  if (!log.total) return "近 7 天没有代理日志";
  const lines = ["可对照应用 " + log.compared + " / " + log.total + " 条"];
  for (const [key, text] of [
    ["conflicts", "策略预期拒绝，实际放行"],
    ["mismatches", "应用与可信边界不一致"],
    ["adopted", "其中应用取值与 XFF 某项相同"],
    ["flagged", "需复核"],
    ["missingPeer", "缺原始对端"],
    ["missingPolicy", "缺可信代理策略"],
    ["missingApp", "缺应用地址"],
  ]) if (log[key]) lines.push(text + " " + log[key] + " 条");
  if (log.present < log.total) lines.push("缺 XFF " + (log.total - log.present) + " 条");
  return '<div class="riskText">' + lines.map(esc).join("<br>") + "</div>";
}

async function reviewInventory(action, id) {
  const params = new URLSearchParams();
  if (action === "secReviewScope") {
    params.set("project", secProject);
    params.set("asset", secAsset);
  } else if (action === "secReviewChain") params.set("chain", id);
  else if (action === "secReviewCve") params.set("cve", id);
  else if (action === "secReviewSelected") {
    const refs = all("#intelList [name=labCve]:checked");
    if (!refs.length || refs.length > 8) throw Error("请勾选 1 至 8 条 CVE");
    for (const ref of refs) params.append("cve", ref.value);
  }
  const combo = params.has("chain") || params.has("cve");
  modal(combo ? "已授权资产 · 证据核验" : "防伪造 IP · 批量核验",
    '<div id="inventoryReview" role="status">正在汇总本地证据…</div>', "", null, "wide");
  const root = $("#inventoryReview");
  let result;
  try {
    result = await api("cdn-xff/review?" + params);
  } catch (err) {
    if (root.isConnected) root.textContent = "核验失败 · " + err.message;
    return;
  }
  if (!root.isConnected || !dlg.open) return;
  const {items, steps} = result;
  const labels = { review: "待复核", unknown: "证据不足", consistent: "取值一致",
    clear: "已有记录未复现", skipped: "未匹配授权" };
  const counts = Object.fromEntries(Object.keys(labels).map(k => [k, items.filter(r => r.state === k).length]));
  root.innerHTML =
    (combo ? "<h3>" + esc(steps.map(s => s.label).join(" · ")) + "</h3>" : "") +
    '<p class="note">' + esc(tm(result.ts)) + " · " +
    (combo ? "按台账匹配，已核验 " + (items.length - counts.skipped) + " 个资产。"
      : "核对最近一次监控快照和近 7 天的日志。规范名仅作 CNAME 线索。") +
    "仅读取本地证据，不发起网络请求。取值相同不能单独证明 IP 被伪造。</p>" +
    '<div class="actions"><select aria-label="筛选核验结果"><option value="">全部 ' + items.length + "</option>" +
    Object.keys(labels).filter(k => counts[k]).map(k =>
      '<option value="' + k + '">' + labels[k] + " " + counts[k] + "</option>").join("") +
    '</select><span>待复核 <b>' + counts.review + "</b>　证据不足 <b>" + counts.unknown +
    "</b>" + (counts.skipped ? "　未匹配授权 <b>" + counts.skipped + "</b>" : "") +
    '</span></div><div id="reviewRows"></div>';
  const select = root.querySelector("select"), rows = root.querySelector("#reviewRows");
  function draw(offset = 0) {
    const list = items.filter(r => !select.value || select.value === r.state);
    const size = 30;
    rows.innerHTML = list.length ? table(
      ["结果", "项目 / 目标", ...(combo ? ["步骤与依据"] : ["解析与 CDN", "XFF 与访问决策"]), "操作"],
      list.slice(offset, offset + size).map(r => [
        badge(labels[r.state], r.state === "review" ? "amber" : r.state === "consistent" ? "green" : ""),
        '<div class="riskText">' + esc(r.project) + "<br>" + esc(r.target) + "<br>" +
          esc(r.auth ? r.auth + " · " + r.scope : combo ? r.scope : r.health ? "已授权健康检查" : "仅读取记录") + "</div>",
        ...(combo ? [r.steps.map(s => '<div class="riskText">' + esc(s.label) + " · " +
          v3Badge(s.state) + " " + esc(s.note) + " " + esc(s.evidence_refs.join("、")) +
          (s.ts ? " · " + esc(tm(s.ts)) : "") + "</div>").join("") || esc(r.scope)]
          : [reviewEdge(r.edge), reviewLog(r.log)]),
        r.state === "skipped" ? "—" : link("查看日志", "secReviewLogs", r.id),
      ]),
    ) + (list.length > size ? '<div class="actions">' +
        (offset ? '<button type="button" data-shift="-1">上一页</button>' : "") +
        (offset + 1) + "–" + Math.min(offset + size, list.length) + " / " + list.length +
        (offset + size < list.length ? '<button type="button" data-shift="1">下一页</button>' : "") + "</div>" : "")
      : '<p class="note">没有匹配的资产。请检查项目与域名清单。</p>';
    rows.querySelectorAll("[data-shift]").forEach(b => b.onclick = () => draw(offset + size * Number(b.dataset.shift)));
  }
  select.onchange = () => draw();
  draw();
}

/* ---------- 403 是谁返回的 ---------- */
// Wording only: the verdict, the layer and the one next step come from /api/denials.
const denialLayers = {
  cdn: ["CDN / WAF", "the CDN / WAF"],
  gateway: ["网关（Nginx）", "the gateway (Nginx)"],
  upstream: ["网关后面的服务", "the service behind the gateway"],
  app: ["应用", "the application"],
};
const denialActions = {
  cdn: ["到 CDN 或 WAF 控制台，按时间查拦截记录", "Look up the block in the CDN or WAF console"],
  gateway: ["检查 Nginx 的 deny、allow 和访问限制规则", "Check the deny, allow and limit rules in Nginx"],
  upstream: ["查看网关后面服务的日志，确认是应用还是中间层拒绝", "Check the logs of the service behind the gateway"],
  app: ["检查应用的登录、权限或 IP 白名单", "Check sign-in, permissions or the IP allow list in the application"],
};
const denialSteps = {
  conflict: ["同一请求的几份日志对不上，先核对时间和请求编号", "Logs of the same request disagree. Compare their times and request IDs"],
  rid: ["让各层日志写入同一个请求编号", "Write the same request ID in every layer's log"],
  gateway: ["补充网关（Nginx）日志", "Add the gateway (Nginx) log"],
  upstream: ["在 Nginx 日志里加上 $upstream_status，再导入", "Add $upstream_status to the Nginx log and import it again"],
  app: ["补充应用日志，确认是不是应用拒绝的", "Add the application log to confirm whether it refused"],
  edge: ["补充 CDN 或网关日志", "Add the CDN or gateway log"],
};
const denialReasons = {
  conflict: ["几份日志对不上，不下结论", "The logs disagree"],
  no_rid: ["没有请求编号，不能和其他日志对上", "No request ID, so it cannot be matched"],
  app_log: ["应用日志记录了 403", "The application logged the 403"],
  app_differs: ["应用返回的不是 403，网关返回了 403", "The application answered otherwise, the gateway sent 403"],
  upstream_denied: ["网关收到后面返回的 403", "The gateway received a 403 from behind"],
  upstream_differs: ["后面返回的不是 403，网关返回了 403", "The service behind answered otherwise, the gateway sent 403"],
  not_forwarded: ["网关日志显示没有转发给后面的服务", "The gateway log shows no forwarding"],
  no_upstream_status: ["网关日志没有上游状态，看不出是网关还是后面拒绝", "The gateway log has no upstream status"],
  cached: ["CDN 用缓存直接返回，最初由谁生成看不出来", "The CDN replied from cache. Its original source is not visible"],
  gateway_differs: ["网关返回的不是 403，CDN 返回了 403", "The gateway answered otherwise, the CDN sent 403"],
  edge_only: ["只有 CDN 日志，看不出请求有没有到网关", "Only the CDN log. Whether it reached the gateway is unknown"],
  client_only: ["只有客户端一侧的记录", "Only the client side was recorded"],
};
const denialIdentityGaps = {
  log: ["缺代理日志", "no proxy log"], xff: ["日志缺 XFF", "no XFF in the log"],
  peer: ["日志缺原始连接地址", "no original peer address"], policy: ["未设置可信代理", "no trusted proxy set"],
  app: ["日志缺应用看到的 IP", "no address as seen by the application"],
};
const denialText = (map, key) => (map[key] ? homeText(map[key][0], map[key][1]) : "");

function denialVerdict(g) {
  const h = homeText, n = g.total;
  const decided = Object.values(g.layers).reduce((a, b) => a + b, 0);
  const layer = denialText(denialLayers, g.layer);
  if (g.verdict === "clear") return h(n + " 次 403 都由" + layer + "返回", "All " + n + " 403s came from " + layer);
  if (g.verdict === "partial") return h("能判断的 " + decided + " 次都由" + layer + "返回，另有 " + (n - decided) + " 次证据不足",
    decided + " came from " + layer + ", " + (n - decided) + " lack evidence");
  if (g.verdict === "mixed") return h("不止一处返回 403：", "More than one source: ") +
    Object.entries(g.layers).map(([k, c]) => denialText(denialLayers, k) + " " + c).join(h("，", ", ")) +
    (n > decided ? h("，另有 " + (n - decided) + " 次证据不足", ", " + (n - decided) + " lack evidence") : "");
  if (g.verdict === "single") return h("只有 1 次记录，暂不下结论", "One record only, no conclusion yet");
  return h(n + " 次 403，现有日志还看不出是谁返回的", n + " 403s, source not visible in the logs yet");
}
function denialIdentity(g) {
  const h = homeText, i = g.identity;
  if (i.mismatch) return h(i.mismatch + " 次应用看到的客户 IP 与可信代理链不一致，IP 白名单或限流可能认错人",
    i.mismatch + " times the application saw a different client address than the trusted proxy chain");
  if (i.match) return h(i.match + " 次应用看到的客户 IP 与可信代理链一致", i.match + " times the client address matched the trusted proxy chain");
  return h("不能核对（", "Not checked (") + denialText(denialIdentityGaps, g.identityStep) + h("）", ")");
}
// One line per request: each layer with its status, or that its log is missing.
function denialPath(e) {
  const h = homeText, none = h("无日志", "no log");
  const app = e.app ?? (e.seen ? h("已收到", "received") : none);
  const upstream = e.upstream ? h("（后面返回 ", " (from behind: ") + e.upstream + h("）", ")") :
    e.notForwarded ? h("（未转发）", " (not forwarded)") : "";
  return "CDN " + (e.edge ?? none) + (e.cache === "hit" ? h("（缓存）", " (cache)") : "") + " → " +
    h("网关 ", "gateway ") + (e.gateway ?? none) + upstream + " → " + h("应用 ", "application ") + app;
}
function denialRows(d, go) {
  const h = homeText;
  return d.groups.map((g) => {
    const settled = g.verdict === "clear" || g.verdict === "partial";
    const step = settled ? denialText(denialActions, g.layer) : denialText(denialSteps, g.step) ||
      (g.verdict === "single" ? h("再次出现后再判断", "Wait for another occurrence") : h("展开下面的记录，分别处理", "Open the records below and handle each source"));
    return '<li><strong>' + esc(g.project + " · " + g.target) + "</strong><span><b>" + denialVerdict(g) + "</b><br>" +
      h("下一步：", "Next: ") + step + (go ? " " + btn(h("查看日志", "Open logs"), "secXffAsset", g.asset_id, "link step") : "") +
      "<br>" + h("客户 IP：", "Client address: ") + denialIdentity(g) +
      "<br><small>" + tm(g.first) + " – " + tm(g.last) + "</small>" +
      "<details><summary>" + h("最近的记录", "Latest records") + " · " + g.examples.length + "</summary>" +
      g.examples.map((e) => "<p><small>" + tm(e.ts) + " · " + (e.rid ? esc(e.rid) : h("无请求编号", "no request ID")) +
        "</small><br>" + denialPath(e) + "<br>" + denialText(denialReasons, e.reason) + "</p>").join("") +
      "</details></span></li>";
  }).join("");
}
function denialHints(d) {
  const h = homeText;
  if (!d.outside.length) return "";
  return "<h3>" + h("平台检查时遇到的 403", "403s met by the platform's own checks") + "</h3><ul>" +
    d.outside.map((o) => {
      const signs = [
        o.behind && h(o.behind + " 次带有 " + o.vendor + " 后面那一层的痕迹", o.behind + " carry traces of a hop behind " + o.vendor),
        o.cdn && h(o.cdn + " 次被 " + o.vendor + " 标记为拦截", o.cdn + " marked as mitigated by " + o.vendor),
        o.cdn_only && h(o.cdn_only + " 次只有 " + o.vendor + " 的痕迹", o.cdn_only + " show only " + o.vendor),
        o.unknown && h(o.unknown + " 次看不出经过哪里", o.unknown + " show no path"),
      ].filter(Boolean).join(h("，", ", "));
      return "<li><strong>" + esc(o.project + " · " + o.target) + "</strong><span>" +
        h("共 " + o.total + " 次", o.total + " in total") + (o.home ? h("，其中网站首页 " + o.home + " 次", ", " + o.home + " on the home page") : "") +
        (signs ? h("。最近 " + o.sampled + " 次里：", ". Of the latest " + o.sampled + ": ") + esc(signs) : "") +
        "<br><small>" + h("最近一次 ", "Last ") + tm(o.last) + "</small></span></li>";
    }).join("") + "</ul><p>" +
    h("平台会主动访问敏感路径，被拒绝多属正常防护。这些只是响应头里的线索，不能确定是谁返回的；要确定，需要网关日志。",
      "The checks visit sensitive paths on purpose, so most refusals are normal. Response headers are hints only. A gateway log is needed to be sure.") + "</p>";
}
function denialBody(d, go) {
  const h = homeText;
  const cut = d.capped || d.sites > d.groups.length || d.outsideSites > d.outside.length;
  return (d.groups.length ? "<ul>" + denialRows(d, go) + "</ul>" : "") + denialHints(d) +
    (cut ? "<p>" + h("记录较多，只显示最近的一部分。选择项目可缩小范围。", "Only the latest part is shown. Pick a project to narrow it down.") + "</p>" : "");
}
const denialAny = (d) => !!d && (d.groups.length > 0 || d.outside.length > 0);
function denialPanel(d) {
  return denialAny(d)
    ? panel("403 是谁返回的 · 最近 7 天", '<div class="denials">' + denialBody(d) + "</div>", intelEdit() ? btn("补充日志", "secImport") : "")
    : "";
}
