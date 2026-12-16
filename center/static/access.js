"use strict";
function accessPanel(data, compact = false) {
  const source = (r) => (r.origin === "manual" ? "手工导入" : "采集日志");
  const controls = compact
    ? link("查看请求链路", "accessAll")
    : link("字段说明", "accessHelp") +
      (["admin", "security_analyst"].includes(me.role)
        ? btn("导入日志摘要", "accessImport")
        : "");
  const intro =
    '<p class="accessNote">客户端 200 仅表示收到该状态码。上游响应与应用接收分列展示，缺少应用日志时无法判断是否到达。冲突记录单列。</p>';
  if (!data.stats.length)
    return panel(
      "请求链路",
      intro + noData("此范围没有请求日志。可接入已有采集器或导入脱敏记录。"),
      controls,
    );
  const counts = (key) => data.stats.reduce((sum, row) => sum + row[key], 0);
  const cards = compact
    ? ""
    : '<div class="cards">' +
      card("关联请求", counts("total"), "手工与采集记录分别计数", 1, "blue") +
      card(
        "客户端 200",
        counts("ok"),
        "缺少客户端响应 " + counts("no_client") + " 条",
        0,
        "blue",
      ) +
      card(
        "应用有记录",
        counts("received"),
        "缺少应用证据 " + counts("missing") + " 条",
        2,
        "green",
      ) +
      card(
        "记录冲突",
        counts("conflicts"),
        "已从状态和接收统计中排除",
        3,
        "amber",
      ) +
      "</div>";
  const summary = table(
    [
      "来源",
      "分类",
      "请求数",
      "客户端 200",
      "缺客户端响应",
      "应用有记录",
      "缺应用证据",
      "冲突",
    ],
    data.stats.map((r) => [
      source(r),
      esc(r.category),
      r.total,
      r.ok,
      r.no_client,
      r.received,
      r.missing,
      r.conflicts,
    ]),
  );
  const code = (value, ts) =>
    value == null
      ? "—"
      : '<span title="' +
        esc(tm(ts)) +
        '">' +
        badge(String(value), value >= 400 ? "amber" : "blue") +
        "</span>";
  const display = compact ? data.traces.slice(0, 12) : data.traces;
  const details = table(
    [
      "时间 / 请求编号",
      "项目 / 实例",
      "分类 / 来源",
      "客户端",
      "CDN",
      "缓存",
      "网关",
      "上游",
      "应用",
      "接收证据",
    ],
    display.map((r) => [
      esc(tm(r.ts)) + "<br><code>" + esc(r.rid) + "</code>",
      esc(r.project || "未分组") + "<br>" + esc(r.target),
      esc(r.category) + "<br>" + source(r),
      code(r.client, r.times.client),
      code(r.edge, r.times.edge),
      esc(r.cache || "—"),
      code(r.gateway, r.times.gateway),
      code(r.upstream, r.times.gateway),
      code(r.app, r.times.app),
      badge(
        r.verdict,
        r.conflict
          ? "red"
          : !r.seen
            ? "amber"
            : r.origin === "manual"
              ? "blue"
              : "green",
      ),
    ]),
  );
  return (
    cards +
    panel("请求链路", intro + summary, controls) +
    panel("逐条记录 · 最近 " + display.length + " 条", details)
  );
}
function accessHelp() {
  modal(
    "请求链路 · 日志来源",
    "<p>按同项目、同资产、同来源和可信请求编号关联，时间差上限 120 秒。客户端、CDN、网关和应用采集器各使用独立令牌。应用记录可仅包含接收时间。手工导入单列统计。</p><h3>已有日志摘要</h3><p>每条需有 request_id、ts（Unix 秒）、stage 和 status。stage 选 client、edge、gateway 或 app。应用未返回时可省略 status。网关可附 upstream_status，CDN 可附 cache。</p><h3>分类口径</h3><p>分类按上报日志中的标签展示。xff、uri_ip、host、cdn、normal、other 对应 XFF、URI 中的 IP、Host 绑定、CDN 域名、正常流量和其他。这些标签不代表存在漏洞。</p>",
  );
}
function importAccess() {
  const assets = state.assets.filter(
    (a) => !reportProject || a.project === reportProject,
  );
  if (!assets.length) throw Error("当前项目没有已登记资产");
  modal(
    "导入已有日志摘要",
    '<div class="grid"><label class="full">项目 / 实例<select required name="asset"><option value="">选择已登记资产</option>' +
      assets
        .map(
          (a) =>
            '<option value="' +
            esc(a.id) +
            '">' +
            esc((a.project || "未分组") + " / " + a.target) +
            "</option>",
        )
        .join("") +
      "</select></label>" +
      '<label class="full">JSON 数组或每行一个 JSON 对象<textarea name="logs" rows="8" required maxlength="500000" placeholder="每条包含 request_id、ts、stage、status，可附 category"></textarea></label>' +
      '<p class="full">最多 500 条，限最近 7 天。只导入脱敏摘要，请勿粘贴原始请求、参数、地址或凭据。手工记录与采集器分开统计。</p></div>',
    "导入并查看",
    async (v) => {
      let data;
      try {
        const raw = v.logs.trim();
        data = raw.startsWith("[")
          ? JSON.parse(raw)
          : raw
              .split(/\r?\n/)
              .filter((x) => x.trim())
              .map((x) => JSON.parse(x));
      } catch {
        throw Error("请核对 JSON 格式");
      }
      if (
        !Array.isArray(data) ||
        data.some(
          (r) =>
            !r ||
            typeof r !== "object" ||
            Array.isArray(r) ||
            (r.asset_id && r.asset_id !== v.asset),
        )
      )
        throw Error("记录格式或资产编号不匹配");
      const result = await api("access/import", {
        records: data.map((r) => ({ ...r, asset_id: v.asset })),
      });
      dlg.close();
      hours = 168;
      await reload();
      toast(
        "已保存 " +
          result.saved +
          " 条，跳过 " +
          result.skipped +
          " 条重复记录",
      );
    },
  );
}
