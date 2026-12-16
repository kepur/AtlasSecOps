// Dev requirement: jsdom 27.0.1; run from center with node tests/ui.cjs
const { JSDOM } = require("jsdom");
const assert = require("node:assert/strict");
const fs = require("node:fs"),
  { spawn } = require("node:child_process"),
  readline = require("node:readline");
const child = spawn(
  "python3",
  [
    "-u",
    "-c",
    String.raw`
import json,sys,tempfile,os
tmp=tempfile.TemporaryDirectory()
os.environ.update(ATLAS_STATE=tmp.name,ATLAS_LIVE="0",ATLAS_CHECKS="0",LOCAL_LOGIN="1")
os.environ.update({"ACCESS_"+k.upper()+"_TOKEN":"mock-"+k for k in ("client","edge","gateway","app")})
from pathlib import Path
os.environ.update(ATLAS_SITE_CHECKS="1",TELEMETRY_TOKEN="mock-telemetry",PROM_CONFIG_ROOT=tmp.name,PROM_URL="",PROM_ALLOWED_URLS="")
Path(tmp.name,"prometheus.yml").write_text("- targets: ['mock.example.org:8443']")
import sources,store
from app import app
from manage import bootstrap
bootstrap("only-for-ui-tests")
client=app.test_client()
sys.path.insert(0,"tests")
from report_fixture import populate
for row in sys.stdin:
    url,method,body,headers=json.loads(row)
    if url=="/api/probe-now" and "ids" in json.loads(body):
        # The UI test has no worker. Simulate asynchronous enrollment only.
        print(json.dumps([200,{"ok":True}]))
        continue
    if url=="/api/baseline-scan":
        print(json.dumps([200,{"ok":True}]))
        continue
    res=client.open(url,method=method,data=body,headers=headers)
    if url=="/api/domains" and res.status_code==200 and res.json["count"]==2:
        populate(client)
    if url=="/api/probe-now" and res.status_code==200:
        import journal
        with store.database(True) as db:
            key=json.loads(body)["id"]
            journal.record(db,key,store.config(db)[1][key],{"status":200,"headers":{"Server":"fixture"}},"manual")
    if url=="/api/discover" and res.status_code==200:
        with store.database() as db: opts=sources.settings(db)
        sources.discover(opts)
    print(json.dumps([res.status_code,res.get_json(silent=True) or {}]))
`,
  ],
  { stdio: ["pipe", "pipe", "inherit"] },
);
const waiters = [];
readline
  .createInterface({ input: child.stdout })
  .on("line", (line) => waiters.shift()(JSON.parse(line)));
const dom = new JSDOM(fs.readFileSync("static/index.html", "utf-8"), {
  url: "https://atlas.test/",
  runScripts: "outside-only",
});
const w = dom.window,
  d = w.document,
  $ = (s) => d.querySelector(s);
w.HTMLDialogElement.prototype.showModal = function () {
  this.open = true;
};
w.HTMLDialogElement.prototype.close = function () {
  this.open = false;
};
w.fetch = async (url, opts = {}) => {
  const [status, obj] = await new Promise((resolve) => {
    waiters.push(resolve);
    child.stdin.write(
      JSON.stringify([
        url,
        opts.method || "GET",
        opts.body,
        opts.headers || {},
      ]) + "\n",
    );
  });
  return { ok: status === 200, status, json: async () => obj };
};
const until = async (fn) => {
  for (let i = 0; i < 250; i++) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw Error(
    "Timed out: " +
      fn +
      " " +
      $("#toast").textContent +
      " " +
      $("#modal .error")?.textContent,
  );
};
const click = (a, id) =>
  $(
    '[data-do="' +
      a +
      '"]' +
      (id === undefined ? "" : '[data-id="' + id + '"]'),
  ).click();
const submit = (s) =>
  $(s).dispatchEvent(new w.Event("submit", { cancelable: true }));
(async () => {
  w.eval(
    ["projects", "access", "reports", "intel", "security", "xff", "app"]
      .map((f) => fs.readFileSync("static/" + f + ".js", "utf-8"))
      .join("\n"),
  );
  await until(() => waiters.length === 0);
  $("#auth input[name=password]").value = "only-for-ui-tests";
  submit("#auth");
  await until(() => !$("#rotate").hidden);
  for (let el of d.querySelectorAll("#rotate input"))
    el.value = "new-only-for-browser-test";
  submit("#rotate");
  await until(() => $("#list"));
  click("import");
  $("textarea").value =
    "- targets: ['example.org:443']\n  labels: {project: 收银台, group: tcp-port, idc: DC01}";
  submit("#modal");
  await until(() => $("dialog pre"));
  submit("#modal");
  await until(() => $("#list").textContent.includes("example.org:443"));
  click("page", 1);
  click("edit");
  $("#fields [name=project]").value = "new-project";
  submit("#modal");
  await until(() => $("dialog pre"));
  submit("#modal");
  await until(() => $("#list").textContent.includes("new-project"));
  for (let i = 0; i < 8; i++) {
    click("page", i);
    await until(() => $("#content .panel"));
  }
  click("page", 1);
  click("newProject");
  $("#fields [name=project]").value = "项目甲";
  submit("#modal");
  await until(() => $("#fields [name=domains]"));
  $("#fields [name=domains]").value = "Shop.example.org";
  $("#fields [name=note]").value = "主站";
  $("#fields [name=authorize]").click();
  assert.equal($("#modal footer .primary").textContent, "保存并开始扫描");
  submit("#modal");
  await until(() => $("#list").textContent.includes("主站"));
  click("addDomain");
  $("#modal footer .link").click();
  assert.equal($("#fields [name=project]").value, "项目甲");
  $("#fields [name=authorize]").click();
  $("#fields textarea").value =
    "shop.example.org\napi.example.org  接口\ncdn.example.org,分发";
  submit("#modal");
  await until(() => $("#list").textContent.includes("分发"));
  assert.equal(d.querySelectorAll("#list tbody tr").length, 3);
  $("#allDomains").click();
  click("batchGrant");
  assert.ok($("dialog pre").textContent.includes("api.example.org"));
  click("close");
  click("projectReport");
  await until(() => $("#reportBody .panel"));
  assert.equal($("#projectSelect").value, "项目甲");
  assert.ok($("#reportBody").textContent.includes("shop.example.org"));
  assert.equal($("#reportBody .riskChart text").textContent, "36");
  assert.equal(d.querySelectorAll("#reportBody .hbar").length, 6);
  assert.ok(d.querySelectorAll("#reportBody .plot circle").length >= 350);
  assert.ok(!$("#reportBody").textContent.includes("example.org:443"));
  assert.ok($("#reportBody").textContent.includes("应用有接收记录"));
  assert.ok($("#reportBody").textContent.includes("缺应用证据"));
  if (process.env.REPORT_EXAMPLE) {
    const report = $("#reportBody").cloneNode(true);
    report
      .querySelectorAll("button")
      .forEach((b) => b.replaceWith(b.textContent));
    report.querySelector(".reportFoot").remove();
    const css = ["style", "console"]
      .map((f) => fs.readFileSync("static/" + f + ".css", "utf8"))
      .join("\n");
    const html =
      '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AtlasSecOps · 站点监控报表示例</title><style>' +
      css +
      ' #workspace{max-width:1500px} #title{margin-bottom:10px} </style><body><div id="workspace"><div id="title" class="line"><h1>AtlasSecOps　站点监控报表</h1><span class="badge blue">离线示例 · 全部为模拟数据</span></div>' +
      report.outerHTML +
      "</div></body></html>";
    assert.doesNotMatch(
      html,
      /<script|<button|<input|<form|mock-telemetry|NaN/,
    );
    fs.writeFileSync(process.env.REPORT_EXAMPLE, html);
  }
  click("hours", 24);
  await until(() => $("#reportBody .panel"));
  assert.match($('[href*="format=csv"]').href, /hours=24/);
  click("page", 0);
  for (let i = 0; i < 8; i++) {
    click("section", i);
    await until(() => $("#reportBody .panel"));
    if (i === 0) {
      assert.ok($("#liveIssues"));
      assert.ok(!$("#reportBody .riskChart"));
      assert.ok(!$('[href*="format=csv"]'));
      assert.ok(!$("[data-do=hours]"));
    }
    if (i === 1) {
      $("#eventLevel").value = "high";
      $("#eventLevel").dispatchEvent(new w.Event("change"));
      assert.equal(d.querySelectorAll("#logRows tbody tr").length, 6);
    }
  }
  click("section", 8);
  await until(() => $("#reportBody [data-do=accessImport]"));
  if (process.env.ACCESS_EXAMPLE) {
    const el = $("#reportBody").cloneNode(true);
    el.querySelectorAll(".actions,.reportFoot").forEach((node) =>
      node.remove(),
    );
    const css = ["style", "console"]
      .map((f) => fs.readFileSync("static/" + f + ".css", "utf8"))
      .join("\n");
    const html =
      '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AtlasSecOps · 请求链路审计</title><style>' +
      css +
      ' #workspace{max-width:1480px} #title{margin-bottom:14px} .scroll{max-height:none} </style><body><div id="workspace"><div id="title" class="line"><h1>AtlasSecOps　请求链路审计</h1><span class="badge blue">项目甲 · 隔离模拟日志 · 未发送请求</span></div><p class="info">6 条模拟请求中，客户端收到 200 的有 3 条，其中只有 1 条带有应用接收记录。另有 1 条请求由应用返回 403。分类由样本提供，仅用于演示报表。</p>' +
      el.outerHTML +
      "</div></body></html>";
    assert.doesNotMatch(
      html,
      /<script|<button|<input|<form|mock-telemetry|NaN/,
    );
    assert.equal(
      el.querySelectorAll("table")[1].querySelectorAll("tbody tr").length,
      6,
    );
    fs.writeFileSync(process.env.ACCESS_EXAMPLE, html);
  }
  click("accessImport");
  $("#fields select").selectedIndex = 1;
  $("#fields textarea").value = JSON.stringify({
    stage: "app",
    request_id: "manual-test",
    ts: Math.floor(Date.now() / 1000) - 15,
  });
  submit("#modal");
  await until(() =>
    $("#reportBody").textContent.includes("手工记录含应用日志"),
  );
  $("#projectSelect").value = "";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  click("page", 1);
  $("#projectSelect").value = "";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  click("page", 8);
  await until(() => $("#intelFilters"));
  click("intelAdd");
  $("#fields [name=title]").value = "样本厂商预警";
  $("#fields [name=url]").value = "https://example.org/bulletin";
  $("#fields [name=zero_day]").click();
  $("#fields [value=xss]").click();
  submit("#modal");
  await until(() => $(".intelBrief"));
  assert.match($(".intelBrief").textContent, /ADV-/);
  click("intelDetail");
  await until(() => $(".intelDetails"));
  click("intelAssess");
  $("#fields [name=asset_id]").selectedIndex = 1;
  $("#fields [name=component]").value = "示例软件";
  $("#fields [name=evidence]").value = "待确认的审计记录";
  $("#fields [name=status]").value = "suspected";
  submit("#modal");
  await until(() => $(".intelDetails .sourcebox"));
  assert.match($(".intelDetails").textContent, /疑似受影响/);
  click("close");
  click("intelTab", "open");
  await until(() => $(".intelBrief"));
  assert.match($(".intelBrief").textContent, /XSS/);
  click("page", 1);
  click("secStart");
  await until(() => $("#secBody .layerBox") && $("[data-do=secLog]"));
  assert.equal(d.querySelectorAll(".layerBox .panel").length, 4);
  click("secLog");
  assert.match($("#fields").textContent, /fixture/);
  click("close");
  click("secCatalog", "web");
  await until(() => $("#intelFilters") && $(".intelBrief"));
  assert.equal($("#intelFilters [name=layer]").value, "web");
  $("#intelFilters [name=tag]").value = "sqli";
  $("#intelFilters [name=tag]").dispatchEvent(new w.Event("change"));
  await until(() => $("#intelFilters") && !$(".intelBrief"));
  click("page", 10);
  await until(() => $("[data-do=secTest]"));
  click("secImport");
  $("#fields [name=text]").value = JSON.stringify([
    {
      http_x_forwarded_for: "127.0.0.1, 192.0.2.11",
      real_user_ip: "127.0.0.1",
      status: "403",
      request_method: "GET",
      upstream_status: "-",
    },
  ]);
  submit("#modal");
  await until(() => $("#xffPreview .info"));
  assert.match($("#xffPreview").textContent, /待复核 1/);
  submit("#modal");
  await until(() => $("#secBody").textContent.includes("XFF 含回环地址"));
  assert.match($("#secBody").textContent, /403 拒绝/);
  assert.match($("#secBody").textContent, /无上游状态记录/);
  click("secTest");
  await until(() => $("dialog h2").textContent.includes("10 / 10"));
  click("close");
  click("page", 11);
  await until(() => $("#secBody .panel"));
  assert.match($("#secBody").textContent, /test-routes.json/);
  click("page", 7);
  await until(() => $("#requestRows"));
  $("#projectSelect").value = "new-project";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  await until(() => $("#requestRows"));
  assert.doesNotMatch(
    $("#reportBody").textContent,
    /接口吞吐量|站点访问量汇总|业务负载/,
  );
  $("#projectSelect").value = "";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  click("page", 6);
  click("configure");
  const mode = $("#sourceform [name=mode]");
  mode.value = "linked";
  mode.dispatchEvent(new w.Event("change", { bubbles: true }));
  const method = $("#sourceform [name=method]");
  method.value = "file";
  method.dispatchEvent(new w.Event("change", { bubbles: true }));
  $("#sourceform [name=file]").value = "prometheus.yml";
  submit("#modal");
  await until(() => $("[data-do=scan]"));
  click("scan");
  await until(() => $("[name=candidate]"));
  $("[name=candidate]").click();
  click("register");
  await until(() => $("dialog pre"));
  submit("#modal");
  await until(() => $("#content").textContent.includes("已登记"));
  click("page", 1);
  assert.ok($("#list").textContent.includes("mock.example.org:8443"));
  click("page", 4);
  click("route");
  $("#fields [name=project]").value = "new-project";
  $("#fields [name=telegram]").click();
  submit("#modal");
  await until(() => $("#content").textContent.includes("WhatsApp + Telegram"));
  click("page", 0);
  const chosen = Array.from(d.querySelectorAll("[data-do=detail]")).find(
    (el) => el.textContent === "example.org:443",
  );
  chosen.click();
  await until(() => $("dialog pre"));
  assert.match($("dialog pre").textContent, /new-project/);
  console.log(
    "PASS: login, rotation, preview, import, edit, 12 panels + layers / launch / journal / IP rules / trials / conditional reports / intel / asset assessment + project creation / domain / batch / reports / 9 monitoring views and access audit, discovery review, dual routing, detail",
  );
})()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => {
    child.stdin.end();
    w.close();
  });
