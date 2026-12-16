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
import threading,time
import baseline_audit as scans
def reply(addr,host,netloc,scheme,port,method,path):
    time.sleep(pace)
    status=200 if path=="/" else 404
    r=scans.Reply((status,{"server":"fixture/1.0","content-type":"text/html"},"",  "TLSv1.3"))
    r.exchange={"method":method,"path":path,"scheme":scheme,"host":netloc,"timing":{"dns":1.2,"connect":3.4,"tls":8.1,"ttfb":21.5,"total":34.2},"peer":{"ip":"203.0.113.9","port":443},"tls":{"version":"TLSv1.3","issuer":"Fixture CA"},"request":{"headers":[["Host",netloc],["User-Agent","AtlasSecOps-Baseline/1.0"]],"bytes":0},"response":{"status":status,"reason":"OK","http":"1.1","headers":[["Server","fixture/1.0"],["Set-Cookie","sid=（值已隐藏）"]],"bytes":512,"truncated":False},"error":""}
    return r
scans._resolve_public=lambda *a:(2,1,6,"",("203.0.113.9",443))
scans._single_request=reply
pace=0
def drain():
    while True:
        with store.database(True) as db: scan=scans.claim(db)
        if not scan: return
        result=scans.execute(scan)
        with store.database(True) as db: scans.finish(db,scan,result)
for row in sys.stdin:
    url,method,body,headers=json.loads(row)
    if url=="/test/lab-fixture":
        from atlasec.core import security
        with store.database(True) as db:
            security.register_authorization(db,"admin",dict(id="LAB-UI",project="lab-ui",targets=["demo.internal"],
                environment="lab",written_ref="WO-1",approved_by="owner",expires_at=store.now()+3600))
            db.executemany("INSERT INTO intel(ref,updated,cvss) VALUES(?,?,?)",
                [("CVE-2026-20001",store.now()+1,9.8),("CVE-2026-20002",store.now()+2,0.0)])
        print(json.dumps([200,{}]))
        continue
    if url=="/test/drain":
        pace=0
        drain()
        with store.database(True) as db: db.execute("UPDATE baseline_scans SET ts=ts-60")
        print(json.dumps([200,{}]))
        continue
    if url=="/test/worker":
        pace=.05
        with store.database(True) as db: store.put(db,"worker",store.now())
        threading.Thread(target=drain,daemon=True).start()
        print(json.dumps([200,{}]))
        continue
    if url=="/api/probe-now" and "ids" in json.loads(body):
        # The UI test has no worker. Simulate asynchronous enrollment only.
        print(json.dumps([200,{"ok":True,"ts":store.now()}]))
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
  pretendToBeVisual: true,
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
const settled = () => !$("[aria-busy]");
// Counts real DOM changes, so a page that redraws itself cannot pass unnoticed.
const watch = (root) => {
  const seen = { added: 0, removed: 0, blank: 0 };
  const note = (list) => {
    for (const m of list) {
      seen.added += m.addedNodes.length;
      seen.removed += m.removedNodes.length;
      if (!root.textContent.trim()) seen.blank++;
    }
  };
  const observer = new w.MutationObserver(note);
  observer.observe(root, { childList: true, subtree: true });
  seen.stop = () => {
    note(observer.takeRecords());
    observer.disconnect();
    return seen;
  };
  return seen;
};
const submit = (s) =>
  $(s).dispatchEvent(new w.Event("submit", { cancelable: true }));
(async () => {
  // Run the actual deferred scripts in document order, with shared browser globals.
  for (const script of d.querySelectorAll("script[src]")) {
    const src = new URL(script.src).pathname.slice(1);
    require("node:vm").runInContext(fs.readFileSync(src, "utf8"), dom.getInternalVMContext(), {filename: src});
  }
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
  assert.equal($("#fields [name=health_path]").value, "/");
  $("#fields [name=health_path]").value = "/version.txt";
  $("#fields [name=authorize]").click();
  assert.equal($("#modal footer .primary").textContent, "保存并检查");
  submit("#modal");
  await until(() => $("#list").textContent.includes("主站"));
  assert.match($("#list").textContent, /version\.txt/);
  click("edit");
  assert.equal($("#fields [name=health_path]").value, "/version.txt");
  click("close");
  click("addDomain");
  $("#fields [name=health_path]").value = "/health";
  $("#modal footer .link").click();
  assert.equal($("#fields [name=health_path]").value, "/health");
  assert.equal($("#fields [name=project]").value, "项目甲");
  $("#fields [name=authorize]").click();
  $("#fields textarea").value =
    "shop.example.org\napi.example.org  接口\ncdn.example.org,分发";
  submit("#modal");
  await until(() => $("#list").textContent.includes("分发"));
  assert.equal(d.querySelectorAll("#list tbody tr").length, 3);
  assert.equal($("#list").textContent.split("/health").length, 3);
  assert.doesNotMatch($("#list").textContent, /排队中/);
  click("secBatchScan");
  await until(
    () => $("#list").textContent.split("排队中").length === 4,
  );
  await w.fetch("/test/drain");
  $("#allDomains").click();
  const kept = $("#list tbody tr"),
    quiet = watch($("#content"));
  click("refresh");
  await until(() => $("#toast").textContent.includes("已重新读取"));
  await until(() => !$("#list").textContent.includes("排队中"));
  quiet.stop();
  assert.equal(quiet.blank, 0);
  assert.ok(quiet.removed < 12, "refresh rebuilt the page: " + quiet.removed);
  assert.equal($("#list tbody tr"), kept);
  assert.equal(d.querySelectorAll("[name=selected]:checked").length, 3);
  click("batchGrant");
  assert.ok($("dialog pre").textContent.includes("api.example.org/health"));
  assert.ok($("dialog pre").textContent.includes("shop.example.org/version.txt"));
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
  await until(() => settled() && $("#reportBody .panel"));
  assert.match($('[href*="format=csv"]').href, /hours=24/);
  click("page", 0);
  for (let i = 0; i < 8; i++) {
    click("section", i);
    await until(() => settled() && $("#reportBody .panel"));
    if (i === 0) {
      assert.ok($("#liveIssues"));
      const frontend = [...d.querySelectorAll("#list tbody tr")].find((r) => r.textContent.includes("shop.example.org/version.txt"));
      assert.ok(frontend);
      assert.match(frontend.textContent, /在线404/);
      assert.doesNotMatch($("#liveIssues").textContent, /shop.example.org/);
      frontend.querySelector('[data-do="detail"]').click();
      await until(() => $("dialog").open && $("#fields").textContent.includes("路径未找到"));
      $('#fields [data-do="edit"]').click();
      assert.equal($("#fields [name=health_path]").value, "/version.txt");
      click("close");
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
  await until(() => settled() && $("#reportBody [data-do=accessImport]"));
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
  await until(() => $("#secBody .layerBox") && $("#scanConsole .run"));
  assert.match($("#scanConsole").textContent, /排队等待/);
  assert.equal(d.querySelectorAll(".layerBox .panel").length, 4);
  const run = $("#scanConsole .run"),
    flicker = watch($("#content"));
  await w.fetch("/test/worker");
  await until(() => $("#scanConsole .run progress")?.value > 2);
  assert.equal($("#scanConsole .run"), run);
  assert.match($("#scanConsole .runPct").textContent, /\d+%\d+ \/ \d+ 个请求/);
  assert.equal(d.querySelectorAll("#scanConsole .stages li").length, 7);
  assert.match($("#scanPill").textContent, /%/);
  const firstRequest = $("#scanConsole [data-do=scanReq]");
  assert.match(firstRequest.textContent, /^\//);
  await until(() => $("#scanConsole .runDone"));
  await until(settled);
  flicker.stop();
  assert.equal(flicker.blank, 0);
  assert.ok(flicker.removed < 80, "scan redrew the page: " + flicker.removed);
  click("scanTab", "findings");
  assert.ok($("#scanConsole [data-do=scanReq]"));
  click("scanTab", "requests");
  await until(() => d.querySelectorAll("#scanConsole [data-do=scanReq]").length > 40);
  click("scanReq");
  await until(() => $("dialog .exchange"));
  for (const part of ["请求头", "User-Agent", "响应头", "fixture/1.0", "TLS 握手", "203.0.113.9:443"])
    assert.ok($("#fields").textContent.includes(part), part);
  click("scanReq", $(".footTools [data-do=scanReq]").dataset.id);
  await until(() => $("dialog h2").textContent === "请求 #2");
  click("close");
  click("scanTab", "history");
  assert.ok($("#scanConsole [data-do=secRetestBaseline]"));
  click("secTab", "journal");
  click("secLog");
  assert.match($("#fields").textContent, /fixture/);
  click("close");
  click("secLogView", "scan");
  await until(() => $("#requestRows [data-do=scanReq]"));
  click("secLogMode");
  $("#fields [name=mode]").value = "debug";
  submit("#modal");
  await until(() => $("#requestRows").textContent.includes("调试记录中"));
  click("secLogMode");
  $("#fields [name=mode]").value = "issues";
  submit("#modal");
  await until(() => !$("#requestRows").textContent.includes("调试记录中"));
  click("secLogView", "issues");
  await until(() => $("#requestRows [data-do=secLog]"));
  click("secTab", "layers");
  click("secCatalog", "web");
  await until(() => settled() && $("#intelFilters") && $(".intelBrief"));
  assert.equal($("#intelFilters [name=layer]").value, "web");
  $("#intelFilters [name=tag]").value = "sqli";
  $("#intelFilters [name=tag]").dispatchEvent(new w.Event("change"));
  await until(() => $("#intelFilters") && !$(".intelBrief"));
  click("page", 10);
  await until(() => $("[data-do=secTest]"));
  for (const tab of ["logs", "policy", "cdn", "nginx", "xff"]) {
    click("secTab", tab);
    assert.ok($("#secBody .panel"), tab);
    if (tab === "cdn") {
      assert.match($("#secBody").textContent, /Cloudflare[\s\S]*Fastly/);
      click("secPoolLookup");
      $("#fields [name=ip]").value = "104.16.1.1";
      submit("#modal");
      await until(() => $("#poolHit").textContent.includes("Cloudflare"));
      click("close");
    }
  }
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
  click("page", 12);
  await until(() => $("#secBody").textContent.includes("lab-probes.json"));
  click("page", 13);
  await until(() => $("#v3Body .panel"));
  for (const tab of ["campaign", "release", "assess", "ai", "notify", "tools", "cve", "access"]) {
    click("v3Tab", tab);
    assert.ok($("#v3Body .panel"), tab);
  }
  click("v3Tab", "notify");
  assert.doesNotMatch($("#v3Body").textContent, /signal/i);
  click("v3Weekly");
  assert.deepEqual(Array.from(d.querySelectorAll('#fields input[type=checkbox]'), n => n.name), ["whatsapp", "telegram"]);
  $('#fields [name=whatsapp]').checked = true;
  submit("#modal");
  await until(() => !w.document.querySelector("dialog").open && $("#v3Body").textContent.includes("WhatsApp + Telegram"));
  click("v3Tab", "replay");
  click("v3ReplayNew", "");
  $('#fields [name=asset_id]').selectedIndex = 1;
  $('#fields [data-move=add]').click();
  $('#fields [data-move=down]').click();
  assert.equal($("#replaySteps select").value, "xff_log");
  submit("#modal");
  await until(() => $("dialog h2").textContent.includes("离线回放 #1") && $('[data-do=v3ReplayDetail]'));
  assert.equal(d.querySelectorAll("#fields tbody tr").length, 3);
  click("close");
  click("v3ReplayAgain");
  await until(() => $("dialog h2").textContent.includes("重新回放 #1"));
  submit("#modal");
  await until(() => $("dialog h2").textContent.includes("离线回放 #2") && $('[data-do=v3ReplayDetail][data-id="2"]'));
  assert.match($("#fields").textContent, /上次 #1/);
  click("close");
  click("v3ReplayDetail", 1);
  await until(() => $("dialog h2").textContent.includes("离线回放 #1"));
  click("close");
  click("v3Tab", "cve");
  click("v3ReplayNew");
  $('#fields [name=asset_id]').selectedIndex = 1;
  submit("#modal");
  await until(() => $("dialog h2").textContent.includes("离线回放 #3") && $('[data-do=v3ReplayDetail][data-id="3"]'));
  click("close");
  click("v3Tab","lab");
  assert.equal(d.querySelectorAll("#v3Body [data-do=v3LabPreset]").length,6);
  click("v3LabPreset");
  await until(() => $("dialog h2").textContent.includes("缺少隔离测试授权"));
  click("close");
  await w.fetch("/test/lab-fixture");
  click("page",8);
  await until(()=>$("#intelFilters"));
  click("intelReset");
  await until(()=>d.querySelectorAll('[name=labCve]').length===2);
  assert.match($("#intelList").textContent,/9.8 · 严重/);
  assert.match($("#intelList").textContent,/0.0 · 无/);
  for(const box of d.querySelectorAll('[name=labCve]'))box.click();
  click("v3LabSelect");
  await until(()=>$('#fields [name=scope]'));
  $("#fields [name=scope]").selectedIndex=1;
  $("#labAttach").open=true;
  click("v3LabExample");
  const report=JSON.parse($("#fields [name=report]").value);
  assert.equal(report.steps.length,2);
  report.report_id="lab-test";
  report.steps.forEach((r,i)=>Object.assign(r,{source:"ref-"+i,note:"redacted",state:i?"not_reproduced":"observed"}));
  $("#fields [name=report]").value=JSON.stringify(report);
  submit("#modal");
  await until(()=>$("#fields [name=confirmRef]"));
  assert.match($("#fields").textContent,/待人工复核/);
  assert.equal(d.querySelectorAll("#fields [name=confirmRef]").length,1);
  $("#fields [name=confirmRef]").click();
  $("#fields [name=decision]").value="reviewed";
  $("#fields [name=note]").value="checked";
  submit("#modal");
  await until(()=>$("#fields").textContent.includes("人工已确认"));
  click("v3LabOpen");
  await until(()=>$("#v3Body [data-do=v3LabDetail]"));
  click("v3LabPreset");
  await until(()=>$("#fields [name=scope]"));
  $("#fields [name=scope]").selectedIndex=1;
  submit("#modal");
  await until(()=>$("#fields").textContent.includes("证据不足"));
  click("close");
  click("page", 7);
  await until(() => $("#requestRows"));
  $("#projectSelect").value = "new-project";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  await until(() => settled() && $("#requestRows"));
  assert.doesNotMatch(
    $("#reportBody").textContent,
    /接口吞吐量|站点访问量汇总|业务负载/,
  );
  $("#projectSelect").value = "";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  click("page", 6);
  assert.match($("#content").textContent, /项目域名 运行中/);
  assert.doesNotMatch($("#content").textContent, /s\.siteChecks/);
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
  assert.equal(w.location.hash, "#overview");
  console.log(
    "PASS: login, rotation, preview, import, edit, 12 panels + layers / launch / journal / IP rules / trials / conditional reports / intel / asset assessment + project creation / custom health paths / 404 online / batch / reports / 9 monitoring views and access audit, discovery review, dual routing, detail, live scan progress, full request view, in-place refresh, v3 tabs, weekly channels, offline replay and comparison, CVSS scores, multi-CVE lab report and review",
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
