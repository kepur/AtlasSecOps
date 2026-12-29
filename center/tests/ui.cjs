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
# UI 测试只验前端装配，不依赖大库规模（库内容由后端 test_cve_* 覆盖）。
# 指向只含精选种子 CVE 的临时库：满足用例对 CVE-2016-2183 的断言，又避免真实大库
# （数千 CVE）首算 summary() 数秒拖慢页面、触发 until 超时。
import shutil
_poc=os.path.join(tmp.name,"poc"); os.makedirs(_poc,exist_ok=True)
_seeds=[c for c in ("CVE-2016-2183","CVE-2021-41773") if os.path.isdir(os.path.join("cve_poc",c))]
for _c in _seeds: shutil.copytree(os.path.join("cve_poc",_c),os.path.join(_poc,_c))
open(os.path.join(_poc,"_index.yml"),"w").write("cves:\n"+"".join("  - %s\n"%c for c in _seeds))
os.environ["ATLAS_CVE_POC"]=_poc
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
def reply(addr,host,netloc,scheme,port,method,path,extra_headers=None):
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
    if url=="/test/denials":
        import access_audit
        with store.database(True) as db:
            target=next(a for a in store.merged(db) if a["id"].startswith("a-"))
            access_audit.ingest(db,[dict(asset_id=target["id"],request_id="ui-"+str(n),ts=store.now()-30,status=403,upstream_status=403) for n in (1,2)],stage="gateway")
        print(json.dumps([200,{"id":target["id"]}]))
        continue
    if url=="/test/alert-fixture":
        import notifications
        with store.database(True) as db:
            notifications.enqueue(db,[dict(source="test",fingerprint="ui-alert-fp",project="example",category="http",
                env="",severity="high",target="example.org:443",status="firing",summary="UI 测试告警")])
            notifications.enqueue(db,[dict(source="test",fingerprint="ui-alert-fp",project="example",category="http",
                env="",severity="high",target="example.org:443",status="resolved",summary="UI 测试告警")])
        print(json.dumps([200,{}]))
        continue
    if url=="/test/drain":
        pace=0
        drain()
        with store.database(True) as db: db.execute("UPDATE baseline_scans SET ts=ts-60")
        print(json.dumps([200,{}]))
        continue
    if url=="/test/heavy":
        with store.database(True) as db:
            store.put(db,"worker",store.now())
            for state,file in (("done","1.csv"),("running",""),("queued","")):
                db.execute("INSERT INTO heavy_jobs(ts,actor,role,kind,state,file,bytes,finished) VALUES(?,'ainerops','admin','report_csv',?,?,2048,?)",(store.now(),state,file,store.now() if file else 0))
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
    print(json.dumps([res.status_code,res.get_json(silent=True) or {},{"Content-Disposition":res.headers.get("Content-Disposition"),"size":len(res.data)}]))
`,
  ],
  { stdio: ["pipe", "pipe", "inherit"] },
);
const waiters = [];
readline
  .createInterface({ input: child.stdout })
  .on("line", (line) => waiters.shift()(JSON.parse(line)));
// A dead fixture must surface as an error, not a silent hang of every pending fetch.
child.on("exit", () => {
  while (waiters.length) waiters.shift()([500, { error: "python fixture exited" }]);
});
// Pending polls may still resolve after w.close(); only they must not fail the run.
let closing = false;
process.on("unhandledRejection", (e) => {
  if (!closing) throw e;
});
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
const calls = [];
w.fetch = async (url, opts = {}) => {
  calls.push((opts.method || "GET") + " " + url);
  const [status, obj, headers] = await new Promise((resolve) => {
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
  return {
    ok: status === 200, status, json: async () => obj,
    headers: { get: (k) => headers?.[k] || null },
    blob: async () => ({ size: headers?.size || 0 }),
  };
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
// Views are addressed the way a bookmark does it, so old links stay covered too.
const visit = (hash) => {
  w.history.pushState(null, "", "#" + hash);
  w.dispatchEvent(new w.PopStateEvent("popstate"));
};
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
  await until(() => $("#homeScope"));
  assert.equal(w.location.hash, "#home");
  assert.ok($("#shell").classList.contains("simple"));
  click("addDomain");
  assert.ok($("#modal [name=domains]"));
  assert.equal($("#modal [name=start_scan]"), null);
  click("close");
  click("page", 0);
  await until(() => $("#shell:not(.simple)"));
  click("page", 1);
  await until(() => $("#list"));
  click("import");
  $("textarea").value =
    "- targets: ['example.org:443']\n  labels: {project: 收银台, group: tcp-port, idc: DC01}";
  submit("#modal");
  await until(() => $("dialog pre"));
  submit("#modal");
  await until(() => $("#list").textContent.includes("example.org:443"));
  click("page", 16);
  await until(() => $("#homeScope"));
  click("assess");
  await until(() => $("#homeResult h2"));
  assert.ok($("#homeResult").textContent.includes("example.org:443"));
  assert.ok($("#homeResult").textContent.includes("资料不完整"));
  // Every missing state carries one next step, and a missing inventory is named.
  const homeSteps = [...$("#homeResult h3").nextElementSibling.children];
  assert.ok(homeSteps.length && homeSteps.every((li) => li.querySelectorAll(".step").length <= 1 && li.lastChild.textContent.trim()));
  assert.match($("#homeResult").textContent, /组件清单 · 未接入/);
  // Repeated clicks send one valid request.
  const posts = () => calls.filter((c) => c === "POST /api/assessment/reports").length;
  const sent = posts();
  click("assess");
  w.runAssessment();
  $("[data-do=assess]").click();
  await until(() => $("#homeResult h2"));
  assert.equal(posts(), sent + 1);
  // Another project never shows the previous report, not even one still on its way.
  click("assess");
  $("#homeScope").value = "收银台";
  $("#homeScope").dispatchEvent(new w.Event("change"));
  assert.equal($("#homeResult").textContent, "");
  await until(() => waiters.length === 0);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal($("#homeResult").textContent, "");
  // The stored report is back after leaving and returning to its scope.
  $("#homeScope").value = "";
  $("#homeScope").dispatchEvent(new w.Event("change"));
  await until(() => $("#homeResult h2"));
  assert.match($("#homeResult").textContent, /报告 #\d+/);
  let printed = 0;
  w.print = () => printed++;
  click("printAssessment");
  await until(() => printed === 1);
  // A failed check keeps the last stored report.
  const realFetch = w.fetch;
  w.fetch = async (url, opts) => opts?.method === "POST" ? { ok: false, status: 503, json: async () => ({ error: "本地存储暂不可用" }) } : realFetch(url, opts);
  click("assess");
  await until(() => $("#toast").textContent.includes("本地存储暂不可用") && $("#homeResult h2"));
  w.fetch = realFetch;
  // An expired session leaves nothing on the page.
  w.resetAssessment();
  w.homePage();
  assert.equal($("#homeResult").textContent, "");
  await until(() => $("#homeResult h2"));
  click("page", 0);
  click("page", 1);
  click("edit");
  $("#fields [name=project]").value = "new-project";
  submit("#modal");
  await until(() => $("dialog pre"));
  submit("#modal");
  await until(() => $("#list").textContent.includes("new-project"));
  assert.deepEqual(
    Array.from(d.querySelectorAll("nav [data-do=page]"), (n) => +n.dataset.id),
    [0, 1, 3, 9, 14, 8, 6, 13, 15],
  );
  for (const i of [0, 1, 3, 6, 8, 9, 13, 15]) {
    click("page", i);
    await until(() => settled() && $("#content .panel, #content .empty"));
  }
  // 渗透测试(15)：任务/发现两个视图、空态面板与书签直达。
  click("page", 15);
  await until(() => settled() && $("#content .panel"));
  assert.ok($("#content").textContent.includes("渗透测试任务"));
  // 目标从已登记域名里选，不手动输入；切换项目时跟着变。
  click("ptNewComposite");
  await until(() => $("#fields [name=target_pick]"));
  assert.equal($("#fields textarea[name=targets]"), null);
  for (const name of Array.from($("#fields [name=project]").options, (o) => o.value)) {
    const field = $("#fields [name=project]");
    field.value = name;
    field.dispatchEvent(new w.Event("change", { bubbles: true }));
    const offered = Array.from($("#fields [name=target_pick]").options, (o) => o.value);
    const hosts = offered.filter((x) => x.startsWith("host:"));
    assert.deepEqual(offered.slice(0, 1), [hosts.length ? "all" : ""], name);
    assert.equal($("#ptTargetNote").hidden, hosts.length > 0, name);
  }
  click("close");
  click("ptNew");
  await until(() => $("#fields [name=authorization_id]"));
  assert.ok($("#fields [name=target_pick]"));
  click("close");
  click("secTab", "findings");
  await until(() => settled() && $("#content").textContent.includes("发现清单"));
  click("secTab", "lateral");
  await until(() => settled() && $("#content").textContent.includes("横向入侵观察"));
  assert.ok($("#content").textContent.includes("不会仅因发现子域就自动扩面"));
  visit("pentest");
  await until(() => w.location.hash === "#pentest" && settled());
  assert.ok($("#content").textContent.includes("渗透测试任务"));
  // Nothing has been connected yet: views without data are not offered.
  click("page", 0);
  await until(() => $("#targets"));
  assert.equal($("#reportBody .subtabs"), null);
  assert.doesNotMatch($("#content").textContent, /业务流量|吞吐量|请求链路/);
  // 接口与防伪造(10) 已并入交付与探测(14)：不再是独立导航项，经页内分段开关或书签到达。
  visit("client-ip");
  await until(() => settled() && $("#requestRows"));
  // 403 说明：没有记录时不出现；有日志后给出结论、一项下一步和证据缺口。
  click("secTab", "xff");
  await until(() => settled() && $("#content").textContent.includes("一键核验"));
  assert.equal($(".denials"), null);
  await w.fetch("/test/denials");
  click("refresh");
  await until(() => settled() && $(".denials"));
  assert.match($(".denials").textContent, /2 次 403 都由网关后面的服务返回/);
  assert.match($(".denials").textContent, /应用 无日志/);
  assert.doesNotMatch($(".denials").textContent, /未到达|undefined|null/);
  // 首页也能看到同一结论，并能直接打开该目标的日志。
  visit("home");
  await until(() => $("#homeDenials"));
  assert.match($("#homeDenials").textContent, /下一步：/);
  $("#homeDenials [data-do=secXffAsset]").click();
  await until(() => w.location.hash === "#client-ip/xff" && settled() && $("#content .panel"));
  assert.doesNotMatch($("#toast").textContent, /Cannot read/);
  click("secTab", "requests");
  await until(() => settled() && $("#requestRows"));
  assert.ok($('#content [data-do=page][data-id="14"]'), "接口与防伪造页应有切回交付与探测的分段开关");
  assert.equal($("[data-do=secTab][data-id=trials], [data-do=secTab][data-id=lab]"), null);
  for (const [old, now] of [
    ["certificates", "#overview"],
    ["reports", "#overview"],
    ["routes", "#alerts/rules"],
    ["system", "#sources/status"],
    ["api-tests", "#client-ip/trials"],
    ["lab", "#client-ip/lab"],
  ]) {
    visit(old);
    await until(() => w.location.hash === now && settled());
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
  assert.equal(d.querySelectorAll("#reportBody .kpi").length, 6);
  const total = (sel) =>
    Array.from(d.querySelectorAll(sel), (n) => +n.textContent).reduce((a, b) => a + b, 0);
  assert.equal(total("#reportBody .riskBars .hbar b"), 36);
  assert.equal(d.querySelectorAll("#reportBody .hbars:not(.riskBars) .hbar").length, 6);
  assert.ok(!$("#reportBody").textContent.includes("example.org:443"));
  if (process.env.REPORT_EXAMPLE) {
    const report = $("#reportBody").cloneNode(true);
    report.querySelectorAll(".subtabs,.filters,.actions").forEach((n) => n.remove());
    report.querySelectorAll("button").forEach((b) => {
      if (!b.matches(".kpi,.hbar")) return b.replaceWith(b.textContent);
      const box = d.createElement("div");
      box.className = b.className;
      box.innerHTML = b.innerHTML;
      b.replaceWith(box);
    });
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
  // Numbers lead to the rows behind them.
  click("hours", 1);
  await until(() => settled() && /hours=1&/.test($('[data-do=heavyStart]').dataset.id));
  click("secTab", "traffic");
  assert.ok(d.querySelectorAll("#reportBody .plot circle").length >= 350);
  assert.equal(w.location.hash, "#overview/traffic");
  click("secTab", "blocks");
  assert.ok($("#reportBody .panel"));
  click("secTab", "overview");
  click("eventRisk", "high");
  assert.equal(w.location.hash, "#overview/events");
  assert.equal(d.querySelectorAll("#logRows tbody tr").length, 6);
  click("eventRisk", "");
  $("#eventLevel").value = "high";
  $("#eventLevel").dispatchEvent(new w.Event("change"));
  assert.equal(d.querySelectorAll("#logRows tbody tr").length, 6);
  click("secTab", "overview");
  click("hours", 168);
  await until(() => settled() && /hours=168/.test($('[data-do=heavyStart]').dataset.id));
  click("hours", 24);
  await until(() => settled() && /hours=24/.test($('[data-do=heavyStart]').dataset.id));
  assert.equal($("#projectSelect").value, "项目甲");
  const frontend = [...d.querySelectorAll("#assetRows tbody tr")].find((r) =>
    r.textContent.includes("shop.example.org/version.txt"),
  );
  assert.ok(frontend);
  assert.match(frontend.textContent, /在线/);
  assert.match(frontend.textContent, /404.*已连通，路径未找到/);
  click("assetView", "bad");
  assert.doesNotMatch($("#assetRows").textContent, /shop.example.org/);
  click("assetView", "");
  $("#assetSearch").value = "接口";
  $("#assetSearch").dispatchEvent(new w.Event("input"));
  assert.equal(d.querySelectorAll("#assetRows tbody tr").length, 1);
  $("#assetSearch").value = "";
  $("#assetSearch").dispatchEvent(new w.Event("input"));
  [...d.querySelectorAll("#assetRows [data-do=detail]")]
    .find((el) => el.textContent.includes("shop.example.org/version.txt"))
    .click();
  await until(() => $("dialog").open && $("#fields").textContent.includes("路径未找到"));
  assert.match($("#fields").textContent, /关联信息/);
  $('#fields [data-do="edit"]').click();
  assert.equal($("#fields [name=health_path]").value, "/version.txt");
  click("close");
  click("secTab", "access");
  await until(() => $("#reportBody [data-do=accessImport]"));
  assert.ok($("#reportBody").textContent.includes("应用有接收记录"));
  assert.ok($("#reportBody").textContent.includes("缺应用证据"));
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
  assert.match($("#secBody").textContent, /白帽交叉/);
  assert.match($("#secBody").textContent, /情报库/);
  click("secTab", "combo");
  await until(() => settled() && $("#secBody").textContent.includes("深度跨层组合"));
  click("secTab", "layers");
  await until(() => settled() && $("#secBody .layerBox"));
  assert.equal(d.querySelectorAll(".layerBox .layerStat").length, 4);
  const run = $("#scanConsole .run"),
    flicker = watch($("#content"));
  await w.fetch("/test/worker");
  await until(() => $("#scanConsole .run progress")?.value > 2);
  assert.equal($("#scanConsole .run"), run);
  assert.match($("#scanConsole .runPct").textContent, /\d+%\d+ \/ \d+ 个请求/);
  // The current baseline includes the CORS Origin-reflection stage.
  assert.equal(d.querySelectorAll("#scanConsole .stages li").length, 8);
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
  click("secRequests");
  await until(() => settled() && $("#requestRows"));
  click("secLogView", "all");
  await until(() => $("#requestRows [data-do=secLog]"));
  click("secLog");
  assert.match($("#fields").textContent, /fixture/);
  click("close");
  click("secLogView", "scan");
  await until(() => $("#requestRows [data-do=scanReq]"));
  click("secLogMode");
  $("#fields [name=mode]").value = "debug";
  submit("#modal");
  await until(() => $("#requestRows").textContent.includes("调试中"));
  click("secLogMode");
  $("#fields [name=mode]").value = "issues";
  submit("#modal");
  await until(() => !$("#requestRows").textContent.includes("调试中"));
  click("secLogView", "issues");
  await until(() => $("#requestRows .chosen").dataset.id === "issues");
  click("page", 9);
  await until(() => settled() && $("[data-do=secOpenProject]"));
  click("secOpenProject", "项目甲");
  await until(() => settled() && $("#secBody").textContent.includes("项目报告"));
  click("secTab", "domains");
  await until(() => settled() && $("[data-do=secOpenTarget]"));
  click("secOpenTarget");
  await until(() => settled() && $(".layerBox"));
  click("secCatalog", "web");
  await until(() => settled() && $("#intelFilters") && $(".intelBrief"));
  assert.equal($("#intelFilters [name=layer]").value, "web");
  $("#intelFilters [name=tag]").value = "sqli";
  $("#intelFilters [name=tag]").dispatchEvent(new w.Event("change"));
  await until(() => $("#intelFilters") && !$(".intelBrief"));
  visit("client-ip/xff");
  await until(() => $("[data-do=secTest]"));
  // 进入 page 10 会清空范围：没有范围时「核验当前范围」不出现。
  assert.equal($("[data-do=secReviewScope]"), null);
  click("secReviewAll");
  await until(() => $("#reviewRows tbody"));
  assert.match($("#inventoryReview").textContent, /待复核/);
  click("secReviewLogs");
  await until(() => settled() && $("[data-do=secReviewScope]"));
  assert.ok($("[data-do=secReviewScope]"));
  click("secReviewScope");
  await until(() => $("#reviewRows tbody"));
  assert.equal(d.querySelectorAll("#reviewRows tbody tr").length, 1);
  click("close");
  for (const tab of ["requests", "policy", "cdn", "xff"]) {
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
  visit("client-ip/trials");
  await until(() => settled() && $("#secBody").textContent.includes("test-routes.json"));
  visit("client-ip/lab");
  await until(() => settled() && $("#secBody [data-do=v3LabOpen]"));
  click("page", 13);
  await until(() => $("#v3Body .panel"));
  for (const [tab, ...panels] of [
    ["access", "campaign"],
    ["assess"],
    ["tools"],
    ["cve", "replay", "lab"],
    ["release", "ai", "notify"],
  ]) {
    click("v3Tab", tab);
    for (const name of [tab, ...panels]) assert.ok($("#v3-" + name + " .panel"), name);
  }
  click("v3Tab", "access");
  if ($("#v3-access [data-do=v3NewCampaign]")) {
    click("v3NewCampaign");
    await until(() => $("dialog h2").textContent.includes("创建完整 Campaign"));
    assert.equal($("#fields [name=target]"), null);
    assert.ok($("#fields [name=authorization_id]"));
    assert.ok($("#campaignScope"));
    click("close");
  }
  click("v3Tab", "cve");
  assert.equal($("#v3-cve [data-do=v3LabPreset]"), null);
  assert.ok($("#v3-cve [data-do=v3CvePayloads]"));
  click("v3CvePayloads", "CVE-2016-2183");
  await until(() => /每个 CVE 对应的探测载荷[\s\S]*CVE-2016-2183/.test($("#v3-cve").textContent));
  assert.match($("#v3-cve").textContent, /CVE-2016-2183-tls-weak-cipher-enum[\s\S]*tls_probe[\s\S]*atlasec-/);
  click("v3CveCoverage");
  await until(() => /模板复用与 CVE 覆盖率[\s\S]*待复核草稿/.test($("#v3-cve").textContent));
  assert.ok($("#v3-cve [data-do=v3CveImportOpen]"));
  click("v3CveImportOpen");
  await until(() => $("dialog h2").textContent.includes("导入 Nuclei 模板"));
  assert.ok($("#fields [name=source_dir]"));
  assert.ok($("#fields [name=dry_run]"));
  click("close");
  for (const action of ["secReviewCve", "secReviewChain"]) {
    click(action);
    await until(() => $("#reviewRows tbody"));
    assert.match($("#inventoryReview").textContent, /未匹配授权/);
    click("close");
  }
  click("v3Tab", "release");
  assert.doesNotMatch($("#v3-notify").textContent, /signal/i);
  click("v3Weekly");
  assert.deepEqual(Array.from(d.querySelectorAll('#fields input[type=checkbox]'), n => n.name), ["whatsapp", "telegram"]);
  $('#fields [name=whatsapp]').checked = true;
  submit("#modal");
  await until(() => !w.document.querySelector("dialog").open && $("#v3Body").textContent.includes("WhatsApp + Telegram"));
  click("v3Tab", "cve");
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
  click("v3Tab","cve");
  assert.equal(d.querySelectorAll("#v3-lab [data-do=v3LabPreset]").length,6);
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
  click("secReviewSelected");
  await until(() => $("#reviewRows tbody"));
  assert.match($("#inventoryReview h3").textContent, /CVE-2026-2000[12] · CVE-2026-2000[12]/);
  click("close");
  click("v3LabSelect");
  await until(()=>$('#fields [name=scope]'));
  assert.equal($("#fields [name=scope]").selectedIndex, 1);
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
  assert.equal($("#fields [name=scope]").selectedIndex, 1);
  submit("#modal");
  await until(()=>$("#fields").textContent.includes("证据不足"));
  click("close");
  click("page", 14);
  await until(
    () =>
      $("#deliveryBody") &&
      !$("#deliveryBody").hasAttribute("aria-busy") &&
      $("#deliveryBody .panel"),
  );
  for (const tab of ["onboard", "xff", "intel", "cases", "requests", "ops", "probe", "acceptance"]) {
    click("deliveryTab", tab);
    await until(
      () =>
        $("#deliveryBody") &&
        !$("#deliveryBody").hasAttribute("aria-busy") &&
        $("#deliveryBody .panel"),
    );
    if (tab === "xff") assert.match($("#deliveryBody").textContent, /IP-01[\s\S]*禁止结论/);
    if (tab === "intel") assert.match($("#deliveryBody").textContent, /可解释匹配说明[\s\S]*CVSS/);
    if (tab === "cases") assert.match($("#deliveryBody").textContent, /处置状态机[\s\S]*V-01/);
    if (tab === "requests") assert.match($("#deliveryBody").textContent, /报告导出[\s\S]*导出记录/);
    if (tab === "ops") assert.match($("#deliveryBody").textContent, /调度任务[\s\S]*保留期/);
    if (tab === "acceptance") assert.match($("#deliveryBody").textContent, /AT-01[\s\S]*AT-12/);
  }
  click("deliveryTab", "onboard");
  await until(() => $("#deliveryBody .panel") && !$("#deliveryBody").hasAttribute("aria-busy"));
  click("deliveryPreview");
  $("#fields [name=project]").value = "项目甲";
  $("#fields [name=domains]").value = "preview-a.example.org\npreview-a.example.org\nnot-a-domain";
  submit("#modal");
  await until(() => $("#deliveryBody").textContent.includes("导入预览"));
  assert.match($("#deliveryBody").textContent, /无效/);
  click("deliveryTab", "requests");
  await until(() => $("#deliveryBody .panel") && !$("#deliveryBody").hasAttribute("aria-busy"));
  click("deliveryExportGo");
  assert.equal($("dialog").open, true);
  assert.match($("dialog pre").textContent, /\/api\/delivery\/reports\/export\?kind=project&format=json/);
  const saved = [];
  w.URL.createObjectURL = (blob) => (saved.push(blob.size), "blob:test");
  w.URL.revokeObjectURL = () => {};
  w.HTMLAnchorElement.prototype.click = function () { saved.push(this.download); };
  // 数据少时立即下载，不进队列。
  $("dialog [data-do=heavyStart]").dataset.id = "delivery_export?kind=project&format=csv&project=" + encodeURIComponent("项目甲");
  $("dialog [data-do=heavyStart]").click();
  await until(() => saved.length === 2);
  assert.ok(saved[0] > 0);
  assert.equal(saved[1], "atlas-project.csv");
  await until(() => !$("dialog").open);
  // 数据多时排队：显示原因、可取消，完成的才给下载。
  await w.fetch("/test/heavy");
  visit("delivery/requests");
  click("deliveryTab", "requests");
  await until(() => $("#deliveryBody").textContent.includes("后台导入与导出"));
  assert.match($("#deliveryBody").textContent, /排队中，前面还有 1 项/);
  assert.equal($("#deliveryBody").querySelectorAll("[data-do=heavyGet]").length, 1);
  $("#deliveryBody [data-do=heavyCancel]").click();
  await until(() => $("#deliveryBody").textContent.includes("已取消"));
  click("deliveryTab", "probe");
  await until(() => $("#deliveryBody .panel") && !$("#deliveryBody").hasAttribute("aria-busy"));
  click("deliveryProbePlan");
  assert.ok($("#fields [name=authorization_id]"));
  click("close");
  click("deliveryTab", "cases");
  await until(() => $("#deliveryBody .panel") && !$("#deliveryBody").hasAttribute("aria-busy"));
  click("deliveryFromFinding");
  assert.ok($("#fields [name=finding_key]"));
  click("close");
  click("deliveryTab", "ops");
  await until(() => $("#deliveryBody .panel") && !$("#deliveryBody").hasAttribute("aria-busy"));
  click("deliverySchedNew");
  assert.ok($("#fields [name=interval]"));
  click("close");
  click("page", 0);
  await until(() => settled() && $("#targets"));
  $("#projectSelect").value = "new-project";
  $("#projectSelect").dispatchEvent(new w.Event("change"));
  await until(() => settled() && $("#targets"));
  assert.doesNotMatch($("#reportBody").textContent, /业务流量|吞吐量|业务负载/);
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
  // 告警事件可按条指定删除：已恢复的记录能删，仍在告警中的那条保留。
  await w.fetch("/test/alert-fixture");
  visit("alerts");
  click("refresh");
  click("eventView", "all");
  await until(() => $("#list").textContent.includes("UI 测试告警"));
  const resolvedRow = [...d.querySelectorAll("#list tr")].find(
    (tr) => tr.textContent.includes("UI 测试告警") && tr.querySelector(".eventPick"),
  );
  assert.ok(resolvedRow, "未找到可删除的已恢复告警行");
  resolvedRow.querySelector(".eventPick").click();
  click("eventClearPicked");
  await until(() => $("dialog h2")?.textContent === "删除所选告警记录");
  $("#fields [name=confirm]").click();
  submit("#modal");
  await until(
    () =>
      [...d.querySelectorAll("#list tr")].filter((tr) =>
        tr.textContent.includes("UI 测试告警"),
      ).length === 1,
  );
  assert.match($("#toast").textContent, /已删除 1 条告警记录/);
  const keptEventRow = [...d.querySelectorAll("#list tr")].find((tr) =>
    tr.textContent.includes("UI 测试告警"),
  );
  assert.ok(keptEventRow.textContent.includes("未恢复")); // 仍在告警中的那条没被删
  assert.ok(!keptEventRow.querySelector(".eventPick"));
  visit("alerts/rules");
  await until(() => $("[data-do=route]"));
  click("route");
  $("#fields [name=project]").value = "new-project";
  $("#fields [name=telegram]").click();
  submit("#modal");
  await until(() => $("#content").textContent.includes("WhatsApp + Telegram"));
  click("page", 0);
  await until(() => settled() && $("#assetRows tbody"));
  const chosen = Array.from(d.querySelectorAll("[data-do=detail]")).find(
    (el) => el.textContent === "example.org:443",
  );
  chosen.click();
  await until(() => $("dialog pre"));
  assert.match($("dialog pre").textContent, /new-project/);
  assert.equal(w.location.hash, "#overview");
  console.log(
    "PASS: login, rotation, preview, import, edit, 12 panels + layers / launch / journal / IP rules / trials / conditional reports / intel / asset assessment + project creation / custom health paths / 404 online / batch / reports / 9 monitoring views and access audit, discovery review, dual routing, detail, live scan progress, full request view, in-place refresh, v3 tabs, weekly channels, offline replay and comparison, CVSS scores, multi-CVE lab report and review, delivery v1 tabs/preview/export/probe forms, Nuclei template reuse/coverage, alert-event single-record delete keeps firing alerts",
  );
})()
  .catch((e) => {
    console.error(e && e.stack ? e.stack : e);
    process.exitCode = 1;
  })
  .finally(() => {
    closing = true;
    child.stdin.end();
    w.close();
  });
