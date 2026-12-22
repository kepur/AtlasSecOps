"use strict";
// Exports and directory imports. Small exports download at once. Large ones wait in the
// background queue: the dialog may be closed, and the file is downloaded when it is ready.
const heavyWatched = new Map();
const heavyLink = (kind, params) => kind + "?" + new URLSearchParams(params);

function heavySave(url, name = "") {
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
}
async function heavyDirect(url) {
  const resp = await fetch(url);
  // Read the answer first, so that an error is shown instead of being saved as a file.
  if (!resp.ok) throw Error((await resp.json().catch(() => ({}))).error || t("err.fail"));
  const name = /filename="?([^";]+)/.exec(resp.headers.get("Content-Disposition") || "")?.[1];
  const local = URL.createObjectURL(await resp.blob());
  heavySave(local, name || "atlas-export." + (new URLSearchParams(url.split("?")[1]).get("format") || "json"));
  setTimeout(() => URL.revokeObjectURL(local), 60000);
}
const heavySize = (n) => (n >= 1048576 ? (n / 1048576).toFixed(1) + " MiB" : Math.max(1, Math.round(n / 1024)) + " KiB");
function heavyState(j) {
  if (j.state === "failed") return "未完成：" + j.error;
  if (j.state === "cancelled") return "已取消";
  if (j.state === "done")
    return j.kind === "nuclei_import" ? "已完成" : j.ready ? "已完成，" + heavySize(j.bytes) : "文件已过期清理，请重新导出";
  if (!j.worker) return "后台没有运行，启动后会自动继续";
  if (j.state === "queued") return j.ahead ? "排队中，前面还有 " + j.ahead + " 项" : "即将开始";
  return j.progress.total ? "已处理 " + j.progress.done + " / " + j.progress.total + " 个文件" : "正在处理…";
}
const heavyBusy = (j) => ["queued", "running"].includes(j.state);
const heavyActions = (j) =>
  heavyBusy(j) ? btn("取消", "heavyCancel", j.id, "link") : j.ready ? btn("下载", "heavyGet", j.id, "link") : "";
function heavyDraw(j) {
  const box = $("#heavyJob");
  if (!dlg.open || box?.dataset.id !== String(j.id)) return false;
  box.innerHTML = "<p><b>" + esc(heavyState(j)) + "</b></p>" +
    (heavyBusy(j) ? '<p class="note">可以关闭此窗口，完成后会自动提示。</p>' : "") + "<p>" + heavyActions(j) + "</p>";
  if (locale === "zh-TW") box.innerHTML = s2tHtml(box.innerHTML);
  return true;
}
async function heavyWatch(id, done = () => {}) {
  if (heavyWatched.has(id)) return heavyWatched.set(id, done);
  heavyWatched.set(id, done);
  const user = me;
  let misses = 0;
  while (me && me === user) {
    await new Promise((next) => setTimeout(next, 1500));
    let j;
    try {
      j = await api("heavy-jobs/" + id);
      misses = 0;
    } catch (err) {
      if (++misses < 20) continue; // A restart of the service must not lose the result.
      break;
    }
    const shown = heavyDraw(j);
    if (heavyBusy(j)) continue;
    if (j.state === "done" && j.ready) heavySave("/api/heavy-jobs/" + id + "/file");
    if (!shown) toast(j.label + "：" + heavyState(j));
    if (j.state === "done") await heavyWatched.get(id)(j);
    break;
  }
  heavyWatched.delete(id);
}
async function heavyStart(kind, args, done) {
  const r = await api("heavy-jobs", { kind, args });
  if (r.direct) {
    await heavyDirect(r.direct);
    dlg.close();
    return toast("已开始下载");
  }
  modal(r.job.label, '<div id="heavyJob" data-id="' + r.job.id + '"></div>');
  heavyDraw(r.job);
  heavyWatch(r.job.id, done);
}
async function heavyAction(action, id) {
  if (action === "heavyStart") {
    const [kind, query] = id.split("?");
    await heavyStart(kind, Object.fromEntries(new URLSearchParams(query)));
  }
  if (action === "heavyGet") heavySave("/api/heavy-jobs/" + id + "/file");
  if (action === "heavyCancel") {
    const j = await api("heavy-jobs/" + id + "/cancel", {});
    if (!heavyDraw(j)) await render();
  }
}
// Recent background jobs. Nothing is shown when there are none.
const heavyPanel = (items) =>
  items?.length
    ? panel("后台导入与导出", table(["时间", "内容", "范围", "状态", ""], items.map((j) => [
        tm(j.ts), esc(j.label + (j.format ? " · " + j.format.toUpperCase() : "")), esc(j.scope || "—"),
        esc(heavyState(j)), heavyActions(j)])))
    : "";
