"use strict";
// Flicker-free rendering. Pages are still described as HTML strings, but only
// the nodes that really changed are touched, so focus, scroll position, open
// details and text selection survive every refresh.
const isControl = (n) => /^(INPUT|SELECT|TEXTAREA)$/.test(n.nodeName);
const controlKey = (n) =>
  isControl(n)
    ? [
        n.getAttribute("type"),
        n.getAttribute("name"),
        n.getAttribute("data-k"),
        /^(checkbox|radio)$/.test(n.type) ? n.getAttribute("value") : "",
      ].join("|")
    : "";
const sameNode = (a, b) =>
  a.nodeType === b.nodeType &&
  a.nodeName === b.nodeName &&
  (a.nodeType !== 1 ||
    (a.id === b.id &&
      ["data-key", "data-keep"].every(
        (k) => a.getAttribute(k) === b.getAttribute(k),
      ) &&
      controlKey(a) === controlKey(b)));
const defaultOf = (n) =>
  n.nodeName === "SELECT"
    ? (n.querySelector("option[selected]") || n.querySelector("option"))?.value
    : /^(checkbox|radio)$/.test(n.type)
      ? n.hasAttribute("checked")
      : n.defaultValue;
function resetControl(n) {
  const value = defaultOf(n);
  // data-own: the selection is the user's and survives a background refresh.
  if (n.type === "file" || n.hasAttribute("data-own")) return;
  if (typeof value === "boolean") n.checked = value;
  else if (value !== undefined && n.value !== value) n.value = value;
}
function patchNode(a, b) {
  if (a.nodeType !== 1) {
    if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
    return;
  }
  // Filled by its own loader: the surrounding page must not clear it.
  if (a.hasAttribute("data-keep")) return;
  if (isControl(a)) {
    if (a === document.activeElement) return;
    const before = defaultOf(a);
    if (!a.isEqualNode(b)) {
      patchAttributes(a, b);
      patchChildren(a, b);
    }
    // Unsubmitted form input belongs to the user unless the page changed it.
    if (!a.form || defaultOf(a) !== before) resetControl(a);
    return;
  }
  if (a.isEqualNode(b)) {
    a.querySelectorAll("input,select,textarea").forEach((n) => {
      if (!n.form && n !== document.activeElement && !n.closest("[data-keep]"))
        resetControl(n);
    });
    return;
  }
  patchAttributes(a, b);
  patchChildren(a, b);
}
function patchAttributes(a, b) {
  const own = (name) => name === "open" && a.nodeName === "DETAILS";
  for (const { name, value } of [...b.attributes])
    if (!own(name) && a.getAttribute(name) !== value)
      a.setAttribute(name, value);
  for (const { name } of [...a.attributes])
    if (!own(name) && name !== "aria-busy" && !b.hasAttribute(name))
      a.removeAttribute(name);
}
function patchChildren(from, to) {
  let cur = from.firstChild;
  for (const next of [...to.childNodes]) {
    let hit = cur && sameNode(cur, next) ? cur : null;
    if (
      !hit &&
      cur &&
      next.nodeType === 1 &&
      (next.id || next.hasAttribute("data-key") || next.hasAttribute("data-keep"))
    )
      for (let n = cur.nextSibling; n && !hit; n = n.nextSibling)
        if (sameNode(n, next)) hit = n;
    if (!hit) {
      from.insertBefore(next, cur);
      continue;
    }
    if (hit === cur) cur = cur.nextSibling;
    else from.insertBefore(hit, cur);
    patchNode(hit, next);
  }
  while (cur) {
    const after = cur.nextSibling;
    cur.remove();
    cur = after;
  }
}
function patch(el, html) {
  const next = document.createElement("template");
  next.innerHTML = html;
  patchChildren(el, next.content);
}
// A different view starts clean. The same view is updated in place.
function mount(el, view, html) {
  if (el.dataset.view === view) return patch(el, html);
  el.dataset.view = view;
  el.innerHTML = html;
  document.documentElement.scrollTop = 0;
  const dir = el.id === "content" ? document.documentElement.dataset.slide : "";
  if (dir) {
    delete document.documentElement.dataset.slide;
    el.classList.remove("slideNext", "slidePrev");
    void el.offsetWidth;
    el.classList.add(dir === "prev" ? "slidePrev" : "slideNext");
  }
}
const skeleton = (n = 4) =>
  '<div class="skeleton" aria-hidden="true">' + "<i></i>".repeat(n) + "</div>";
const keep = (id, html = "", c = "") =>
  '<div id="' + id + '" data-keep="' + id + '" class="' + c + '">' + html + "</div>";
// Load into a kept container. Old content stays visible until the new one is
// ready; `key` tells a background refresh from a change the user asked for.
async function fillFrom(root, key, fetcher, draw) {
  const turn = (root.turn = (root.turn || 0) + 1),
    quiet = root.shown === key;
  if (!quiet) root.setAttribute("aria-busy", "true");
  try {
    const data = await fetcher();
    if (!root.isConnected || turn !== root.turn) return false;
    patch(root, draw(data));
    root.shown = key;
    return true;
  } catch (e) {
    if (!root.isConnected || turn !== root.turn) return false;
    if (quiet) toast("刷新失败，保留上次结果：" + e.message);
    else {
      root.shown = null;
      patch(
        root,
        '<div class="info danger">' + esc(e.message) + "　" + btn("重试", "refresh") + "</div>",
      );
    }
    return false;
  } finally {
    if (turn === root.turn) root.removeAttribute("aria-busy");
  }
}
const meter = (done, total, label = "") =>
  '<progress class="meter" max="' +
  Math.max(1, total || 0) +
  '" ' +
  (total ? 'value="' + Math.min(done, total) + '"' : "") +
  ' aria-label="' +
  esc(label || "进度") +
  '"></progress>';
const percent = (done, total) =>
  total ? Math.min(100, Math.floor((100 * done) / total)) : 0;
const span = (seconds) => {
  const s = Math.max(0, Math.round(seconds));
  return s < 60
    ? s + " 秒"
    : Math.floor(s / 60) + " 分 " + String(s % 60).padStart(2, "0") + " 秒";
};
const size = (n) =>
  n == null
    ? "—"
    : n < 1024
      ? n + " B"
      : n < 1048576
        ? (n / 1024).toFixed(1) + " KB"
        : (n / 1048576).toFixed(1) + " MB";
const clock = (t) =>
  t ? new Date(t * 1000).toLocaleTimeString("zh-CN", { hour12: false }) : "—";
const tabsBar = (items, current, action) =>
  '<div class="subtabs" role="tablist">' +
  items
    .map(
      ([key, label, count]) =>
        '<button type="button" role="tab" aria-selected="' +
        (key === current) +
        '" class="' +
        (key === current ? "chosen" : "") +
        '" data-do="' +
        action +
        '" data-id="' +
        esc(key) +
        '">' +
        label +
        (count == null ? "" : " <i>" + count + "</i>") +
        "</button>",
    )
    .join("") +
  "</div>";

// Used by intelligence, reports and security views.
const selectItems = (entries, value) =>
  entries
    .map(
      ([key, label]) =>
        '<option value="' +
        esc(key) +
        '" ' +
        (key === value ? "selected" : "") +
        ">" +
        esc(label) +
        "</option>",
    )
    .join("");
function domainOptions(project, id, managed = false) {
  return selectItems(
    state.assets
      .filter(
        (a) => (!managed || a.managed) && (!project || a.project === project),
      )
      .map((a) => [a.id, a.target + (a.name ? " · " + a.name : "")]),
    id,
  );
}
function cvssLabel(n) {
  return !Number.isFinite(n) || n < 0 || n > 10
    ? "未评分"
    : badge(
        n.toFixed(1) +
          " · " +
          (n >= 9
            ? "严重"
            : n >= 7
              ? "高"
              : n >= 4
                ? "中"
                : n > 0
                  ? "低"
                  : "无"),
        n >= 9 ? "red" : n >= 7 ? "amber" : "blue",
      );
}
if (typeof localizeHtml === "function") {
  const renderHtml = patch;
  const switchView = mount;
  patch = (el, html) => renderHtml(el, localizeHtml(html));
  mount = (el, view, html) => switchView(el, view, localizeHtml(html));
}
