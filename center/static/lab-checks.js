"use strict";
// Evidence from an isolated test is compared locally. No scanner is started here.
function reviewButtons(d, id, single = false) {
  if (!canReplay()) return "";
  return btn("一键核验", single ? "secReviewCve" : "secReviewChain", id, "primary small") +
    (v3Role() === "admin" && labOptions(d).length
      ? link("隔离报告", single ? "v3LabSingle" : "v3LabPreset", id) : "");
}
function labPanel(d) {
  const runs = (d.lab_checks || []).map((r) => [
    "#" + r.id,
    tm(r.ts),
    esc(r.project),
    esc(r.target),
    esc(r.title),
    v3Badge(r.state),
    esc(r.reviewer || "—"),
    link(
      r.state === "pending_review" && ["admin", "approver"].includes(v3Role())
        ? "人工复核"
        : "详情",
      "v3LabDetail",
      r.id,
    ),
  ]);
  return (
    panel(
      "隔离测试证据验证",
      '<p class="note">只核对 lab 授权范围内的已有记录和报告，不发送请求。以下六组按风险类别核对，具体 CVE 可从漏洞情报库勾选。</p>' +
        '<div class="pad actions">' +
        (d.lab_presets || [])
          .map((c) =>
            v3Role() === "admin"
              ? btn(esc(c.title), "v3LabPreset", c.id)
              : badge(c.title),
          )
          .join("") +
        "</div>",
      v3Role() === "admin"
        ? btn("自定义 CVE 组合", "v3LabCustom", "", "primary")
        : "",
    ) +
    panel(
      "最近 30 次证据验证",
      runs.length
        ? table(
            [
              "编号",
              "时间",
              "项目",
              "授权目标",
              "验证内容",
              "状态",
              "复核人",
              "操作",
            ],
            runs,
          )
        : '<p class="note">暂无验证记录。</p>',
    )
  );
}

function labNavigate(tab) {
  if (dlg.open) dlg.close();
  v3State.tab = tab;
  page = 13;
  return render();
}
function labOptions(d) {
  return d.authorizations
    .filter((a) => a.environment === "lab")
    .flatMap((a) =>
      a.targets
        .filter((t) => !t.startsWith("*."))
        .map((target) => ({
          authorization_id: a.id,
          project: a.project,
          target,
        })),
    );
}
function labForm(d, chain, refs, previous) {
  const options = labOptions(d).filter(
    (a) =>
      !previous ||
      (a.target === previous.target && a.project === previous.project),
  );
  if (!options.length)
    return modal(
      "缺少隔离测试授权",
      "<p>请在授权台账登记环境为 lab 的具体主机。仅有通配域名、已撤销或过期的授权不可用。</p>" +
        btn("打开授权台账", "v3LabAccess"),
    );
  const custom = !chain && !previous;
  const names = chain?.steps || refs;
  modal(
    previous ? "重新核对 #" + previous.id : "确认隔离证据验证",
    (custom
      ? '<label>CVE 编号（1 至 8 项，逗号或换行分隔）<textarea required name="refs" placeholder="请选择情报库或本地目录中的 CVE">' +
        esc(names.join("\n")) +
        "</textarea></label>"
      : "<h3>" +
        esc(chain?.title || previous.title) +
        "</h3><p>" +
        esc(names.join(" → ")) +
        "</p>") +
      '<label>授权编号 · 项目 · 隔离目标<select required name="scope"><option value="">请选择有效 lab 授权</option>' +
      options
        .map(
          (o, i) =>
            '<option value="' +
            i +
            (options.length === 1 ? '" selected>' : '">') +
            esc([o.authorization_id, o.project, o.target].join(" · ")) +
            "</option>",
        )
        .join("") +
      "</select></label>" +
      '<p class="note">确认后核对已有 lab 资产记录。可附加脱敏 JSON 报告，报告会优先用于对应步骤。未找到证据的项目会标为未测试。补证时，同一授权下未替换的报告项会保留来源。</p>' +
      '<details id="labAttach"><summary>附加隔离测试报告（可选）</summary>' +
      '<div class="actions">' +
      btn("填入报告格式", "v3LabExample") +
      "</div>" +
      '<label>从文件读取报告<input id="labFile" type="file" accept=".json,application/json"></label>' +
      '<label>报告 JSON<textarea name="report" rows="9" maxlength="20000" placeholder="只填写证据编号和脱敏说明"></textarea></label>' +
      "<p>state 可填写 observed（已观测）、inferred（推断）或 not_reproduced（未复现）。删除没有记录的步骤。</p></details>" +
      "<p>仅进行本地核对，不运行漏洞利用。结果需人工复核。</p>",
    "确认并开始核对",
    async (v) => {
      const scope = options[v.scope];
      if (!scope) throw Error("请选择授权目标");
      const payload = {
        authorization_id: scope.authorization_id,
        target: scope.target,
        confirmed: true,
      };
      if (chain) payload.chain_id = chain.id;
      else payload.steps = custom ? v3Lines(v.refs.toUpperCase()) : refs;
      if (previous) payload.previous_id = previous.id;
      if (v.report.trim()) payload.report = v3Json(v.report, "隔离测试报告");
      const item = await api("cve-poc/lab/start", payload);
      labResult(item);
      if (page === 13) await v3Page();
    },
    "wide",
  );
  $("#labFile").onchange = async (e) => {
    const file = e.target.files[0],
      field = $("#modal").elements.report;
    if (!file) return;
    if (file.size > 80000) return toast("报告文件太大，请提供脱敏摘要");
    try {
      const raw = await file.text();
      if (raw.length > 20000) throw Error("报告超过 20000 字");
      v3Json(raw, "报告文件");
      field.value = raw;
    } catch (err) {
      toast(err.message);
    }
  };
  $("#fields [data-do=v3LabExample]").onclick = (e) => {
    e.stopPropagation();
    const form = $("#modal").elements,
      scope = options[form.scope.value];
    if (!scope) return toast("请先选择授权目标");
    if (form.report.value.trim()) return toast("请先清空已有报告，避免覆盖");
    const steps = custom ? v3Lines(form.refs.value.toUpperCase()) : names;
    if (!steps.length) return toast("请先选择 CVE");
    form.report.value = JSON.stringify(
      {
        ...scope,
        report_id: "",
        steps: steps.map((ref) => ({ ref, state: "", source: "", note: "" })),
      },
      null,
      2,
    );
  };
}
function labResult(item) {
  const s = item.snapshot,
    review = item.review;
  const allowed =
    item.state === "pending_review" && ["admin", "approver"].includes(v3Role());
  const rows = s.steps.map((step) => [
    esc(step.label),
    v3Badge(step.state),
    esc(
      [step.report_id, step.evidence_refs.join(", ")]
        .filter(Boolean)
        .join(" / ") || "—",
    ) +
      (step.carried_from ? "<br>来自 #" + step.carried_from : "") +
      (step.ts ? "<br>" + tm(step.ts) : ""),
    '<div class="riskText">' + esc(step.note) + "</div>",
    review?.confirmed_refs.includes(step.ref)
      ? badge("人工已确认", "red")
      : allowed &&
          step.state === "observed" &&
          step.evidence_refs.length &&
          step.ref.startsWith("CVE-")
        ? '<label><input name="confirmRef" type="checkbox" value="' +
          esc(step.ref) +
          '"> 确认该 CVE</label>'
        : "—",
  ]);
  modal(
    "隔离证据验证 #" + item.id,
    "<p>" +
      v3Badge(item.state) +
      " " +
      esc(
        [
          item.authorization_id,
          item.project,
          item.target,
          item.actor,
          tm(item.ts),
        ].join(" · "),
      ) +
      "</p>" +
      (item.previous_id
        ? link("上次记录 #" + item.previous_id, "v3LabDetail", item.previous_id)
        : "") +
      (s.report_id ? "<p>报告编号 " + esc(s.report_id) + "</p>" : "") +
      table(["验证项", "证据状态", "证据编号", "脱敏说明", "人工结论"], rows) +
      "<p>核对结果仅适用于该隔离目标。单项证据不能证明组合路径可达。</p>" +
      (review
        ? "<p>复核人 " +
          esc(item.reviewer) +
          " · " +
          tm(item.reviewed_ts) +
          "</p><p>" +
          esc(review.note) +
          "</p>"
        : "") +
      (v3Role() === "admin"
        ? btn("补充报告并重新核对", "v3LabAgain", item.id)
        : "") +
      (page !== 13 ? btn("查看验证记录", "v3LabOpen") : "") +
      (allowed
        ? '<label>复核结论<select name="decision" required><option value="">请选择</option><option value="reviewed">完成复核，仅确认勾选项</option><option value="returned">退回补证</option><option value="dismissed">排除</option></select></label>' +
          '<label>复核依据<textarea name="note" required maxlength="500"></textarea></label>'
        : ""),
    allowed ? "提交人工复核" : "",
    allowed
      ? async (v) => {
          const confirmed_refs = all("#fields [name=confirmRef]:checked").map(
            (c) => c.value,
          );
          const r = await api("cve-poc/lab/review", {
            id: item.id,
            decision: v.decision,
            note: v.note,
            confirmed_refs,
          });
          labResult(r);
          if (page === 13) await v3Page();
        }
      : null,
    "wide",
  );
}
async function labAction(action, id) {
  if (action === "v3LabAccess") return labNavigate("access");
  if (action === "v3LabOpen") return labNavigate("lab");
  if (action === "v3LabDetail")
    return labResult(await api("cve-poc/lab/" + id));
  if (v3Role() !== "admin") return;
  const refs =
    action === "v3LabSingle"
      ? [id]
      : action === "v3LabSelect"
        ? all("#intelList [name=labCve]:checked").map((c) => c.value)
        : [];
  const previous =
    action === "v3LabAgain" ? await api("cve-poc/lab/" + id) : null;
  const cid =
    previous?.snapshot.chain_id || (action === "v3LabPreset" ? id : null);
  const d = await api("v3/overview");
  const chain = cid
    ? [...d.chains, ...d.lab_presets].find((c) => c.id === cid)
    : null;
  if (cid && !chain) throw Error("组合已变更，请刷新页面");
  return labForm(
    d,
    chain,
    previous ? previous.snapshot.steps.map((s) => s.ref) : refs,
    previous,
  );
}
