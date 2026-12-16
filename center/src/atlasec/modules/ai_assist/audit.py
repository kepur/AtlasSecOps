"""AI annotation storage and audit trail (separate from formal findings)."""

from __future__ import annotations

import json

from atlasec.core.db import audit, dump, now

STATUSES = ("suggested", "accepted", "rejected", "discarded")


def _row(r, description):
    if isinstance(r, dict):
        return r
    cols = [c[0] if isinstance(c, (tuple, list)) else c for c in description]
    return dict(zip(cols, r))


def record_annotation(db, project, task, output, *, model="", template_hash="", input_digest="", tokens=0, asset_id="", finding_key=""):
    if not isinstance(output, dict):
        raise ValueError("AI 批注输出必须是对象")
    cur = db.execute(
        """INSERT INTO ai_annotations(project,asset_id,finding_key,task,model,template_hash,input_digest,output,tokens,status,ts)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            project,
            asset_id,
            finding_key,
            task,
            model,
            template_hash,
            input_digest,
            dump(output),
            int(tokens),
            "suggested",
            now(),
        ),
    )
    audit(db, "ai", f"记录 AI 建议 #{cur.lastrowid}（{task}，未验证）")
    return get_annotation(db, cur.lastrowid)


def get_annotation(db, annotation_id):
    r = db.execute("SELECT * FROM ai_annotations WHERE id=?", (annotation_id,)).fetchone()
    if not r:
        return None
    item = dict(r) if isinstance(r, dict) else _row(r, db.execute("SELECT * FROM ai_annotations LIMIT 0").description)
    item["output"] = json.loads(item["output"] or "{}")
    return item


def list_annotations(db, project="", limit=50):
    args = []
    where = ""
    if project:
        where = "WHERE project=?"
        args.append(project)
    args.append(min(max(int(limit), 1), 200))
    rows = db.execute(
        f"SELECT * FROM ai_annotations {where} ORDER BY id DESC LIMIT ?", args
    ).fetchall()
    cols = [c[0] for c in db.execute("SELECT * FROM ai_annotations LIMIT 0").description]
    out = []
    for r in rows:
        item = _row(r, cols)
        item["output"] = json.loads(item["output"] or "{}")
        out.append(item)
    return out


def review_annotation(db, annotation_id, reviewer, decision):
    if decision not in ("accepted", "rejected", "discarded"):
        raise ValueError("复核结论无效")
    item = get_annotation(db, annotation_id)
    if not item:
        raise ValueError("AI 建议不存在")
    if item["status"] != "suggested":
        raise ValueError("该建议已复核")
    db.execute(
        "UPDATE ai_annotations SET status=?,reviewer=?,reviewed_ts=? WHERE id=?",
        (decision, str(reviewer), now(), annotation_id),
    )
    audit(db, reviewer, f"复核 AI 建议 #{annotation_id}: {decision}")
    return get_annotation(db, annotation_id)
