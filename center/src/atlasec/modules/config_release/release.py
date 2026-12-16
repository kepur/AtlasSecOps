"""Configuration release workflow: draft -> approval -> publish -> rollback.

Wraps the existing revision store (``revisions`` table) so v3 features can
publish versioned config snapshots with separation of duties: the author of a
draft cannot approve it, and publishing requires an approved draft.
"""

from __future__ import annotations

import json

from atlasec.core.db import audit, config, dump, now


class ReleaseError(ValueError):
    pass


def _row(r, description):
    if isinstance(r, dict):
        return r
    cols = [c[0] if isinstance(c, (tuple, list)) else c for c in description]
    return dict(zip(cols, r))


def _release(db, release_id):
    r = db.execute("SELECT * FROM config_releases WHERE id=?", (release_id,)).fetchone()
    if not r:
        raise ReleaseError("发布记录不存在")
    item = _row(r, db.execute("SELECT * FROM config_releases LIMIT 0").description)
    item["body"] = json.loads(item["body"] or "{}")
    item["diff"] = json.loads(item["diff"] or "[]")
    return item


def diff_assets(old, new):
    old = old if isinstance(old, dict) else {}
    new = new if isinstance(new, dict) else {}
    out = []
    for key in sorted(set(old) | set(new)):
        if old.get(key) != new.get(key):
            out.append(
                {
                    "key": key,
                    "change": "added" if key not in old else "removed" if key not in new else "changed",
                    "before": old.get(key),
                    "after": new.get(key),
                }
            )
    return out


def create_draft(db, actor, data):
    if not isinstance(data, dict):
        raise ReleaseError("草稿参数必须是对象")
    project = str(data.get("project") or "").strip()[:100]
    kind = str(data.get("kind") or "config")
    if kind not in ("config", "policy"):
        raise ReleaseError("仅支持 config 或 policy 类型")
    body = data.get("body")
    if not isinstance(body, dict):
        raise ReleaseError("草稿内容必须是对象")
    note = str(data.get("note") or "")[:300]
    if kind == "config":
        _, current = config(db)
        diff = diff_assets(current, body)
    else:
        prev = db.execute(
            "SELECT body FROM config_releases WHERE kind='policy' AND project=? AND state='published' ORDER BY id DESC LIMIT 1",
            (project,),
        ).fetchone()
        diff = diff_assets(json.loads(prev[0]) if prev else {}, body)
    cur = db.execute(
        "INSERT INTO config_releases(project,kind,state,body,diff,author,note) VALUES(?,?,?,?,?,?,?)",
        (project, kind, "draft", dump(body), dump(diff), str(actor), note),
    )
    audit(db, actor, f"创建配置发布草稿 #{cur.lastrowid}（{kind}，变更 {len(diff)} 项）")
    return _release(db, cur.lastrowid)


def approve_release(db, release_id, approver):
    item = _release(db, release_id)
    if item["state"] != "draft":
        raise ReleaseError("仅草稿可审批")
    if str(approver).strip() == item["author"]:
        raise ReleaseError("起草人不能自批发布")
    db.execute(
        "UPDATE config_releases SET state='approved',approver=?,approved_ts=? WHERE id=?",
        (str(approver), now(), release_id),
    )
    audit(db, approver, f"审批配置发布 #{release_id}")
    return _release(db, release_id)


def publish_release(db, release_id, actor):
    item = _release(db, release_id)
    if item["state"] != "approved":
        raise ReleaseError("发布前需先完成审批")
    revision = item["revision"]
    if item["kind"] == "config":
        if not isinstance(item["body"], dict):
            raise ReleaseError("配置快照无效")
        revision = db.execute(
            "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
            (now(), str(actor), dump(item["body"])),
        ).lastrowid
    db.execute(
        "UPDATE config_releases SET state='published',revision=?,published_ts=? WHERE id=?",
        (revision, now(), release_id),
    )
    audit(db, actor, f"发布配置快照 #{release_id}（revision {revision}）")
    return _release(db, release_id)


def rollback_release(db, actor, release_id, note=""):
    """Create a new published release restoring the snapshot before ``release_id``."""
    target = _release(db, release_id)
    if target["state"] != "published":
        raise ReleaseError("仅已发布快照可回滚")
    previous = db.execute(
        "SELECT * FROM config_releases WHERE kind=? AND project=? AND state='published' AND id<? ORDER BY id DESC LIMIT 1",
        (target["kind"], target["project"], release_id),
    ).fetchone()
    if not previous:
        raise ReleaseError("没有更早的可回滚快照")
    prev = _row(previous, db.execute("SELECT * FROM config_releases LIMIT 0").description)
    prev_body = json.loads(prev["body"] or "{}")
    diff = diff_assets(target["body"], prev_body)
    revision = prev["revision"]
    if target["kind"] == "config":
        revision = db.execute(
            "INSERT INTO revisions(ts,actor,body) VALUES(?,?,?)",
            (now(), str(actor), dump(prev_body)),
        ).lastrowid
    cur = db.execute(
        """INSERT INTO config_releases(project,revision,kind,state,body,diff,author,approver,approved_ts,published_ts,rolled_back_from,note)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            target["project"],
            revision,
            target["kind"],
            "published",
            dump(prev_body),
            dump(diff),
            str(actor),
            str(actor),
            now(),
            now(),
            release_id,
            str(note or f"回滚到 #{prev['id']}")[:300],
        ),
    )
    audit(db, actor, f"回滚配置快照 #{release_id} → 新发布 #{cur.lastrowid}")
    return _release(db, cur.lastrowid)


def list_releases(db, project="", limit=50):
    args = []
    where = ""
    if project:
        where = "WHERE project=?"
        args.append(project)
    args.append(min(max(int(limit), 1), 200))
    rows = db.execute(f"SELECT id FROM config_releases {where} ORDER BY id DESC LIMIT ?", args).fetchall()
    return [_release(db, r[0]) for r in rows]
