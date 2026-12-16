"""Database bootstrap, backup and restore commands (compatibility with manage.py)."""

import getpass
import os
import re
import sqlite3
import sys
from pathlib import Path

from werkzeug.security import generate_password_hash

from atlasec.core.db import DB, SCHEMA_VERSION, STATE, audit, database, get, init, now, put


def bootstrap(password, reset=False):
    if not 10 <= len(password) <= 256:
        raise ValueError("初始密码至少 10 位")
    hashed = generate_password_hash(password)
    with database(True) as db:
        if get(db, "admin") and not reset:
            raise ValueError("管理员已存在")
        put(db, "admin", hashed)
        put(db, "rotate", True)
        db.execute("DELETE FROM sessions")
        audit(db, "local", "初始化或重置管理员")


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    cmd = args[0]
    if cmd == "restore" and DB.exists():
        raise ValueError("恢复需要全新的 ATLAS_STATE 目录")
    init()
    if cmd == "seed":
        hashed = sys.stdin.readline(512).strip()
        if hashed:
            if not re.fullmatch(
                r"scrypt:32768:8:1\$[a-zA-Z0-9]{16}\$[a-f0-9]{128}", hashed
            ):
                sys.exit("不支持的本地密码哈希")
            with database(True) as db:
                if not get(db, "admin"):
                    put(db, "admin", hashed)
                    put(db, "rotate", True)
                    audit(db, "local", "新建测试卷，导入本地管理员密码哈希")
    elif cmd == "ensure":
        with database() as db:
            exists = bool(get(db, "admin"))
        if not exists:
            password = os.getenv("ATLAS_INITIAL_PASSWORD")
            if not password and not sys.stdin.isatty():
                sys.exit("首次初始化必须提供 ATLAS_INITIAL_PASSWORD")
            bootstrap(password or getpass.getpass("ainerops 初始密码："))
    elif cmd in ("init", "reset"):
        bootstrap(
            os.getenv("ATLAS_INITIAL_PASSWORD")
            or getpass.getpass("ainerops 初始密码："),
            cmd == "reset",
        )
    elif cmd == "backup":
        dst = STATE / f"backup-{now()}.sqlite"
        with sqlite3.connect(DB) as source, sqlite3.connect(dst) as output:
            source.backup(output)
            if output.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise RuntimeError("备份校验失败")
        print(dst)
    elif cmd == "restore":
        # Restore into a fresh, stopped instance, never overwrite live state.
        with sqlite3.connect(
            Path(args[1]).resolve().as_uri() + "?mode=ro", uri=True
        ) as src:
            if src.execute("PRAGMA integrity_check").fetchone()[
                0
            ] != "ok" or src.execute("PRAGMA user_version").fetchone()[0] not in range(1, SCHEMA_VERSION + 1):
                raise ValueError("备份校验失败")
            with sqlite3.connect(DB) as dst:
                src.backup(dst)
                dst.execute("DELETE FROM sessions")
                dst.execute(
                    "UPDATE outbox SET state='held' WHERE state IN ('sending','pending')"
                )
    else:
        raise SystemExit("init | reset | backup | restore PATH")


if __name__ == "__main__":
    main()
