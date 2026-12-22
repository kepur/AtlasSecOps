-- 重型离线导入与导出的有界队列。同一时间只运行一项，由后台派出的子进程执行。
-- 导出文件保存在状态目录的 exports 下，按时间和容量清理；此表只保存参数、进度和结果摘要。
CREATE TABLE IF NOT EXISTS heavy_jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 actor TEXT NOT NULL,
 role TEXT NOT NULL,
 kind TEXT NOT NULL,
 args TEXT NOT NULL DEFAULT '{}',
 state TEXT NOT NULL DEFAULT 'queued'
  CHECK(state IN ('queued','running','done','failed','cancelled')),
 attempts INTEGER NOT NULL DEFAULT 0,
 started INTEGER NOT NULL DEFAULT 0,
 finished INTEGER NOT NULL DEFAULT 0,
 checkpoint TEXT NOT NULL DEFAULT '{}', -- 已提交的导入进度，中断后从这里继续
 result TEXT NOT NULL DEFAULT '{}',
 error TEXT NOT NULL DEFAULT '',
 file TEXT NOT NULL DEFAULT '',         -- 空表示没有文件或已清理
 bytes INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS heavy_job_state ON heavy_jobs(state,id);
