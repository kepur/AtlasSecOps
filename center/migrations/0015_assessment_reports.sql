-- 首页检查报告快照：只保存脱敏摘要与逐项状态，不保存请求、证据原文或操作人备注。
-- 明细逐行存放，便于按需分页；删除报告时级联清除。
CREATE TABLE IF NOT EXISTS assessment_reports(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts INTEGER NOT NULL,
 actor TEXT NOT NULL,
 project TEXT NOT NULL DEFAULT '',   -- 空字符串表示全部项目
 revision INTEGER NOT NULL,          -- 生成时的资产配置版本
 version TEXT NOT NULL,              -- 生成时的程序版本
 previous INTEGER NOT NULL DEFAULT 0,
 digest TEXT NOT NULL,
 bytes INTEGER NOT NULL DEFAULT 0,
 summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS assessment_report_scope ON assessment_reports(project,id);
CREATE TABLE IF NOT EXISTS assessment_report_rows(
 report_id INTEGER NOT NULL REFERENCES assessment_reports(id) ON DELETE CASCADE,
 part TEXT NOT NULL,                 -- issues | resolved | gaps | items
 seq INTEGER NOT NULL,
 body TEXT NOT NULL,
 PRIMARY KEY(report_id,part,seq)
) WITHOUT ROWID;
-- 人工确认不再跟踪的旧问题。只对确认时间之前最后一次观察到的问题有效。
CREATE TABLE IF NOT EXISTS assessment_dismissals(
 project TEXT NOT NULL,
 issue_key TEXT NOT NULL,
 actor TEXT NOT NULL,
 ts INTEGER NOT NULL,
 PRIMARY KEY(project,issue_key)
);
