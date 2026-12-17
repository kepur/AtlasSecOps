-- 按项目三档定时扫描调度：每小时(基线高危接口)/每日(CVE 全过)/深度(跨层组合白帽验证)。
-- 每行一个 (project, tier)；默认 enabled=0，须由管理员在界面开启后方自动排程。
CREATE TABLE IF NOT EXISTS scan_schedules(
 project TEXT NOT NULL,
 tier TEXT NOT NULL,               -- hourly | daily | deep
 enabled INTEGER NOT NULL DEFAULT 0,
 interval_hours INTEGER NOT NULL,
 last_run INTEGER NOT NULL DEFAULT 0,
 next_due INTEGER NOT NULL DEFAULT 0,
 actor TEXT NOT NULL DEFAULT '',
 updated INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(project, tier)
);
CREATE INDEX IF NOT EXISTS sched_due ON scan_schedules(enabled, next_due);
