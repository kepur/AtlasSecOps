# 现场盘点与迁移边界 · 2026-12-16

按根目录 v1、10 张现场截图、两张目标与仪表板截图、两份 Python、INI 键名和两个模板核对。新实现放在 center，根目录原件只读。旧文件 SHA-256 基线如下。
3b3d98ad09129a6955e934468ea5c7adfa7d67d9cd3ed4e9bbaacfd20a17a9f5  ../alert_control_bot.py
722f4e78dcc8f10028bf41772f69f94883b05b63996694d41fac212b083a2a06  ../webhook_alert.py
949e75f5a2708535bd50a580f52f0e1c0513063dafd7dc3c65bfead389f9845d  ../templates/group_msg.html
83549f7378a38dc3f1a71a4c8da1746661af6fbd36fb43fab65ec0a3a6783c4b  ../templates/instance_msg.html
7463501b71342f3216cadda52655efdae8426e45dbd926dd0c86adc3f6ebcba8  ../requirements.txt

| 项目 | 现场与本地差异 | 本期决策 |
| --- | --- | --- |
| 消息 | 2022 本地 Flask 旧版 WhatsMate v3，截图使用 Cookie 网关，INI 截图 channel=2 | 仅按现场 v1 网关，默认 WhatsApp 模拟，Telegram Bot API 另配。响应成功字段待联调。截图凭据须轮换 |
| 路由 | 本地 Bot startall 用 3，现场程序 3 已指向被取消渠道，4 实际未启用 Telegram | 0 停、1 Telegram、2 WhatsApp、4 仅保留 WhatsApp。拒绝 3，双发用具名路由。旧 Bot 不能直接切换 |
| 告警 | POST /webhook，UTC+8，group_msg 800 字符，GET /set-channel，现场有额度与重置脚本 | 保留 done，按项目分类与状态分组，持久化后应答。GET 默认关闭，独立机器令牌。旧额度是剩余额度，不能推定日上限 |
| 模板 | 本地缺 idc_msg，旧程序固定 group_msg，instance_msg 未被调用 | 复用分组语义，保留机房标签和实例，内部时间 UTC |
| 数据 | 现场 /usr/local/prometheus 有多个规则文件，截图中 targets 使用 group、idc；Grafana 还有公司、项目、环境、实例等维度 | 只读 API，全 job 的 probe 指标、up、主机负载。导入的目标仅观察，现有告警仍归原系统 |
| 范围 | 本机没有 /usr/local/prometheus、/etc/prometheus，未提供实际 yml、IdP、网关回包、WAF、Nginx 配置或日志 | 无法验证生产版本、进程、端口、启动参数、服务、任务、已生效规则、代理范围、权限、完整调用方、重复周期及 SSO 组。不得推定截图等于运行状态 |

旧代码会写 INI，异常仍可能返回 done，输出消息正文，缺少网络超时和可靠重试，使用调试模式。不要启动原脚本或将原配置、截图加入镜像。上线前另行检查线上基线和收件人。新要求覆盖原 v1 中的三渠道设计。
