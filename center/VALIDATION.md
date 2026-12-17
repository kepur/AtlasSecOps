# 验证记录 · 2026-12-16

## 每个 CVE 探测载荷：Nuclei 模板复用与覆盖率（架构 §5.2）

- 新增 `src/atlasec/cve_poc/payloads/nuclei.py`（Nuclei 模板翻译）与 `src/atlasec/cve_poc/payloads/importer.py`（草稿导入、人工复核落盘、覆盖率统计）；迁移 `migrations/0007_cve_template_import.sql`（`cve_template_drafts`，SQLite v16）。
- 载荷目录支持 `origin/review/lab_regression` 元数据：手写/内置载荷默认视为已复核；导入草稿为 `review.status=draft`，`catalog.payloads_for_cve(approved_only=True)` 与 `verification_plan` 只使用已批准载荷，草稿即使被手工放入 `payloads/` 也不会被计划/执行；`integrity_report()` 对结构化 YAML 走目录校验（OOB 检查限定在请求面，签名可引用响应中的 URL）。
- 翻译器只接受只读 GET/HEAD/OPTIONS、无请求体、无攻击载荷列表、无 interactsh OOB、无 flow 的模板；支持 raw（含 `@timeout` 注解）与结构化请求、status/word/regex/简单 dsl、`content_type`/`location`/`set_cookie` 头部 part、`all/any` 复合匹配；非法模板按原因跳过并计数。
- 复核门禁：`POST /api/cve-poc/import/review` 批准需 `lab_status=passed` 或 `not_applicable`+说明，批准后写入 `cve_poc/<CVE>/payloads/*.yml`、补齐标准目录并登记 `_index.yml`；拒绝不落盘；同一草稿不可重复复核。
- 接口：`GET /api/cve-poc/coverage`、`GET /api/cve-poc/import/drafts`、`POST /api/cve-poc/import/nuclei`、`POST /api/cve-poc/import/review`；RBAC 白名单允许管理员/安全分析员导入与复核、审批人复核，viewer 只读；`/api/cve-poc` 与 `/api/v3/overview` 增加每 CVE `payload_approved`。
- 前端「企业架构 v3 → 复现与验证」新增模板复用与覆盖率面板（缺口表、待复核草稿、批准/拒绝、导入表单）；`tests/ui.cjs` 增加覆盖率与导入表单断言并通过。
- 新增 `tests/test_cve_nuclei_import.py` 8 项：只读 raw/dsl 模板翻译与安全标记注入；非只读/请求体/攻击列表/interactsh/flow/敏感头/硬编码主机/未知变量/复杂 dsl/破坏性路径/负向匹配器均拒绝；复合匹配语义；导入草稿、去重、dry-run 与 CVE 过滤；复核门禁（缺靶场回归拒绝、批准落盘与索引登记、完整性校验、计划允许、注入桩执行命中 observed、重复复核拒绝）；拒绝与草稿不可执行；覆盖率优先级（SBOM 命中 → KEV → 高 EPSS → 其余）及 API 权限/端到端。
- 真实数据实测：对 nuclei-templates `http/cves`（commit `4b0b1b19`，4893 个模板）扫描：可翻译 1255 个 CVE、1456 条草稿；跳过原因主要为 `flow_unsupported` 1125、`method_POST` 1025、`interactsh_oob` 505、`dsl_unsupported` 374、`template_variable` 127、`attack_payloads` 89、`validation` 80 等；1456 条草稿已导入本地 `state/atlas.sqlite`（待人工复核，未自动批准）。
- 全量 Python 测试 226 项通过；`tests/ui.cjs` 通过；`node --check static/*.js`、`compileall` 通过。
- 未执行：人工复核批准真实 Nuclei 草稿；真实目标探测（测试均注入桩发送器）；L3 靶场回归自动化。

## 每个 CVE 对应的探测载荷（L2 只读探测）

- 新增 `cve_poc/CVE-2016-2183/payloads/detect-tls-weak-cipher.yml`（TLS ClientHello 弱套件枚举）与 `CVE-2021-41773` 完整复现目录及 `payloads/detect-path-traversal.yml`（Apache 2.4.49 只读路径遍历检测）；索引新增 `CVE-2021-41773`。
- 新增 `modules` 侧 `cve_poc/payloads/catalog.py` 与 `scanners/cve_probe.py`：加载/校验每 CVE 载荷、无 YAML 时由 `detect/probe.yml` 自动合成、渲染 `{{token}}/{{marker}}/{{target}}`、L2 只读门禁、`observed` 候选判定（不自动确认）、限量限速与每次请求前重验授权；数据库迁移 `migrations/0006_cve_probe.sql`（SQLite v15）。
- 新增接口：`GET /api/cve-poc/payloads`、`POST /api/cve-poc/probe/plan`、`POST /api/cve-poc/probe/execute`、`GET /api/cve-poc/probe/runs[/<id>]`；`/api/cve-poc` 与 `/api/v3/overview` 增加每 CVE 载荷数量；`/api/cve-poc/plan` 返回对应载荷列表。
- 前端「企业架构 v3 → 复现与验证」新增每 CVE「探测载荷」查看、计划生成与确认执行；`tests/ui.cjs` 覆盖载荷列表加载。
- 新增 `tests/test_cve_probe_payloads.py` 13 项：每个索引 CVE 均有校验通过的载荷；渲染替换安全标记与目标；校验拒绝缺标记/外网 OOB/破坏性命令/非只读方法/敏感头/非安全 L2；无 YAML 时合成 HTTP/TLS 载荷；完整性报告标记非法载荷定义；API 列表/过滤/计划/权限/缺 confirm/越界目标；注入桩发送器验证 HTTP 与 TLS 探测携带安全标记、命中记 `observed`、修复后 `not_observed`、异常记录、载荷过滤、`max_requests` 上限与请求前撤销即停。
- 全量 Python 测试 218 项通过；`tests/ui.cjs` 通过；`node --check static/*.js`、`compileall` 通过。
- 未执行：向真实授权目标发送真实探测请求（测试全部使用注入桩发送器）；L3 PoC 载荷与隔离靶场执行；真实 24 小时容量长跑。

## 后台页面合并、CDN 地址池与请求记录策略

- 页面合并后，原证书、报表、通知路由、系统记录、接口测试和隔离验证地址跳转到新位置，由 `tests/ui.cjs` 覆盖。该测试还检查指标点击、目标筛选、域名详情关联、无数据视图隐藏与调试记录开关。
- `tests/test_cdn_pools.py` 覆盖各厂商返回格式、私网与过宽网段过滤、失败保留上次结果、骤减拒绝、故障合并计次、调试到期恢复及总览关联数据。
- 在本机隔离实例实际请求了厂商官方接口。EdgeOne 接口返回停用公告与 `0.0.0.0/0`，内容被丢弃，已移出自动来源。
- 浏览器在 1440、1024、768、375 像素宽度遍历全部页面与标签，未发现页面级横向溢出或脚本错误。「交付与探测」只检查了默认标签。隔离实例使用模拟域名与本机 HTTPS 服务。
- 未执行：对真实业务域名的扫描；真实 CDN 域名的厂商识别；用户现有 Docker 实例的升级。

## 漏洞检测、复现与复测 v1 交付（AT-01 ～ AT-12）

- 新增 `tests/test_delivery_v1.py` 13 项，覆盖：AT-01 500 行导入预览计数与预览令牌绑定、保存并开始扫描与任务追踪、暂停/恢复/取消/重试；AT-02 按层/单项选择仅执行所选范围；AT-03/04/05 XFF 指标、无样本不误报、重复导入去重、IP-01～IP-09 与六类组合禁止结论、无编号单列；AT-07 CVSS 原始信息与「未评分」、P0 优先级原因、排除/未知原因、快照差异、自定义策略缺陷与历史；AT-08 V-01～V-08 用例卡版本递增、从发现点复测、上下文差异、证据缺失判「复测不完整」、处置状态机与例外校验、覆盖率；AT-06/10 两项目隔离、请求脱敏与两视图、关联校验、四类导出 json/csv/html/jsonl、SHA-256 与导出审计；AT-11 调度与授权撤销停止、通知生命周期分类合并、限额预算、保留期清理与磁盘状态；AT-12 验收清单 12 项与容量分档（短时本地/隔离运行，24 小时未达标明确标出）。
- 真实探测通过注入桩发送器验证：无授权 403、缺 confirm 400、计划/执行校验、重复执行拒绝、反射仅记待确认、应用日志匹配才确认、遇内网地址立即停止、授权在请求前撤销即停、业务域名模式拒绝私网并绑定已登记资产；验证环境未向真实 CDN 节点或业务域名发送请求。
- 前端新增第 14 个导航「交付与探测」（`static/delivery.js`，8 个页签），既有页面补充任务/专项报告/可解释匹配/复测处置/请求导出/真实探测入口；`tests/ui.cjs` 覆盖页签加载、导入预览、导出链接与探测/复测/调度表单，既有断言保持通过。
- 全量 Python 测试 205 项通过；`tests/ui.cjs` 通过；`node --check static/*.js`、`compileall`、`gunicorn --check-config app:app`、`bash -n deploy/*.sh`、`docker compose config -q` 通过；`tests/benchmark.py` 离线基准与 `--acceptance` 容量验收（短时档）运行通过。
- AT-12 容量验收新增 CLI：`PYTHONPATH=src python3 -m atlasec.modules.delivery.capacity --tiers 100,300,500 --hours 24`（隔离状态目录执行，产物复制到 `state/capacity/`），`tests/benchmark.py --acceptance` 同样调用该流程并明确列出未达标档位与原因。
- 未执行：向真实 CDN 节点或业务域名发送真实探测请求（验证环境全部使用注入桩发送器）；真实应用日志与授权决策源对接；目标机器 100/300/500 资产、最高档持续 24 小时容量长跑（验收页会明确标出该档未满足）。

## IP-10 项目级批量真实链路防伪造 IP 核验

- 新增 `modules/cdn_xff/batch_verify.py` 与 `POST/GET /api/cdn-xff/batch-verify`，并在「企业架构 v3 → 边界评估」新增批量核验面板。
- `tests/test_v3_xff_probe.py` 新增 4 项批量用例（共 15 项通过）：一次运行覆盖项目内域名，逐域名输出 `verified` / `insufficient` / `not_covered` / `skipped`；CNAME 规范名与官方 CDN 厂商识别、真实 CDN 节点选择与 Host/SNI 绑定；应用日志确认采信 + 决策证据确认访问决策受影响；仅响应反射或无应用证据记为证据不足；缺 DNS 或不在官方地址池记为未覆盖；无授权/撤销/过期/环境不符/越界/超限/超预算均跳过；`dry_run` 不发送请求；基线响应差异只记疑似；内部地址停止整批并脱敏；结果不含原始 IP；仅实际发送请求的域名 `counts_as_real_chain=true`，解析归属/历史日志/离线回放不计入；API 权限与最近结果查询、`v3/overview` 汇总通过。
- 全量 Python 测试 191 项通过；`tests/ui.cjs`、`node --check static/v3.js`、`compileall`、`gunicorn --check-config` 通过。
- 未执行：真实 CDN 节点/业务域名批量探测；真实应用日志与授权决策源对接；真实项目 100/300/500 域名容量验收（AT-12）。

## 伪造 XFF 主动探测（授权门禁 + 官方 CDN 节点绑定 Host）

- 新增 `tests/test_v3_xff_probe.py`（11 项）：授权缺失/越界/撤销/过期均 fail-closed；节点必须位于官方 CDN 地址池且为公网地址；显式节点去重与每批上限；资产监控解析 `dnsAnswers` 选择节点；计划仅 GET、路径与探测头白名单校验；执行必须 `confirm=true` 且重新校验授权（计划后撤销即拒绝、篡改目标/节点即拒绝）；批量请求绑定目标 Host、按节点×探测头发送并限速；响应反射仅判 `xff_reflection_candidate`（inferred），应用日志比对一致才判 `xff_spoofable`（observed）；响应头/正文出现内网或云元数据地址立即停止整批并脱敏；发送异常只记录不抛出。
- API 用例覆盖角色权限（viewer 403、security_analyst 未授权 403、生成计划 200、缺 confirm 400），执行通过注入桩发送器验证，未发起真实网络请求。
- 全量 Python 测试 186 项通过；`tests/ui.cjs` 通过；`node --check static/v3.js` 通过。
- 未执行：向真实 CDN 节点或真实业务域名发送伪造头探测；真实应用日志比对。

## 后台共享脚本与隔离证据核对

- 按 `index.html` 真实脚本顺序逐个在 jsdom 加载，使用 Flask 测试客户端。验证有数据的漏洞情报页、9.8 分与 0 分、项目筛选、请求日志、报表、IP 核验、接口测试、组合选择、无授权提示、报告导入与逐项复核。
- v3 测试 51 项通过，覆盖失效授权、目标端口、越权、伪造结论、无效目录、六个类别组合、补证与重复复核。全量 165 项中 154 项通过，11 项因本环境禁止监听回环端口未运行完成。
- 使用现有 SQLite 的临时副本从 v12 升至 v13 并重复初始化。8 张业务表行数不变，完整性与外键检查通过。Docker Compose 配置有效。当前环境无法访问 Docker 套接字，未重建运行中服务。

## 自定义健康检查路径与 404 判定

- 临时 SQLite 与模拟 HTTP 响应验证了路径授权、批量更新、路径切换后的样本隔离，以及 404 的展示、可用率、日志、告警和恢复。使用模拟连接运行 Worker，核对 `/`、`/health`、`/version.txt` 的定期请求与记录一致。未请求真实站点。
- jsdom 对接 Flask 测试客户端，已验证自定义路径、404 显示在线、待处理列表不出现该实例以及详情页修改路径。
- 本轮 160 项 Python 测试中 149 项通过。11 项依赖本地监听的测试因环境禁止绑定端口未能运行。Docker Compose 配置检查通过，运行中的容器未更新。

## 技能组合复现与双渠道通知

- 临时 SQLite 和 Flask 客户端覆盖 v11 升级至 v12、重复初始化、旧渠道禁用、历史投递保留、预设与自定义组合、证据隔离、只读权限和前后两次状态对比。
- jsdom 与 Flask 联调覆盖周报渠道选择、添加和排序步骤、查看历史、重复回放及预设链。未做外部投递或目标请求。
- 运行环境禁止监听本机端口，完整测试中 11 个依赖回环服务的用例无法执行。Docker Compose 配置检查通过，当前环境无法连接 Docker 守护进程，运行中的容器未更新。

## 后台界面改造、实时进度与请求明细

在本机临时 SQLite、回环模拟站点和真实浏览器中执行。未访问真实业务域名、未发送真实告警、未改动运行中的 Docker 容器。

| 验证内容 | 结果 |
| --- | --- |
| 闪烁：扫描约 20 秒期间监听页面节点。改造前容器重建 35 次、空白占位 11 次、移除节点 125 个。改造后空白 0 次、移除节点 3 个，扫描区域始终是同一节点 | 通过 |
| 静默刷新：13 个导航页各触发一次，空白 0 次、高度不跳动、每页移除节点不超过 2 个 | 通过 |
| 分层扫描（单个、批量、停止、冷却期拒绝、未授权跳过）、首页检查、对比复测 | 通过 |
| 接口采样 10 次、主动验证的注入与 IP 伪造：实时进度、判定回填、明细与 JSONL 导出 | 通过 |
| 脱敏：模拟站点返回的会话值、密钥文件内容、登录凭据与令牌在数据库和接口中命中 0 次 | 通过 |
| 14 个页面与全部标签、50 余个弹窗，1440 px 与 375 px 宽度：无脚本错误、无横向溢出 | 通过 |
| 全量 Python 测试（新增 `test_scan_progress.py` 12 项、`test_v3_worker.py` 1 项） | 139 项全部通过 |
| `tests/ui.cjs`（新增扫描进度、请求详情、刷新不重建、v3 标签断言）、`node --check static/*.js` | 通过 |

未执行：真实域名扫描、真实告警投递、Docker 镜像重建与容器内回归。

## 企业架构 v3 落地（目录重构 + 分级门禁 + 新增能力）

本轮在本地临时 SQLite 与 Flask 测试客户端执行，未访问真实业务域名、未发送真实告警、未改动运行中的 Docker 容器、Prometheus 或 Nginx 配置。

| 验证内容 | 结果 |
| --- | --- |
| 目录重构：`src/atlasec/`（`core`、`modules`、`scanners`）与根目录兼容 shim；重构后原有测试全量回归 | 通过 |
| 数据库 v11：`migrations/0001_v3_platform.sql` 与 `schema.sql` 同步，`apply_migrations()` 幂等、`backup_to()`、`manage.py restore` 版本 1–11 校验 | 通过 |
| `test_v3_core.py`（17 项）：RBAC 与角色映射、L1/L2/L3 门禁、越权目标拒绝、L3 双人审批与自批拒绝、引擎注册表 fail-closed 降级与能力选择、任务契约/归一化、沙箱计划与环境校验、CVE 库结构与 payload 安全标记、组合链结论、调度器租约/退避 | 通过 |
| `test_v3_platform.py`（16 项）：多级发现（软 404、拦截页分类、候选 `unreviewed`）、CDN/XFF 边界与目录来源、Cloud Armor CRS 矩阵、双栈/DNS/ICMP/TLS 评估、API Lab 双身份差异、告警/周报模板与双渠道限制、离线组合回放、导出器指标、AI 辅助脱敏/Schema/审核、v3 API 与角色权限（viewer 403 / security_analyst 200 / admin）、周报 API 与 `/metrics` 合并 | 通过 |
| `test_v3_worker.py`（13 项）：周报配置校验与周期计算、到点入队且同周期不重复、渠道未启用跳过、旧渠道拦截与历史配置兼容、Scanner 任务门禁重校验与 `rejected`/`import_only`/`awaiting_executor`/环境不安全/执行成功与异常/残留 running 回收、Campaign 授权撤销/超时/作用域变化守卫 | 通过 |
| Worker 冒烟（`tests/worker_smoke.py`，独立进程启动 `worker.py` 并验证单实例、版本确认、模拟投递、备份恢复） | 通过 |
| 安全修复：`_matches` 白名单绕过（IPv4 端口剥离为空串）、`mask_ip` IPv6 压缩、`redact_text` Bearer 令牌脱敏 | 通过（含回归用例） |
| 全量 Python 测试（`PYTHONPATH=tests .venv/bin/python -m unittest discover -s tests -p "test_*.py"`） | 126 项全部通过 |
| `tests/ui.cjs`（jsdom 对接 Flask 测试客户端，含新增第 13 个导航「企业架构 v3」） | 通过 |
| `node --check static/*.js`（含 `v3.js`、`app.js`）、`compileall src/atlasec app.py manage.py worker.py`、`.venv/bin/python -m gunicorn --check-config app:app` | 通过 |
| `Dockerfile`、`.dockerignore`、`deploy/install.sh`、`deploy/build-bundle.sh` 同步 `src/`、`migrations/`、`cve_poc/`、`repro_labs/` | 已修改（未构建镜像、未重启容器） |

未执行 / 未验证：真实浏览器渲染验收；Worker 未注入隔离执行器（主动任务停在 `awaiting_executor`）、未做真实消息投递、AI 真实模型调用、L3 靶场实跑与 `cve_poc` 实测；生产数据源与真实域名验证。以上保持未验证。

## XFF 核验、分级可信代理与离线复算（v9 增量）

本轮在本地临时 SQLite 与 Flask 测试客户端执行，不访问真实业务域名、不发送告警、不改动运行中的 Docker 容器或 Prometheus / Nginx 配置。

| 验证内容 | 结果 |
| --- | --- |
| `test_xff_evidence.py`（9 项）：1,948 行分批导入/重复导入、Elastic `_source`/`fields`/hits、错误行号、来源分离、缺失与非法字段 | 通过 |
| 可信代理策略：项目/环境/入口作用域、版本递增、替换与同优先级重叠及更窄范围冲突提示、预览不落库、撤销回退、非管理员拒绝 | 通过 |
| 五类独立结论与第 4.4 节六类证据组合：回环+403+上游空值、200 缓存命中、应用 403、地址不一致无决策、策略预期拒绝且错误地址放行、合法内部跳点 | 通过 |
| 同编号证据冲突并列保留并双向降级待复核；内容相同重复导入不增事件；无编号事件单列；分来源统计；筛选与分页 API；越界分页返回 400 | 通过 |
| 字段映射覆盖与预览、未知映射字段返回 400 | 通过 |
| 离线复算：策略变更后重算、保留原始判定 `prior`、仅用脱敏证据、更细前缀/旧记录要求重新导入并保留旧结果、作用域策略变更复算、复算运行记录、角色权限（viewer 403 / security_analyst 200） | 通过 |
| 脱敏校验：库内 `raw_meta`/`detail` 与导出均不含原始 IP，仅含地址类别、/24 或 /48 掩码桶与项目隔离别名 | 通过 |
| `reports.py` CSV 导出包含五类结论、分来源、无编号单列、策略版本与复算标记 | 通过 |
| 其余 Python 测试模块（access、center、intel、lab、projects、security、sources、requirements_v1、atlasec CLI） | 通过 |
| `tests/ui.cjs`（jsdom 对接 Flask 测试客户端）：登录、项目、报表、9 个监控视图、XFF 导入预览、五结论列、策略面板与规则自测 | 通过 |
| `node --check` 检查 `static/*.js`（含 `xff.js` / `security.js` / `intel.js` / `app.js`） | 通过 |
| Docker 镜像重建与联动编排重启（`compose.yaml` + `compose.connected.yaml`） | 通过（`web` healthy，127.0.0.1:4186 返回 `HTTP/1.1 200 OK`，`worker` Up） |
| `atlas-secops:local` 容器内全量单元测试（`python -m unittest discover -s tests -v`） | 81 项全部通过（22.033s） |

### AT-12 容量压测实测（容器 `atlas-secops:local` 内运行 `tests/benchmark.py`）

| 目标规模 | Sync 中位数 / 最大 (ms) | `/api/state` 中位数 / 最大 (ms) | XFF 500 条导入 (ms) | SBOM 匹配耗时 / 命中数 | 状态响应大小 (bytes) | DB 体积 (KiB) | 峰值 RSS (MiB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 100 | 12.25 / 24.07 | 2.47 / 2.70 | 15.32 | 1.73 ms / 100 | 44,069 | 672.0 | 54.8 |
| 300 | 32.07 / 39.43 | 4.04 / 4.28 | 41.34 | 4.60 ms / 200 | 129,584 | 1,528.0 | 56.6 |
| 500 | 53.35 / 60.45 | 6.07 / 6.72 | 69.05 | 7.07 ms / 200 | 215,100 | 2,864.0 | 60.7 |

未执行：真实浏览器渲染验收、生产数据源与真实域名验证、真实告警投递。以上保持未验证。

测试在 macOS arm64、Python 3.12 的隔离目录执行。1.1 版本单元测试通过 24 项。使用本地缓存的 PyYAML 6.0.3 复跑通过。原有两个 Python 文件、两个模板及 requirements.txt 的 SHA-256 与盘点记录一致。未切换、访问或修改生产监控，未给真实群发送消息。

| 验证内容 | 结果 |
| --- | --- |
| 本地登录、首次修改、退出、模拟签名代理、未知组拒绝、只读角色 | 通过 |
| 告警分组、跨项目映射、恢复、静默、分片、模拟投递、失败重试、日限额、机器鉴权 | 通过 |
| 静态 YAML、去重、版本校验、回滚、批量启停、删除、重启、标签覆盖 | 通过 |
| 模拟 HTTP 200 / 302 / 503、超时、DNS、TCP、证书过期、域名不符、链失败、越权地址拒绝 | 通过 |
| 多 job、同名实例、采集失败与业务失败区分、敏感参数掩码、额外探测指标 | 通过 |
| 代理链异常、资产范围校验、疑似到确认到修复、自批拒绝 | 通过 |
| 独立进程启动、第二个 Worker 互斥、版本确认、模拟出队、在线备份与新目录恢复 | 通过 |
| jsdom 27.0.1 运行页面脚本，对接 Flask 测试客户端，登录、换密、导入、编辑、七模块切换、发现清单审核、双渠道与详情 | 通过。无真实浏览器渲染验收 |
| Ruff、Node 语法、启动脚本语法、Gunicorn 配置、Compose 配置 | 通过。Docker 守护进程不可访问，未构建或启动容器 |

## 1.4 请求链路审计

46 项单元测试通过，包含跨项目隔离、自动与手工来源分离、状态码和接收证据区分、重复与冲突、权限和批次校验、时间窗口及 CSV。jsdom 对接 Flask 测试客户端验证手工导入和 9 个监控页签，离线示例使用 6 条模拟请求的日志摘要。独立 Worker、备份与恢复、Gunicorn 及两种 Compose 配置检查通过。未发起真实请求测试或接收生产日志。执行环境无权访问 Docker 套接字，未重建容器。

## 1.3 漏洞情报库

39 项单元测试通过。新增覆盖无编号预警补录 CVE 和合并、权限、非法公告地址、关联评估、重复报告、回滚、历史报告迁移、模拟三源数据合并、评分和撤回、分页游标、异常响应保留旧数据、项目范围及 KEV 提醒去重。jsdom 对接 Flask 测试客户端跑通九个模块，包括新增预警、关联评估、未关闭筛选。Worker 独立进程、模拟通知、在线备份和恢复验证通过。

执行环境对三个公开源的直接访问均返回连接错误，未完成真实同步验证。未访问生产服务，未给真实群发送通知。Docker 套接字权限受限，仅检查 Compose 配置，未更新运行中的容器。

## 1.2 项目与报表

31 项单元测试通过。其中 7 项新增用例覆盖项目持久化、500 行批次、无效行原子回退、跨项目去重范围、项目周期调整、版本冲突、单站及批量授权与撤回、未授权拒绝、旧任务失效、数据库升级、重放去重、跨项目汇总、CSV 公式防护、复核权限。Worker 独立进程、在线备份、还原和模拟通知复测通过。Node 语法、Ruff、Gunicorn 配置、两个启动脚本及两种 Compose 配置检查通过。

通过 jsdom 运行前端和 Flask 测试客户端，验证登录、首次改密、创建项目、域名备注、单条转批量、重复跳过、项目报表、风险筛选、八个监控页签、发现、路由和详情。离线示例从同一套报表渲染代码生成，使用临时数据库中 3 个模拟域名、180 个分钟样本和 36 条模拟事件。没有把示例写入实际服务。

孤立样本测试中，500 个模拟域名、每站 60 条分钟流量，近 1 小时报表 API 读取 10 次，中位 46.46 毫秒，最大 80.58 毫秒，测试进程峰值 79.5 MiB。Prometheus 模拟向量 500 个目标加 1 台主机的 10 轮复测，同步中位 53.93 毫秒，状态 API 中位 6.75 毫秒。未测满 7 天流量库和生产机器负载。

本次执行环境被拒绝访问本机 Docker 套接字，未重建运行中的容器，也未在真实浏览器验收新版布局。未连接生产 WAF、真实业务域名、网关或通知群。需在现有项目目录运行 ./docker-start.command 应用更新。

## 1.1 数据源回归

新增 7 项测试覆盖三种模式、管理员权限、来源授权、API 令牌隔离、静态文件与在线清单合并、文件越界、失败快照保护、过期请求、独立可用率和节点标识。单独启动 Worker 验证了自动读入临时配置、版本确认和不自动登记。新卷哈希初始化逻辑在临时 SQLite 验证通过。隔离与联动 Compose 均通过 config 检查。镜像构建受本机 Docker 套接字权限限制，未完成容器联调。

1.1 最新 10 轮离线复测，500 目标加一台主机，生成向量和入库中位 270.83 毫秒，读取 API 中位 26.66 毫秒，测试进程峰值 66.6 MiB。工作站负载未固定，与下方初版结果有波动，均不能代替生产实测。

## 初版离线负载

每档生成 10 轮样本，每个目标 11 条探测与采集数值加一条可用率，另加 1 台主机。结果为同一 Python 测试进程的本地运行数据，内存为该进程峰值，不能等同于生产整机占用。

| 目标数 | 生成向量、整理和 SQLite 同步中位数 | 状态 API 中位数 | 状态响应 | 峰值 RSS |
| ---: | ---: | ---: | ---: | ---: |
| 100 | 11.03 ms | 2.57 ms | 43,117 B | 52.3 MiB |
| 300 | 31.66 ms | 4.83 ms | 128,517 B | 56.9 MiB |
| 500 | 51.92 ms | 6.29 ms | 213,917 B | 63.0 MiB |

本轮没有包含真实网络、Prometheus 计算、长期历史写入、并发在线用户、页面绘制或整机压力。没有完成 24 小时稳定性验证。该执行环境拒绝本地端口监听，浏览器未能启动，线上 API、实际 IdP、网关 Cookie 和成功响应、接收群与代理 CIDR 均未验收。生产建议先用只读数据和模拟投递旁路验证，不直接替换现有告警服务。

## 复跑

在 center 目录安装依赖后运行以下命令。界面测试需另备 Node 22 和 jsdom 27.0.1，生产运行不需要 Node。

```bash
python3 -m unittest discover -s tests -v
PYTHONPATH=. python3 tests/worker_smoke.py
PYTHONPATH=. python3 tests/benchmark.py
node tests/ui.cjs
node --check static/app.js
python3 -m gunicorn --check-config app:app
docker compose config -q
```

