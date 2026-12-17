# AtlasSecOps · 单机监控与告警中心

本期实现项目化监控后台、只读 Prometheus 面板、独立授权检查、两条通知通道及只读安全复核流程。现场差异见 [COMPATIBILITY.md](COMPATIBILITY.md)，验证范围见 [VALIDATION.md](VALIDATION.md)。原有 Prometheus、Blackbox、Alertmanager、Grafana、旧脚本和配置都保持原状。

## 后台页面

- **监测**　「监控总览」合并了原来的总览、数据报表和证书页。点击指标、图表、目标或 CDN 名称会打开对应的列表或详情。「项目与域名」管理资产。「告警与通知」包含告警事件、投递记录和通知设置。
- **安全**　「分层扫描」「接口与防伪造」「漏洞情报库」。接口请求记录、防伪造核验、可信代理、CDN 地址池、接口测试和隔离验证在同一页切换。
- **平台**　「系统与采集」「企业架构」「交付与探测」。

请求链路、业务流量、拦截与封禁、接口测试、隔离验证等视图只在收到数据或完成登记后显示。未接入的功能列在「系统与采集 → 可选接入」，附接入说明。旧页面的书签会自动跳到新位置。

## CDN 地址池

Cloudflare、Akamai、Fastly、CloudFront、Imperva、Gcore、Bunny、CDN77、KeyCDN、CacheFly 的网段取自厂商公开接口，无需令牌，每 12 小时更新，可在「接口与防伪造 → CDN 地址池」手动更新、查询 IP 归属或停止信任某个厂商。健康检查连接到的节点属于哪家厂商，就把那家的网段计入该域名的可信代理。更新失败或网段骤减时保留上次结果。

腾讯云 EdgeOne 的公开接口已于 2026-07-31 停止服务，阿里云、华为云、网宿与 Azure 没有免令牌的固定接口。这些厂商的网段需在「可信代理」策略中填写。

连接版 Compose 默认开启更新，隔离版默认关闭。`ATLAS_CDN_POOLS=0` 可关闭全部地址池请求。

## 请求记录方式

默认只记录失败的检查与安全扫描请求。同一故障连续出现时合并为一条并计次，恢复后标记恢复时间。成功的定期检查不写入记录，可用率与耗时照常统计。需要排查时，管理员在「接口与防伪造 → 请求记录 → 记录方式」开启调试，可选 1 小时、24 小时、7 天后自动恢复，或手动关闭。手动检查始终留存，成功的手动检查只在「全部记录」中显示。

## 自定义健康检查

进入「项目与域名 → 编辑」，在「健康检查路径」中填写后端的 `/health`、前端的 `/version.txt` 或其他同域路径。未设置时请求 `/`。批量导入可以指定统一路径，已有资产可勾选后通过「定期检查」批量设置。编辑已授权路径需要管理员权限。

定期检查和「立即检查」以指定路径发送 GET，保留原始 HTTP 状态码。2xx 与 404 计为在线，404 仅说明服务器有响应，无法证明该路径存在或业务功能正常。其他状态、超时和 TLS 失败沿用原判定。可用率与耗时按路径分别统计，历史样本保留原始判定。外部 Prometheus 指标和独立接口测试沿用原规则。保存域名不再自动启动全局扫描。

## 一键核验

- 在「接口与防伪造 → 防伪造核验」点击「一键核验全部域名」。选择项目或域名后也可以只核验当前范围。结果优先显示应用地址偏差、策略放行冲突等待复核项，点击「查看日志」回到该域名的近 7 天记录。
- 本地核验读取最近一次健康检查的解析快照与已入库日志。升级后的下一轮已授权检查开始记录系统解析器返回的公网地址和规范名，最多保留 64 个去重地址。规范名仅作 CNAME 线索，不能还原完整别名链。快照、响应头和项目登记节点匹配结果不会单独改变可信代理配置。
- 「企业架构 → 复现与验证」的「一键核验」自动匹配台账中的有效授权。未匹配的资产单独列出原因。健康检查授权不替代台账授权。核验仅读取已有证据，未执行真实链路验证，待办见[扫描需求 IP-10](../AtlasSecOps_Scan_Requirements_v1.md#待实现功能)。

## CVE 组合与人工复核

管理员可以在「漏洞情报库」勾选 1 至 8 条未撤回的 CVE，点击「隔离报告」。也可以从「企业架构 → 复现与验证」选择风险类别组合。每个组合都单独列出需要核对的证据。

1. 在「授权与任务」中选择或登记有效的 `lab` 授权。目标使用具体主机，端口与授权记录保持一致。
2. 确认前可以附加脱敏 JSON 报告。点击「填入报告格式」查看当前组合的字段。报告编号和证据编号只填内部引用，不放原始请求、Cookie 或密钥。
3. 点击「确认并开始核对」。系统离线比对报告和同项目的 lab 资产历史证据。缺少记录会标明原因，可补充报告并重新核对。系统不会启动远程任务。
4. 管理员或审批人查看证据，填写复核依据，可退回补证、排除或完成复核。只有明确勾选、状态为已观测且有证据编号的 CVE 才记为人工确认。结论只适用于本次隔离验证，生产资产状态保持不变。

## 技能组合复现与通知渠道

- 在「企业架构 → 复现与验证」选择预设链，或从基线、XFF 日志、复测、已导入的 Nuclei 和 ZAP 报告、边界评估及 CVE 影响记录中选择 2 至 8 个步骤。选择已有资产后开始回放。每步显示证据编号、时间、状态和说明。历史记录支持用最新证据重新回放，原结果保留。
- 回放只读本地证据，不调用扫描引擎或发送目标请求。缺失记录显示为未测试。边界评估只有关联资产后才会保存结论供后续使用。
- 告警和周报只支持 WhatsApp 与 Telegram。在「告警与通知 → 通知设置」设置默认渠道和规则，再到「企业架构 → 发布与配置」勾选周报接收渠道。周报只向已勾选且已设为默认的渠道入队。
- 升级前备份本地数据库。启动时自动升级到最新版本（v16），保留历史投递记录，停用不支持的待发任务。

## 1.11 每个 CVE 对应的探测载荷（L2 只读探测）

为 CVE 复现库中的每个 CVE 增加结构化探测载荷（`cve_poc/<CVE>/payloads/*.yml`，无 YAML 时由 `detect/probe.yml` 自动合成），由 `atlasec/cve_poc/payloads/catalog.py` 加载校验、`atlasec/scanners/cve_probe.py` 生成计划并执行；数据库自动迁移至 v15（新增 `migrations/0006_cve_probe.sql` 的 `cve_probe_runs` / `cve_probe_requests`，升级前请备份）。

- 载荷类型：`http_probe`（只读 GET/HEAD/OPTIONS）与 `tls_probe`（仅 TLS ClientHello 握手枚举套件），全部携带 `atlasec-{{token}}` 唯一安全标记；L2 禁止外网 OOB、敏感头、破坏性命令与非只读方法。
- 接口：`GET /api/cve-poc/payloads`（可按 `cve_id` 过滤）列出每个 CVE 的载荷与校验结果；`POST /api/cve-poc/probe/plan` 生成带随机标记的渲染载荷计划；`POST /api/cve-poc/probe/execute` 在 L2 `detect` 授权台账 + 显式 `confirm=true` + 每次请求前重验授权 + 限量限速下发送只读探测，命中只记 `observed` 候选，不自动确认；`GET /api/cve-poc/probe/runs[/<id>]` 查看运行与逐请求证据（不存原始响应体）。
- 前端「企业架构 v3 → 复现与验证」新增每 CVE 的「探测载荷」查看、计划生成与确认执行入口。
- 示例 CVE：`CVE-2016-2183`（TLS 弱套件枚举）与 `CVE-2021-41773`（Apache 2.4.49 只读路径遍历检测），均仅 L2 非破坏检测，`poc_available: false`。

### 1.11.1 Nuclei 模板复用、人工复核与覆盖率（架构 §5.2）

按架构 §5.2「以复用已核验的开源规则（Nuclei 模板等）+ 人工复核 + 靶场回归为主，AI 与代码不自动生成利用 payload，不为凑数造无意义脚本」，新增模板导入与复核链路（数据库自动迁移至 v16，`migrations/0007_cve_template_import.sql` 新增 `cve_template_drafts`）：

- **模板翻译**（`src/atlasec/cve_poc/payloads/nuclei.py`）：读取本地 `projectdiscovery/nuclei-templates`（MIT）目录，从 `info.classification.cve-id` 提取 CVE；只接受只读 `GET/HEAD/OPTIONS`、无请求体、无 `payloads/attack` 攻击列表、无 `interactsh` OOB 回调、无 `flow` 编排的模板；把 `status/word/regex/简单 dsl` 匹配器翻译为探测匹配语言（支持 `all/any` 复合条件、header/content_type 匹配、大小写忽略）；强制注入 `atlasec-<token>` 安全标记。无法安全翻译的模板按原因计数跳过（如 `flow_unsupported`、`method_POST`、`interactsh_oob`、`attack_payloads`），不会生成替代脚本。
- **草稿与人工复核**：`POST /api/cve-poc/import/nuclei`（`source_dir` 可空，默认 `state/nuclei-templates/http/cves` 或 `ATLAS_NUCLEI_TEMPLATES`；`dry_run` 仅统计）把可翻译模板写入 `cve_template_drafts` 草稿表，草稿不进入复现库、不可执行。`GET /api/cve-poc/import/drafts` 查看草稿；`POST /api/cve-poc/import/review` 由管理员/安全分析员/审批人批准或拒绝：批准必须记录靶场回归结果（`lab_status=passed`，或 `not_applicable` 且填写复核说明），批准后载荷写入 `cve_poc/<CVE>/payloads/*.yml`、补齐该 CVE 标准目录并登记 `_index.yml`，成为 L2 只读探测载荷；拒绝的草稿不会进入复现库。
- **覆盖率**：`GET /api/cve-poc/coverage` 对比情报库 CVE 总数（KEV、命中资产 SBOM、高 EPSS）与已批准载荷/草稿，缺口按「命中 SBOM → KEV → 高 EPSS → 其余」排序，并标出是否已收录/待复核草稿/无模板。
- **前端**：「企业架构 v3 → 复现与验证」新增「Nuclei 模板复用（人工复核 + 靶场回归）」面板，可查看覆盖率与缺口、加载待复核草稿、批准/拒绝以及打开导入表单。
- **命令行**：`PYTHONPATH=src python3 -m atlasec.cve_poc.payloads.importer --source state/nuclei-templates/http/cves --dry-run` 预览；去掉 `--dry-run` 导入草稿；`--coverage` 输出覆盖率 JSON。本机使用 nuclei-templates `http/cves`（4893 个模板，commit `4b0b1b19`）实测：可安全翻译 1255 个 CVE / 1456 条草稿，其余按原因跳过（未自动生成利用载荷）；草稿已写入本地 `state/atlas.sqlite` 等待人工复核。

## 1.10 漏洞检测、复现与复测（交付 v1）

按《AtlasSecOps 漏洞检测、复现与复测实现需求 v1.0》补齐后端模块与「交付与探测」第 14 个导航页（`static/delivery.js`，数据库自动迁移至 v14，新增 `migrations/0005_delivery_v1.sql`，升级前请备份）。原「项目与域名」「接口与防伪造 → 防伪造核验」「漏洞情报库」「分层扫描」「企业架构 v3」页面保留并新增对应入口。

- **项目接入（AT-01/02/11）**：`/api/delivery/import-preview` 逐行标注新增/无效/重复/已存在，合计等于输入行数；`/api/domains` 带 `preview_token` + `start_scan:true` 保存并仅对已授权的新域名排队首轮扫描；`/api/delivery/jobs` 与 `jobs/action` 支持暂停、恢复、取消、按失败项重试；`/api/delivery/scan-selection` 仅执行所选层/项并列出未覆盖原因，未选检测项不执行。
- **XFF 专项（AT-03/04/05）**：`/api/delivery/xff` 输出去重后指标（边界可判定率、应用可对照率、无样本提示、缺失字段、数据来源与下一步）、IP-01～IP-09 检查、六类证据组合与禁止结论、无编号事件单列与逐条证据；无样本时不显示「已通过」，重复导入不增加有效事件。
- **可解释 CVE 匹配（AT-07）**：`/api/delivery/intel/explain|recompute|custom|history` 保留 CVSS 分值/版本/向量/来源，缺评分显示「未评分」；按 CVSS、KEV、EPSS、业务关键性、可达性、证据强度与缓解计算 P0–P3 并给出原因；展示满足项/排除项/未知项、与上次快照的增删变化、独立登记的无 CVE 自定义策略缺陷与公告变更历史。
- **复测闭环与处置（AT-08）**：`/api/delivery/retest/from-finding` 复用发现上下文生成 V-01～V-08 版本化用例卡并记录上下文差异；`/api/delivery/dispositions` 提供处置状态机（待复核/处理中/已缓解/待复测/已修复/误报/已接受风险/复发），例外必须填写责任人与到期时间，仅 WAF 拦截记为「已缓解」；`/api/delivery/cases`、`/api/delivery/coverage` 提供用例卡与覆盖率（无样本显示「不适用」）。
- **请求记录与导出（AT-06/10）**：`/api/delivery/requests` 支持运行时快照与最新评估两视图，`POST` 登记脱敏请求记录（Authorization/Cookie 等自动掩码、URI 账号/订单号模板化），`/api/delivery/findings/link` 关联发现（直接支持需同资产、禁止跨项目）；`/api/delivery/reports/export` 支持项目/域名/单次运行/修复前后四类报告的 json/html/csv/jsonl，记录导出审计与 SHA-256，JSONL 与详细证据仅管理员/安全分析员可导出。
- **调度、限额与保留期（AT-11）**：`/api/delivery/schedules` 支持首检/手工/周期/配置变更调度与暂停恢复取消；授权撤销后自动停止 queued 任务；`/api/delivery/limits` 按采集/情报/审计/导出分设并发、分钟预算与超时；`/api/delivery/retention` 默认请求摘要 7 天、风险与复测 90 天，可配置并执行清理与查看磁盘/过期时间/清理记录；`/api/delivery/notify/lifecycle` 对首次/持续/升级/恢复/复发分类并去重合并。
- **真实探测**：`/api/delivery/real-probe/plan|execute|runs` 在既有授权台账（L2 `xff_probe`）+ 显式 `confirm=true` + 官方 CDN 地址池节点或已登记业务域名（拒私网/回环/云元数据）门禁下，向真实 CDN 节点或业务域名发送 GET 探测；每次请求前重验授权，遇内网地址立即停止整批，响应反射仅记待确认，应用日志匹配才确认；运行记录与逐请求证据可查。测试通过注入桩发送器验证，未在验证环境发起真实外部请求。
- **验收与容量（AT-12）**：`/api/delivery/acceptance` 汇总 AT-01～AT-12 每项预期、实际、结果、未覆盖原因与样本编号；`/api/delivery/capacity` 支持 100/300/500 分档、隔离运行与指标落盘（CPU、内存、磁盘增长、队列延迟、页面响应、漏报/重复），最高档 24 小时未满足时明确标出。命令行长跑：`PYTHONPATH=src python3 -m atlasec.modules.delivery.capacity --tiers 100,300,500 --hours 24`，或 `PYTHONPATH=.:src:tests python3 tests/benchmark.py --acceptance --tiers 100,300,500 --hours 24`。

## 1.9 实时扫描进度与完整请求明细

- 分层扫描、接口采样和主动验证都显示实时进度：当前请求、已完成 / 总数、阶段、耗时与预计剩余，可随时停止。顶栏和域名列表同步显示，离开页面后扫描继续。
- 每个请求可点开查看请求行、请求头、响应头、连接地址、证书和分段耗时（DNS、TCP、TLS、等待、读取），并可导出 JSONL。明细保留 7 天，正文、Cookie 值、认证信息和查询参数值不保存，规则见 [SECURITY.md](deploy/SECURITY.md)。
- 页面改为局部更新，扫描与定时刷新不再清空重绘。侧栏按用途分组，页面地址可收藏和前进后退，窄屏使用抽屉菜单。
- 修复接口采样因连接写法错误而全部失败、采样与主动验证任务偶发停在 0%、`http://` 目标返回 Cookie 时扫描中断等问题。

## 1.8 企业架构 v3（模块化内核与主动能力）

按 `AtlasSecOps_Enterprise_Architecture_v3.md` 完成目录重构与能力扩展：代码迁入 `src/atlasec/`（`core/`、`modules/`、`scanners/`），根目录旧模块保留兼容转发；数据库升级至 v11（`migrations/0001_v3_platform.sql`，启动自动迁移，升级前请备份）。新增 L1/L2/L3 分级门禁与授权台账（L3 逐次审批 + 双人确认，fail-closed）、22 款引擎注册表与能力矩阵（摘要未核验自动降级）、CVE 复现库 `cve_poc/` 与组合链、多级接口发现、CDN 源站暴露与 XFF 边界评估、API 差异对比、只读脱敏 AI 辅助（默认关闭、人工审核）、Campaign 编排与不可变报告、配置草稿/审批/发布/回滚、WhatsApp/Telegram 模板与周报、双栈/ICMP/DNS/TLS 探测、Cloud Armor CRS 回归矩阵与独立 `/api/exporter/metrics` 导出器。后台新增「企业架构 v3」面板（含周报配置与手动生成）。Worker 已接入 v3 调度：巡检 `scanner_tasks`（默认无隔离执行器时主动任务停在 `awaiting_executor`）、Campaign 授权/超时守卫、按设定时间生成周报入队 outbox。`GET /metrics` 已合并导出器 `atlas_*` 指标。CDN/XFF 边界在离线评估之外新增受授权门禁约束的伪造头主动探测（仅官方 CDN 地址池节点、绑定 Host/SNI、GET、限速、遇内网地址即停，需显式确认），并支持项目级批量真实链路核验（逐域名输出已验证/证据不足/未覆盖/跳过，解析归属、历史日志与离线回放不计入真实链路验证）。详见 [V3.md](deploy/V3.md)，验证记录见 [VALIDATION.md](VALIDATION.md)。

## 1.7 XFF 核验、分级可信代理与离线复算

在「项目与域名 → XFF 核验」或「接口与防伪造 → 防伪造核验」导入已脱敏的 CSV/JSON/NDJSON/Elastic 日志：预览字段映射与错误行，保存逐条证据。支持按项目、环境、入口配置版本化可信代理策略（冲突提示、撤销回退），逐条拆分本层响应、上游记录、应用接收、授权决策与业务结果五个独立结论；同编号冲突证据并列保留，无编号事件单列，报表按来源统计。策略变更后可执行「离线复算」，仅使用库内脱敏证据重算并保留原始判定；无法复算的旧记录要求重新导入授权原始日志。详见 [SECURITY.md](deploy/SECURITY.md)。

## 1.6 隔离环境主动验证与扫描结果导入

在已获授权的隔离测试环境中，管理员可在「主动验证」提交低频串行探测：验证 IP 伪造头 / URI 参数 / CDN 节点 Host，以及查询、表单、JSON 参数中的 SQL 注入（含布尔与时间盲注）、XSS、模板注入、路径遍历和命令注入；支持登录态与运行时环境变量引用。支持导入 Nuclei JSONL 与 OWASP ZAP JSON 结果，按主机名匹配已授权资产并去重，结果默认待复核且仅保存脱敏摘要。详见 [LAB.md](deploy/LAB.md)。

## 1.5 分层扫描与请求记录

从「项目与域名」直接开始授权健康检查。通过「分层扫描」核对四层情报与资产评估，在「接口与防伪造 → 防伪造核验」查看代理日志或自测规则，按需在「接口与防伪造 → 接口测试」采样预先登记的隔离接口。公告库首次同步默认回填近一年。监控总览提供请求响应摘要、关联依据、风险快照和 JSONL 导出。详见 [SECURITY.md](deploy/SECURITY.md)。

## 1.4 请求链路审计

进入「监控总览 → 请求链路」查看客户端、CDN、网关、上游状态和应用接收记录。可接入现有日志采集器，或手工导入脱敏摘要。详见 [ACCESS.md](deploy/ACCESS.md)。

## 1.3 漏洞情报库

运行 `./docker-start.command` 后进入「漏洞情报库 → 同步设置」。支持 NVD 增量、CISA KEV 和 FIRST EPSS，定时同步默认关闭。厂商零日预警可先登记临时编号，补录 CVE 后保留项目评估。参见 [INTEL.md](deploy/INTEL.md)。

## 1.2 项目与报表

在现有 center 目录运行 `./docker-start.command` 重建 Web 和 Worker，复用原数据卷。登录后选择「项目与域名 → 新建项目 → 添加域名」，或选项目后粘贴多行域名和备注。默认每 5 分钟检查一次，管理员需勾选授权。总览按项目和时间筛选，支持打印和导出 CSV。使用说明和上报字段见 [REPORTS.md](deploy/REPORTS.md)。

## 1.1 更新

在 Mac 上可直接运行 [docker-start.command](docker-start.command)，然后进入「系统与采集 → 数据源」。支持独立运行、Prometheus 联动和混合运行。只读发现可使用静态配置、file_sd 引用、在线 Targets 或文件与 API 的组合。新目标先审核，已登记资产不会因来源变化而被自动删除。

参见 [数据源与采集](deploy/SOURCES.md)，包含 Docker 联动、授权清单和未来 CDN 节点接口。下方手动 Compose 命令用于隔离测试。新启动脚本使用带 Worker 网络的 Compose 组合。

## Linux 一键安装与 Nginx 风格 CLI

提供类似 Nginx 的统一命令行 `atlasec` 及 Linux 一键安装脚本（默认安装至 `/opt/atlasec/`）：

```bash
# 方式一：源码目录在线一键安装
cd center/deploy
sudo ./install.sh

# 方式二：打包离线安装包并在内网 Linux 服务器安装
./center/deploy/build-bundle.sh --arch x86_64   # 或 arm64
tar -xzf center/dist/atlasec-linux-x86_64.tar.gz
cd atlasec-linux-x86_64 && sudo ./install.sh --offline
```

安装完成后目录结构固定为 `/opt/atlasec/`（`conf/atlasec.conf`、`conf/allow.txt`、`data/atlas.sqlite`、`logs/`、`run/`），支持以下管理命令：

```bash
atlasec -t              # 校验配置文件、allow.txt 与 Gunicorn 配置
atlasec -T              # 校验并打印生效配置
atlasec start           # 后台启动 Web 与 Worker
atlasec -s reload       # 先校验配置，再平滑重载 Web 与重启 Worker
atlasec -s stop         # 优雅停止服务
atlasec status          # 查看进程状态与本机健康检查
```

## 在 Mac 上打开

工作区内已为 ainerops 初始化一次性密码，数据库只保存带盐哈希。双击本目录的 `start.command`，或在此目录执行 `./start.command`，然后打开 [本地工作台](http://127.0.0.1:4186)。首次登录需设置至少 12 位的新密码。关闭终端或 Ctrl+C 停止本地服务。该入口固定仅本机访问、模拟通知、仅对管理员勾选授权的项目域名开放健康检查。高级资产另读 deploy/allow.txt 的授权行。设置过 PROM_URL 时，调度器仍会读取该数据源。

源码压缩包不含账号库。新环境使用 Python 3.12，在本目录运行以下命令，按提示输入初始密码。遗忘密码可离线执行 `python manage.py reset`，此操作注销所有现有会话。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
./start.command
```

Linux 原生部署使用下文的独立进程。Docker 测试环境首次启动需给初始化容器传入密码，可用 Bash 的隐藏输入。不要把凭据放进命令行、版本库或构建上下文。

```bash
read -rs -p "Initial password: " ATLAS_INITIAL_PASSWORD
export ATLAS_INITIAL_PASSWORD
docker compose up --build -d
unset ATLAS_INITIAL_PASSWORD
docker compose ps
```

测试 Compose 只绑定本机 4186，非 root、独立数据卷，基础配置下 Worker 仅连接内部网络，Web 另接 local 网络，默认没有生产数据源和真实通知。初始化容器的变量可被 Docker 管理员读取，首次登录即换密，完成后可移除已退出的 init 容器。持久卷中已存在用户时不会覆盖密码。停止使用 `docker compose down`，保留数据卷。

## 对接现有数据

1. 在 Web 与 Worker 使用一致的 `PROM_URL`、`PROM_INTERVAL`，由 Worker 持有 `PROM_TOKEN` 和可选内网 CA 路径 `PROM_CA`。优先使用受限的 HTTPS 只读查询入口。Mac 临时运行可在同一终端设置环境变量再运行启动脚本。不要把 Prometheus 直接对公网开放。
2. 联动 API 时调度器默认每 60 秒发起 5 次固定的 GET /api/v1/query，不按域名逐个查询。读取所有 job 的 up 和 probe_*、1 小时 probe_success 样本均值、主机 CPU、内存和负载。单次响应上限 24 MiB。缺少主机指标时保留空态。查询失败保留上次结果并标出过期。使用率是有样本时的均值，无法补齐断采期间的真实可用率。
3. 页面每 30 秒读本地缓存。实例详情提供本地采样起算的最近 24 小时曲线、阶段耗时和额外指标。采集失败不计为业务离线。不同 job、项目、环境、机房等维度分开。非标准标签需在 prometheus.py 和 store.py 中扩展映射。额外指标按指标名保留数值，同名多维自定义指标可能合并。面板没有通用 PromQL 编辑、历史回填或 Grafana 插件，暂保留原 Grafana 对照。
4. 在「项目与域名」中对已读取目标点「分组」填写项目、分类、公司、机房等字段。编辑只存本地覆盖项，源标签变化导致序列标识改变时需重新确认。Webhook 优先按原始实例和标签唯一匹配本地分组，歧义时保留来报标签。项目回退到 team，分类依次采用 category、group、type、module、job。
5. 离线可粘贴 [targets.example.yml](deploy/targets.example.yml)、static_configs 或完整配置中的静态段，预览去重后发布。手动粘贴仅处理输入内容，不读取引用文件，不解析 relabel 规则。YAML 默认仅登记，已有 Prometheus 数据不重复外发。导出 JSON 的 assets 可导入，overrides 用于核对，完整恢复用数据库备份。独立资产拒绝带查询串、片段或凭据的 URL，Prometheus 展示时掩盖参数。路径本身也应避免私密值。

## 告警和项目分类

- 仅 WhatsApp 与 Telegram。后台默认按现场选择 WhatsApp，外发关闭。项目、分类、环境、级别可组合匹配，空字段通配，匹配条件多的优先，同等优先级依次考虑项目、分类、最新规则。相同条件再次提交会替换原规则。默认渠道清空时全局停止新通知。每个渠道当前一个目标群，项目控制渠道选择与消息内容。
- 例如项目「收银台」、类别「tcp-port」、环境「prd」可只发 Telegram，类别「证书」可双发。静默规则仅存事件，不补发。通知默认按 UTC+8 展示，800 字符分片，重复抑制 3600 秒，可用 MESSAGE_LIMIT、REPEAT_SECONDS 调整。相同状态不同起止时间或不同摘要会分组投递。
- POST /webhook 兼容 Alertmanager 分组 JSON，逐条检查标签与状态，事务提交后返回 done。只读面板不重发原 Prometheus 告警，必须有 Webhook 输入才会接收原告警。接入需要 WEBHOOK_TOKEN。旧发送方不支持机器鉴权时需通过现有内网受限代理注入，未完成前保留旧链路。
- GET /set-channel 仅 ENABLE_LEGACY=1、私网直连且 CONTROL_TOKEN 正确时提供。映射 0 全停、1 默认 Telegram、2 默认 WhatsApp、4 只保留 WhatsApp，3 拒绝。旧 Bot 的 startall 不能复用 3。受限代理不得把此路径公开转发。双发请在后台勾选。默认路由变化不覆盖既有明确匹配规则。
- 现有版本在后台「告警与通知 → 通知设置」配置 Telegram 和 WhatsApp，并保存在 SQLite。WhatsApp 支持 HTTPS 完整路径或网关根地址，根地址自动追加 /api/v1/message/send/whatsapp，令牌按配置使用 Cookie 或 Bearer。Telegram 使用 Bot Token 和 Chat ID。请保护数据库及备份，不要将其随源码分发。
- outbox 独立领取、60 秒租约，失败指数退避，最多 5 次。各渠道每天 UTC+8 零点按新日期计数，示例上限各 100 条，需按合同调节。失败退回额度，超额记录 quota，最终失败记 failed。外部超时后存在重复投递风险。mock 不会转为真实发送，held 不自动补发。开启投递需 Web 和 Worker 同时设置 ATLAS_LIVE=1，切换前核对待处理项与额度。当前未实现跨渠道自动降级或失败队列批量重放。

## 独立检查与安全结果

仅为获准的固定端点添加独立 HTTP、TCP、DNS 检查。Web 和 Worker 使用同一只读 ATLAS_ALLOW_FILE，每行由类型、一个空格和精确目标组成。授权由管理员在后台之外维护。以下是格式样例，不随安装激活。

```text
http https://example.org/health
tcp example.org:443
dns example.org
```

两进程均配置 ATLAS_CHECKS=1 后，通过「项目与域名 → 高级资产」选择相应检查、设置项目和周期，确认差异后发布。Worker 每 3 秒读取版本，确认表示已加载，实际运行结果以实例时间为准。检查连接锁定解析后的公网地址，不跟随跳转，不请求额外路径。拒绝私网、回环、云元数据等目标，仍应配置出口 ACL。GET 仅用于确认无副作用的健康路径。本地 HTTP 可用性检查将 2xx 和 404 计为在线，TLS 使用系统信任库校验并显示叶证书到期时间。独立 HTTPS 证书预警阈值为 30 天。已有 Blackbox 则展示其上报的最早到期指标。连续两次异常后告警、连续两次正常后恢复。独立 DNS 只确认解析，TCP 只确认授权服务连通。检查 HSTS、HTML 的 CSP 和明文 HTTP 提示，不能据此断言存在漏洞。常规调度不会自动发起公网漏洞扫描、伪造 IP 请求、主动利用或写生产配置；主动验证仅通过显式授权的隔离实验室配置并逐次经管理员确认，外部扫描结果只作为待复核线索（见 [LAB.md](deploy/LAB.md)）。

所有机器端点均使用独立的 Authorization Bearer 令牌，缺省不授权。GET /metrics 使用 METRICS_TOKEN，读本地缓存，无需改已有抓取任务。下列两种输入均为 POST JSON，顶层 records 数组，每次最多 500 条。asset_id 来自实例详情，未知资产拒绝。只导入可信来源已脱敏的结果。

| 入口 | 令牌 | 每条记录 |
| --- | --- | --- |
| /ingest/edge | EDGE_TOKEN | asset_id、peer、xff、可选 real_ip 与 client_ip |
| /ingest/findings | FINDINGS_TOKEN | asset_id、cve、component、severity、status |

- peer 必须来自原始 TCP 对端日志。TRUSTED_PROXIES 为逗号分隔的实际可信代理 CIDR。按可信边界从右向左解析，提示不可信直连携带转发头、转发链缺失或格式异常、多余前缀、非公网客户端、地址不一致。没有可信范围时报告无法判定。日志线索不能认定 IP 伪造，也不能单凭 403 判定拦截层。按资产和异常类型去重，不保存整条访问日志。
- 漏洞报告接收已有软件清单或审计结果。component 使用稳定软件名，cve 采用 CVE 标识，severity 为 info、warning、critical，status 为 suspected、confirmed、fixed。同一资产、组件及 CVE 使用同一指纹，疑似升级为确认会再通知，修复产生恢复。状态来自报告方或人工复核。独立情报库可同步公开 CVE，资产需要评估证据。
- 修复建议关联事件，提交者不能自批。复核只更新计划状态。未来可在 plans 后接独立执行服务，另行实现版本化差异、限定权限、预检查、灰度与回滚。当前没有任何生产写入适配器。

## 部署、容量和回滚

- Python + Flask、Gunicorn 单进程四线程、独立 Worker、SQLite WAL 和静态前端。没有 Node 运行时或额外数据库服务依赖。单机从 4 核 8 GB 开始。若已经有 Blackbox，优先复用数据。500 个额外独立检查按 60 秒周期约 8.3 次/秒，限 16 并发与每秒 12 次启动，平均耗时接近 1.9 秒时会占满并发。全为 5 秒超时时单轮约需 160 秒，先延长周期或拆分 Worker 负载，单纯加内存无法解决慢响应。DNS 受系统解析器影响，套接字 5 秒超时不代表任务总时限。500 个目标按分钟采样约 72 万行/日，样本留 24 小时，普通事件 30 天，审计 90 天，有计划或待处理的事件保留。定期监测数据库、WAL、版本表、磁盘余量和队列。
- 上线之前先在独立端口做 24 小时影子运行，观察主机总 CPU、可用内存、Prometheus 查询耗时、检查陈旧率及积压。如果 CPU 持续高于 70% 或可用内存持续低于 1.5 GB，建议拆分或升级至 8 核 16 GB，作为运维触发值。未来有实测并发瓶颈时，保留现有控制台和通知逻辑，优先拆出独立 Go 采集器。
- 使用专用 atlas 用户，把本目录代码置于 /opt/atlas，创建 .venv 安装依赖。按 [example.env](deploy/example.env) 分离 /etc/atlas/web.env 和 worker.env，凭据仅授权对应进程读取。参考 [Web 服务](deploy/atlas-web.service) 和 [Worker 服务](deploy/atlas-worker.service)，使用 /var/lib/atlas 存储状态。Web 默认生产示例关闭本地登录，只通过现有 TLS 反代和企业认证代理访问。由代理移除客户端同名头，再向 POST /api/sso 注入 RS256 签名 X-Atlas-Assertion。校验公钥、issuer、audience、sub、iat、exp 和 groups，最长 15 分钟。组映射支持 viewer、operator、security_analyst、approver、admin。尚无直接 LDAP、OIDC 或 SAML 客户端。
- 用 `python manage.py backup` 创建一致性快照。停新进程后在全新状态目录运行 `ATLAS_STATE=/path/to/new-state python manage.py restore /path/to/backup.sqlite`，验证后切换新进程的数据路径。恢复会撤销会话、挂起未完成通知，先人工核对投递状态。
- 生产切换须另行批准。先核实原端口、调用方、模板、网关响应、规则、收件人、群额度和已有代理身份。备份旧服务与配置，影子验证成功后仅切换告警入口，防止旧新双发。异常时停止新投递、恢复旧入口，核对未发送事件与重复风险。不要修改、重启或 reload 既有 Prometheus。截图与旧 INI 内的凭据应在接入前轮换。

参考 [Prometheus HTTP API](https://prometheus.io/docs/prometheus/latest/querying/api/)、[多目标采集](https://prometheus.io/docs/guides/multi-target-exporter/)、[Telegram Bot API](https://core.telegram.org/bots/api#sendmessage) 和 [X-Forwarded-For](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For)。
