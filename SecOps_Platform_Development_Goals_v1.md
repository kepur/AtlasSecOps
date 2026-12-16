# SecOps Center — 统一监控、安全探测与告警管理平台

> 开发目标与交付约束（供 Coding Agent 执行） | v1.0 | 2026-12-16

## 1. 项目定位

在公司现有 Prometheus、Blackbox Exporter、Alertmanager、GCP Cloud Armor、Nginx、Gateway、Kubernetes 和 Python WhatsApp Webhook 基础上，建立一个轻量、单机可部署的统一安全运维后台。以资产为中心，统一管理可用性、证书、网络端口、安全策略、公开漏洞情报、告警和配置发布。

本文件规定目标、边界、接口兼容和验收标准，不要求 Agent 机械照搬某一套目录、数据库字段或实现代码。Agent 应先读取真实本地配置、代码和运行方式，再复用成熟模块、补足缺失功能。不得以重构为理由破坏现有监控。

### 1.1 必须遵守的红线

- **生产 Prometheus 保持原状**：不重新安装、不升级、不迁移 TSDB、不覆盖配置、不重启或 reload，不调整启动参数、监听地址、systemd、权限或现有目录。现有 Blackbox、Alertmanager、Nginx、Cloud Armor 与 K8s 也默认不修改。
- 新平台默认独立采集和独立告警。允许通过已有且获授权的只读 API 查询旧 Prometheus；不可用时不为此修改旧服务。
- Web 后台管理域名/IP/端口等资产后，新平台自己的调度器立即按已发布配置生效；这不等于修改旧 Prometheus targets。若将来确实需要旧 Prometheus 动态发现或抓取新 Exporter，必须作为单独可审批变更，不属于当前交付。
- 优先替换原 Python 告警服务，保留旧调用入口、消息行为与旧告警兼容性；先并行验证、后经人工批准切换。不得擅自替换线上文件、服务或发送真实消息。
- 使用 SQLite 本地持久化，不强制依赖 Redis、PostgreSQL、Kafka、K8s 或外部 SaaS。测试环境 Docker Compose 一键启动；生产允许原生 Python venv + systemd 独立运行。
- 管理后台必须支持公司 SSO。LDAP/AD 与 SSO 是不同机制，按公司现有身份系统接入；不自行部署新的企业身份基础设施作为必需条件。
- 安全探测只针对公司明确授权资产；不能把从域名、日志、重定向或情报中发现的第三方资产自动加入探测范围。生产默认仅允许非破坏性检查；主动漏洞实验仅在隔离、授权测试环境。禁止自动执行公开 PoC、任意脚本、破坏性请求或未经批准的封禁。
- 截图中出现的凭据一律不写入代码、文档、数据库导出、日志或测试样本。真实凭据应由管理员轮换，从本地受保护的 Secret/环境变量或既有安全配置读取。

## 2. 已知现场信息与待确认项

以下来自用户截图及本轮需求，属于迁移依据，不代表已读取完整服务器文件。

| 组件 | 已知信息 | Agent 需确认 |
|---|---|---|
| Prometheus | `/usr/local/prometheus/`，含 `prometheus`、`promtool`、`prometheus.yml`、`data/` | 实际进程参数、版本、配置路径、API 可用性、权限、备份方式 |
| 抓取配置 | `blackbox` job 使用 `http_2xx`、`/probe`，截图全局 scrape 20s、evaluation 15s | 完整 relabel、所有 jobs、模块、探测地址、实际启动配置 |
| Alertmanager | 截图使用 `localhost:9093` | 实际 receiver、Webhook URL、分组、silence、重复周期、恢复通知 |
| Prometheus Rules | `http_failure_rules.yml`、`file_changed_rules.yml`、`ssl_expiry_rules.yml`、`ssl_certificate_will_expire_soon.yml`、`ssl_cert_expired_rules.yml`；另有 HTTP status、ICMP/TCP、slow ping、TLS version 文件 | 哪些规则实际加载、阈值及告警标签；不把目录中存在的文件视为已启用 |
| 旧告警程序 | `whatsapp-webhook/` 下 `webhook_alert.py`、`alert_config.ini`、`alert_control_bot.py`、`env.py`、模板、重启脚本、发送额度重置脚本、文件监控程序及日志 | 绝对路径、服务启动方式、全部路由、认证、依赖、计划任务及其他调用方 |
| Webhook | `POST /webhook` 接收 Alertmanager JSON；`GET /set-channel` 修改渠道 | 真实 HTTP 返回契约、调用方、认证边界、请求体大小及历史消息格式 |
| 告警模板 | `templates/group_msg.html`、`idc_msg.html`、`instance_msg.html`；截图有 800 字符分片和 UTC+8 转换 | 模板选择规则、emoji/字符限制、时区、编码、历史消息示例 |
| 通知通道 | WhatsApp、Telegram、Signal；配置中包含发送额度；实际 WhatsApp 代码向配置的网关发 JSON | 各渠道现行 API 合同、鉴权、响应成功语义、额度重置周期和告警优先级 |
| WAF | 截图包含 Cloud Armor `evaluatePreconfiguredWaf`、旧 `evaluatePreconfiguredExpr`，CRS v33/v422 规则集合 | 实际生效 policy、priority、preview、action、sensitivity、exclusion、产品版本与权限 |
| Nginx | 之前的公共安全规则涵盖 API 文档、敏感目录/文件、配置、备份与方法拦截 | 实际 include 范围、location/rewrite、内外网 LB、可信代理、日志字段 |

不从截图推断所有代码或配置。不得直接使用截图中的密钥、域名列表、群组或内部地址作为新系统默认配置。

## 3. 技术架构

推荐 Python 3（选与现有环境兼容的受支持版本）+ FastAPI + Pydantic + SQLAlchemy/Alembic + SQLite WAL；Vue 3 / TypeScript / Element Plus，构建为静态页面并可由同一服务提供。HTTPX/asyncio 处理异步 I/O，APScheduler 或等价轻量调度器，独立 Worker 执行探测；prometheus_client 提供指标。优先复用旧消息模板及经过验证的渠道调用逻辑。

- 单机模块化单体，不先上微服务；Web 进程、调度/探测进程、通知处理可独立运行但共用一套本地持久化状态。
- 调度器必须有单实例/租约机制，避免多个 Web worker 重复跑任务。任务具备超时、并发限制、重试退避、取消、恢复和幂等性。
- SQLite 放在本地持久化磁盘，开启 WAL、foreign keys、busy timeout，短事务与受控写入；备份使用 SQLite 一致性备份 API，不直接复制正在写入的主文件。按资产规模进行容量/压测；大规模日志或 TSDB 不塞进 SQLite。
- 探测服务低权限运行，第三方扫描器作为可选隔离执行器，不挂载 Docker socket、不使用 root、禁止任意命令与任意外连。默认仅在审批通过的网络范围内运行。

```mermaid
flowchart TD
  U[公司 SSO / LDAP / AD] --> W[Web 管理后台]
  W --> A[FastAPI 控制中心]
  A --> D[(SQLite)]
  P[现有 Prometheus] -. 只读查询可选 .-> A
  A --> S[调度与任务队列]
  S --> H[HTTP / DNS / TLS / IP / TCP 探测]
  S --> V[安全基线与受控漏洞验证]
  F[公开漏洞情报] --> M[情报同步与资产匹配]
  M --> D
  H --> D
  V --> D
  D --> E[独立 Exporter /metrics]
  D --> N[统一告警事件与持久化通知队列]
  AM[现有 Alertmanager] --> G[兼容旧 POST /webhook]
  G --> N
  N --> C[WhatsApp / Telegram / Signal]
  D --> W
```

现有 Prometheus 与 Alertmanager 的业务监控链路不变。新平台自己生成的事件默认由本地事件引擎发送，无需旧 Prometheus 新增 scrape job。`/metrics` 供未来获批的抓取方消费，暴露指标本身不意味着现有 Prometheus 已开始采集。

## 4. Web 后台功能目标

| 模块 | 必须达到的能力 | 优先级 |
|---|---|---|
| Dashboard | 资产总数、可用性、证书剩余时间、开放端口变化、风险、任务和通知健康 | P0 |
| SSO 与权限 | LDAP/AD、企业 OIDC/SAML、用户组映射、审计、会话 | P0 |
| 资产中心 | 域名、完整 URL、IP/CIDR 授权范围、端口、协议、环境、负责人、标签、软件版本、来源 | P0 |
| 导入与配置 | 读取现有 Prometheus 配置/targets，批量导入导出，去重、配置版本、预览差异、发布与回滚 | P0 |
| 可用性探测 | HTTP/HTTPS、DNS、IP 可达性、TCP 端口、延迟、内容校验 | P0 |
| TLS 证书中心 | 证书有效期、域名匹配、信任链、到期告警、续签确认 | P0 |
| 告警中心 | 旧 Webhook 兼容、渠道、路由、聚合、静默、失败重试、恢复、发送记录 | P0 |
| 安全基线 | Nginx/WAF/API 预期策略、暴露面变化、异常与误报管理 | P1 |
| 漏洞情报 | CVE、KEV、EPSS、厂商公告、软件依赖、公开披露与适用性匹配 | P1 |
| 安全实验室 | 授权规则库、实验配置、测试环境验证、证据与复测 | P1/P2 |
| 配置与防御 | 策略版本、规则差异、修复建议、审批、变更记录；未来可接外部控制器 | P2 |
| 系统管理 | 任务健康、备份、数据保留、审计、运行状态、探测节点（后续） | P0/P2 |

资产应支持编辑、启停、批量导入、批量打标签、复制检查模板、分组告警、维护窗口和按环境设置探测权限。域名与完整 URL 分离，保留 `/health`、`/version.txt` 等既有路径，不粗暴截断或替换协议、端口、查询参数；含密钥 URL 不允许明文展示。

每条检查拥有独立的超时、周期、预期结果、重试/恢复策略、所属节点和状态。界面显示草稿/已发布/失败/回滚状态，配置生效必须有真实任务确认，不允许仅展示假成功。

## 5. LDAP / AD / 企业 SSO

优先识别公司现有 IdP：若提供 OIDC（或 SAML 2.0），直接使用公司 IdP 做浏览器 SSO；若仅提供 LDAP/AD，则支持 LDAPS 或严格校验的 StartTLS 认证及组同步，不能把 LDAP 登录宣称为跨应用单点登录。也可采用公司现有统一身份代理，但必须验证可信代理边界。

- OIDC：Authorization Code + PKCE，校验 issuer/audience/签名/nonce/state/过期；SAML 使用成熟库，校验签名、audience、时间条件、请求关联及防重放。
- LDAP：专用最小权限 bind 账户，TLS 证书校验，安全转义查询，限制搜索范围；验证密码不落库、不写日志。配置用户/组 DN、属性映射、登录名和域。
- RBAC：viewer（只读）、operator（运维资产/任务）、security_analyst（漏洞与证据）、approver（风险操作审批）、admin（系统设置）。后端每个 API 强制鉴权，不能仅依赖前端隐藏菜单。
- 默认拒绝未授权组；组成员撤销或账户禁用后，按明确会话 TTL/同步策略收回访问。权限变更和敏感操作记审计。
- Cookie HttpOnly/Secure/SameSite，CSRF 防护、会话撤销、登录限速。生产默认禁用公共注册及普通本地登录；如需应急账号，须离线保管、审计、限来源。
- 机器接口（旧 Webhook、Exporter、配置 Agent）使用独立服务鉴权或现有可信内网 ACL，不要求浏览器 SSO；不得把这些端点误重定向到登录页。既有调用方无法立即升级时，先保留内网兼容入口，分阶段加固。
- 测试环境可配置 mock IdP / 本地测试 LDAP，仅限测试；真实 SSO 验收需公司提供 IdP 元数据、CA、组映射等，由 Agent 读取已授权配置后填写。

## 6. 基础监控：域名、IP、端口、证书

建议初始频率均可后台调整，避免对生产增加不必要负载。

| 检查 | 目标与结果 | 建议周期 |
|---|---|---|
| HTTP/HTTPS | 预期状态（如 2xx 或指定码）、响应耗时、重定向策略、内容匹配、大小限制、DNS/TCP/TLS 分阶段错误 | 30–60 秒 |
| DNS | A/AAAA/CNAME、解析时间、NXDOMAIN/SERVFAIL、已知记录变化、IPv4/IPv6 | 5 分钟 |
| IP 可达性 | 受授权 IP 的 ICMP（可选）、丢包/延迟；无权限或被禁 ping 标为不可判定，不能等同宕机 | 1–5 分钟 |
| TCP | 显式授权 IP/host:port 的 connect、耗时、预期开放/关闭状态及变化 | 1–5 分钟 |
| TLS | 指定 host:port 与 SNI、证书链、有效期、域名匹配、信任、协议支持 | 6 小时；临近到期 1 小时 |
| 安全策略 | 只读的经审核用例、预期拦截与正常业务对照 | 5–30 分钟 |
| 公网暴露面 | 针对授权资产和明确端口范围低频核对开放服务与登记基线 | 每日或审批后手动 |

TLS 独立监控后台新增的所有启用 HTTPS 资产，无需用户手动配置额外证书任务；IP 资产如 TLS 需要显式配置 SNI 或按 IP SAN 验证。区分叶证书及有效链的最早到期时间，记录 UTC 时间戳、剩余秒数/天数、指纹、签发者及观测节点。告警建议 30/14/7/3/1 天、已过期；过期、域名错误、链不可信、TLS 连接失败分别分类。不能把获取失败当成证书剩余 0 天；证书刷新后重新验证并发送恢复通知。

可选读取旧 Blackbox 的 `probe_ssl_earliest_cert_expiry` 等指标用于展示与对照。对新资产使用独立 TLS 采集器或独立探测组件；不修改旧 Blackbox 模块。页面支持分组、证书去重显示但保留每个 endpoint 的检查结果。

端口检查以授权的服务清单为主；可识别 SSH、HTTP(S)、数据库、缓存、管理服务等意外暴露的风险，但不自动尝试登录、爆破、读数据、协议写入或全网扫描。UDP 检查作为后续可选能力，超时应为未知而非必然关闭。外部探测结果代表该探测节点的视角，不自动推断源站状态。

## 7. 公网安全探测与持续安全验证

目标为尽量覆盖常见可从公网观测的风险，同时明确黑盒检测边界。任何规则未验证、无法访问、被 WAF 阻挡或缺少凭据时，标记未知/需确认，不宣称无漏洞。生产可用性检查与安全实验必须有独立资源池和限速预算。

| 类别 | 能力目标 | 默认执行边界 |
|---|---|---|
| 公网暴露与资产 | 未预期开放端口、公开管理面、已知技术/版本线索、敏感信息暴露、DNS/TLS 配置 | 生产授权低频检查；版本线索需确认 |
| Web 基线 | HTTPS、HSTS、CSP 等响应头、Cookie 属性、CORS、目录列表、默认页、错误信息 | 生产只读；按业务基线判定 |
| Nginx 公共规则 | API docs/Swagger、Actuator、Jolokia、Druid、版本控制目录、敏感配置/备份、Java 内部目录、禁用方法 | 按已授权路径及预期状态验证；内容证据脱敏 |
| API 安全 | 认证、授权、对象/租户隔离、方法、输入校验、会话、业务流程、幂等性 | 生产仅批准的只读检查；完整权限和写操作在测试环境 |
| 输入漏洞 | SQL/NoSQL 注入、XSS、命令注入、LFI/RFI、路径遍历、SSRF、XXE、反序列化、模板注入、文件上传 | 生产以版本/被动证据/审核规则为主；主动复现仅隔离实验室 |
| 协议与资源 | HTTP 协议异常、请求解析不一致、限流、资源耗尽、竞争条件 | 仅隔离环境做主动/并发实验；生产不压测、不探测协议走私 |
| 已知漏洞 | 厂商漏洞、框架组件、依赖、容器及公开 CVE 风险 | 资产版本/SBOM 匹配优先；非破坏性验证经审核 |
| 误报管理 | 证据、可信度、例外、负责人、到期、复测、修复追踪 | 所有环境；未知与通过分开 |

接口资产来源：OpenAPI（内部授权获取）、已有配置、可信日志、人工登记、软件清单/SBOM。发现新接口后先进入待审核列表，不自动探测。HTTP Method 支持 GET/HEAD 等只读检查及测试环境的 POST/PUT/PATCH/DELETE 用例；即便 GET 也可能有副作用，必须限制在已明确批准的路径。用测试账号、隔离数据及对照组验证权限，检查响应与数据状态，避免仅凭 200/403 判定漏洞。

工具适配器：优先复用现有 Blackbox API（只读且授权）、Python 原生检查器；可选 Nuclei（审核并固定版本的安全模板）、ZAP（受控被动分析）、Trivy（本地镜像/SBOM/配置）、Schemathesis/Pytest（测试环境 API 合约）。是否安装取决于实际环境与许可证；不要求一次性全部部署。生产默认禁用外部任意 URL、未审核模板、代码执行型模板、主动爬虫/注入和扫描器自更新后自动执行。扫描结果进入证据库，不直接等同确认漏洞。

探测安全：每个任务校验资产授权及解析后的目的地址，防止 DNS rebinding、SSRF 和重定向越界；公网/内网执行器分离，云 metadata、loopback、控制面等默认拒绝，内部探测仅显式授权例外。限制响应体、超时、并发、QPS、总预算，支持紧急停用。第三方内容只当数据处理，不解释为命令或 Agent 指令。

## 8. Cloud Armor / Nginx / Gateway 防护验证

截图中的规则集合应导入为可审核的安全策略基线，而不是直接作为线上配置下发。

- Cloud Armor：识别 SQLi、XSS、LFI、RFI、RCE、Java、generic、protocolattack、scannerdetection、methodenforcement、sessionfixation 等分类，记录 CRS 3.3/4.22 规则版本、优先级、action、preview、灵敏度、排除项和请求体检查限制。以官方规则支持清单与真实部署为准；不要混用旧函数或盲目升级全部规则。威胁情报 IP 列表与 WAF 签名规则分开建模；截图中的写法需对照官方文档与已启用功能核验（包括 `evaluateThreatIntelligence` 及其版本/权限要求）。
- Nginx：读取实际公共规则及 include 范围，生成预期拦截基线；需要允许正常健康检查、前端页面和合法 API 的对照组。特殊情况（404、业务自定义状态、WAF challenge）单独配置，不误判为漏洞。
- CDN/LB/Gateway/K8s：记录不同探测视角、可信代理链与 request ID；有权限时关联 WAF/Nginx/Gateway 结构化日志、upstream_status、upstream_addr。仅凭 HTTP 403 或缺少后端日志不能确认拦截层。XFF 必须根据可信代理配置解析，不把用户可控原始头当成可信客户端地址。
- 自动化防御先做建议、配置差异、dry-run 与人工审批；后期才考虑授权的 Cloud Armor API、Nginx 配置发布器等适配器。任何线上变更须有最小权限、校验、灰度、验证及可执行回滚；当前阶段不提供自动封禁、不动态修改生产 WAF/Nginx。

## 9. 漏洞情报与公开 0-day 订阅

建立独立情报同步任务，不把任意公开 PoC 变为可执行脚本。真正尚未披露的未知 0-day 无法靠订阅得到；能自动跟踪的是公开披露、厂商紧急公告、已知利用信息以及经过审核的检测规则。

| 来源 | 用途 | 初始调度建议 |
|---|---|---|
| CVE List / NVD | CVE、影响范围、评分、参考链接 | 30–60 分钟增量 |
| CISA KEV | 已有在野利用证据 | 1 小时 |
| FIRST EPSS | 未来 30 天利用概率估计，不等同已利用 | 每日 |
| OSV / GitHub Advisory | 软件包、依赖、版本范围 | 1–6 小时 |
| 厂商公告 | Nginx、Kubernetes、Spring、操作系统、云服务等 | 1–6 小时 |
| 社区检测规则 | 候选检测模板与版本变化 | 每日同步元数据；人工审查后才可启用 |

同步支持游标/ETag（如来源支持）、增量、限流、退避、来源时间与更新时间、数据去重、来源冲突、撤回/修订、同步失败与过期告警。全量历史不必全部存入单机 SQLite，可按实际技术栈与近期范围筛选；不要将尚未匹配的所有全球 CVE 都作为本公司告警。

资产关联优先使用软件包版本、发行版补丁状态、CPE/purl、SBOM 与实际配置；不能只凭 HTTP Server Header 或关键字判定。风险排序考虑已确认受影响、KEV、公开可达、业务重要性、CVSS、EPSS 与补偿控制。状态至少：待匹配、疑似受影响、已确认、已缓解、已修复、误报、未知；WAF 拦截只代表补偿控制，不等于软件漏洞修复。

新情报命中授权资产后，生成待验证风险和通知，保留原文链接、修复版本、证据、负责人和复测状态。模板更新需版本固定、签名/来源核验、审查、隔离测试与批准，不允许自动运行网上下载的代码。

## 10. 告警服务替换：最高优先级迁移目标

新平台内置兼容通知网关，最终可替换 `webhook_alert.py` 所承担的服务职责。建议复用已验证的消息格式及通道协议，不复制旧代码中的安全缺陷。

### 10.1 兼容契约

- 保留 `POST /webhook` 接收标准 Alertmanager JSON（包括 grouped alerts、firing/resolved、labels、annotations、startsAt、endsAt、fingerprint、groupKey 等可选字段）；兼容旧告警实际字段与模板。收到合法请求并持久化后才返回成功；无效请求明确返回 4xx，暂时不可接收返回 5xx，使发送方有重试机会。需验证旧调用方是否依赖原响应正文 `done`，如依赖则保留。
- 默认兼容 `group_msg.html`，其他模板按真实历史规则迁移。旧代码 UTC+8 展示、约 800 字符分片需要配置化；内部 UTC 存储。按消息渠道实际长度/编码规则分片，保证事件关键字段不被切断或丢失。
- 保持旧 channel 语义：0 停用旧路由（必须经权限控制、审计并可设置到期），1 Telegram，2 WhatsApp，3 Signal；截图 channel 4 实际代码调用 WhatsApp + Signal，Telegram 被注释，文案却称三渠道。以实际配置、历史行为及用户确认决定兼容映射，不擅自开启 Telegram。
- 旧 `GET /set-channel` 为有副作用的接口；新管理接口使用鉴权 POST/PATCH。若旧 Bot/脚本仍依赖 GET，提供仅限受信内网、机器身份和明确启用的兼容适配器，避免破坏旧调用；提供迁移计划，最终关闭。不得公开暴露可停用告警的接口。
- WhatsApp：截图现行逻辑为配置网关的 `/api/v1/message/send/whatsapp`，请求包含 name/type/message，并使用受保护的 Cookie 凭据。以完整本地源码及实际合同确认，不能误用截图中已注释的旧 WhatsMate API。Signal 及 Telegram 同样复用现行协议。所有测试默认 mock，不发送给真实群组。
- 兼容旧配置导入，但不回写其明文密钥，不依赖反复修改 INI 来维护运行时计数器。支持渠道启停、按团队/环境/严重度路由、消息模板、维护窗口与单独的发送测试权限。

### 10.2 必须修复的旧实现风险（据截图观察，完整影响待本地审计）

1. 代码示例和配置含明文凭据：轮换并迁入受保护的 Secret；配置导出和日志脱敏。
2. 旧 Signal CLI 函数存在字符串拼接后 `shell=True` 的风险：删除不必要的 shell 调用，优先现有 HTTP API；必要时采用固定参数数组与严格权限隔离。
3. `requests.post` 未见超时和明确成功状态校验：增加连接/读取超时、状态及响应体业务成功判定；失败不可计为成功。
4. Webhook 异常后仍返回 `done`，可能吞掉真实告警：持久化入队后确认接收，失败可重试。
5. 发送额度直接改写 INI，在并发下存在丢更新风险：SQLite 原子事务计数、时段限额和 reset 任务，严重告警预留额度；达到上限仍记录事件并走已配置的备用通道。
6. 部分函数吞异常、返回未初始化变量，旧注释与实际渠道映射不一致：完整错误处理及测试。
7. 截图早先存在 `debug=True` 与对外监听写法：生产禁用 debug，独立服务低权限，限制入口；检查现有反代/ACL 后再迁移。

### 10.3 统一告警语义

旧 Alertmanager 事件与新探测事件共享事件存储，但记录来源并隔离 dedup 命名空间；避免同一资产旧新监控重复发通知。新平台事件按资产+检查+环境+策略稳定指纹去重，连续失败阈值、恢复阈值、静默期限、聚合时间窗、重复周期可配置。网络失败、探测失败、策略不符、漏洞疑似、漏洞确认各自独立。

使用持久化 outbox、原子领取租约、重试/退避、失败队列和审计；外部渠道未支持幂等时不承诺 exactly-once，记录重复发送风险。Webhook 接收成功与消息实际投递成功分别度量。支持恢复通知及通知服务自身异常的独立健康信号，避免通知故障完全不可见。

## 11. Prometheus 兼容、Exporter 与配置发布

### 模式 A（本期默认，零生产配置变更）

Agent 只读解析已有 `prometheus.yml` 及被引用的目标文件（如存在），导入资产/现有探测与告警配置的元数据。后台可通过已有 Prometheus 查询 API 读取 targets、rules、历史数据；未开放时用新系统自身数据。不得为了查询修改旧环境。

平台发布的资产配置由自身 Worker 消费，并提供可下载的 YAML/JSON 及独立 `/metrics`。新平台独立产生 firing/resolved 并发送通知，不依赖旧 Prometheus 抓取。导入后同一资产若已经被旧系统监控，标记 legacy owner，默认仅观察或影子检测，直至明确划分告警所有权。

### 模式 B（未来可选，单独授权）

若已有 `file_sd_configs` 可按原有合同管理经授权的独立目标文件，否则先生成候选配置与差异，人工评审后才可考虑一次性接入 `file_sd_configs` 或 `http_sd_configs`。既有静态 targets 不会因后台新增资产自动改变。未来接入须用实际版本对应的 `promtool check config/rules` 校验、备份、审批、验证和回滚；本次禁止执行。

### Exporter 指标目标（新平台独立命名空间）

| 指标 | 含义 |
|---|---|
| `secops_probe_success` / `secops_probe_last_run_timestamp_seconds` | 检查结果与数据新鲜度 |
| `secops_probe_duration_seconds` / `secops_probe_http_status_code` | 探测时延、实际状态 |
| `secops_tls_cert_expiry_timestamp_seconds` / `secops_tls_cert_valid` | 到期 UTC 时间戳、有效性 |
| `secops_tcp_connect_success` | 预期端口可连接情况（与策略是否通过分离） |
| `secops_security_policy_success` | 已审核安全基线检查 |
| `secops_vulnerabilities_open` / `secops_kev_open` | 聚合未修复漏洞 / KEV 数 |
| `secops_feed_sync_success` / `secops_feed_last_success_timestamp_seconds` | 情报同步健康 |
| `secops_jobs_pending` / `secops_job_failures_total` | 调度健康 |
| `secops_notifications_total` / `secops_notification_queue_depth` | 发送结果与积压 |

指标名称为设计建议；由 Agent 形成最终稳定契约。`/metrics` 只读取缓存状态，不在抓取时执行长扫描；未知结果需独立状态/新鲜度指标。证书剩余天数可按 `(secops_tls_cert_expiry_timestamp_seconds - time()) / 86400` 计算，探测失败单独告警。低基数标签（env、check_type、severity、channel、有限 asset_id），禁止原始 URL 参数、token、完整 CVE 明细、动态错误文本作为标签。SQLite 保存证据与事件详情，Prometheus 保留时间序列职责。

后台配置采用草稿 → 校验 → 差异 → 审批（高风险） → 原子发布 → Worker 确认 → 审计/回滚。版本及 last-known-good 可追溯；系统重启恢复最后已发布版本。

## 12. 数据、部署及安全运维

建议数据实体：assets/endpoints、check_profiles/check_bindings、jobs/runs、probe_latest、certificate_observations、security_policies/versions、vulnerability_advisories、asset_findings/evidence、alert_events、notification_outbox/deliveries、channel_configs（仅 Secret 引用）、users/groups/roles、config_revisions、audit_logs、schema_migrations。以实际需求裁剪，外键与唯一性约束、索引、数据保留与分页必须设计。详细日志/扫描输出限长、脱敏、按 TTL 清理；大历史数据交由现有监控或外部存储（可选），不复制旧 TSDB。

- Docker Compose 测试：独立网络、独立端口、持久化 volume、mock 通知和 mock IdP、隔离测试目标；可选测试 Prometheus/Alertmanager/Blackbox 容器只用于验证，不与生产实例共用路径/端口/数据。默认不访问生产网络。
- 生产：新目录（例如 `/opt/secops-center/`，最终由管理员决定），独立用户、venv、systemd、独立 SQLite/日志/配置目录；端口按现有占用确定。管理后台只在公司内网/现有 SSO 入口可达；不用 root，不新增数据库守护进程。不占用旧 webhook 端口直到切换批准。
- 密钥采用 Secret 文件或环境注入（权限最小化）；SSO、通知、扫描任务服务身份分离。对请求体/日志/导出实施脱敏，审计登录、配置、资产授权、任务执行、渠道修改、审批和回滚。
- 日常备份 SQLite 一致性快照与配置版本；定期恢复演练。监控磁盘、WAL 增长、任务堵塞、进程存活、数据新鲜度和通知队列。数据保留周期由后台配置并有空间上限。
- 所有外部依赖锁定版本；规则、镜像和依赖更新可审核、可回滚。避免在生产启动时自动下载未审查组件。

## 13. Agent 实施阶段与交付物

### Phase 0 — 只读盘点及兼容性报告（必须先做）

读取完整本地 Prometheus、Alertmanager、Blackbox、旧告警程序及已授权 Nginx/WAF 配置。核对真实端口、启动参数、服务、定时任务、依赖、模板、调用方、版本、当前告警协议。读取 Secret 时避免打印值。输出现状清单、兼容矩阵、无法确认项及风险。没有文件访问权限时明确标为未确认，不编造。

对生产关键文件和运行状态建立只读基线（路径、配置校验摘要、非敏感 hash、进程/服务状态），禁止运行修改配置、重启、reload 或真实告警的命令。工作在新的开发目录。

### Phase 1 — 可用 MVP（P0）

交付 SSO/RBAC、SQLite、资产后台、只读导入、配置发布与回滚、HTTP/DNS/IP/TCP/TLS 探测、独立告警事件、旧 Webhook 兼容、WhatsApp/Telegram/Signal 适配、Exporter、Docker Compose、单机部署说明和自动化测试。所有页面均连接真实本地数据和任务，不使用假成功界面。

### Phase 2 — 安全能力（P1）

交付安全基线、授权范围与安全任务审批、Cloud Armor/Nginx 策略记录、公开漏洞情报同步、资产匹配、风险看板、审核规则库及可选扫描器适配。先用隔离环境的已知安全/不安全样本测试准确性。

### Phase 3 — 进阶能力（P2）

API 合约/权限实验室、日志关联、可选分布式探测节点、策略差异、修复跟踪与证据导出。自动防御先 dry-run，单独审批后再评估生产执行，不属于当前上线必需能力。

### Phase 4 — 旧告警服务切换（独立审批）

1. 并行启动新服务，使用独立端口和 mock/影子发送；回放脱敏的历史 Alertmanager 事件、异常事件与恢复事件。
2. 比较旧新消息语义、渠道行为、限额、分片、时区、重复和失败处理；验证旧 Bot 与重置任务是否需要迁移。影子期间不要向同一真实群重复发送。
3. 备份旧服务代码、配置（受保护）、启动参数、模板和定时任务。列出切换影响、消息暂存方案、回滚步骤及负责人。
4. 优先在人工批准后让新服务接管旧 Webhook 地址/端口与路径，保持原 Alertmanager receiver 不变；如端口或调用方合同无法保持，停止并提交单独变更方案。只切换告警应用，不重启或更改 Prometheus。
5. 验证旧告警继续接收、通知渠道确认、恢复通知、队列积压、失败率及重复发送。失败时停止新发送器，恢复旧服务和配置，明确处理新服务未发送事件，防止丢失或重复；确认旧链路恢复。

## 14. 交付验收标准（不能只交设计图）

| 验收项 | 必须证明 |
|---|---|
| 不影响现有环境 | 旧 Prometheus 安装、配置、启动参数、TSDB、服务和告警规则无未经批准变更；以切换前后配置摘要和运行状态验证，不要求持续写入的 TSDB hash 不变 |
| SSO | 企业 IdP/LDAP 授权登录、拒绝非授权组、权限越界失败、会话撤销；真实 IdP 未提供时明确仅 mock 验收 |
| 资产与配置 | 导入真实结构的脱敏样本，批量添加/删除/启停域名/IP/端口，发布生效、重启后恢复、回滚 |
| HTTP / TCP / DNS | 正常、失败、超时、状态不符、端口变化、授权范围越界和恢复都能正确区分 |
| TLS | 有效、临期、过期、错误域名、不可信链、握手失败、续签恢复，界面剩余时间与告警正确 |
| 告警兼容 | 历史 grouped webhook、firing/resolved、旧模板、渠道映射、失败重试、重复抑制、额度、重启恢复 |
| 安全探测 | 非授权目标拒绝、生产破坏性任务拒绝、正常/拦截/未知区分、规则审批与安全日志 |
| 情报 | 增量/去重、源失败、版本匹配与不匹配、疑似/确认区分、模板未经审核不能执行 |
| 指标 | `/metrics` 能被独立测试 Prometheus 抓取，数据过期可识别，标签基数受控；旧 Prometheus 无需调整 |
| SQLite | 并发任务、事务失败、进程重启、迁移、备份恢复、数据保留与空间限制 |
| 部署 | Docker Compose 在测试环境从空目录启动；生产原生部署及回滚步骤可复现 |

建议初始压测目标（不是已经测出的性能）：300 个资产、每个 3–5 项轻量检查、受限并发下连续运行 24 小时，Web 不阻塞、队列无持续积压、通知不丢失、无异常磁盘增长；根据服务器 CPU/RAM 与网络实测调整。安全扫描与日常检查资源隔离。验收报告要给出实测值、失败样本和未验证范围。

最终交付：源代码、README、架构/兼容性报告、脱敏示例配置、SQLite migrations、Docker Compose、systemd 示例、初始化/备份恢复脚本、自动化测试、测试报告、上线/回滚 Runbook、配置导入导出样例。任何生产操作须单独得到管理员批准。

## 15. 官方参考资料（供 Agent 核对实际部署版本）

以下为设计参考，不代表现场运行版本已核验；第三方 API 和规则支持范围以其实际版本为准。

- Prometheus 配置：<https://prometheus.io/docs/prometheus/latest/configuration/configuration/>
- File SD：<https://prometheus.io/docs/guides/file-sd/>
- HTTP SD：<https://prometheus.io/docs/prometheus/latest/http_sd/>
- Multi-target exporter 与 TLS 指标：<https://prometheus.io/docs/guides/multi-target-exporter/>
- Alertmanager：<https://prometheus.io/docs/alerting/latest/configuration/>
- Cloud Armor WAF 规则：<https://docs.cloud.google.com/armor/docs/waf-rules>
- Cloud Armor 策略规则：<https://docs.cloud.google.com/armor/docs/create-security-policy-rules>
- Cloud Armor 威胁情报：<https://docs.cloud.google.com/armor/docs/threat-intelligence>
- CVE：<https://github.com/CVEProject/cvelistV5>；NVD：<https://nvd.nist.gov/developers/vulnerabilities>
- KEV：<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>；EPSS：<https://www.first.org/epss/>
- OSV：<https://osv.dev/>；GitHub Advisory：<https://github.com/advisories>
- ZAP Baseline：<https://www.zaproxy.org/docs/docker/baseline-scan/>
- Nuclei：<https://github.com/projectdiscovery/nuclei>；Trivy：<https://github.com/aquasecurity/trivy>
- OWASP API Security：<https://owasp.org/API-Security/>

## 16. 最终开发指令

先理解真实代码与配置，再设计最小可维护实现。优先完成企业认证、统一资产和探测、证书到期、通知网关替换兼容性，然后逐步增加安全实验与公开漏洞情报。不要擅自升级、替换或修改现有 Prometheus 安装与生产配置，不要为了实现 Web 后台而引入不必要的基础设施。所有运行效果以真实测试与验收为准；不确定的旧接口和配置必须标记并核对，不能凭截图猜测。任何真实凭据不得进入交付仓库。
