# AtlasSecOps 企业级 L3–L7 安全监测与漏洞扫描架构方案（v3.0 · 唯一权威版）

> **文档性质**：架构重构与模块化设计蓝图（本阶段仅输出方案，不改动现有代码与运行容器）。
> **版本关系**：本文为 **唯一权威架构文档**，已合并并取代早期草稿 v1 / v2(v2.1)（二者已删除）。本文自包含，不再引用已删除文档。
> **基准版本**：`AtlasSecOps` 当前仓库（`/center` 扁平单体，SQLite Schema `v10`）。
> **约束对齐**：严守 [平台总目标](SecOps_Platform_Development_Goals_v1.md) 与 [扫描需求规范](AtlasSecOps_Scan_Requirements_v1.md)。本平台面向 **企业自有/已获授权资产** 的授权安全测试；payload 与 PoC 复现为平台正式能力，但统一受 **授权台账 + 隔离靶场 + 分级门禁** 约束（见 §4.3 门禁与 §14 红线）。

---

## 1. 现状诊断：为什么当前 `center/` 需要重构

核心实现平铺在 `/center`（`app.py`、`worker.py`、`baseline_audit.py`、`lab_probes.py`、`checks.py`、`ip_audit.py`、`nginx_audit.py`、`xff_evidence.py`、`scanner_results.py`、`intelligence.py`、`sbom_match.py` 等 20 余个同级 `.py`），作为企业级 L3–L7 全栈 Web 安全平台演进时存在四个结构性问题：

1. **业务域混杂、单文件耦合过高**：认证、资产、监测、情报、配置发布与扫描执行跨模块直引数据库与全局状态，`app.py`（~1,200 行）承担全部路由转发与权限判定。
2. **网络/监控与主动漏扫未分层解耦**：L3/L4（ICMP/TCP/DNS/IPv4/6/TLS）、L5/L6（K8s/系统/框架基线）、WAF/Nginx 回归与 L7 漏洞验证分散，缺统一任务抽象（Job/Runner）。
3. **缺标准化开源引擎适配层**：当前仅 Nuclei JSONL / ZAP JSON 事后导入（`scanner_results.py`），无法以隔离沙箱调度多引擎，也无版本/许可证治理。
4. **缺可审计的复现与回归目录**：CVE 验证、CRS 3.3/4.22、Nginx 防护规则与 Web/API 检测之间没有版本化验证用例（预期状态、误报基线、修复复测依据）。

---

## 2. 企业核心能力映射（15 项基础 + 7 项增补）

### 2.1 基础 15 项

| # | 能力 | 目标范围 | 现有基础 | 重构目标模块 |
|---|---|---|---|---|
| 1 | 企业认证 | LDAP/AD/OIDC/SAML SSO | 仅反代认证头/JWT SSO + 本地账号 | `modules/auth/`：OIDC/SAML2/LDAP 连接器 + RBAC |
| 2 | 资产管理 | 域名/URL/IP/端口/API/环境分组 | `projects.py` `sources.py` | `modules/assets/`：统一资产模型 + CDN 节点库 |
| 3 | HTTP 监控 | 状态码/响应时间/内容校验/GET·POST | `checks.py` `endpoint_trials.py` | `modules/monitors/http_probe.py` |
| 4 | SSL/TLS 监控 | 有效期/信任链/域名匹配/续签 | `checks.py` `baseline_audit.py` | `modules/monitors/tls_probe.py`：SAN/CN/OCSP/续签比对 |
| 5 | 网络探测 | ICMP/TCP/DNS/IPv4/IPv6 | `checks.py`（缺可控 ICMP） | `modules/monitors/net_probe.py`：双栈 + ICMP + DNS 变更 |
| 6 | 公网暴露 | 非预期端口/管理接口/敏感文件 | `baseline_audit.py` | `modules/exposure/` |
| 7 | WAF 验证 | Cloud Armor CRS 3.3/4.22 | 仅规则对照 | `modules/waf_nginx/cloud_armor.py` |
| 8 | Nginx 验证 | 公共规则/配置回归 | `nginx_audit.py` `xff_evidence.py` | `modules/waf_nginx/nginx_validator.py` |
| 9 | Web 漏洞 | SQLi/XSS/SSRF/RCE/LFI/RFI | `lab_probes.py` `scanner_results.py` | `modules/web_audit/` + `scanners/` |
| 10 | API 安全 | 越权/认证/Session/Token/方法 | `lab_probes.py` `baseline_audit.py` | `modules/api_lab/`：多身份(Role A/B) |
| 11 | 漏洞情报 | CVE/0-day/KEV/EPSS/公告 | `intel_feeds.py` `sbom_match.py` `layers.py` | `modules/intel_sbom/` |
| 12 | Exporter | 独立 Prometheus /metrics | `prometheus.py`（只读拉取） | `modules/exporter/` |
| 13 | 告警管理 | WhatsApp/Telegram | 告警与周报仅支持这两个渠道 | `modules/notify/` |
| 14 | 配置管理 | 发布/版本/审批/回滚 | `config_versions`/`proxy_policies`(`store.py`) | `modules/config_release/` |
| 15 | 数据存储 | SQLite 无外部 DB | SQLite+`schema.sql`(v10)+backup/restore | `core/db.py`：WAL，大报告外置摘要指针 |

### 2.2 增补 7 项（v3 新增能力域）

| # | 增补能力 | 目标范围 | 目标模块/目录 |
|---|---|---|---|
| 16 | 工具集结与版本治理 | 22 引擎统一注册表、能力矩阵、四类接入模式 | `scanners/registry.yaml` + `capability_matrix.yml` |
| 17 | CVE 复现与组合 | 每 CVE 独立清单 + payload/检测脚本 + PoC 复现 + 组合链 | `cve_poc/` + `web_audit/chain_engine.py` |
| 18 | 多级接口与子域发现 | `/api` `/v1/api` `/api/v3` `/mini` `/doc` 及二三级 + 子域 | `modules/recon/` + `modules/campaigns/` |
| 19 | CDN/XFF 与源站边界 | CDN 网段入库、XFF 伪造验证、源站/后端 LB 暴露报告 | `modules/cdn_xff/`（联动 `waf_nginx`/`assets`） |
| 20 | AI API 辅助 | 分诊/去重/报告草稿/研判（只读、可审核、可关闭） | `modules/ai_assist/` |
| 21 | 完整 Campaign 与报告 | 授权编排一次完整探测并输出报告 | `modules/campaigns/` + `modules/retest_reports/` |
| 22 | 安全治理与门禁 | 授权台账、审批、速率/白名单、门禁 fail-closed | `core/security.py` + 各执行器 scope guard |

---

## 3. 目标目录架构

```text
AtlasSecOps/
├── AtlasSecOps_Enterprise_Architecture_v3.md   # 本方案（唯一架构文档）
├── AtlasSecOps_Scan_Requirements_v1.md         # 扫描与复测需求（输入）
├── SecOps_Platform_Development_Goals_v1.md     # 平台红线与总目标（输入）
└── center/
    ├── src/atlasec/
    │   ├── main.py                 # 应用入口与中间件
    │   ├── worker.py               # 多池调度执行器（监控/基线/隔离扫描）
    │   ├── cli.py                  # atlasec CLI（-t / -s reload / init / backup）
    │   ├── core/
    │   │   ├── db.py               # SQLite WAL 连接池、租约锁、迁移、备份 API
    │   │   ├── security.py         # 授权台账、门禁 scope guard、CSP、脱敏、SSRF 校验
    │   │   ├── scheduler.py        # 单实例租约、优先级队列、退避重试、熔断
    │   │   └── taxonomy.py         # OSI 四层 + 框架标签体系
    │   ├── modules/
    │   │   ├── auth/               # LDAP/AD/OIDC/SAML SSO + RBAC
    │   │   ├── assets/             # 域名/URL/IP/Port/API/环境 + CDN 节点库
    │   │   ├── monitors/           # HTTP / TLS / ICMP·TCP·DNS 双栈
    │   │   ├── exposure/           # 端口/K8s/敏感文件/框架产物
    │   │   ├── waf_nginx/          # Cloud Armor CRS 3.3/4.22 + Nginx/ip.map + XFF
    │   │   ├── web_audit/          # Web 漏洞编排 + chain_engine.py + playbooks/
    │   │   ├── api_lab/            # 多身份越权/Session/Token/方法权限
    │   │   ├── intel_sbom/         # CVE/0-day/KEV/EPSS + SBOM 可解释匹配
    │   │   ├── recon/              # 多级接口 + 二三级子域发现
    │   │   ├── cdn_xff/            # CDN 源站暴露 & XFF 伪造评估
    │   │   ├── campaigns/          # 完整探测编排（授权→发现→匹配→验证→报告）
    │   │   ├── ai_assist/          # AI API 辅助层（只读/审核/可关闭）
    │   │   ├── retest_reports/     # 可比复测(AT-08) + 月报/CSV 导出
    │   │   ├── exporter/           # 独立 /metrics
    │   │   ├── notify/             # WhatsApp/Telegram + 告警模板 + 周报
    │   │   └── config_release/     # 草稿→审批→发布快照→差异→回滚
    │   └── scanners/
    │       ├── registry.yaml       # 引擎注册表（execution_mode/version/license/digest）
    │       ├── capability_matrix.yml # 能力→引擎→允许 profile→门禁
    │       ├── contracts.py        # ScanTask / FindingRecord 契约
    │       ├── sandbox_runner.py    # 非 root、无 Docker socket、CPU/内存/白名单约束
    │       ├── normalizer.py        # 多引擎归一化 + 指纹去重 + 脱敏 + CWE 映射
    │       ├── cve_verifier.py      # 驱动 cve_poc/ 的检测与 PoC 复现
    │       ├── adapters/            # 22 款工具适配器（见 §4）
    │       └── exploit_frameworks/  # msf_adapter.py / beef_adapter.py（门禁 L3）
    │
    ├── cve_poc/                     # CVE 复现库（payload + 检测脚本 + PoC 复现 + 组合）见 §5
    ├── repro_labs/                  # 规则回归靶场（WAF CRS / Nginx / 漏洞类属性）
    │   ├── docker-compose.lab.yaml  # 独立 bridge 内网，禁映射公网出口
    │   ├── waf_crs_matrix/          # CRS 3.3 vs 4.22 回归矩阵
    │   ├── nginx_regression/        # Nginx 公共规则 + ip.map 回归
    │   └── discovery_catalog/       # 外置、版本化的路径/子域字典
    │
    ├── web/                         # 前端控制台（现 static/ 渐进组件化）
    ├── migrations/                  # SQLite 增量迁移脚本
    ├── deploy/                      # systemd / offline-bundle / install.sh
    └── tests/                       # 单元/契约/压测/UI 回归
```

### 模块化调用与安全边界图

```mermaid
flowchart TB
  Auth["企业认证 (LDAP/AD/OIDC/SAML)"] --> Core["Core 内核 (RBAC/授权台账/门禁/SQLite WAL)"]
  Core --> Assets["资产中心 (域名/URL/IP/Port/API/CDN 节点)"]
  Core --> Config["配置发布与回滚"]
  Assets --> Recon["多级接口 & 子域发现 (recon)"]
  Recon --> Sched["单实例调度队列与租约锁"]
  Sched --> Mon["L3-L5 监控 (HTTP/TLS/ICMP/TCP/DNS/暴露面)"]
  Sched --> WafNginx["WAF (CRS 3.3/4.22) & Nginx/XFF 边界验证"]
  Sched --> CdnXff["CDN 源站暴露 & XFF 伪造评估"]
  Sched --> Sandbox["隔离沙箱执行器 (门禁 scope guard)"]
  Sandbox --> Adapters["scanners/adapters + exploit_frameworks (L3)"]
  Sandbox --> CvePoc["cve_poc/ 检测 + PoC 复现 + 组合链"]
  Repro["repro_labs/ 规则回归"] --> WafNginx
  Mon & WafNginx & CdnXff & Adapters & CvePoc --> Normalizer["归一化·指纹去重·可比复测(AT-08)"]
  Intel["漏洞情报 & SBOM (CVE/0-day/KEV/EPSS)"] --> Normalizer
  AI["AI 辅助 (只读/审核)"] -.建议.-> Normalizer
  Normalizer --> SQLite[("SQLite WAL")]
  Campaign["完整 Campaign 编排"] --> Sched
  SQLite --> Reports["后台报告 + 复测基线"]
  SQLite --> Notify["告警路由 (WhatsApp/Telegram) + 周报"]
  SQLite --> Metrics["独立 Exporter (/metrics)"]
```

---

## 4. 引擎矩阵·版本治理·分级门禁

### 4.1 22 款引擎与定位

| 序 | 工具 | 状态 | 专长 | 接入模式 | 门禁 |
|--:|---|---|---|---|---|
| 1 | OWASP ZAP | 活跃主力 | 爬虫/主被动/API | `sandboxed_active`+导入 | L2 |
| 2 | Nuclei | 活跃 | 模板/指纹/CVE 候选 | `sandboxed_active` | L2 |
| 3 | Wapiti | 活跃(Py3) | SQLi/XSS/SSRF/XXE/LFI/RFI/cmd | `sandboxed_active` | L2 |
| 4 | Nikto | 活跃(Perl) | 服务器配置/危险方法/敏感文件 | `sandboxed_active`+导入 | L2 |
| 5 | ffuf | 活跃 | 高性能路径/参数/子域模糊 | `sandboxed_active` | L2 |
| 6 | Wfuzz | 可用(旧) | 路径/参数/Header 枚举 | `sandboxed_active` | L2 |
| 7 | SQLmap | 活跃 | SQLi 全类型（受控 profile） | `sandboxed_active` 只读 | L2 |
| 8 | Nessus | 商业活跃 | 主机/网络/中间件/合规 | `api_import`/`report_import` | L2 |
| 9 | OpenVAS/Greenbone | 开源活跃 | 网络与服务漏洞 | `sandboxed_active`/导入 | L2 |
| 10 | Burp Suite Pro/Ent | 商业活跃 | 可扩展 DAST/API | `api_import`/`report_import` | L2 |
| 11 | Metasploit | 活跃·利用框架 | `auxiliary/scanner` 检测 + 靶场 PoC | `lab_only`/`metadata_import` | **L3** |
| 12 | BeEF | 利用框架 | 浏览器侧 XSS 验证 | `lab_only` | **L3** |
| 13–22 | Arachni / w3af / Vega / Grabber / Golismero / XssPy / Xenotix / JSky / Safe3 WVS / Acunetix WVS | 停更/历史/商业 | 遗留报告 + 检测 taxonomy 吸收 | `report_import` / 设计参考 | L1 |

> **「集结」= 统一注册表 + 统一任务契约 + 统一能力矩阵 + 统一证据模型**，不是塞进一个镜像。截至编写时点（2026-12）**不虚构「2027 最新版」**；注册表按季度复核版本、许可证与输出契约。

### 4.2 注册表约束（`scanners/registry.yaml`）

```yaml
tools:
  - id: zap
    execution_mode: sandboxed_active   # sandboxed_active | api_import | report_import | lab_only | disabled
    capabilities: [crawl, passive, active_safe, openapi]
    allowed_profiles: [baseline, api_import]
    version_pin: "<registry-verified>"
    source_digest: "sha256:<digest>"
    license_review: approved
    last_verified: "2026-12-16"
    gate: L2
```

- 启动校验：许可证未审、来源不明、版本无法核验者自动 `disabled` 或降级为仅导入，不静默启用。
- 调度按**能力而非品牌**选引擎：`能力 → 允许 profile → 目标约束(门禁) → 结果契约`；结果必带引擎 ID/版本/profile/digest。
- 商业工具凭据只在服务端加密存储，不入前端/日志/导出/仓库。

### 4.3 分级授权门禁（所有引擎与 payload/PoC 统一适用）

| 门禁 | 含义 | 允许目标 | 允许动作 | 审批 |
|---|---|---|---|---|
| **L1 纯导入** | 只解析外部报告 | 文件 | 解析/归一化/去重 | 无 |
| **L2 授权探测** | 授权资产低频 | `authorized=true` 已登记资产 | 指纹、版本探测、**非破坏性检测 payload** | 管理员授权 |
| **L3 靶场利用/PoC 复现** | 受控利用验证 | **仅** `sandbox=true` 隔离靶场 / 授权同构环境 | **PoC 复现、组合链验证、利用框架** | **逐次人工审批 + 双人确认** |

> 生产/公网资产最高只到 **L2（非破坏性检测 + 报告）**；真实 PoC 复现、组合利用、Metasploit/BeEF **只在 L3 隔离靶场或书面授权的同构测试环境**执行。

---

## 5. CVE PoC 复现库 `cve_poc/`（payload + PoC 复现 + 组合）

> 按你的要求：**每个 CVE 有对应目录、目录内含 payload/检测脚本、支持 PoC 复现、CVE 可单点也可组合**。全部能力统一受 §4.3 门禁约束——payload 与 PoC 执行只在授权资产(L2 非破坏)或隔离靶场(L3 复现)内进行。

### 5.1 目录结构（按 CVE 组织）

```text
cve_poc/
├── README.md                      # 范围、授权、隔离、清理与门禁声明
├── _index.yml                     # CVE → 组件 → 适用引擎 → 门禁 → 验证模式 索引
├── CVE-YYYY-NNNNN/
│   ├── meta.yml                   # id/CWE/CVSS/EPSS/KEV/受影响·修复版本/官方公告
│   ├── fingerprint.yml            # 组件与版本识别：banner/路径/依赖 hash/SBOM 规则
│   ├── payloads/                  # ★ payload 与检测向量（带唯一安全标记；OOB 仅指靶场内网）
│   ├── detect/
│   │   ├── probe.yml              # 存在性探测步骤（L2 非破坏）
│   │   └── signatures.yml         # 命中特征与脱敏证据模板
│   ├── poc/                       # ★ PoC 复现（L3 靶场）
│   │   ├── lab/docker-compose.yaml# vulnerable / fixed 双版本，仅内部 bridge
│   │   ├── run.py                 # 复现编排（授权 + 逐次审批后执行）
│   │   └── assertions.yaml        # 复现成功判定 + 清理步骤
│   ├── expected.yml               # 受影响 vs 已缓解 判定
│   ├── chain.yml                  # 组合前置/后置能力（见 §5.4）
│   └── remediation.yml            # 修复版本/缓解/复测规则(AT-08)
└── chains/                        # CVE 组合/攻击链定义
```

- `payloads/` 带**唯一安全标记**（如 `atlasec-<token>`），盲打类 OOB 回连地址**只允许指向靶场内网**，不外联公网。
- 对生产资产默认只跑 `fingerprint` + `detect`（L2 非破坏）；`poc/` 的真实复现只在 L3 靶场/授权同构环境执行。

### 5.2 payload 来源与生成策略

- **以复用现有开源规则库为主、而非凭空生成**：首选 **Nuclei 模板**（检测导向、可直接写导入器），辅以 Metasploit `auxiliary/scanner`、Nmap NSE(vuln)、ZAP/Wapiti 规则；Exploit-DB/PoC 仓库**只抽检测信号 + 在 `poc/` 内做靶场复现**。
- 约 70–80% 的 CVE 靠「版本指纹 + 现成模板」即可确证，无需逐个手写。
- **AI（`ai_assist/`）只做草稿与归一化**（抽结构化检测要素、生成 fingerprint 草稿、误报研判），**不作 payload 自动生成器或正确性裁判**；产出经人工复核 + 靶场回归 + 版本门禁后才上线。
- 覆盖优先级：**命中资产 SBOM → KEV → 高 EPSS → 其余**；每条过「去重 + 版本门禁 + 靶场验证」闭环，不为凑数造无意义脚本。

### 5.3 单 CVE 探测与匹配链

```text
route_inventory + asset + technology_fingerprint + SBOM/version + CVE/KEV/EPSS + verification_policy
```
1. 路由级：路径/参数/认证/是否被 WAF 拦截（不用利用载荷）。
2. 组件级：响应特征 + JS 依赖 + SBOM 定产品与版本 → CVE 候选。
3. 候选级：`candidate_version_match` / `route_reachable` / `needs_verification` + 证据。
4. 验证级：有 `detect/` → L2 非破坏探测确证；有 `poc/` 且授权 → L3 复现。
5. 组合级：读 `chains/` 展示可达性与前置条件图。

### 5.4 CVE 组合 / 攻击链（`web_audit/chain_engine.py` + `cve_poc/chains/`）

```yaml
# cve_poc/chains/origin_exposure_to_rce.yml（示意）
id: CHAIN-ORIGIN-RCE-001
title: "CDN 源站暴露 + XFF 信任 + 组件 RCE 组合可达性"
steps:
  - ref: cdn_xff/origin_exposure     # 后端 LB 可直连
  - ref: cdn_xff/xff_spoofable       # 源站信任转发头
  - ref: CVE-YYYY-NNNNN              # 组件侧 CVE
evaluation:
  mode: assessment + sandbox_reproduce   # 默认研判可达性；真实串联复现仅 L3 靶场
report: "组合攻击路径图 + 每跳证据 + 阻断点建议"
```
- 组合结论分级：`observed` / `inferred` / `needs_authorization` / `not_tested` / `not_reproduced`；多个中性条件不得直接写成「可入侵」。
- 组合真实串联复现**只在 L3 靶场**，每步间重置靶场、禁持久化、禁向真实资产发请求。

---

## 6. 检测证据分级与 PoC 复现定位

确证强度四档，平台对生产资产默认停在 1–3 档；第 4 档 PoC 复现为**正式能力**，但只在 L3 靶场/授权同构环境执行：

| 档 | 方法 | payload | 证明 | 执行门禁 |
|---|---|---|---|---|
| 1 版本指纹 | 组件+版本落入受影响区间 | 不要 | 疑似 | L2 |
| 2 被动特征 | 响应头/默认页/敏感文件/报错 | 不要 | 很可能 | L2 |
| 3 无害主动探测 | 安全标记 / OOB(靶场) / 时间差（SSTI `{{7*7}}`→`49`、盲注布尔/时延） | 无害 | **确认存在** | L2 |
| 4 **PoC 复现** | 完整复现（vulnerable/fixed 双靶场 + 断言 + 清理） | 完整 | **可复现/可利用性** | **L3 靶场 + 逐次审批** |

**升级链路（正式实现）**：第 1–3 档确证为**高危**且需进一步验证时，由安全组在后台申请 → L3 PoC 复现（隔离靶场或书面授权的同构环境）→ 复现结果与 fixed 对照回填，支撑可比复测(AT-08)。真实业务域名需**书面授权**后才可创建主动 Campaign，否则后台显示「未授权/不可执行」。

---

## 7. 多级接口与子域发现 `modules/recon/`

覆盖「二级三级 + `/api/` `/v1/api` `/api/v3` `/mini` `/doc` 等常见接口探测」。字典外置在 `repro_labs/discovery_catalog/`，版本化、按授权与限速加载。

### 7.1 路径层级（L0–L3 种子，非固定部署目录）

| 级别 | 种子示例 | 目标 |
|---|---|---|
| L0 | `/` | 根路径、站点导航 |
| L1 | `/api/` `/api/v1/` `/v1/api/` `/api/v3/` `/mini/` `/doc/` `/docs/` `/swagger/` `/openapi.json` `/graphql` `/actuator` `/health` | 常见 API/文档/健康入口 |
| L2 | `/api/<resource>` `/v1/api/<resource>` `/api/v3/<resource>` `/mini/<module>` `/doc/<chapter>` | 资源/模块/文档子域 |
| L3 | `/api/v3/<resource>/{id}/<action>` `/v1/api/<resource>/<subresource>` `/mini/<module>/<action>` | 更深层 API 与动作 |

同时覆盖**域名层级**：`api.` `doc.` `admin.` `test.` `uat.` `lb.` `origin.` `internal.` 等二/三级子域（被动 CT 日志/DNS/情报 + 授权内主动解析）。

### 7.2 发现纪律

- 来源融合：爬取 + `robots.txt`/sitemap + OpenAPI/Swagger + GraphQL schema（授权时）+ JS bundle/source map + 网关/CDN 日志 + 历史报告。
- **软 404 基线**：每层先采样随机不存在路径，比对状态码/长度/响应摘要/`Content-Type`/跳转/标题；拦截页、登录页、默认站点、缓存响应单独归类，不记为「接口存在」。
- 默认只用 `GET/HEAD/OPTIONS`；其他方法需授权策略明确允许。遵守速率/并发/深度/预算；遇 WAF 拦截/连续超时/敏感跳转即停并记录。
- 真实路由入 `route_inventory`，关联资产/参数/认证/技术栈/来源；发现项默认**候选待审核**，经确认才纳入扫描（不自动扩面）。每个存活接口 → 组件指纹 → 喂 §5 的 CVE 单点/组合探测。

---

## 8. CDN 源站暴露 & XFF 伪造评估 `modules/cdn_xff/` + abc.com 工作流

CDN 源站暴露 / XFF 信任边界绕过是标准授权安全评估。平台**检测并报告暴露面与可达性证据**；识别到内部地址即按边界停止，不做未授权的内网横向。

```text
modules/cdn_xff/
├── cdn_catalog.py     # 仅从厂商官方渠道同步 CDN 公网网段（Cloudflare/EdgeOne/Akamai/Fastly），带来源/抓取时间/摘要/失效时间
├── origin_exposure.py # 源站暴露：Host 绑定节点 IP、历史 DNS、证书 SAN、泛域名回源比对
├── xff_spoof_probe.py # 经 CDN 节点注入伪造 XFF/CF-Connecting-IP，判定源站是否信任转发头
├── trust_boundary.py  # 结合 set_real_ip_from / ip.map 评估可信代理边界（复用 xff_evidence）
└── report.py          # 生成「源站暴露 + XFF 可伪造 + 后端 LB 可达」证据报告
```

### abc.com 端到端编排（`web_audit/playbooks/full_scan_abc.yml`）

```text
1) 资产登记   abc.com（需书面授权），识别 CDN = Cloudflare
2) 节点入库   从 cdn_catalog 导入 Cloudflare 官方公网段 → assets.cdn_nodes
3) 发现      recon：枚举 api./doc./lb.* 子域 + /api /api/v3 /doc 等多级接口
4) 源站暴露   origin_exposure：
             A) 用 CDN 节点 IP + Host: abc.com 请求，比对是否回源到可直连源站
             B) api.abc.com 经 CDN/nginx 泛域名(*)，后端另有 doc.abc.com；
                经 Host 改写/节点绑定探测请求是否被回源到后端 LB
5) XFF 判定   xff_spoof_probe：经节点注入伪造 XFF；若 set_real_ip_from 过宽或应用直取 XFF → 判定「可伪造」
6) 边界研判   trust_boundary：确认「后端 LB 可达 + 转发头被信任」=> 信任边界绕过成立
7) CVE 研判   对探到的后端组件做 §5 单点/组合可达性评估（生产侧只研判+非破坏；复现走 L3 靶场）
8) 报告      report：源站/LB 地址(脱敏)、可伪造证据、可达性链路图、阻断建议 → SQLite → 告警 → 后台报告
```

**边界纪律**：出现内部地址/私有 LB 证据后，平台记录为「源站隔离/敏感暴露候选」并**停止**用节点继续绑定探内网/枚举端口/横向；报告写「疑似暴露，待所有者确认」，**不写「已进入内网」**。内部地址脱敏存储、通用报告掩盖。真实域名未授权时后台只显示「不可执行」。

---

## 9. 后台 AI 能力接入 `modules/ai_assist/`

AI 是**分析助手**，不是扫描执行器、授权人或攻击规划器。

```text
modules/ai_assist/
├── provider.py   # 可插拔：OpenAI 兼容 / Azure OpenAI / Anthropic 兼容 / 本地推理端点
├── config.py     # base URL/模型/超时/并发/预算/出网白名单；API Key 服务端加密，前端只显掩码
├── redactor.py   # 外发前脱敏：剥离域名/IP/密钥/PII/请求体，仅发结构化摘要
├── tasks/        # triage(分诊去重) / report_gen(报告草稿) / remediation / chain_reason(研判)
└── audit.py      # 模型/模板哈希/输入摘要/Token/审核人/状态 全程审计
```

- **只读输入**：仅归一化发现摘要、脱敏证据、资产元数据、CVE/KEV/EPSS/SBOM、本地报告；默认不发原始 Cookie/凭据/请求体/内部地址全集/未审核利用代码；每项目可关外网，优先本地模型。
- **明确禁止**：创建授权、改范围、批准扫描、直接调扫描器/Shell/浏览器、生成并执行利用 payload、自动入验证队列、写「已确认漏洞」。
- **防提示注入**：网页/JS/报告/文件名均为不可信数据；输出过固定 JSON Schema 校验，失败即丢弃；工具调用仅白名单只读查询。
- **人工审核**：AI 批注与正式发现分表存储，UI 标「AI 建议，未验证」；支持一键关闭 + 导出审计。

---

## 10. 完整 Campaign 与后台报告 `modules/campaigns/`

一次「完整探测」是**可授权、可暂停、可审计、可解释**的编排，而非无上限自动攻击：

```text
授权与范围 → 资产/CDN 归一化 → 被动信息 → 低影响主动探测
→ 多级接口发现 → 指纹/SBOM/CVE 匹配 → XFF/源站边界核查
→ 必要时隔离 CVE 验证/PoC 复现(L3) → 归一化与关联 → AI 辅助(可选)
→ 人工复核 → 报告与复测基线
```

- Campaign 必须绑定 `authorization_id` + 目标白名单 + 允许能力/引擎 + 速率/停止条件；任一缺失不得启动主动阶段。越界路径/主机/方法直接丢弃并审计。
- 后台接口：创建(带 `authorization_id`)/查状态/停止/读报告/提交复核/导出；报告为不可变快照，导出与 AI 审核受 RBAC/CSRF 保护并留审计。
- 报告字段：授权与范围、资产/CDN 快照及来源、DNS/TLS、多级接口清单与软 404 基线、CVE 单/组合候选及验证状态、XFF 信任边界结论、源站隔离候选、覆盖与未测试项、证据索引、AI 批注与人工审核、修复建议、复测基线、工具版本与审计。
- 结论状态：`observed`/`inferred`/`confirmed`(授权复测确认)/`needs_authorization`/`not_tested`；无证据不得升级 `confirmed`。

---

## 11. 告警模板与周期报告 `modules/notify/`

### 11.1 事件告警模板（WhatsApp / Telegram）含发现/结束时间

每条事件带（UTC+8）：**发现时间 `detected_at`**（首次确证触发）、**结束时间 `resolved_at`**（连续两次正常/修复确认后恢复；未恢复显示「进行中」）、**持续时长 `duration`**（恢复时回填）。共用字段：项目、资产、类型、严重度、状态(suspected/confirmed/fixed)、发现/结束时间、证据摘要(脱敏)、复测编号。

```text
# WhatsApp（接口字数受限 → 精简，超额截断 + 「详见后台」）
[AtlasSecOps] 收银台/api.abc.com 确认 高危 SQLi
发现 12-16 14:03  结束 进行中

# Telegram（无硬限制 → 完整，超 800 字按现有分片）
🔴 [AtlasSecOps] 高危事件 · confirmed
项目：收银台  资产：api.abc.com/v3/order  类型：SQLi(CWE-89)  复测号：RT-00231
发现时间：2025-12-16 14:03 (UTC+8)   结束时间：进行中   持续：—
证据：参数 id 边界变化触发数据库语法异常(脱敏)；CRS 未拦截
处置：参数化绑定 + 规则回归；详情见后台报告页
```

### 11.2 每周定期报告（可配置，按渠道字数适配）

- 周期每周一次（UTC+8，可配星期/时刻），outbox 调度投递；内容来源 `findings`+`retest_reports` 周聚合，默认脱敏，可由 `ai_assist/report_gen` 生成草稿**经人工复核后发布**。
- **WhatsApp — 简约(~100 字)**：本周 新增/确认/修复/待处理 计数 + Top1 风险 + 「详见后台」。
- **Telegram — 完整(100–500 字)**：分项统计 + Top N 风险 + 环比趋势 + 后台链接。
- **模式二选一**：**简约**(计数概览) / **复杂**(分项+趋势+明细摘要，建议仅 Telegram；WhatsApp 会被截断)。

```text
# WhatsApp 简约周报
[AtlasSecOps 周报 12/10–12/16] 新增7 确认3 修复4 待处理5
最高危：api.abc.com SQLi(确认)  详见后台

# Telegram 完整周报（复杂模式）
📊 AtlasSecOps 安全周报 (12/10–12/16)
总览：新增7·确认3·修复4·待处理5（较上周 +2）
按类型：SQLi2·XSS1·暴露面3·证书1
Top：1) api.abc.com SQLi(确认·高危)·进行中 2) doc.abc.com 源站暴露+XFF 可伪造(确认) 3) *.abc.com 证书23天到期
趋势：暴露面↓ 注入↑   后台：<链接>
```

---

## 12. `scanners/` 统一归一化结果模型

所有引擎（ZAP/Nuclei/Wapiti/Nikto/SQLmap/Burp/Nessus/OpenVAS 及遗留导入）输出必须经 `normalizer.py` 清洗为统一格式再入 SQLite（禁写原始请求体、Cookie、真实密码；payload 仅存脱敏引用）：

- `fingerprint`: `sha256(project+asset_id+engine+rule_id+normalized_path+param)`（跨轮去重，支持 AT-08）
- `layer`&`tag`: 映射 `taxonomy.py` 四层（network/platform/runtime/web）+ 漏洞标签
- `verification_state`: `observed`/`inferred`/`suspected`(默认)/`confirmed`/`needs_authorization`/`not_tested`/`no_safe_verification`；无证据不得 `confirmed`
- `review_state`: `open`/`dismissed`/`accepted_risk`（与证据等级分离）
- `scope_ref`: `campaign_id`/`authorization_id`/范围/窗口；越界拒收并审计
- `route_ref`: `route_id`/`route_level`/规范化路径/参数/认证/来源
- `tool_ref`: 引擎/版本/digest/profile/上游引用/最后验证时间
- `cve_refs`: CVE/CWE/受影响·修复版本/来源；区分 `candidate_version_match`/`route_reachable`/`lab_verified`/`no_safe_verification`
- `composition_refs`: 引用 `cve_poc/chains/` 前置关系
- `evidence_refs`: 每发现至少一个证据索引或显式推断；原始证据入受限外置存储，主库存摘要+指针
- `sanitized_evidence`: 脱敏位置模板、状态码对照、规则/CWE 编号、安全偏差摘要
- `ai_annotation`: 与正式发现分表，记模型/模板哈希/输入摘要/审核人/状态/时间

---

## 13. 分阶段演进路径（兼容现有部署，不破坏监控）

| 阶段 | 目标 | 验收 |
|---|---|---|
| **P1 目录重构与内核解耦** | `/center/*.py` 按 `core/`+`modules/` 拆分；保留旧入口与 `schema.sql` | 原 83 项测试、`atlasec CLI`、`docker compose` 全通过，数据无缝迁移 |
| **P2 认证与网络监控补全** | `auth/`(LDAP/AD/OIDC/SAML) + `notify/` 双渠道 + `exporter/` + 双栈/ICMP/DNS/TLS 续签 | 离线 Mock 全协议；不接真实生产 Prometheus/LDAP/通知服务 |
| **P3 WAF/Nginx 回归体系** | `waf_nginx/` + `repro_labs/waf_crs_matrix`、`nginx_regression` 容器化回归 | 独立隔离容器；不改线上 Cloud Armor/Nginx |
| **P4 引擎沙箱池与 API 实验** | `scanners/adapters/` 接 ZAP/Wapiti/Nikto/受控 SQLmap/ffuf；`api_lab/` 多身份越权 | 靶场闭环；SSRF 防护/限速/500 目标 SLA(AT-12) |
| **P5 工具注册表与 CVE 复现库** | `registry.yaml`/`capability_matrix`；接 Nessus/OpenVAS/Burp 导入 + 历史兼容；`cve_poc/` payload+detect+poc 双版本靶场；MSF/BeEF 仅 L3 | 注册表审计；至少一 CVE 满足 vulnerable 触发/fixed 不触发/对照通过/PoC 可复现可清理；payload 带安全标记且 OOB 仅靶场 |
| **P6 多级接口发现与 CVE 匹配** | `recon/` L0–L3 + 软 404 + `route_inventory`；CVE 单/组合接 `cve_poc` | 授权合成域正确发现 `/api//v1/api/api/v3/mini/doc` 及二三级；软 404 过滤；组合不连真实目标 |
| **P7 CDN/XFF 边界与完整 Campaign** | CDN 官方网段同步 + 节点图谱 + XFF 边界验证 + 源站候选；`campaigns/` + 后台报告 | 合成 CDN 靶场端到端；发现内部地址即停；未授权真实域名不可启动 |
| **P8 AI 辅助与最终安全验收** | AI 网关/脱敏/只读 Allowlist/审核队列/预算/审计；全链路压测与安全测试 | AI 无写/无扫描利用权限；提示注入与越权调用测试通过；可完全关闭；500 目标 SLA(AT-12) |

---

## 14. 验收清单与安全红线

| 编号 | 验收项 | 通过标准 |
|---|---|---|
| A1 | 引擎注册与能力矩阵 | 每工具有许可证/版本核验/接入模式/允许 profile/最后验证时间；未知项 fail-closed |
| A2 | CVE 目录 | 每纳入 CVE 有 meta/fingerprint/payloads/detect/poc 双版本靶场/断言/清理/上游引用；无安全验证者标 `no_safe_verification` |
| A3 | PoC 复现与组合 | PoC 与组合串联只在 L3 靶场/授权同构环境；每步重置、禁持久化、禁向真实资产发请求 |
| A4 | 多级接口发现 | 区分真实路由/软 404/拦截页/登录页/默认站点；字典外置、限速、可审计 |
| A5 | CDN 节点入库 | 厂商官方来源 + 抓取时间/摘要/有效期；只作可信来源判定，不作扫描跳板 |
| A6 | XFF 信任边界 | 非受信转发头不得错误影响访问决策；发现差异即停并记录 |
| A7 | 源站/内部 LB 暴露 | 内部标识出现即停；报告写「疑似暴露待确认」；不回源绕过/内网探测/横向 |
| A8 | AI API | 只读/脱敏/人工审核/防注入/预算/审计；无扫描利用权限；可完全关闭 |
| A9 | Campaign 与报告 | 绑定授权与范围；结论有证据与验证状态；含覆盖/未测试项/工具版本/审核记录 |
| A10 | 授权门禁 | 未取得书面授权的域名（含示例 `abc.com`）只显示「不可执行」，不发任何主动请求 |
| A11 | 版本刷新 | 不虚构「2027 最新版」；季度验证更新注册表并记录来源与审批 |
| A12 | 数据与秘密保护 | 主库不存 Cookie/密码/完整请求体；payload 带安全标记且脱敏引用；报告脱敏；AI 只收允许数据 |

**硬性红线（payload 与 PoC 启用）**：

1. **授权优先**：不对未授权第三方域名发起请求/端口探测/回源验证；`abc.com` 等真实域名须书面授权 + 目标白名单齐备才可创建主动 Campaign。
2. **payload/PoC 受门禁**：payload 带唯一安全标记、OOB 仅指靶场内网；真实 PoC 复现、组合利用、Metasploit/BeEF **只在 L3 隔离靶场或书面授权同构环境**，非破坏检测 人工手动触发；产出留审计。
3. **停在边界**：识别到内部地址/私有 LB 即停，不用 CDN 节点/XFF/代理链进入内网、绕过访问控制或持续访问；报告不写「已进入内网/已突破 CDN/已控制后端」。
4. **不自动扩面**：recon 发现的子域/接口、日志中的未知地址一律候选待审核，经管理员确认才纳入。
5. **AI 无决策权**：AI 不得授权、改范围、批准扫描或触发利用；产出均需人工审核并留审计。
6. **执行器最小权限**：非 root、无 Docker socket、CPU/内存/目标白名单约束，仅审批网段；靶场独立 bridge 内网、禁映射公网出口。
7. **存储脱敏**：源站 IP、LB 地址、日志样本、凭据、原始请求体不入主库或一律脱敏；主库只留位置模板/规则编号/证据指纹。
8. **商业合规**：商业工具须合法许可证；平台不提供破解/绕过许可/未审计二进制分发。

> **交付说明**：本文仅为架构方案，未改 `center/` 代码、未接入任何工具、未执行任何探测、未生成或执行利用 payload。能力按 P1–P8 逐步实现，以隔离靶场与书面授权资产作为验收对象。
