# CVE PoC 复现库（`cve_poc/`）

本目录按 CVE 组织检测清单与 L3 隔离靶场复现（架构 §5）。

- **L2 授权探测**：仅允许非破坏性的版本指纹与安全探测（`detect/`），必须通过 `core/security.py` 授权台账与门禁校验。
- **L3 靶场复现**：`poc/` 仅允许在 `sandbox=true` 的隔离靶场、逐次人工审批 + 双人确认后执行；生产/公网资产最高只到 L2。
- **安全标记**：`payloads/` 内每个文件必须包含 `atlasec-<token>` 唯一安全标记；OOB 回连地址只允许指向靶场内网（127.0.0.0/8、10/8、172.16/12、192.168/16），禁止外联公网。
- **数据脱敏**：主库不保存 Cookie、真实密码、完整请求体与原始 IP 链。
- **不虚构版本**：上游公告、版本与摘要需季度复核后回填；未验证项明确标记 `no_safe_verification` 或 `poc_available: false`。
- **AI 边界**：`ai_assist` 只可生成草稿与研判建议，不得生成可执行利用 payload，也不得替代人工审核。

## 每个 CVE 的探测载荷（`payloads/*.yml`）

每个 CVE 目录下的 `payloads/*.yml` 声明该 CVE 对应的结构化探测载荷，由 `atlasec/cve_poc/payloads/catalog.py` 加载校验、`atlasec/scanners/cve_probe.py` 生成计划并执行：

```yaml
schema: 1
cve: CVE-YYYY-NNNNN
payloads:
  - id: CVE-YYYY-NNNNN-probe-id
    kind: http_probe        # http_probe（只读 GET/HEAD/OPTIONS）或 tls_probe（TLS ClientHello 握手）
    gate: L2                # L2 仅非破坏检测；L3 仅隔离靶场
    mode: detect            # detect（L2 授权探测）或 poc（L3 靶场）
    safe: true
    description: "..."
    marker: "atlasec-{{token}}"
    request: {method: GET, scheme: https, port: 443, path: "/...", headers: {X-Atlas-Marker: "{{marker}}"}, query: {}, body: "", timeout_seconds: 5}
    signatures:
      - id: hit-signature
        match: {status_in: [200], body_contains: "..."}   # 或 cipher_in / header_regex / body_regex / marker_reflected / manual_review
        state: observed
        evidence: "脱敏证据模板"
    expected: {vulnerable: "...", fixed: "...", inconclusive: "..."}
    cleanup: []
```

- 占位符：`{{token}}`（每次计划/执行随机生成）、`{{marker}}`（`atlasec-<token>`）、`{{target}}`、`{{sentinel}}`（RFC 5737 哨兵地址）。
- 无 YAML 文件的 CVE 会由 `detect/probe.yml` 自动合成只读探测载荷（HTTP GET 或 TLS ClientHello），确保索引内每个 CVE 都有对应载荷。
- 校验规则：必须含 `atlasec-` 安全标记、禁止外网 OOB URL、L2 仅允许只读方法与 `safe: true`、禁止 Cookie/Authorization 等敏感头与破坏性命令；`cve_verifier.integrity_report()` 与 `GET /api/cve-poc/payloads` 会报告校验失败项。
- 执行入口：`POST /api/cve-poc/probe/plan` 生成渲染后的载荷计划；`POST /api/cve-poc/probe/execute`（需 `confirm=true`、L2 `detect` 授权台账、每次请求前重验授权、限量限速）发送只读探测，命中只记 `observed` 候选，不自动确认，逐请求证据写入 `cve_probe_runs` / `cve_probe_requests`。

## Nuclei 模板复用与人工复核（架构 §5.2）

- 载荷来源以复用已核验的开源规则（Nuclei 模板，MIT）为主；AI 与代码不自动生成利用 payload，不为凑数造无意义脚本。
- 翻译器 `src/atlasec/cve_poc/payloads/nuclei.py` 只接受只读 `GET/HEAD/OPTIONS`、无请求体、无 `payloads/attack` 攻击列表、无 `interactsh` OOB、无 `flow` 的模板；把 `status/word/regex/简单 dsl` 匹配器翻译为探测匹配语言，并强制注入 `atlasec-{{token}}` 标记。其他模板按原因跳过并计数。
- 导入的模板先写入 `cve_template_drafts` 草稿表（`POST /api/cve-poc/import/nuclei`），不进入复现库、不可执行；经人工复核 + 靶场回归（`POST /api/cve-poc/import/review`，`lab_status=passed` 或 `not_applicable` 且附说明）后才写入 `payloads/*.yml` 并登记 `_index.yml`。
- 载荷 YAML 可带 `origin`（模板 id/路径/sha256/commit）、`review`（status/reviewer/reviewed_ts/note）与 `lab_regression`（status/ref/ts）；手写载荷缺省视为已复核，导入载荷缺省为 `draft`。
- 覆盖率：`GET /api/cve-poc/coverage` 对比情报库 CVE 与已批准载荷/草稿，按「命中资产 SBOM → KEV → 高 EPSS → 其余」输出缺口。
- 命令行：`PYTHONPATH=src python3 -m atlasec.cve_poc.payloads.importer --source <nuclei-templates/http/cves> [--dry-run] [--limit N] [--coverage]`。
