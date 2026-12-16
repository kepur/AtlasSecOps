# 隔离环境主动验证与扫描结果导入

本功能只面向**已获授权的隔离测试环境**，用于验证 IP 伪造与输入注入类风险，并把 Nuclei / OWASP ZAP 的扫描结果整理为可复核证据。主动验证结果与外部扫描结果都只是证据候选，不代表已确认漏洞，也不会自动写入生产配置或触发修复。

## 使用前提与红线

- 主动验证配置必须写在 `center/deploy/lab-probes.json`（私有部署文件，已加入 `.gitignore`），或用环境变量 `ATLAS_LAB_PROBES` 指向同格式文件。参考 [lab-probes.example.json](lab-probes.example.json)。
- 每条配置必须显式声明 `"sandbox": true`。域名必须是 `https://` 公网地址，并属于已登记、已启用且获管理员授权的托管资产（存在对应授权记录）。私网、回环、链路本地和云元数据地址会被拒绝。
- 仅管理员可在页面「主动验证」提交或停止任务，提交时必须勾选授权确认。Worker 串行、低频（约每秒 1 次请求）发送，单个配置计划请求数上限 160，同一时间仅一个任务并带 30 秒提交冷却。
- 所有请求不跟随重定向，连接前校验解析地址全部为公网地址，TLS 使用系统信任库校验并固定 SNI 为目标域名；CDN 节点探测只改 HTTP `Host` 头。
- 不保存响应正文、请求体、Cookie 值、Authorization 或环境变量值。任务落库摘要、计数、脱敏后的检测证据，以及每个请求的脱敏明细（路径与参数名、头名称、状态、连接与分段耗时，保留 7 天）。规则见 [SECURITY.md](SECURITY.md)。
- 主动探测会出现在应用日志、WAF 和告警系统里。不要在未获授权的生产、共享或第三方环境运行。不要将密码、Token 等密钥直接写进 JSON 文件，使用 `${ENV_VAR}` 占位符，在运行时从 Worker 环境读取。

## 配置格式

```json
[
  {
    "sandbox": true,
    "project": "测试项目",
    "domain": "stage.example.org",
    "name": "搜索接口",
    "method": "POST",
    "path": "/api/search",
    "query": { "lang": "zh" },
    "json": { "keyword": "shirt", "filters": { "page": 1 } },
    "headers": { "Authorization": "Bearer ${ATLAS_LAB_TOKEN}" },
    "login": {
      "method": "POST",
      "path": "/api/login",
      "form": { "username": "test-user", "password": "${ATLAS_LAB_PASSWORD}" }
    },
    "ip": {
      "enabled": true,
      "uri_params": ["ip", "client_ip", "real_ip"],
      "cdn_hosts": ["edge-stage.example.net"]
    },
    "params": ["query.lang", "json.keyword", "json.filters.page"]
  }
]
```

字段说明：

- `domain` 必须为 HTTPS 源站；`path` 与登录 `path` 只允许安全路径字符，禁止 `..` 和 `//`。`method` 支持 `GET`、`POST`、`PUT`、`PATCH`。
- `query`、`form`、`json` 为可选固定请求内容；`form` 与 `json` 二选一，`GET` 不允许携带表单/JSON 请求体。JSON 支持嵌套对象，最多 8 层。
- `headers` 为可选固定请求头，禁止覆盖 `Host`、`Content-Type`、`Connection` 等保留头；值支持 `${ENV_VAR}` 占位符。`query`、`form`、`json` 的字符串值也支持该占位符。
- `login` 可选，支持 `POST`（`form` 或 `json`，也可只用 `headers`）或 `GET`（仅 `headers`）。成功后仅捕获本次响应 `Set-Cookie` 中的键值对并在内存拼接 `Cookie` 供后续请求使用，不落库、不回显。
- `ip` 可选；省略时默认启用：
  - `enabled` 默认 `true`。为 `false` 时不能提交 IP 伪造任务。
  - `uri_params` 默认 `["ip", "client_ip", "real_ip", "xff", "forwarded_for"]`，会逐个作为查询参数注入测试地址。
  - `cdn_hosts` 为节点域名或 `{ "host": "...", "headers": ["..."] }`，最多 4 个。未显式指定请求头时按节点域名推断：Cloudflare 类使用 `CF-Connecting-IP`，Akamai 使用 `True-Client-IP`，Fastly 使用 `Fastly-Client-IP`，EdgeOne 使用 `EO-Connecting-IP`，阿里 CDN 使用 `Ali-CDN-Real-IP`，Azure 使用 `X-Azure-ClientIP`，其余默认 `X-Forwarded-For`。
- `params` 可选，用于限定注入验证目标参数，需使用枚举后的显示名（`query.<键>`、`form.<键>`、`json.<嵌套路径>`）。不填则自动枚举 `query`、`form`、`json` 的全部叶子字段；即使不在 `params` 中，最多也只允许 8 个可枚举参数。`params` 为空时不能提交注入任务。

示例覆盖登录后表单/JSON 参数枚举。若配置了登录流程但环境变量缺失，任务会停止且不会继续发送后续请求。

## 检测内容与判定

### IP 伪造验证

先发送一次基线请求，再逐项探测：

1. **伪造来源头**：依次发送 `X-Forwarded-For`、`X-Real-IP`、`CF-Connecting-IP`、`CF-Connection-IP`、`True-Client-IP`、`X-Client-IP`、`Client-IP`、`Forwarded`、`X-Originating-IP`、`X-Cluster-Client-IP`、`Fastly-Client-IP`、`EO-Connecting-IP`、`X-Azure-ClientIP`、`X-Forwarded` 等，每个头携带不同的 RFC 5737 TEST-NET-3 哨兵地址（`203.0.113.x`）。
2. **URI IP 参数**：在查询参数中携带不同的哨兵地址。
3. **CDN 节点 Host 探测**：分别以配置的 CDN 节点域名作为 `Host` 发送请求；若节点 Host 收到 2xx 响应，报告风险（疑似节点绑定可直接进入目标）；3xx/5xx 记为待复核。随后在节点 Host 请求上附加推断出的伪造来源头与哨兵地址继续检查。

判定规则：

- 响应正文或响应头回显哨兵地址 → **risk**（应用信任了伪造来源）。
- 基线响应为 401/403，携带伪造标识后变为 2xx/3xx → **risk**（疑似绕过访问限制）。
- 仅状态码或响应长度出现明显变化 → **review**，需人工核对。
- 其余情况不报告发现。未检出仅说明本次探测未观察到差异，不能证明不存在 IP 伪造风险。

### 输入注入验证

对每个枚举参数先汇集基线响应，然后逐项发送 10 次测试（每个参数固定 10 类检查）：

- **SQL 注入错误特征**：追加单引号，响应出现数据库错误特征且基线不存在 → **risk**。
- **SQL 布尔盲注**：数字参数比较 `AND 1=1` / `AND 1=2`，字符串参数比较 `' AND '1'='1` / `' AND '1'='2`；状态码不同或响应长度相差至少 32 字节 → **risk**。
- **SQL 时间盲注**：`SLEEP(2)` 与 `pg_sleep(2)`，相对基线延迟至少 1500 ms → **risk**。
- **反射型 XSS**：发送 `<svg/onload=atlasxss9359()>` 标记；响应出现完整标记时，HTML/XML/JavaScript 类型或无类型记为 **risk**，JSON 等类型记为 **review**。
- **模板注入（SSTI）**：发送 `{{1337*7}}${1337*7}<%= 1337*7 %>`，响应出现求值结果 `9359` → **risk**。
- **路径遍历/LFI**：发送 `../../../../../../../../etc/passwd`，响应出现 `root:x:0:0:` 特征 → **risk**。
- **命令注入**：发送 `;echo atlasCmd9359;` 检查响应标记，以及 `;sleep 2;` 检查相对基线至少 1500 ms 延迟 → **risk**。

说明：时间盲注和命令延迟基于单次基线耗时比较，网络抖动、缓存动态内容、WAF 改写或应用正常响应差异都可能造成误报或漏报，应结合日志和人工复核判断。检测全部为黑盒启发式，不证明可利用性。

## 任务与界面

- 页面导航新增「主动验证」，展示已授权配置、最近 7 天验证记录及扫描器结果；仅管理员可看到提交/停止按钮。「配置示例」可查看示例 JSON。
- 提交后任务进入排队，Worker 领取后串行执行；状态包括 `queued`、`running`、`done`、`stopped`、`error`。每次即将发送下一个请求前会检查任务是否已被手动停止；停止无法撤回已经发出的请求。
- 单次任务超过 5 分钟未完成会按超时停止，不自动重试。历史主动验证记录保留 30 天后清理。
- 结果明细可按参数/请求头列出状态（`risk`、`review`）与简短证据；不展示原始响应内容。

相关接口：

- `POST /api/lab-probes`：仅管理员。提交 `{ "profile": "<配置 ID>", "kind": "ip" | "input", "confirmed": true }`；停止使用 `{ "cancel": <任务编号> }`。
- `GET /api/security`：除原有字段外返回 `labProfiles`、`labRuns`、`scannerResults` 与配置错误 `labError`，可按 `project`、`asset` 过滤。
- `POST /api/scanner-import`：管理员或 `security_analyst`，body 为 `{ "engine": "nuclei" | "zap", "content": ... }`。
- `POST /api/scanner-review`：管理员或 `security_analyst`，body 为 `{ "id": <编号>, "status": "suspected" | "confirmed" | "dismissed" }`。
- `POST /ingest/scanner`：机器接口，使用独立 `SCANNER_TOKEN` 的 `Authorization: Bearer <token>`，body 同 `scanner-import`。在 env 中设置 `SCANNER_TOKEN`，未设置则拒绝。

## 扫描器结果导入（Nuclei / OWASP ZAP）

支持：

- **Nuclei**：JSONL（每行一个 JSON）或 JSON 数组/对象；提取 `template-id`、`info.name`、`info.severity`、`info.tags`、`info.description`、`matched-at`（或 `host`）与 `matcher-name`/参数等允许字段。
- **OWASP ZAP**：传统 JSON 报告（`site[].alerts[]`，含 `instances[]`）；提取 `pluginid`、`alert`、`riskdesc`/`riskcode`、`desc`、`solution`、`cweid`、实例 URI 与参数等允许字段。

脱敏与限制：

- 仅保留允许字段，`request`、`response`、`attack`、`curl-command` 等原始请求/响应字段全部忽略，不落库。
- URL 仅保留协议、主机、端口与路径，移除查询串、片段及凭据；证据文本去除 HTML/控制字符并截断。
- 每次最多 500 条结果；按主机名匹配已启用、已授权、托管的资产，未匹配的结果计入忽略数量。主机名相同对应多个资产时按资产编号稳定选择首个。
- 使用指纹（引擎 + 资产 + 规则 + 位置 + 参数）去重：首次导入为 `suspected`（待复核）；重复导入仅更新最近发现时间与摘要，不自动将状态改为确认，也不清除已有复核状态。
- 复核状态：`suspected`（待复核）、`confirmed`（已确认）、`dismissed`（已忽略）。机器上报与导入结果永远不会自动确认漏洞。

## 校验与测试

本地验证（在 `center` 目录）：

```bash
python -m unittest discover -s tests
for f in static/*.js; do node --check "$f"; done
```

测试 `tests/test_lab.py` 覆盖配置校验、参数枚举、环境变量占位符、登录态、IP 伪造头/URI/CDN 节点探测、SQLi/XSS/SSTI/LFI/命令注入判定、任务提交/领取/执行/停止、角色权限，以及 Nuclei/ZAP 解析、去重、资产范围与脱敏。
