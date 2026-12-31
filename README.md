# AtlasSecOps

> 轻量、单机可部署的企业级 L3–L7 安全运维、暴露面基线核查、漏洞情报与告警管理平台。  
> A lightweight, single-host enterprise L3–L7 SecOps, exposure baseline auditing, vulnerability intelligence, and alert routing platform.

[中文文档](#中文) | [English Documentation](#english) | [Releases / 离线包下载](https://github.com/kepur/AtlasSecOps/releases)

---

## 中文

### 核心能力

| 模块 | 说明 |
| --- | --- |
| **资产与监控（L3–L7）** | 项目/环境/域名分组管理，支持 HTTP(S) 状态与耗时监控、SSL/TLS 证书有效期与链校验、TCP/DNS 探测与独立 Prometheus Exporter（`4187` 端口）。 |
| **分层安全扫描** | 支持一键全局扫描及按层扫描（L3/L4 网络与 CDN、L5 系统与环境、Kubernetes/容器专项、L6 中间件与前后端框架 Vue/React/PHP/Python/Java、L7 Web 安全头与敏感文件暴露）。 |
| **渗透测试管理** | 渗透测试任务：信息收集 → 指纹识别 → 漏洞探测 → 可选横向入侵 → PoC 验证（只读探测载荷、直接放行）分阶段推进，worker 按门禁认领执行、页面实时显示进度；横向阶段对任务与授权双重范围内的主机执行基线、IP/转发头伪造、边界 × 注入及已核准 CVE 载荷，并把 AtlasSec 证据写入目标（PUT/GET 双通道、非破坏）后回读验证——未落地则逐轮扩大边界×注入×CVE 交叉组合重试，落地并回读成功即直接判定「已入侵」高危（无人工确认），全程只读探测、不做破坏；支持「一键复合」免审批直扫（waiver：跳过书面授权台账与 L3 双人审批，创建即启动，PoC 按指纹 × CVE 库自动组合）；发现以证据优先管理（confirmed 必须有非推断证据、同目标去重），完成后冻结不可变报告、无人工复核闸门，支持 CSV 导出。 |
| **防伪造 IP 与配置审计** | 支持 Elastic / Nginx 日志导入与 XFF 代理链核验、按项目/环境/入口版本化可信代理策略与离线复算、内置常见 CDN 厂商规则库及 `nginx.conf` / `ip.map` 静态安全审计。 |
| **边界 × 载荷交叉扫描** | 基线 403/WAF 门控后生成 Host 主机头字典（www/api/h5/m/admin…）、CDN 节点绑定与内网段 XFF 代表地址（127.0.0.1 / 10/8 / 172.16/12 / 192.168/16）变体；仅对判定绕过的变体在同一请求上重放注入检查与已核准 CVE 只读载荷，逐变体留证并写入人工复核队列；深度跨层探测可选叠加。可选叠加**主动双身份越权差分**：环境变量引用的低/高权限凭据仅在内存解析，绕过变体上对同一资源做只读 GET 对比（基线被拒→变体开放、响应指纹/高权限可达性），命中入复核队列，明文凭据与解析后的值不入库不入日志。 |
| **漏洞情报与 SBOM 匹配** | 同步公开 CVE / KEV / EPSS 与手工 0-day 预警，支持导入 CycloneDX / SPDX / `package.json` / `composer.json` / `requirements.txt`，输出可解释版本匹配结论与修复前后可比复测。 |
| **告警与通知路由** | 后台数据库动态配置 Telegram / WhatsApp / Signal / 入站 Webhook Token，支持告警分组、静默与连续告警退避抑制（如每 1h 告警 3 次后自动切换 12h 间隔，恢复即重置）。 |
| **轻量单机存储** | 默认采用 SQLite（WAL 模式）本地持久化，无需额外数据库服务，支持在线一致性备份与恢复。 |

---

### 安装说明

#### 方式一：Linux 离线一键安装包（推荐，通用各发行版，支持纯内网）

从 [GitHub Releases](https://github.com/kepur/AtlasSecOps/releases) 下载对应架构的离线压缩包及校验文件（以 `v1.2.0`、`x86_64` 为例）：

```bash
# 1. 下载离线包与 SHA256 校验文件（内网环境可直接上传至目标机）
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz.sha256

# 2. 校验完整性并解压
sha256sum -c atlasec-linux-x86_64.tar.gz.sha256
tar -xzf atlasec-linux-x86_64.tar.gz
cd atlasec-linux-x86_64

# 3. 一键离线安装（目标机不需要预装 Python）
sudo ./install.sh --offline
```

目标机不需要安装 `python3` 或 `python3-venv`，也不需要联网。离线包自带 Python 3.12，装到 `/opt/atlasec/runtime`。需要 glibc 2.17 及以上的 Linux（Ubuntu、Debian、RHEL、CentOS、Rocky、麒麟等）。Alpine 等 musl 系统不支持这个包，请改用下面的 Docker 方式。已经打好、包内没有 `runtime/` 的旧包仍会要求系统 Python，需要用当前脚本重新打包。

安装脚本会自动完成：
1. 创建运行用户 `atlasec` 及标准目录 `/opt/atlasec/{app,bin,conf,data,run,logs}`；
2. 使用包内 Python 在 `/opt/atlasec/app/.venv` 纯离线安装内置 `wheels/` 依赖；
3. 首次安装自动生成 `/opt/atlasec/conf/atlasec.conf` 与 `/opt/atlasec/conf/allow.txt`（后续覆盖升级不会覆盖已有配置与数据库）；
4. 注册 `systemd` 服务 `/etc/systemd/system/atlasec.service` 并创建全局命令软链 `/usr/local/bin/atlasec`、`/usr/bin/atlasec`；
5. 自动初始化管理员账号 `ainerops`（随机初始密码会打印在终端，首次登录需修改）并启动服务。

默认访问地址：`http://127.0.0.1:4186`（可在 `/opt/atlasec/conf/atlasec.conf` 中修改 `bind` 地址）。

#### 方式二：Docker Compose 一键部署

```bash
git clone --branch v1.2.0 https://github.com/kepur/AtlasSecOps.git
cd AtlasSecOps/center

# 启动隔离/联动服务（暴露 127.0.0.1:4186 与 Exporter 127.0.0.1:4187）
docker compose -f compose.yaml -f compose.connected.yaml up --build -d
```

> 首次启动时若未设置 `ATLAS_INITIAL_PASSWORD`，可通过 `docker compose logs init` 查看初始化信息，或在 `.env` 中指定初始密码。

#### 方式三：自行构建 Linux 离线包

```bash
cd center
# 构建 x86_64 离线包（输出到 center/dist/atlasec-linux-x86_64.tar.gz）
# 构建机需要能访问 GitHub 与 Docker Hub，用来下载自带的 Python 3.12 和依赖 wheel
./deploy/build-bundle.sh --arch x86_64

# 构建 ARM64 离线包
./deploy/build-bundle.sh --arch arm64
```

---

### 日常运维与升级（类 Nginx CLI）

```bash
atlasec -t                 # 校验 /opt/atlasec/conf/atlasec.conf 配置语法
atlasec -s reload          # 平滑重载配置
atlasec status             # 查看进程与本地端口健康状态
systemctl restart atlasec  # 通过 systemd 重启服务
```

**原地升级与数据备份**：
- **升级**：下载新版本 `.tar.gz` 解压后直接执行 `sudo ./install.sh --offline`，系统仅替换 `/opt/atlasec/app` 与依赖并自动重启服务，保留 `/opt/atlasec/conf/` 与 `/opt/atlasec/data/atlas.sqlite`。
- **备份 / 恢复**：
  ```bash
  sudo -u atlasec /opt/atlasec/app/.venv/bin/python /opt/atlasec/app/manage.py backup
  # 恢复时需先停止服务，再指向备份文件：
  # sudo systemctl stop atlasec
  # sudo -u atlasec /opt/atlasec/app/.venv/bin/python /opt/atlasec/app/manage.py restore /opt/atlasec/data/backup-xxxx.sqlite
  ```

---

## English

### Key Features

| Module | Capabilities |
| --- | --- |
| **Asset & L3–L7 Monitoring** | Project/environment/domain inventory, HTTP(S) availability & latency checks, SSL/TLS expiry & chain validation, TCP/DNS probes, and a standalone Prometheus Exporter (`:4187`). |
| **Layered Security Scanning** | One-click global scan or targeted per-layer scans across L3/L4 Network & CDN, L5 OS/Env, Kubernetes/Containers, L6 Middleware & Frontend/Backend Frameworks (Vue/React/PHP/Python/Java), and L7 Web Headers & Exposure Baseline. |
| **Pentest Engagements** | Pentest tasks: recon → fingerprint → detect → optional lateral intrusion → PoC (read-only probes, direct pass) phases claimed and run by the worker under the graded gates, with live progress in the console; the lateral phase probes only hosts in both engagement and authorization scope, runs baseline, IP/forwarding-header spoofing, boundary × injection and approved CVE payloads, then lands an AtlasSec proof on the target (PUT/GET dual channel, non-destructive) and reads it back — on a miss it escalates round by round through wider boundary × injection × CVE cross-combinations, and a landed read-back confirms the intrusion as high risk directly (no human gate), all with read-only probes and no destructive action; one-click composite (waiver: no written ledger, no L3 dual approval, started at creation, PoC composed fingerprint×CVE); evidence-first findings (confirmed requires non-inference evidence, deduplicated per target); immutable frozen reports without a human-review gate, with CSV export. |
| **Anti-IP-Spoofing & Config Audit** | Elastic/Nginx log import for XFF proxy-chain verification, scoped versioned trusted-proxy policies with offline recomputation, built-in CDN vendor catalog, and static `nginx.conf` / `ip.map` security auditing. |
| **Boundary × Payload Cross-Scan** | After a 403/WAF baseline gate, generates Host-header vhost variants (www/api/h5/m/admin…), CDN node bindings, and representative internal XFF segments (127.0.0.1 / 10/8 / 172.16/12 / 192.168/16). Only variants judged a bypass replay injection checks or approved CVE detect payloads on the SAME request, with per-variant evidence into the human review queue; optional for deep cross-layer sweeps. Optionally adds **active dual-identity authorization differentials**: env-referenced low/high credential headers are resolved in memory only, and the same authorized resources are compared with read-only GETs on bypass variants (blocked→open flip, response fingerprint / high-identity access), funneling candidates to review; plaintext credentials and resolved values are never persisted or logged. |
| **Vulnerability Intel & SBOM Matching** | Public CVE/KEV/EPSS feed sync and manual 0-day advisories, CycloneDX / SPDX / `package.json` / `composer.json` / `requirements.txt` parsing, explainable version matching, and comparable pre/post-fix retests. |
| **Alert Routing & Suppression** | Web-managed Telegram, WhatsApp, Signal, and inbound Webhook tokens stored in SQLite, with grouping, silencing, and repeat-backoff suppression (e.g., alert hourly 3 times, then back off to 12h until recovered). |
| **Zero-Dependency Storage** | Local SQLite (WAL mode) persistence with online consistent backup and restore—no external database server required. |

---

### Installation

#### Option 1: Linux Offline One-Click Bundle (Recommended, Air-Gapped Ready)

Download the release tarball and checksum for your architecture from [GitHub Releases](https://github.com/kepur/AtlasSecOps/releases) (example: `v1.2.0`, `x86_64`):

```bash
# 1. Download tarball & SHA256 checksum (or copy to an air-gapped server)
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz.sha256

# 2. Verify integrity & extract
sha256sum -c atlasec-linux-x86_64.tar.gz.sha256
tar -xzf atlasec-linux-x86_64.tar.gz
cd atlasec-linux-x86_64

# 3. Run offline installer (the target does not need Python preinstalled)
sudo ./install.sh --offline
```

The target host does not need `python3`, `python3-venv`, or network access. The bundle ships Python 3.12 and installs it to `/opt/atlasec/runtime`. It needs glibc 2.17 or newer (Ubuntu, Debian, RHEL, CentOS, Rocky, Kylin, and similar). Alpine and other musl systems are not supported by this tarball; use Docker instead. Bundles built before `runtime/` was included still require a system Python and must be rebuilt.

What `install.sh` does automatically:
1. Creates the `atlasec` service user and `/opt/atlasec/{app,bin,conf,data,run,logs}` directory layout.
2. Creates `/opt/atlasec/app/.venv` from the bundled Python and installs the shipped wheels offline.
3. Generates default `/opt/atlasec/conf/atlasec.conf` and `allow.txt` on first install (preserved during upgrades).
4. Registers `/etc/systemd/system/atlasec.service` and symlinks `/usr/local/bin/atlasec` and `/usr/bin/atlasec`.
5. Initializes admin user `ainerops` (prints a random initial password on first run; rotation required on first login) and starts the service on `http://127.0.0.1:4186`.

#### Option 2: Docker Compose

```bash
git clone --branch v1.2.0 https://github.com/kepur/AtlasSecOps.git
cd AtlasSecOps/center

docker compose -f compose.yaml -f compose.connected.yaml up --build -d
```

The Web console listens on `http://127.0.0.1:4186` and the Prometheus Exporter listens on `http://127.0.0.1:4187`.

#### Option 3: Build Your Own Offline Bundle

```bash
cd center
# The build machine needs GitHub and Docker Hub access to fetch the bundled Python 3.12 and wheels.
./deploy/build-bundle.sh --arch x86_64   # or --arch arm64
```

---

### Operations & In-Place Upgrades

```bash
atlasec -t                 # Test configuration syntax
atlasec -s reload          # Reload configuration gracefully
atlasec status             # Check process and local HTTP health
systemctl status atlasec   # Inspect systemd unit status
```

- **In-Place Upgrade**: Extract a newer release tarball and run `sudo ./install.sh --offline`. Existing `/opt/atlasec/conf/` and `/opt/atlasec/data/atlas.sqlite` are preserved while code and dependencies are updated and restarted.
- **Online Backup**:
  ```bash
  sudo -u atlasec /opt/atlasec/app/.venv/bin/python /opt/atlasec/app/manage.py backup
  ```

---

### Directory Structure

```text
AtlasSecOps/
├── README.md                 # Bilingual documentation
└── center/
    ├── Dockerfile            # Container build definition
    ├── compose.yaml          # Default isolated Docker Compose stack
    ├── compose.connected.yaml# Connected Docker Compose override
    ├── src/atlasec/          # Modular backend (core, modules, scanners, CLI)
    ├── static/               # Web console frontend assets
    ├── migrations/           # SQLite incremental migrations
    ├── deploy/               # install.sh, build-bundle.sh, systemd & config examples
    └── tests/                # Unit, UI, and capacity benchmark suites
```
