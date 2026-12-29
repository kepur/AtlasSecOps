# AtlasSecOps v1.2.0 发布说明 / Release Notes

发布日期 / Date: 2026-12-29
离线包 / Bundle: `atlasec-linux-x86_64.tar.gz`（x86_64，自带 Python 3.12，无需系统 Python，无需联网）

---

## 一、Linux 一键离线安装（自带 Python，无需本地环境）

目标机**不需要**预装 `python3` / `python3-venv`，**不需要**联网。离线包内已打包：

- `runtime/` —— 独立的 CPython 3.12（来自 [python-build-standalone](https://github.com/astral-sh/python-build-standalone)），仅依赖 glibc 2.17+；
- `wheels/` —— 全部第三方依赖的离线 wheel（Flask / gunicorn / requests / PyYAML / PyJWT / cryptography / ldap3）；
- `app/` —— 应用源码；`install.sh` —— 一键安装脚本。

```bash
# 1. 下载离线包与校验文件（内网可直接拷贝到目标机）
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz
curl -fLO https://github.com/kepur/AtlasSecOps/releases/download/v1.2.0/atlasec-linux-x86_64.tar.gz.sha256

# 2. 校验并解压
sha256sum -c atlasec-linux-x86_64.tar.gz.sha256
tar -xzf atlasec-linux-x86_64.tar.gz
cd atlasec-linux-x86_64

# 3. 一键离线安装（目标机无需任何 Python）
sudo ./install.sh --offline
```

`install.sh` 会自动：

1. 创建服务用户 `atlasec` 与 `/opt/atlasec/{app,bin,conf,data,run,logs}` 目录；
2. **用包内 `runtime/bin/python3`** 在 `/opt/atlasec/app/.venv` 纯离线安装 `wheels/` 依赖（不触碰系统 Python）；
3. 首次安装生成 `/opt/atlasec/conf/atlasec.conf` 与 `allow.txt`（升级不覆盖已有配置与数据库）；
4. 注册 `systemd` 服务 `atlasec.service`，创建全局命令 `/usr/local/bin/atlasec`、`/usr/bin/atlasec`；
5. 初始化管理员 `ainerops`（随机初始密码打印在终端，首次登录需改），并启动服务。

默认访问：`http://127.0.0.1:4186`（可在 `/opt/atlasec/conf/atlasec.conf` 修改 `bind`）。

> 适用系统：glibc 2.17+ 的主流发行版（Ubuntu / Debian / RHEL / CentOS / Rocky / 麒麟等）。
> Alpine 等 musl 系统不支持本离线包，请改用 Docker 方式。

### 常用运维命令

```bash
atlasec -t                 # 校验配置语法
atlasec -s reload          # 平滑重载
atlasec status             # 进程与本地端口健康
systemctl restart atlasec  # 重启服务
```

### 原地升级与备份

- **升级**：下载新版 `.tar.gz` 解压后 `sudo ./install.sh --offline`，仅替换 `app` 与依赖并自动重启，保留 `conf/` 与 `data/atlas.sqlite`。
- **备份**：`sudo -u atlasec /opt/atlasec/app/.venv/bin/python /opt/atlasec/app/manage.py backup`

---

## 二、本版本更新内容（v1.1.0 → v1.2.0）

### 渗透测试：完整的、受限的横向入侵链路
- 新增 `pentest/lateral.py`：横向阶段不再是单个 HTTP 请求，而是复用平台既有只读引擎串成完整链路：
  基线可达性与指纹 → IP/转发头伪造探测 → 边界变体 + 同请求注入重放 → 已核准 CVE 探测载荷（可叠加在已证明的边界变体上）。
- 全程共享请求预算与限速；命中未落地时逐轮扩大 `边界 × 注入 × CVE` 交叉组合（最多 3 轮）。
- 向目标写入 AtlasSec 标记并回读验证（PUT/GET 双通道、非破坏）。**落地并回读成功即直接判定为 `confirmed` 高危入侵，报告结论置 `high_risk`，无人工复核闸门**；仅纯可达性仍为 `open` 候选。
- `confirmed` 必须有非推断证据（无真实证据会回退为 `open`），同目标去重合并。
- 报告新增横向技术统计（`techniques`）、`write_back` 计数与 `compromised_targets` 列表。

### 告警事件管理
- 新增接口 `POST /api/alert-events`，支持按 `ids` 删除单条告警事件记录，且删除后仍保留正在触发中的告警（不影响告警状态机）。

### 扫描与审计微调
- `lab.probe_ip` 新增 `ip_header_limit` 档位，可按配置限制 IP/转发头变体数量。
- CORS 判定修正：不再把通配 `*` 直接判为严重，改为主动验证 origin 反射后再定级（已随分支提交）。

### 前端控制台
- 首页/渗透测试页同步展示横向阶段进度、技术统计与入侵判定；告警事件单条删除交互。

### 清理
- 删除 6 个无任何模块引用的顶层兼容垫片：`cdn_nodes.py`、`intelligence.py`、`layers.py`、`reports.py`、`retest.py`、`xff_evidence.py`。
  （其余顶层 `*.py` 垫片仍为运行时入口与测试依赖，保留。）

---

## 三、自行构建离线包

构建机需能访问 GitHub 与 Docker Hub（拉取自带 Python 3.12 与 manylinux2014 wheel）：

```bash
cd center
ATLASEC_VERSION=1.2.0 ./deploy/build-bundle.sh --arch x86_64   # 或 --arch arm64
# 输出：center/dist/atlasec-linux-x86_64.tar.gz(.sha256)
```

> 版本号来自环境变量 `ATLASEC_VERSION`（缺省时用 git short HEAD）。
