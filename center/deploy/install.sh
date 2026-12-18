#!/usr/bin/env bash
set -euo pipefail

PREFIX="${ATLASEC_HOME:-/opt/atlasec}"
RUN_USER="${ATLASEC_USER:-atlasec}"
OFFLINE=0
START_SERVICE=1
LINK_BIN="/usr/local/bin/atlasec"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'EOF'
AtlasSecOps Linux 一键安装脚本

用法:
  sudo ./install.sh [选项]

选项:
  --prefix DIR     安装目录（默认 /opt/atlasec）
  --user USER      运行用户（默认 atlasec）
  --offline        强制离线安装（使用同级或上一级 wheels/ 目录）
  --no-start       仅安装并初始化，不立即启动服务

离线包内的 runtime/ 是自带的 Python 3.12。有这份运行时时，目标机不需要安装 python3 或 python3-venv。
  -h, --help       显示帮助
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --user) RUN_USER="$2"; shift 2 ;;
    --offline) OFFLINE=1; shift ;;
    --no-start) START_SERVICE=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此脚本" >&2
  exit 1
fi

# 定位源码根目录（支持在 center/deploy/ 下直接运行，或从离线包根目录运行）
if [[ -f "$SCRIPT_DIR/app/app.py" ]]; then
  SRC_DIR="$SCRIPT_DIR/app"
  DEPLOY_DIR="$SCRIPT_DIR/app/deploy"
  WHEELS_DIR="$SCRIPT_DIR/wheels"
elif [[ -f "$SCRIPT_DIR/../app.py" ]]; then
  SRC_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
  DEPLOY_DIR="$SCRIPT_DIR"
  WHEELS_DIR="$SRC_DIR/wheels"
else
  echo "未找到 AtlasSecOps 源码目录（缺少 app.py）" >&2
  exit 1
fi

if [[ -d "$WHEELS_DIR" ]] && compgen -G "$WHEELS_DIR/*.whl" >/dev/null; then
  OFFLINE=1
fi

# 离线包优先使用自带 Python。源码目录直接安装时才回退到系统解释器。
BUNDLED_PY=0
PYTHON_BIN=""
if [[ -x "$SCRIPT_DIR/runtime/bin/python3" ]]; then
  rm -rf "$PREFIX/runtime.new"
  mkdir -p "$PREFIX/runtime.new"
  cp -a "$SCRIPT_DIR/runtime/." "$PREFIX/runtime.new/"
  rm -rf "$PREFIX/runtime"
  mv "$PREFIX/runtime.new" "$PREFIX/runtime"
  PYTHON_BIN="$PREFIX/runtime/bin/python3"
  BUNDLED_PY=1
  if ! "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)'; then
    echo "自带的 Python 无法在本机运行。离线包需要 glibc 2.17 及以上的 Linux（x86_64 或 arm64），不支持 Alpine 等 musl 系统。请改用 Docker 安装。" >&2
    exit 1
  fi
else
  for cand in python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
        PYTHON_BIN="$(command -v "$cand")"
        break
      fi
    fi
  done
fi
if [[ -z "$PYTHON_BIN" ]]; then
  if [[ "$OFFLINE" -eq 1 ]]; then
    echo "离线包里没有 runtime/，目标机也没有 Python 3.10+。请用当前的 build-bundle.sh 重新打包；新包自带 Python，不需要安装 python3 或 python3-venv。" >&2
  else
    echo "未找到 Python 3.10+。源码安装需要 python3 与 python3-venv；发布用的离线包不需要。" >&2
  fi
  exit 1
fi
if [[ "$BUNDLED_PY" -eq 0 && "$OFFLINE" -eq 1 ]]; then
  echo "警告: 这个离线包没有自带 Python，仍在使用系统解释器 ${PYTHON_BIN}。重新打包后可去掉该依赖。" >&2
fi

# 创建运行用户
if ! id "$RUN_USER" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd -r -s /sbin/nologin -d "$PREFIX" "$RUN_USER" || useradd -r -d "$PREFIX" "$RUN_USER"
  elif command -v adduser >/dev/null 2>&1; then
    adduser --system --group --no-create-home "$RUN_USER"
  fi
fi

# 创建标准目录结构（类似 Nginx）
install -d -m 0755 "$PREFIX" "$PREFIX/app" "$PREFIX/bin" "$PREFIX/conf" "$PREFIX/conf/prom-config" "$PREFIX/run" "$PREFIX/logs"
install -d -m 0700 "$PREFIX/data"

# 同步应用代码（不触碰用户数据与已有配置）
rm -rf "$PREFIX/app/static" "$PREFIX/app/src" "$PREFIX/app/migrations" "$PREFIX/app/cve_poc" "$PREFIX/app/repro_labs"
cp "$SRC_DIR"/*.py "$SRC_DIR/schema.sql" "$SRC_DIR/requirements.txt" "$PREFIX/app/"
[[ -f "$SRC_DIR/VERSION" ]] && cp "$SRC_DIR/VERSION" "$PREFIX/app/VERSION"
cp -R "$SRC_DIR/static" "$PREFIX/app/static"
cp -R "$SRC_DIR/src" "$PREFIX/app/src"
for extra in migrations cve_poc repro_labs; do
  [[ -d "$SRC_DIR/$extra" ]] && cp -R "$SRC_DIR/$extra" "$PREFIX/app/$extra"
done

# 初始化独立 venv 并安装依赖。自带 Python 升级后，旧 venv 若仍指向系统解释器则重建。
NEED_VENV=0
if [[ ! -x "$PREFIX/app/.venv/bin/python" ]]; then
  NEED_VENV=1
elif [[ "$BUNDLED_PY" -eq 1 ]]; then
  VENV_HOME="$(awk -F' = ' '/^home / {print $2; exit}' "$PREFIX/app/.venv/pyvenv.cfg" 2>/dev/null || true)"
  if [[ "$VENV_HOME" != "$PREFIX/runtime/bin" ]]; then
    NEED_VENV=1
  fi
fi
if [[ "$NEED_VENV" -eq 1 ]]; then
  rm -rf "$PREFIX/app/.venv"
  "$PYTHON_BIN" -m venv "$PREFIX/app/.venv"
fi
PIP="$PREFIX/app/.venv/bin/pip"
if [[ "$OFFLINE" -eq 1 ]]; then
  if [[ ! -d "$WHEELS_DIR" ]]; then
    echo "离线模式启用，但未找到 wheels 目录: $WHEELS_DIR" >&2
    exit 1
  fi
  "$PIP" install --no-index --find-links="$WHEELS_DIR" -r "$PREFIX/app/requirements.txt"
else
  "$PIP" install --upgrade pip >/dev/null 2>&1 || true
  "$PIP" install -r "$PREFIX/app/requirements.txt"
fi

# 安装默认配置（仅首次生成，升级不覆盖）
if [[ ! -f "$PREFIX/conf/atlasec.conf" ]]; then
  if [[ -f "$DEPLOY_DIR/atlasec.conf.example" ]]; then
    sed "s|/opt/atlasec|$PREFIX|g" "$DEPLOY_DIR/atlasec.conf.example" > "$PREFIX/conf/atlasec.conf"
  else
    "$PREFIX/app/.venv/bin/python" "$PREFIX/app/atlasec.py" -p "$PREFIX" -t || true
  fi
  chmod 0640 "$PREFIX/conf/atlasec.conf"
fi
if [[ ! -f "$PREFIX/conf/allow.txt" ]]; then
  cp "$DEPLOY_DIR/allow.txt" "$PREFIX/conf/allow.txt"
  chmod 0644 "$PREFIX/conf/allow.txt"
fi

# 生成 CLI 包装脚本与全局软链
cat > "$PREFIX/bin/atlasec" <<EOF
#!/usr/bin/env bash
export ATLASEC_HOME="$PREFIX"
export ATLASEC_APP_DIR="$PREFIX/app"
exec "$PREFIX/app/.venv/bin/python" "$PREFIX/app/atlasec.py" "\$@"
EOF
chmod 0755 "$PREFIX/bin/atlasec"
ln -sf "$PREFIX/bin/atlasec" "$LINK_BIN"
if [[ -d /usr/bin && ! -e /usr/bin/atlasec ]]; then
  ln -sf "$PREFIX/bin/atlasec" /usr/bin/atlasec || true
fi

# 安装 systemd 服务（如存在）
HAS_SYSTEMD=0
if command -v systemctl >/dev/null 2>&1 && [[ -d /etc/systemd/system ]]; then
  HAS_SYSTEMD=1
  sed \
    -e "s|/opt/atlasec|$PREFIX|g" \
    -e "s|User=atlasec|User=$RUN_USER|g" \
    -e "s|Group=atlasec|Group=$RUN_USER|g" \
    "$DEPLOY_DIR/atlasec.service" > /etc/systemd/system/atlasec.service
  systemctl daemon-reload
fi

chown -R "$RUN_USER:$RUN_USER" "$PREFIX/data" "$PREFIX/run" "$PREFIX/logs" "$PREFIX/conf"
chown -R root:root "$PREFIX/app" "$PREFIX/bin"
[[ -d "$PREFIX/runtime" ]] && chown -R root:root "$PREFIX/runtime"
chmod 0750 "$PREFIX/conf"
chmod 0640 "$PREFIX/conf/atlasec.conf"
chgrp "$RUN_USER" "$PREFIX/conf/atlasec.conf" || true

# 初始化管理员账号（若库中尚无管理员）
GENERATED_PASS=""
if [[ ! -f "$PREFIX/data/atlas.sqlite" ]]; then
  if [[ -z "${ATLAS_INITIAL_PASSWORD:-}" ]]; then
    GENERATED_PASS="$("$PREFIX/app/.venv/bin/python" -c 'import secrets, string; print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16)))')"
    export ATLAS_INITIAL_PASSWORD="$GENERATED_PASS"
  fi
fi
su -s /bin/bash "$RUN_USER" -c "$PREFIX/bin/atlasec -p '$PREFIX' ensure"

# 校验配置
su -s /bin/bash "$RUN_USER" -c "$PREFIX/bin/atlasec -p '$PREFIX' -t"

if [[ "$START_SERVICE" -eq 1 ]]; then
  if [[ "$HAS_SYSTEMD" -eq 1 ]] && systemctl status >/dev/null 2>&1; then
    systemctl enable atlasec
    systemctl restart atlasec
  else
    su -s /bin/bash "$RUN_USER" -c "$PREFIX/bin/atlasec -p '$PREFIX' -s reload 2>/dev/null || $PREFIX/bin/atlasec -p '$PREFIX' start"
  fi
fi

echo ""
echo "=================================================="
echo " AtlasSecOps 安装完成"
echo " 安装目录: $PREFIX"
if [[ "$BUNDLED_PY" -eq 1 ]]; then
  echo " Python:    安装包自带 $("$PYTHON_BIN" -V 2>&1)，不依赖系统 Python"
else
  echo " Python:    系统解释器 $PYTHON_BIN"
fi
echo " 配置文件: $PREFIX/conf/atlasec.conf"
echo " 管理命令: atlasec -t | atlasec -s reload | atlasec status"
if [[ "$HAS_SYSTEMD" -eq 1 ]]; then
  echo " 系统服务: systemctl status|reload|restart atlasec"
fi
if [[ -n "$GENERATED_PASS" ]]; then
  echo " 管理员账号: ainerops"
  echo " 初始密码:   $GENERATED_PASS  (首次登录需修改)"
fi
echo "=================================================="
