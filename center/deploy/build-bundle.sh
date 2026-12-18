#!/usr/bin/env bash
set -euo pipefail

# 构建适用于 Linux 的离线一键安装包（含源码、自带 Python、wheels 与 install.sh）。
# 目标机不需要预装 Python。运行时来自 python-build-standalone，只依赖 glibc 2.17+。
# 默认使用 Docker python:3.12-slim 拉取 manylinux2014 wheel，也可传入 --local 使用本机 pip。

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CENTER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ARCH="${TARGET_ARCH:-$(uname -m)}"
case "$ARCH" in
  x86_64|amd64) PLATFORM="linux/amd64"; PKG_ARCH="x86_64" ;;
  aarch64|arm64) PLATFORM="linux/arm64"; PKG_ARCH="arm64" ;;
  *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="${OUT_DIR:-$CENTER_DIR/dist}"
# 与下方 SHA256 一起锁定。升级运行时时同时改版本、发布标签和校验值。
PY_VER="3.12.16"
PY_TAG="20261215"
USE_LOCAL=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      ARCH="$2"
      case "$ARCH" in
        x86_64|amd64) PLATFORM="linux/amd64"; PKG_ARCH="x86_64" ;;
        aarch64|arm64) PLATFORM="linux/arm64"; PKG_ARCH="arm64" ;;
        *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
      esac
      shift 2
      ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --local) USE_LOCAL=1; shift ;;
    *) echo "用法: $0 [--arch x86_64|arm64] [--out DIR] [--local]" >&2; exit 2 ;;
  esac
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG_NAME="atlasec-linux-${PKG_ARCH}"
PKG_ROOT="$STAGE/$PKG_NAME"
mkdir -p "$PKG_ROOT/app/deploy" "$PKG_ROOT/wheels" "$OUT_DIR"

cp "$CENTER_DIR"/*.py "$CENTER_DIR/schema.sql" "$CENTER_DIR/requirements.txt" "$PKG_ROOT/app/"
cp -R "$CENTER_DIR/static" "$PKG_ROOT/app/static"
cp -R "$CENTER_DIR/src" "$PKG_ROOT/app/src"
for extra in migrations cve_poc repro_labs; do
  [[ -d "$CENTER_DIR/$extra" ]] && cp -R "$CENTER_DIR/$extra" "$PKG_ROOT/app/$extra"
done
cp "$SCRIPT_DIR/allow.txt" "$SCRIPT_DIR/atlasec.conf.example" "$SCRIPT_DIR/atlasec.service" "$SCRIPT_DIR/lab-probes.example.json" "$SCRIPT_DIR/test-routes.example.json" "$PKG_ROOT/app/deploy/"
cp "$SCRIPT_DIR/install.sh" "$PKG_ROOT/install.sh"
chmod 0755 "$PKG_ROOT/install.sh"
find "$PKG_ROOT/app" -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
find "$PKG_ROOT/app" -type f -name '*.pyc' -delete 2>/dev/null || true

VERSION_STR="${ATLASEC_VERSION:-$(git -C "$CENTER_DIR/.." rev-parse --short HEAD 2>/dev/null || date -u +%Y%m%d%H%M)}"
printf '%s\n' "$VERSION_STR" > "$PKG_ROOT/VERSION"
cp "$PKG_ROOT/VERSION" "$PKG_ROOT/app/VERSION"

fetch_python() {
  local triple sum name url
  case "$PKG_ARCH" in
    x86_64)
      triple="x86_64-unknown-linux-gnu"
      sum="482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad"
      ;;
    arm64)
      triple="aarch64-unknown-linux-gnu"
      sum="377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20"
      ;;
  esac
  name="cpython-${PY_VER}+${PY_TAG}-${triple}-install_only_stripped.tar.gz"
  url="https://github.com/astral-sh/python-build-standalone/releases/download/${PY_TAG}/${name}"
  echo "下载自带 Python ${PY_VER} (${PKG_ARCH})"
  curl -fL --retry 3 --max-time 180 -o "$STAGE/$name" "$url"
  if command -v shasum >/dev/null 2>&1; then
    echo "${sum}  ${STAGE}/${name}" | shasum -a 256 -c -
  else
    echo "${sum}  ${STAGE}/${name}" | sha256sum -c -
  fi
  mkdir -p "$PKG_ROOT/runtime"
  tar -xzf "$STAGE/$name" -C "$PKG_ROOT/runtime" --strip-components=1
  [[ -x "$PKG_ROOT/runtime/bin/python3" ]] || {
    echo "Python 运行时解压后缺少 runtime/bin/python3" >&2
    exit 1
  }
  printf '%s\n' "${PY_VER}+${PY_TAG}" > "$PKG_ROOT/runtime/ATLASEC_PYTHON"
}

fetch_python

if [[ "$PKG_ARCH" == "x86_64" ]]; then
  WHEEL_PLATFORM_ARGS=(--platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64)
else
  WHEEL_PLATFORM_ARGS=(--platform manylinux2014_aarch64 --platform manylinux_2_17_aarch64)
fi
# 固定 manylinux2014，避免构建容器的新 glibc 把 wheel 选成 2.34，装到旧系统上无法导入。
PIP_DOWNLOAD=(
  pip download -r /tmp/requirements.txt -d /wheels
  --only-binary=:all:
  --python-version 3.12
  --implementation cp
  --abi cp312 --abi abi3 --abi none
  "${WHEEL_PLATFORM_ARGS[@]}"
)

if [[ "$USE_LOCAL" -eq 1 ]]; then
  echo "警告: --local 使用本机 pip 的平台，交叉打包时可能下载到错误架构的 wheel" >&2
  pip3 download -r "$CENTER_DIR/requirements.txt" -d "$PKG_ROOT/wheels"
else
  docker run --rm --platform "$PLATFORM" \
    -v "$CENTER_DIR/requirements.txt:/tmp/requirements.txt:ro" \
    -v "$PKG_ROOT/wheels:/wheels" \
    python:3.12-slim \
    "${PIP_DOWNLOAD[@]}"
fi

TARBALL="$OUT_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE" -czf "$TARBALL" "$PKG_NAME"
if command -v shasum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && shasum -a 256 "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
elif command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_DIR" && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
fi
echo "已生成离线安装包: $TARBALL (版本: $VERSION_STR)"
echo "校验文件: ${TARBALL}.sha256"
echo "部署方法: tar -xzf ${PKG_NAME}.tar.gz && cd ${PKG_NAME} && sudo ./install.sh --offline"
echo "目标机不需要预装 Python。离线包自带 Python ${PY_VER}，需要 glibc 2.17+ 的 Linux，不支持 Alpine/musl。"
