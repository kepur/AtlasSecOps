#!/usr/bin/env bash
set -euo pipefail

# 构建适用于 Linux 的离线一键安装包（含源码、wheels 与 install.sh）
# 默认使用 Docker python:3.12-slim 拉取目标平台（如 linux/amd64 或 linux/arm64）wheel，
# 也可传入 --local 直接使用本机 pip download。

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CENTER_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ARCH="${TARGET_ARCH:-$(uname -m)}"
case "$ARCH" in
  x86_64|amd64) PLATFORM="linux/amd64"; PKG_ARCH="x86_64" ;;
  aarch64|arm64) PLATFORM="linux/arm64"; PKG_ARCH="arm64" ;;
  *) echo "不支持的架构: $ARCH" >&2; exit 1 ;;
esac

OUT_DIR="${OUT_DIR:-$CENTER_DIR/dist}"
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

if [[ "$USE_LOCAL" -eq 1 ]]; then
  pip3 download -r "$CENTER_DIR/requirements.txt" -d "$PKG_ROOT/wheels"
else
  docker run --rm --platform "$PLATFORM" \
    -v "$CENTER_DIR/requirements.txt:/tmp/requirements.txt:ro" \
    -v "$PKG_ROOT/wheels:/wheels" \
    python:3.12-slim \
    pip download -r /tmp/requirements.txt -d /wheels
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
