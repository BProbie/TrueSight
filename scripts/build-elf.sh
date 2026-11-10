#!/usr/bin/env bash
# =============================================================================
# scripts/build-elf.sh —— 构建 Linux 自包含可执行文件（ELF）
#
# 产物：dist/linux/TrueSight（单文件，不依赖 Python / Node / 系统库）
# 运行：chmod +x 后直接执行；数据目录在可执行文件旁的 data/
#
# 重要：PyInstaller **不能跨平台交叉编译**。这个脚本必须在 Linux 上运行
# （Windows 用户请在 WSL2 里执行，见 README）。在 Windows 的 PowerShell
# 里直接运行会得到明确的错误提示，而不是一个无法执行的“伪 Linux 产物”。
#
# 用法：
#   bash scripts/build-elf.sh                          # 构建前端 + ELF（B+A，默认）
#   bash scripts/build-elf.sh --edition business       # 仅 B 端（对外交付）
#   bash scripts/build-elf.sh --skip-frontend          # 复用已有前端产物
#
# 虚拟环境：默认使用 server/.venv-linux（Linux 专用），绝不删除/改写
# Windows 的 server/.venv；只有现有 server/.venv 本身就是 Linux 布局时才复用它。
# 也可用 TRUESIGHT_BUILD_VENV=/tmp/... 显式指定其他构建环境。
# =============================================================================

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER="$ROOT/server"
FRONTEND="$ROOT/frontend"
# shellcheck source=frontend-deps.sh
. "$ROOT/scripts/frontend-deps.sh"
# 虚拟环境选择（避免破坏另一平台的 server/.venv）：
# * 显式指定 TRUESIGHT_BUILD_VENV 时优先；
# * 现有 server/.venv 已是 Linux 布局（bin/python 可执行）时复用它；
# * 否则使用 Linux 专用 server/.venv-linux。
# 之前的实现在发现非 Linux venv 时直接 rm -rf server/.venv，会把 Windows
# 运行环境一并删掉；这里改成永不触碰 Windows venv。
if [ -n "${TRUESIGHT_BUILD_VENV:-}" ]; then
    VENV="$TRUESIGHT_BUILD_VENV"
elif [ -x "$SERVER/.venv/bin/python" ]; then
    VENV="$SERVER/.venv"
else
    VENV="$SERVER/.venv-linux"
fi
PYTHON="$VENV/bin/python"
CONFIG="$ROOT/truesight.config.json"

info() { printf '\033[36m==>\033[0m %s\n' "$1"; }
warn() { printf '\033[33m!!\033[0m %s\n' "$1"; }
fail() { printf '\033[31m[错误]\033[0m %s\n' "$1" >&2; exit 1; }

SKIP_FRONTEND=0
EDITION=internal
while [ $# -gt 0 ]; do
    case "$1" in
        --skip-frontend) SKIP_FRONTEND=1 ;;
        --edition) EDITION="${2:-}"; shift ;;
        --edition=*) EDITION="${1#*=}" ;;
        *) fail "未知参数：$1（支持 --skip-frontend / --edition business|internal）" ;;
    esac
    shift
done
case "$EDITION" in
    business|internal) ;;
    *) fail "版本只能是 business 或 internal，收到：$EDITION" ;;
esac

# -- 1) 平台与 Python --------------------------------------------------------
if [ "$(uname -s)" != "Linux" ]; then
    fail "本脚本只能在 Linux（含 WSL2）上运行：PyInstaller 不支持从 Windows/macOS 交叉编译 ELF。"
fi

PY_BIN="$(command -v python3.12 || command -v python3 || true)"
[ -n "$PY_BIN" ] || fail "未找到 Python 3.12，请先安装：https://www.python.org/downloads/"
"$PY_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)' \
    || fail "需要 Python 3.12，当前解释器：$PY_BIN"

# -- 2) 虚拟环境 -------------------------------------------------------------
# 构建环境自身损坏（例如上次安装中断）时重建；$VENV 不可能是 Windows 的
# server/.venv —— 上面的选择逻辑已把它排除。
if [ -d "$VENV" ] && [ ! -x "$PYTHON" ]; then
    warn "构建环境不可用，将重建：$VENV"
    rm -rf "$VENV"
fi

if [ ! -x "$PYTHON" ]; then
    info "创建 Linux 虚拟环境并安装依赖"
    "$PY_BIN" -m venv "$VENV"
    "$PYTHON" -m pip install --upgrade pip
    ( cd "$SERVER" && "$PYTHON" -m pip install -e ".[dev]" )
elif ! "$PYTHON" -c "import fastapi" >/dev/null 2>&1; then
    # 上次安装中断会留下「只有解释器、没有依赖」的半成品环境。
    info "Linux 虚拟环境缺少依赖，补齐安装"
    "$PYTHON" -m pip install --upgrade pip
    ( cd "$SERVER" && "$PYTHON" -m pip install -e ".[dev]" )
fi

# -- 3) PyInstaller ----------------------------------------------------------
if ! "$PYTHON" -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)"; then
    info "安装 PyInstaller"
    "$PYTHON" -m pip install --disable-pip-version-check "pyinstaller>=6.11"
fi

# -- 4) 前端产物 -------------------------------------------------------------
WEB_DIST="$FRONTEND/apps/web-client/dist"
ADMIN_DIST="$FRONTEND/apps/admin-console/dist"
ROOT_DIST="$FRONTEND/apps/root-console/dist"

if [ "$SKIP_FRONTEND" -eq 0 ]; then
    command -v npm >/dev/null 2>&1 \
        || fail "未找到 npm。构建前端需要 Node 20+；可加 --skip-frontend 复用已有产物。"
    info "构建前端页面（版本：$EDITION）"
    ensure_frontend_deps "$FRONTEND"
    if [ "$EDITION" = "business" ]; then
        ( cd "$FRONTEND" && npm run build:business )
    else
        ( cd "$FRONTEND" && npm run build:internal )
    fi
fi

[ -f "$WEB_DIST/index.html" ] || fail "缺少公网侧前端产物：$WEB_DIST"
[ -f "$ADMIN_DIST/index.html" ] || fail "缺少管理后台前端产物：$ADMIN_DIST"
if [ "$EDITION" = "internal" ]; then
    [ -f "$ROOT_DIST/index.html" ] || fail "缺少平台控制台前端产物：$ROOT_DIST"
fi

# -- 5) PyInstaller onefile --------------------------------------------------
DIST="$ROOT/dist/linux"
WORK="$ROOT/build/pyinstaller-linux"
SPEC="$ROOT/build"
ENTRY="$SERVER/run_server.py"

mkdir -p "$SPEC"
printf '%s' "$EDITION" > "$SPEC/edition.txt"

info "运行 PyInstaller（onefile ELF，版本：$EDITION）"
PYI_ARGS=(
    --noconfirm --clean
    --onefile --console
    --name TrueSight
    --distpath "$DIST"
    --workpath "$WORK"
    --specpath "$SPEC"
    --paths "$SERVER"
    --collect-submodules uvicorn
    --collect-submodules apscheduler
    --hidden-import sqlalchemy.dialects.sqlite.pysqlite
    --add-data "$SPEC/edition.txt:."
    --add-data "$WEB_DIST:frontend/apps/web-client/dist"
    --add-data "$ADMIN_DIST:frontend/apps/admin-console/dist"
)
if [ "$EDITION" = "internal" ]; then
    PYI_ARGS+=( --add-data "$ROOT_DIST:frontend/apps/root-console/dist" )
else
    # 企业包：平台路由与服务模块不进入产物（运行期也不会装配）。
    PYI_ARGS+=( --exclude-module app.api.platform --exclude-module app.services.platform )
fi
"$PYTHON" -m PyInstaller "${PYI_ARGS[@]}" "$ENTRY"

ELF="$DIST/TrueSight"
[ -f "$ELF" ] || fail "未找到输出文件：$ELF"
chmod +x "$ELF"

# 根配置放在 ELF 旁边：运行期仍可修改 Logo、公网地址、允许 Host 等。
if [ -f "$CONFIG" ]; then
    cp "$CONFIG" "$DIST/truesight.config.json"
fi
# 相对路径 Logo（例如 ./img/logo.jpg）需要连同图片目录一起分发。
if [ -d "$ROOT/img" ]; then
    rm -rf "$DIST/img"
    cp -R "$ROOT/img" "$DIST/img"
fi

# -- 6) 结果 ----------------------------------------------------------------
if command -v file >/dev/null 2>&1; then
    file "$ELF"
fi
SIZE_MB="$(du -m "$ELF" | cut -f1)"

info "打包完成：$ELF（${SIZE_MB} MB，版本：$EDITION）"
cat <<EOF

运行方式：
  cd "$DIST"
  ./TrueSight --no-browser

数据目录：
  $DIST/data/（数据库、证据、日志）

配置：
  $DIST/truesight.config.json（Logo / 公网 / 允许 Host）
  也可用 --port、--host、--mode 或环境变量覆盖。

注意：产物必须运行在 Linux 内核上（WSL2 也可以）；它不依赖目标机的 Python 或 Node。
EOF
