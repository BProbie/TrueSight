#!/usr/bin/env bash
# =============================================================================
# launch.sh —— 一键启动（Linux / macOS）
#
# 用法：
#   ./launch.sh                  # 本地模式，127.0.0.1:8000
#   ./launch.sh public 8010      # 只读脱敏模式，端口 8010
#
# 首次运行会自动准备环境（建 venv、装依赖、生成 .env），逻辑与
# scripts/launch.ps1 一致；Windows 请用根目录的 launch.bat。
# =============================================================================

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER="$ROOT/server"
FRONTEND="$ROOT/frontend"
VENV="$SERVER/.venv"
PYTHON="$VENV/bin/python"

MODE="${1:-local}"
PORT="${2:-8000}"

info() { printf '\033[36m==>\033[0m %s\n' "$1"; }
warn() { printf '\033[33m!!\033[0m %s\n' "$1"; }

echo ""
echo "  TrueSight / 明鉴 —— 旁路式金融品牌仿冒防护组件"
echo "  模式：$MODE    端口：$PORT"
echo ""

# -- 1) 环境 ----------------------------------------------------------------
if [ ! -x "$PYTHON" ]; then
    info "首次运行：创建虚拟环境并安装依赖"
    PY_BIN="$(command -v python3.12 || command -v python3 || true)"
    if [ -z "$PY_BIN" ]; then
        warn "未找到 Python 3.12，请先安装（https://www.python.org/downloads/）"
        exit 1
    fi
    "$PY_BIN" -m venv "$VENV"
    "$PYTHON" -m pip install --upgrade pip
    ( cd "$SERVER" && "$PYTHON" -m pip install -e ".[dev]" )
else
    echo "环境已就绪（复用 $VENV）"
fi

# -- 2) 配置 ----------------------------------------------------------------
if [ ! -f "$SERVER/.env" ]; then
    cp "$SERVER/.env.example" "$SERVER/.env"
    warn "已生成 server/.env —— 请替换 TRUESIGHT_SECRET_KEY 后再对外提供服务"
fi

# -- 3) 前端（可选，失败不阻塞）--------------------------------------------
if [ ! -f "$FRONTEND/apps/web-client/dist/index.html" ]; then
    if command -v npm >/dev/null 2>&1; then
        info "构建前端页面（首次运行需要一两分钟）"
        if ( cd "$FRONTEND" && npm install --no-audit --no-fund && npm run build ); then
            :
        else
            warn "前端构建失败：页面不可用，但接口与检测能力不受影响"
        fi
    else
        warn "未找到 Node，跳过前端构建（接口可用，只是没有页面）"
    fi
fi

# -- 4) 启动 ----------------------------------------------------------------
echo ""
echo "  公网侧页面：http://127.0.0.1:$PORT/"
if [ "$MODE" = "local" ]; then
    echo "  管理后台：  http://127.0.0.1:$PORT/admin/"
else
    echo "  公网模式：无管理后台（只提供脱敏数据与举报受理）"
fi
echo "  健康检查：  http://127.0.0.1:$PORT/healthz"
echo "  按 Ctrl+C 停止服务"
echo ""

export TRUESIGHT_MODE="$MODE"
export TRUESIGHT_HOST="127.0.0.1"
export TRUESIGHT_PORT="$PORT"

cd "$SERVER"
exec "$PYTHON" -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port "$PORT"
