#!/usr/bin/env bash
# =============================================================================
# scripts/frontend-deps.sh —— 确保前端依赖与当前 Linux 平台匹配
#
# 背景：Windows 与 WSL 共用同一个 frontend/node_modules 时，Rollup / Esbuild
# 的原生二进制只有安装平台那一份。WSL 里执行 vite build 会报：
#   Cannot find module @rollup/rollup-linux-x64-gnu
# npm 的 optional dependencies 在复用 node_modules 时不会自动补装另一平台的包。
#
# 处理方式：检测 Linux 原生包是否存在；缺失就删除 node_modules 并重新安装。
# package-lock.json 保留不动（它不是跨平台问题的根源，也不该被脚本改写）。
# =============================================================================

ensure_frontend_deps() {
    local frontend="$1"
    local modules="$frontend/node_modules"
    local rollup_pkg=""
    local esbuild_pkg=""

    case "$(uname -m)" in
        x86_64|amd64)
            rollup_pkg="$modules/@rollup/rollup-linux-x64-gnu"
            esbuild_pkg="$modules/@esbuild/linux-x64"
            ;;
        aarch64|arm64)
            rollup_pkg="$modules/@rollup/rollup-linux-arm64-gnu"
            esbuild_pkg="$modules/@esbuild/linux-arm64"
            ;;
    esac

    if [ -d "$modules" ] && [ -n "$rollup_pkg" ]; then
        if [ ! -d "$rollup_pkg" ] || [ ! -d "$esbuild_pkg" ]; then
            printf '\033[33m!!\033[0m 检测到前端依赖来自其他平台（缺少 Linux 原生包），正在重建 node_modules\n'
            rm -rf "$modules"
        fi
    fi

    if [ ! -d "$modules" ]; then
        ( cd "$frontend" && npm install --no-audit --no-fund --include=optional )
    fi
}
