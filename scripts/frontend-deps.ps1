# =============================================================================
# scripts/frontend-deps.ps1 —— 确保前端依赖与当前 Windows 平台匹配
#
# 背景：WSL 里重新安装过 node_modules 后，Rollup / Esbuild 只有 Linux 原生包；
# 回到 Windows 执行构建会报缺少 @rollup/rollup-win32-x64-msvc。
# 这里检测 Windows 原生包是否存在，缺失则让调用方重建 node_modules。
# 同时区分 x64 与 ARM64：Windows on ARM 需要的是 win32-arm64 系列包。
# =============================================================================

function Test-FrontendDepsForWindows {
    param(
        [Parameter(Mandatory = $true)][string]$Frontend
    )

    $modules = Join-Path $Frontend "node_modules"
    if (-not (Test-Path $modules)) {
        return $false
    }

    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        $rollup = Join-Path $modules "@rollup\rollup-win32-arm64-msvc"
        $esbuild = Join-Path $modules "@esbuild\win32-arm64"
    } else {
        $rollup = Join-Path $modules "@rollup\rollup-win32-x64-msvc"
        $esbuild = Join-Path $modules "@esbuild\win32-x64"
    }
    return (Test-Path $rollup) -and (Test-Path $esbuild)
}

function Reset-FrontendDeps {
    param(
        [Parameter(Mandatory = $true)][string]$Frontend
    )

    $modules = Join-Path $Frontend "node_modules"
    if (Test-Path $modules) {
        Remove-Item -Recurse -Force $modules
    }
}
