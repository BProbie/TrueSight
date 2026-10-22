# =============================================================================
# scripts/verify.ps1 —— 一次跑完所有质量门禁（提交前 / CI 同款）
#
# 用法：
#   powershell -File scripts/verify.ps1
#   powershell -File scripts/verify.ps1 -SkipFrontend      # 只验后端（没装 Node 时）
#
# 门禁内容：
#   1. 后端静态检查（ruff check + ruff format --check）
#   2. 后端全量测试（pytest）
#   3. 前端构建（vite build，两个应用）
#
# 任何一步失败即以非零码退出，便于挂在 pre-commit / CI 上。
# =============================================================================

param(
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"
$python = Join-Path $server ".venv\Scripts\python.exe"

function Step($name) { Write-Host "==> $name" -ForegroundColor Cyan }

. (Join-Path $PSScriptRoot "venv.ps1")
. (Join-Path $PSScriptRoot "frontend-deps.ps1")

if (-not (Test-TruesightVenv -VenvPath (Join-Path $server ".venv"))) {
    Write-Host "虚拟环境不存在或不可用：$python" -ForegroundColor Red
    Write-Host "若曾在 WSL/Linux 运行过 launch.sh，Windows 需先重建：powershell -File scripts/bootstrap.ps1" -ForegroundColor Yellow
    exit 1
}

Step "后端静态检查（ruff）"
Push-Location $server
try {
    & $python -m ruff check app tests
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $python -m ruff format --check app tests
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Step "后端全量测试（pytest）"
    & $python -m pytest -p no:cacheprovider
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

if (-not $SkipFrontend) {
    Step "前端构建（vite build）"
    $frontend = Join-Path $root "frontend"
    if (-not (Test-Path (Join-Path $frontend "node_modules"))) {
        Write-Host "前端依赖未安装，跳过构建（可运行 scripts/bootstrap.ps1 安装）" -ForegroundColor Yellow
    } else {
        Push-Location $frontend
        try {
            # 某些环境默认 npm 缓存目录不可写；用仓库内缓存避免权限问题
            $env:npm_config_cache = Join-Path $frontend ".npm-cache"
            if (-not (Test-FrontendDepsForWindows -Frontend $frontend)) {
                Write-Host "检测到其他平台的 node_modules，重建前端依赖…" -ForegroundColor Yellow
                Reset-FrontendDeps -Frontend $frontend
                npm install --no-audit --no-fund --include=optional
                if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            }
            npm run build
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally {
            Pop-Location
        }
    }
}

Write-Host "`n全部门禁通过。" -ForegroundColor Green
