# =============================================================================
# scripts/bootstrap.ps1 —— 一键准备开发环境
#
# 用法：powershell -File scripts/bootstrap.ps1
#
# 做什么：
#   1. 检查 Python 3.12 与 Node（Node 可选：只影响前端）
#   2. 创建后端虚拟环境并安装依赖（含开发依赖）
#   3. 复制 server/.env.example → server/.env（不覆盖已存在的）
#   4. 安装前端依赖（有 Node 时）
#
# 幂等：重复运行不会破坏已有环境（已存在即跳过）。
# =============================================================================

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"
$frontend = Join-Path $root "frontend"

function Step($name) { Write-Host "==> $name" -ForegroundColor Cyan }
function Warn($text) { Write-Host "!! $text" -ForegroundColor Yellow }

Step "检查 Python 3.12"
$py = "py"
try { & $py -3.12 -c "import sys; print(sys.version)" } catch {
    Warn "未找到 py -3.12，请先安装 Python 3.12（https://www.python.org/downloads/）"
    exit 1
}

$venv = Join-Path $server ".venv"
if (Test-Path $venv) {
    Step "虚拟环境已存在，跳过创建"
} else {
    Step "创建虚拟环境"
    Push-Location $server; try { & $py -3.12 -m venv .venv } finally { Pop-Location }
}

$python = Join-Path $venv "Scripts\python.exe"

Step "安装后端依赖（含开发依赖）"
Push-Location $server
try {
    & $python -m pip install --upgrade pip
    & $python -m pip install -e ".[dev]"
} finally { Pop-Location }

Step "准备配置文件"
$envFile = Join-Path $server ".env"
if (Test-Path $envFile) {
    Warn ".env 已存在，未覆盖（主密钥不会被自动改写，这是有意的）"
} else {
    Copy-Item (Join-Path $server ".env.example") $envFile
    Warn "已生成 server/.env —— 请务必替换 TRUESIGHT_SECRET_KEY 后再对外提供服务"
}

Step "检查 Node / 前端依赖（可选）"
if (Get-Command node -ErrorAction SilentlyContinue) {
    Push-Location $frontend
    try {
        # 某些环境默认 npm 缓存目录不可写；用仓库内缓存避免权限问题
        $env:npm_config_cache = Join-Path $frontend ".npm-cache"
        if (-not (Test-Path (Join-Path $frontend "node_modules"))) {
            npm install --no-audit --no-fund
        } else {
            Write-Host "前端依赖已存在，跳过安装"
        }
    } finally { Pop-Location }
} else {
    Warn "未找到 node，跳过前端（后端接口不受影响，只是没有页面）"
}

Write-Host "`n环境就绪。下一步：" -ForegroundColor Green
Write-Host "  运行服务：powershell -File scripts/run.ps1"
Write-Host "  跑测试：  powershell -File scripts/verify.ps1"
