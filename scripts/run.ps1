# =============================================================================
# scripts/run.ps1 —— 本地启动服务（含可选的前端构建与自动建表）
#
# 用法：
#   powershell -File scripts/run.ps1                 # 本地模式，127.0.0.1:8000
#   powershell -File scripts/run.ps1 -Port 8010
#   powershell -File scripts/run.ps1 -Mode public    # 只读脱敏模式
#   powershell -File scripts/run.ps1 -BuildFrontend  # 先构建前端再启动
#   powershell -File scripts/run.ps1 -Reload         # 开发热重载
#
# 说明：应用是工厂模式启动（导入期零副作用），建表/建目录都发生在 lifespan 内。
# =============================================================================

param(
    [int]$Port = 8000,
    [ValidateSet("local", "public")][string]$Mode = "local",
    [switch]$BuildFrontend,
    [switch]$Reload
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"
$frontend = Join-Path $root "frontend"
$python = Join-Path $server ".venv\Scripts\python.exe"

. (Join-Path $PSScriptRoot "venv.ps1")

if (-not (Test-TruesightVenv -VenvPath (Join-Path $server ".venv"))) {
    Write-Host "虚拟环境不存在或不可用（可能由 WSL/Linux 创建）。" -ForegroundColor Red
    Write-Host "请先运行：powershell -File scripts/bootstrap.ps1" -ForegroundColor Yellow
    exit 1
}

if (-not (Test-Path (Join-Path $server ".env"))) {
    Copy-Item (Join-Path $server ".env.example") (Join-Path $server ".env")
    Write-Host "已从模板生成 server/.env —— 请替换 TRUESIGHT_SECRET_KEY" -ForegroundColor Yellow
}

if ($BuildFrontend) {
    Write-Host "==> 构建前端" -ForegroundColor Cyan
    Push-Location $frontend
    try {
        $env:npm_config_cache = Join-Path $frontend ".npm-cache"
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally { Pop-Location }
}

$env:TRUESIGHT_MODE = $Mode
$env:TRUESIGHT_HOST = "127.0.0.1"
$env:TRUESIGHT_PORT = "$Port"

$uvicornArgs = @(
    "-m", "uvicorn", "app.main:create_app", "--factory",
    "--host", "127.0.0.1", "--port", "$Port"
)
if ($Reload) { $uvicornArgs += "--reload" }

Write-Host "==> 启动服务：mode=$Mode  http://127.0.0.1:$Port" -ForegroundColor Cyan
if ($Mode -eq "local") {
    Write-Host "    公网侧页面 / 管理后台：http://127.0.0.1:$Port/admin/"
} else {
    Write-Host "    公网模式：无管理后台（接口与页面只提供脱敏数据）"
}
Write-Host "    健康检查：http://127.0.0.1:$Port/healthz`n"

Push-Location $server
try { & $python @uvicornArgs } finally { Pop-Location }
