# =============================================================================
# scripts/uv-sync.ps1 —— 用 uv 创建/同步后端虚拟环境（二期包管理迁移）
#
# 为什么保留 bootstrap.ps1
# ------------------------
# bootstrap 负责「第一次接触项目」的完整体验（建 venv、装依赖、生成 .env）；
# uv 负责「可复现、可锁定」的依赖同步。两者不是替代关系：
#   * 新机器：uv sync --frozen 一步到位，速度快且结果可复现；
#   * 需要生成/更新 .env：仍执行 scripts/bootstrap.ps1。
#
# 用法：
#   powershell -File scripts/uv-sync.ps1              # 同步依赖（允许更新锁文件）
#   powershell -File scripts/uv-sync.ps1 -Frozen      # 严格按 uv.lock 安装（CI/交付）
#   powershell -File scripts/uv-sync.ps1 -WithEngine  # 额外安装证据/截图能力
#
# 前置：安装 uv（任选其一）
#   * winget install astral-sh.uv
#   * pipx install uv
#   * server\.venv\Scripts\python.exe -m pip install uv
# =============================================================================

param(
    [switch]$Frozen,
    [switch]$WithEngine
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"

$uvCommand = Get-Command uv -ErrorAction SilentlyContinue
if ($uvCommand) {
    $uvPath = $uvCommand.Source
} else {
    $candidate = Join-Path $server ".venv\Scripts\uv.exe"
    if (Test-Path $candidate) {
        $uvPath = $candidate
    }
}
if (-not $uvPath) {
    throw "未找到 uv。请先安装：winget install astral-sh.uv（或 pip install uv），然后重新运行。"
}

Push-Location $server
try {
    $uvArgs = @("sync", "--extra", "dev")
    if ($Frozen) { $uvArgs += "--frozen" }
    if ($WithEngine) { $uvArgs += @("--extra", "engine") }
    Write-Host "==> uv $($uvArgs -join ' ')" -ForegroundColor Cyan
    & $uvPath @uvArgs
    if ($LASTEXITCODE -ne 0) { throw "uv sync 失败" }
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "依赖已同步：server\.venv" -ForegroundColor Green
Write-Host "离线运行测试：" -ForegroundColor Yellow
Write-Host "  cd server; .\.venv\Scripts\python.exe -m pytest -p no:cacheprovider" -ForegroundColor Yellow
