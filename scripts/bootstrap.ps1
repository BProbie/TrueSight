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

# 虚拟环境可能由 WSL/Linux 创建；Windows 不能复用，需要识别并重建。
. (Join-Path $PSScriptRoot "venv.ps1")

# py 启动器的注册表路径可能失效（例如安装目录改名后仍指向旧的 -amd64 路径）。
# 这里按「py → PATH → 注册表及其兄弟目录 → 常见安装位置」依次探测，
# 只要找到一个真正可执行且版本为 3.12 的解释器就继续。
function Test-Python312 {
    param([string]$Exe)
    try {
        & $Exe -c "import sys; raise SystemExit(0 if sys.version_info[:2] == (3,12) else 1)" *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Find-Python312 {
    $candidates = New-Object System.Collections.Generic.List[string]

    try {
        $resolved = & py -3.12 -c "import sys; print(sys.executable)" 2>$null | Select-Object -Last 1
        if ($LASTEXITCODE -eq 0 -and $resolved) { $candidates.Add($resolved.Trim()) }
    } catch {
        # py 启动器不可用时继续尝试其它来源
    }

    # 注册表优先于 PATH：PATH 上可能先命中 MSYS2/Cygwin 的 Python，
    # 它们创建的 venv 是 bin/ 布局，Windows 的 Scripts\python.exe 并不存在。
    foreach ($key in @(
        "HKCU:\SOFTWARE\Python\PythonCore\3.12\InstallPath",
        "HKLM:\SOFTWARE\Python\PythonCore\3.12\InstallPath"
    )) {
        if (-not (Test-Path $key)) { continue }
        $installDir = [string](Get-ItemProperty $key).'(default)'
        if ($installDir) { $candidates.Add((Join-Path $installDir "python.exe")) }
        $parent = Split-Path $installDir -Parent
        if ($parent -and (Test-Path $parent)) {
            foreach ($dir in (Get-ChildItem $parent -Directory -Filter "python-3.12*" -ErrorAction SilentlyContinue)) {
                $candidates.Add((Join-Path $dir.FullName "python.exe"))
            }
        }
    }

    $command = Get-Command python3.12 -ErrorAction SilentlyContinue
    if ($command) { $candidates.Add($command.Source) }
    $command = Get-Command python -ErrorAction SilentlyContinue
    if ($command) { $candidates.Add($command.Source) }

    $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"))
    $candidates.Add("C:\Python312\python.exe")

    foreach ($candidate in ($candidates | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path $candidate)) { continue }
        # MSYS2/Cygwin 的 Python 会生成 bin/ 布局的 venv，Windows 启动脚本不适用。
        if ($candidate -match '\\msys|\\cygwin') { continue }
        if (Test-Python312 -Exe $candidate) { return $candidate }
    }
    return $null
}

Step "检查 Python 3.12"
$python312 = Find-Python312
if (-not $python312) {
    Warn "未找到可用的 Python 3.12（py 启动器、PATH 与注册表均不可用）"
    Warn "请先安装 Python 3.12（https://www.python.org/downloads/）"
    exit 1
}
Write-Host "使用 Python：$python312" -ForegroundColor DarkGray

$venv = Join-Path $server ".venv"
if (Test-Path $venv) {
    if (Test-TruesightVenv -VenvPath $venv) {
        Step "虚拟环境已存在且可用，跳过创建"
    } else {
        Warn "检测到不可用的虚拟环境（常见原因：之前用 WSL/Linux 运行过 launch.sh）"
        Warn "Windows 无法复用该环境，正在删除并重建 server/.venv"
        try {
            Remove-Item -Path $venv -Recurse -Force
        } catch {
            Warn "删除 server/.venv 失败：请关闭占用它的程序后重试（$($_.Exception.Message)）"
            exit 1
        }
    }
}

if (-not (Test-Path $venv)) {
    Step "创建虚拟环境"
    Push-Location $server; try { & $python312 -m venv .venv } finally { Pop-Location }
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
