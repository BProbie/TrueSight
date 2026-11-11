# =============================================================================
# scripts/launch.ps1 —— 一键启动（首次运行会自动把环境准备好）
#
# 通常不需要直接调用它：仓库根目录的 launch.bat（Windows，双击即可）与
# launch.sh（Linux / macOS）都以它为后端逻辑。
#
# 它做什么：
#   1. 缺虚拟环境 / 依赖 → 自动跑 scripts/bootstrap.ps1
#   2. 缺 .env → 从模板复制（并提醒替换主密钥）
#   3. 缺前端产物且本机有 Node → 自动构建（失败不阻塞，接口不受影响）
#   4. 启动服务并打开浏览器；Ctrl+C 停止
#
# 用法：
#   powershell -File scripts/launch.ps1
#   powershell -File scripts/launch.ps1 -Mode public -Port 8010
#   powershell -File scripts/launch.ps1 -NoBuild -NoBrowser
#
# 自动化友好：设置环境变量 TRUESIGHT_NO_BROWSER=1 可禁用自动打开浏览器
# （launch.bat 也会透传该变量，便于脚本化启动与 CI 冒烟测试）。
# =============================================================================

param(
    # 不使用 ValidateSet：空字符串需要表示「未指定」，由下方按
    # 命令行 → 环境变量 → 根配置 → 内置默认 的顺序解析后再校验。
    [string]$Mode = "",
    [int]$Port = 0,
    [switch]$NoBuild,      # 跳过前端构建
    [switch]$NoBrowser     # 不自动打开浏览器
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"
$frontend = Join-Path $root "frontend"
$venv = Join-Path $server ".venv"
$python = Join-Path $venv "Scripts\python.exe"

function Step($name) { Write-Host "==> $name" -ForegroundColor Cyan }
function Warn($text) { Write-Host "!! $text" -ForegroundColor Yellow }

# 虚拟环境可能由 WSL/Linux 创建；Windows 不能复用，需要识别并重建。
. (Join-Path $PSScriptRoot "venv.ps1")
# 前端 node_modules 也可能被 WSL 重建；缺少 Windows 原生包时需要重装。
. (Join-Path $PSScriptRoot "frontend-deps.ps1")

# -- 0) 根配置：命令行 > 环境变量 > truesight.config.json > 内置默认 ----------
function Read-RootConfig {
    $configPath = Join-Path $root "truesight.config.json"
    if (-not (Test-Path $configPath)) { return $null }
    try {
        return Get-Content -Path $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        Warn "根配置解析失败（$configPath），已使用内置默认值"
        return $null
    }
}

$rootConfig = Read-RootConfig

if (-not $Mode) { $Mode = $env:TRUESIGHT_MODE }
if (-not $Mode -and $rootConfig -and $rootConfig.server) { $Mode = [string]$rootConfig.server.mode }
if (-not $Mode) { $Mode = "local" }
if ($Mode -notin @("local", "public")) {
    Warn "运行模式只能是 local 或 public，收到：$Mode"
    exit 1
}

if ($Port -le 0 -and $env:TRUESIGHT_PORT) { $Port = [int]$env:TRUESIGHT_PORT }
if ($Port -le 0 -and $rootConfig -and $rootConfig.server -and $rootConfig.server.port) {
    $Port = [int]$rootConfig.server.port
}
if ($Port -le 0) { $Port = 8000 }

$bindHost = $env:TRUESIGHT_HOST
if (-not $bindHost -and $rootConfig -and $rootConfig.server) { $bindHost = [string]$rootConfig.server.host }
if (-not $bindHost) { $bindHost = "127.0.0.1" }

$publicBaseUrl = $env:TRUESIGHT_PUBLIC_BASE_URL
if (-not $publicBaseUrl -and $rootConfig -and $rootConfig.public) {
    $publicBaseUrl = [string]$rootConfig.public.base_url
}
if (-not $publicBaseUrl) { $publicBaseUrl = "http://127.0.0.1:$Port" }
# 根配置保留默认 localhost 地址时，让它跟随实际端口，避免换端口后中转链接仍指向 8000。
if ($publicBaseUrl -eq "http://127.0.0.1:8000" -and $Port -ne 8000) {
    $publicBaseUrl = "http://127.0.0.1:$Port"
}

Write-Host ""
Write-Host "  TrueSight / 明鉴 —— 旁路式金融品牌仿冒防护组件" -ForegroundColor Green
Write-Host "  模式：$Mode    监听：$bindHost`:$Port" -ForegroundColor DarkGray
Write-Host "  公网地址：$publicBaseUrl" -ForegroundColor DarkGray
Write-Host ""

# -- 1) 环境 ----------------------------------------------------------------
if (-not (Test-TruesightVenv -VenvPath $venv)) {
    Step "环境缺失或不可用：准备 Windows 虚拟环境（建环境、装依赖）"
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "bootstrap.ps1")
    if ($LASTEXITCODE -ne 0) { Warn "环境准备失败，请查看上面的输出"; exit 1 }
} else {
    Write-Host "环境已就绪（复用 $venv）" -ForegroundColor DarkGray
}

# -- 2) 配置 ----------------------------------------------------------------
$envFile = Join-Path $server ".env"
if (-not (Test-Path $envFile)) {
    Copy-Item (Join-Path $server ".env.example") $envFile
    Warn "已生成 server/.env —— 请替换 TRUESIGHT_SECRET_KEY 后再对外提供服务"
}

# -- 3) 前端（可选，失败不阻塞）--------------------------------------------
#
# 只判断「产物是否存在」是不够的：git pull 更新了前端源码而 dist 还在时，
# 服务会继续挂载旧页面，用户看到的永远是更新前的界面。这里改成比较**源文件
# 与产物的时间戳**：只要任一源文件比产物新，就重建。不依赖 git（打包 exe、
# 解压压缩包等场景没有 .git），因此 git pull / 手工改文件都能被识别。
function Get-NewestWriteTime {
    param([string[]]$Paths)
    $newest = [datetime]::MinValue
    foreach ($path in $Paths) {
        if (-not (Test-Path $path)) { continue }
        $item = Get-Item $path
        if ($item.PSIsContainer) {
            foreach ($file in (Get-ChildItem -Path $path -Recurse -File -ErrorAction SilentlyContinue)) {
                if ($file.LastWriteTime -gt $newest) { $newest = $file.LastWriteTime }
            }
        } elseif ($item.LastWriteTime -gt $newest) {
            $newest = $item.LastWriteTime
        }
    }
    return $newest
}

function Get-DistStamp {
    param([string]$App)
    $dist = Join-Path $frontend "apps\$App\dist"
    if (-not (Test-Path $dist)) { return $null }
    return Get-NewestWriteTime -Paths @($dist)
}

$sourcePaths = @(
    (Join-Path $frontend "package.json"),
    (Join-Path $frontend "package-lock.json"),
    (Join-Path $frontend "packages\shared\src"),
    (Join-Path $frontend "packages\shared\package.json")
)
foreach ($app in @("web-client", "admin-console")) {
    $appRoot = Join-Path $frontend "apps\$app"
    $sourcePaths += @(
        (Join-Path $appRoot "src"),
        (Join-Path $appRoot "index.html"),
        (Join-Path $appRoot "vite.config.ts"),
        (Join-Path $appRoot "vite.config.js"),
        (Join-Path $appRoot "package.json")
    )
}
$sourceStamp = Get-NewestWriteTime -Paths $sourcePaths
$webStamp = Get-DistStamp "web-client"
$adminStamp = Get-DistStamp "admin-console"

$needBuild = ($null -eq $webStamp) -or ($sourceStamp -gt $webStamp)
if ($Mode -eq "local") {
    $needBuild = $needBuild -or ($null -eq $adminStamp) -or ($sourceStamp -gt $adminStamp)
}

if ($needBuild -and -not $NoBuild) {
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Step "构建前端页面（源码有更新或尚无产物）"
        Push-Location $frontend
        try {
            # 某些环境默认 npm 缓存目录不可写；用仓库内缓存避免权限问题
            $env:npm_config_cache = Join-Path $frontend ".npm-cache"
            # 依赖也可能随 git pull 变化：lockfile 比 node_modules 新就重新安装。
            $nodeModules = Join-Path $frontend "node_modules"
            $lockFile = Join-Path $frontend "package-lock.json"
            $needInstall = -not (Test-Path $nodeModules)
            if (-not $needInstall -and (Test-Path $lockFile)) {
                $needInstall = (Get-Item $lockFile).LastWriteTime -gt (Get-Item $nodeModules).LastWriteTime
            }
            if (-not $needInstall -and -not (Test-FrontendDepsForWindows -Frontend $frontend)) {
                Warn "检测到前端依赖来自其他平台（缺少 Windows 原生包），将重建 node_modules"
                Reset-FrontendDeps -Frontend $frontend
                $needInstall = $true
            }
            if ($needInstall) {
                npm install --no-audit --no-fund
            }
            npm run build
        } catch {
            Warn "前端构建失败：页面可能仍是旧版，但接口与检测能力不受影响"
        } finally {
            Pop-Location
        }
    } else {
        Warn "未找到 Node，跳过前端构建（接口可用，只是没有页面）"
    }
} elseif ($needBuild) {
    Warn "已跳过前端构建（-NoBuild）；页面可能 404 或仍是旧版，接口不受影响"
} else {
    Write-Host "前端产物已是最新（源码未更新，跳过构建）" -ForegroundColor DarkGray
}

# -- 4) 启动 ----------------------------------------------------------------
$env:TRUESIGHT_MODE = $Mode
$env:TRUESIGHT_HOST = $bindHost
$env:TRUESIGHT_PORT = "$Port"
$env:TRUESIGHT_PUBLIC_BASE_URL = $publicBaseUrl

Write-Host ""
Write-Host "  公网侧页面：http://127.0.0.1:$Port/" -ForegroundColor Green
if ($Mode -eq "local") {
    Write-Host "  管理后台：  http://127.0.0.1:$Port/admin/" -ForegroundColor Green
    Write-Host "  平台控制台：http://127.0.0.1:$Port/root/" -ForegroundColor Green
} else {
    Write-Host "  公网模式：无管理后台（只提供脱敏数据与举报受理）" -ForegroundColor DarkGray
}
Write-Host "  健康检查：  http://127.0.0.1:$Port/healthz" -ForegroundColor DarkGray
Write-Host "  按 Ctrl+C 停止服务" -ForegroundColor DarkGray
Write-Host ""

if (-not $NoBrowser -and $env:TRUESIGHT_NO_BROWSER -ne "1") {
    # 等一秒再打开，避免服务还没监听就打开空白页；打不开也不影响服务
    Start-Job -ScriptBlock {
        param($url)
        Start-Sleep -Seconds 2
        Start-Process $url
    } -ArgumentList "http://127.0.0.1:$Port/" | Out-Null
}

Push-Location $server
try {
    & $python -m uvicorn app.main:create_app --factory --host $bindHost --port $Port
} finally {
    Pop-Location
}
