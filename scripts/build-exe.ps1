# =============================================================================
# scripts/build-exe.ps1 —— 打包为独立可执行文件（目标机器无需 Python / Node）
#
# 构建阶段需要：
#   * Python 3.12 虚拟环境（scripts/bootstrap.ps1 会自动准备）
#   * Node 20+ 与 npm（只用于构建前端；产物会打进 exe）
#   * 首次构建需要网络安装 PyInstaller
#
# 运行阶段不需要任何环境：单个 TrueSight.exe 即可。
#
# 用法：
#   powershell -File scripts/build-exe.ps1
#   powershell -File scripts/build-exe.ps1 -Edition business  # 仅 B 端（对外交付）
#   powershell -File scripts/build-exe.ps1 -Edition internal  # B+A（自留，默认）
#   powershell -File scripts/build-exe.ps1 -Clean                 # 清理后重建
#   powershell -File scripts/build-exe.ps1 -SkipFrontend          # 已构建过前端
#   powershell -File scripts/build-exe.ps1 -OutputDir release     # 自定义输出目录
#
# 产物：<仓库根>/dist/TrueSight.exe
# 说明：可执行文件较大，已在 .gitignore 中忽略，不要提交到仓库。
# =============================================================================

param(
    [string]$OutputDir = "dist",
    [ValidateSet("business", "internal")]
    [string]$Edition = "internal",
    [switch]$SkipFrontend,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$server = Join-Path $root "server"
$frontend = Join-Path $root "frontend"
$python = Join-Path $server ".venv\Scripts\python.exe"
$entry = Join-Path $server "run_server.py"

# 与 WSL 交替使用时，node_modules 可能只有 Linux 原生包。
. (Join-Path $PSScriptRoot "frontend-deps.ps1")
# 虚拟环境也可能是 WSL/Linux 创建的（缺少 pyvenv.cfg 或 home 指向 POSIX 路径）。
. (Join-Path $PSScriptRoot "venv.ps1")

Write-Host "==> 检查构建环境" -ForegroundColor Cyan
$venvPath = Join-Path $server ".venv"
if (-not (Test-TruesightVenv -VenvPath $venvPath)) {
    Write-Host "虚拟环境缺失或由其他系统创建，正在重建 ..." -ForegroundColor Yellow
    if (Test-Path $venvPath) {
        Remove-Item -Recurse -Force $venvPath
    }
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "bootstrap.ps1")
    if ($LASTEXITCODE -ne 0) { throw "环境准备失败" }
    if (-not (Test-TruesightVenv -VenvPath $venvPath)) {
        throw "虚拟环境重建后仍不可用：$python"
    }
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "未找到 npm。请安装 Node 20+（仅构建阶段需要；运行 exe 不需要）。"
}

Write-Host "==> 检查 PyInstaller" -ForegroundColor Cyan
& $python -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "首次构建，安装 PyInstaller ..." -ForegroundColor Yellow
    & $python -m pip install --disable-pip-version-check "pyinstaller>=6.11"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 安装失败（请检查网络或镜像源）" }
}

if (-not $SkipFrontend) {
    Write-Host "==> 构建前端（版本：$Edition，产物会打进可执行文件）" -ForegroundColor Cyan
    Push-Location $frontend
    try {
        $env:npm_config_cache = Join-Path $frontend ".npm-cache"
        if (-not (Test-FrontendDepsForWindows -Frontend $frontend)) {
            Write-Host "==> 重建前端依赖（检测到其他平台的 node_modules）" -ForegroundColor Yellow
            Reset-FrontendDeps -Frontend $frontend
            npm install --no-audit --no-fund --include=optional
            if ($LASTEXITCODE -ne 0) { throw "前端依赖安装失败" }
        }
        if ($Edition -eq "business") {
            npm run build:business
        } else {
            npm run build:internal
        }
        if ($LASTEXITCODE -ne 0) { throw "前端构建失败" }
    } finally {
        Pop-Location
    }
}

$webDist = Join-Path $frontend "apps\web-client\dist"
$adminDist = Join-Path $frontend "apps\admin-console\dist"
$rootDist = Join-Path $frontend "apps\root-console\dist"
$requiredDists = @($webDist, $adminDist)
if ($Edition -eq "internal") {
    $requiredDists += $rootDist
}
foreach ($dist in $requiredDists) {
    if (-not (Test-Path (Join-Path $dist "index.html"))) {
        throw "缺少前端产物：$dist。请先执行 npm run build，或去掉 -SkipFrontend。"
    }
}

# 可选：项目根目录的 img/logo.ico 作为 exe 图标（Windows 资源管理器/快捷方式显示）。
$iconPath = Join-Path $root "img\logo.ico"
if (Test-Path $iconPath) {
    Write-Host "==> 使用自定义 exe 图标：img\logo.ico" -ForegroundColor Cyan
} else {
    Write-Host "==> 未找到 img\logo.ico，使用默认图标" -ForegroundColor DarkGray
}

$distPath = Join-Path $root $OutputDir
$workPath = Join-Path $root "build\pyinstaller"
$specPath = Join-Path $root "build"

# 版本写进产物内部（PyInstaller 的 _MEIPASS），而不是依赖目标机环境变量：
# 环境变量可被改写，构建元数据不会，这是「企业包没有 A 端」的最终边界。
$editionFile = Join-Path $specPath "edition.txt"
New-Item -ItemType Directory -Force -Path $specPath | Out-Null
Set-Content -Path $editionFile -Value $Edition -Encoding ASCII -NoNewline

if ($Clean) {
    if (Test-Path $distPath) { Remove-Item -Recurse -Force $distPath }
    if (Test-Path $workPath) { Remove-Item -Recurse -Force $workPath }
}

Write-Host "==> 运行 PyInstaller（onefile，版本：$Edition）" -ForegroundColor Cyan
$pyInstallerArgs = @(
    "-m", "PyInstaller",
    "--noconfirm", "--clean",
    "--onefile", "--console",
    "--name", "TrueSight",
    "--distpath", $distPath,
    "--workpath", $workPath,
    "--specpath", $specPath,
    "--paths", $server,
    "--collect-submodules", "uvicorn",
    "--collect-submodules", "apscheduler",
    "--hidden-import", "sqlalchemy.dialects.sqlite.pysqlite",
    "--add-data", "$editionFile;.",
    "--add-data", "$webDist;frontend/apps/web-client/dist",
    "--add-data", "$adminDist;frontend/apps/admin-console/dist"
)
if ($Edition -eq "internal") {
    $pyInstallerArgs += @("--add-data", "$rootDist;frontend/apps/root-console/dist")
} else {
    # 企业包：把平台路由与服务模块从产物中彻底剔除（双保险：运行时也不装配）。
    $pyInstallerArgs += @(
        "--exclude-module", "app.api.platform",
        "--exclude-module", "app.services.platform"
    )
}
if (Test-Path $iconPath) {
    $pyInstallerArgs += @("--icon", $iconPath)
}
$pyInstallerArgs += $entry
& $python @pyInstallerArgs
if ($LASTEXITCODE -ne 0) { throw "PyInstaller 打包失败" }

$exe = Join-Path $distPath "TrueSight.exe"
if (-not (Test-Path $exe)) { throw "未找到输出文件：$exe" }
$sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 1)

# 根配置放到 exe 旁边：打包后仍可修改 Logo、端口、公网地址，而不用重新打包。
$configSource = Join-Path $root "truesight.config.json"
if (Test-Path $configSource) {
    Copy-Item $configSource (Join-Path $distPath "truesight.config.json") -Force
}
# 相对路径 Logo（例如 ./img/logo.jpg）需要连同图片目录一起分发。
$imgSource = Join-Path $root "img"
if (Test-Path $imgSource) {
    $imgTarget = Join-Path $distPath "img"
    if (Test-Path $imgTarget) { Remove-Item -Recurse -Force $imgTarget }
    Copy-Item $imgSource $imgTarget -Recurse -Force
}

Write-Host ""
Write-Host "打包完成：$exe（$sizeMb MB，版本：$Edition）" -ForegroundColor Green
Write-Host "运行方式：双击 TrueSight.exe，或执行 `"$exe`" --port 8000 --no-browser" -ForegroundColor Green
Write-Host "数据目录：exe 旁的 data\\（数据库、证据、日志都写在这里）。" -ForegroundColor Yellow
Write-Host "配置：exe 旁的 truesight.config.json（Logo/端口/公网）与 .env（密钥/开关）；命令行参数仍可覆盖。" -ForegroundColor Yellow
