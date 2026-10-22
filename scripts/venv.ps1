# =============================================================================
# scripts/venv.ps1 —— 判断 server/.venv 是否为 Windows 可用的虚拟环境
#
# 背景：WSL/Linux 与 Windows 共用同一个仓库目录时，两边会往同一个
# server/.venv 里写文件。Linux 的 venv 会留下 bin/ 并把 pyvenv.cfg 的
# home 改成 /usr/bin，而 Windows 的 Scripts/python.exe 可能仍然存在，
# 于是启动脚本误以为环境可用，最终报：
#   No Python at '"/usr/bin\python.exe'
#
# 这里同时检查「解释器能否运行」与「pyvenv.cfg 是否指向 POSIX 路径」，
# 任一不满足就视为不可用，由调用方决定重建。
# =============================================================================

function Test-TruesightVenv {
    param(
        [Parameter(Mandatory = $true)][string]$VenvPath
    )

    $python = Join-Path $VenvPath "Scripts\python.exe"
    if (-not (Test-Path $python)) {
        return $false
    }

    # pyvenv.cfg 的 home 若是 /usr/bin、/mnt/... 这类 POSIX 路径，
    # 说明这份 venv 由 WSL/Linux 创建，Windows 的 python.exe 无法使用。
    $configFile = Join-Path $VenvPath "pyvenv.cfg"
    if (Test-Path $configFile) {
        $homeLine = Get-Content -Path $configFile -ErrorAction SilentlyContinue |
            Where-Object { $_ -match '^\s*home\s*=' } |
            Select-Object -First 1
        if ($homeLine) {
            $homeValue = ($homeLine -replace '^\s*home\s*=\s*', '').Trim()
            if ($homeValue.StartsWith("/")) {
                return $false
            }
        }
    }

    # 最后做一次真实启动探测：解释器存在但依赖已损坏时也能被发现。
    try {
        & $python -c "import sys" *> $null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}
