# AdaptixC2 (Rust Core + Go Sidecar) - Windows 一键安装 Beacon / BOF / Agent 生成运行环境
# 覆盖: MSYS2 (MinGW-w64 x64/x86 GCC、Clang、NASM、make)、Go 1.25+、OpenSSL。
$ErrorActionPreference = "Continue"

function Write-Step($msg) { Write-Host "`n[STEP] $msg..." -ForegroundColor Yellow }
function Write-Ok($msg)   { Write-Host "[ OK ] $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "[WARN] $msg" -ForegroundColor DarkYellow }
function Write-Fail($msg) { Write-Host "[FAIL] $msg" -ForegroundColor Red }

$hasWinget = [bool](Get-Command winget -ErrorAction SilentlyContinue)
if (-not $hasWinget) {
    Write-Warn "未检测到 winget，请手动安装 MSYS2 (https://www.msys2.org/) 和 Go (https://go.dev/dl/)。"
}

Write-Step "检查 / 安装 MSYS2（提供 MinGW-w64 GCC/Clang/NASM/make）"
$msysBash = "C:\msys64\usr\bin\bash.exe"
if (-not (Test-Path $msysBash)) {
    if ($hasWinget) {
        winget install --id MSYS2.MSYS2 -e --accept-package-agreements --accept-source-agreements
    }
}
if (Test-Path $msysBash) {
    Write-Ok "MSYS2 已就绪: C:\msys64"
    Write-Step "通过 MSYS2 pacman 安装 mingw-w64-x86_64-gcc / i686-gcc / clang / nasm / make"
    & $msysBash -lc "pacman -Sy --noconfirm --needed mingw-w64-x86_64-gcc mingw-w64-i686-gcc mingw-w64-x86_64-clang mingw-w64-x86_64-nasm make openssl"
} else {
    Write-Fail "未找到 C:\msys64\usr\bin\bash.exe，跳过 MSYS2 工具链安装"
}

Write-Step "检查 / 安装 Go（Gopher Agent 生成所需）"
if (Get-Command go -ErrorAction SilentlyContinue) {
    Write-Ok "Go 已就绪: $(go version)"
} elseif ($hasWinget) {
    winget install --id GoLang.Go -e --accept-package-agreements --accept-source-agreements
}

Write-Step "将工具链目录写入当前用户 PATH（不重复追加）"
$dirs = @(
    "C:\msys64\mingw64\bin",
    "C:\msys64\mingw32\bin",
    "C:\msys64\usr\bin",
    "C:\Program Files\Go\bin"
)
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
$parts = $userPath -split ';' | Where-Object { $_ -ne "" }
$added = $false
foreach ($d in $dirs) {
    if ((Test-Path $d) -and ($parts -notcontains $d)) {
        $parts += $d
        $added = $true
        Write-Ok "已添加到用户 PATH: $d"
    }
}
if ($added) {
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
}
$env:Path = ($dirs -join ';') + ";" + $env:Path

Write-Step "环境自检"
$tools = @("x86_64-w64-mingw32-gcc", "i686-w64-mingw32-gcc", "clang++", "nasm", "make", "go", "openssl")
$miss = 0
foreach ($t in $tools) {
    $cmd = Get-Command $t -ErrorAction SilentlyContinue
    if ($cmd) {
        Write-Ok ("{0,-26} {1}" -f $t, $cmd.Source)
    } else {
        Write-Fail "缺失工具: $t"
        $miss++
    }
}

Write-Host ""
if ($miss -gt 0) {
    Write-Warn "有 $miss 项工具未在当前终端 PATH 命中；如刚安装完成，请重开终端后再运行一次自检。"
} else {
    Write-Ok "Windows Beacon / BOF / Agent 工具链环境安装完成！"
}
Write-Host "启动命令示例: .\adaptixserver.exe -profile profile.yaml -web"
