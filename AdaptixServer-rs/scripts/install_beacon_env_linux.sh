#!/usr/bin/env bash
# AdaptixC2 (Rust Core + Go Sidecar) - Linux 一键安装 Beacon / Agent 生成运行环境
# 覆盖: Beacon (clang++/mingw-w64/nasm)、Kharon、Gopher (Go 1.25.4)、
#       EXE 伪签名 (openssl/osslsigncode)、Argfuscator (pwsh)、Extension-Kit BOF。
set -euo pipefail

GREEN=$(printf '\033[1;32m')
YELLOW=$(printf '\033[1;33m')
RED=$(printf '\033[1;31m')
NC=$(printf '\033[0m')

GO_VERSION="${GO_VERSION:-1.25.4}"
PWSH_VERSION="${PWSH_VERSION:-7.4.20}"

step() { printf '\n%s[STEP]%s %s...\n' "$YELLOW" "$NC" "$1"; }
ok()   { printf '%s[ OK ]%s %s\n' "$GREEN" "$NC" "$1"; }
warn() { printf '%s[WARN]%s %s\n' "$YELLOW" "$NC" "$1"; }
fail() { printf '%s[FAIL]%s %s\n' "$RED" "$NC" "$1"; }

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    fail "请使用 root 或 sudo 运行此脚本: sudo bash $0"
    exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  GO_ARCH="amd64"; PWSH_ARCH="x64" ;;
    aarch64) GO_ARCH="arm64"; PWSH_ARCH="arm64" ;;
    *)       fail "不支持的架构: $ARCH"; exit 1 ;;
esac

step "更新 apt 软件源索引"
DEBIAN_FRONTEND=noninteractive apt-get update -y

step "安装 Beacon / Kharon / BOF / 伪签名 编译依赖"
PKGS=(
    ca-certificates curl wget git make pkg-config
    gcc g++ mingw-w64 g++-mingw-w64 clang nasm
    openssl osslsigncode zip unzip
)
for pkg in "${PKGS[@]}"; do
    if DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null 2>&1; then
        ok "已安装: $pkg"
    else
        warn "安装失败(非致命或源未启用 universe): $pkg"
    fi
done

step "检查 / 安装 Go ${GO_VERSION}（Gopher Agent 生成与插件编译所需）"
CUR_GO="$(/usr/local/go/bin/go version 2>/dev/null || go version 2>/dev/null || true)"
if [[ "$CUR_GO" == *"go${GO_VERSION}"* ]]; then
    ok "Go 已就绪: $CUR_GO"
else
    TMP_GO="/tmp/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
    wget -qO "$TMP_GO" "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "$TMP_GO"
    rm -f "$TMP_GO"
    ln -sf /usr/local/go/bin/go /usr/local/bin/go
    ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
    ok "已安装 Go ${GO_VERSION} -> /usr/local/go/bin/go"
fi

step "检查 / 安装 PowerShell ${PWSH_VERSION}（Argfuscator 插件所需）"
if command -v pwsh >/dev/null 2>&1; then
    ok "pwsh 已就绪: $(pwsh --version 2>/dev/null || true)"
else
    TMP_PS="/tmp/powershell-${PWSH_VERSION}-linux-${PWSH_ARCH}.tar.gz"
    if wget -qO "$TMP_PS" "https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_VERSION}/powershell-${PWSH_VERSION}-linux-${PWSH_ARCH}.tar.gz"; then
        mkdir -p /opt/microsoft/powershell/7
        tar -zxf "$TMP_PS" -C /opt/microsoft/powershell/7
        chmod +x /opt/microsoft/powershell/7/pwsh
        ln -sf /opt/microsoft/powershell/7/pwsh /usr/local/bin/pwsh
        rm -f "$TMP_PS"
        ok "已安装 pwsh ${PWSH_VERSION}"
    else
        warn "pwsh 下载失败（不影响 Beacon/Gopher/Kharon，仅影响 Argfuscator）"
    fi
fi

step "环境自检"
REQ_TOOLS=(x86_64-w64-mingw32-gcc x86_64-w64-mingw32-g++ i686-w64-mingw32-gcc clang clang++ nasm make go openssl)
OPT_TOOLS=(osslsigncode pwsh)
MISS=0
for t in "${REQ_TOOLS[@]}"; do
    if p="$(command -v "$t" 2>/dev/null)"; then
        ok "$(printf '%-28s %s' "$t" "$p")"
    else
        fail "缺失必需工具: $t"
        MISS=$((MISS + 1))
    fi
done
for t in "${OPT_TOOLS[@]}"; do
    if p="$(command -v "$t" 2>/dev/null)"; then
        ok "$(printf '%-28s %s (可选)' "$t" "$p")"
    else
        warn "缺失可选工具: $t"
    fi
done

echo
if [[ "$MISS" -gt 0 ]]; then
    fail "仍有 $MISS 个必需工具缺失，请检查上方输出"
    exit 1
fi
ok "全部 Beacon / Agent 生成环境已安装完毕！"
echo "启动命令示例: ./adaptixserver -profile profile.yaml -web"
