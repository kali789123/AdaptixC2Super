#!/usr/bin/env bash
# AdaptixC2 (Rust Core + Go Sidecar) - macOS 一键安装 Beacon / Agent 生成运行环境
# 覆盖: Beacon/BOF (mingw-w64/llvm clang++/nasm)、Gopher (Go)、EXE 伪签名 (openssl/osslsigncode)。
set -euo pipefail

GREEN=$(printf '\033[1;32m')
YELLOW=$(printf '\033[1;33m')
RED=$(printf '\033[1;31m')
NC=$(printf '\033[0m')

step() { printf '\n%s[STEP]%s %s...\n' "$YELLOW" "$NC" "$1"; }
ok()   { printf '%s[ OK ]%s %s\n' "$GREEN" "$NC" "$1"; }
warn() { printf '%s[WARN]%s %s\n' "$YELLOW" "$NC" "$1"; }
fail() { printf '%s[FAIL]%s %s\n' "$RED" "$NC" "$1"; }

if ! command -v brew >/dev/null 2>&1; then
    fail "未检测到 Homebrew，请先安装 Homebrew: https://brew.sh"
    exit 1
fi

step "使用 Homebrew 安装 Beacon / Kharon / Gopher / BOF 编译工具链"
FORMULAE=(mingw-w64 llvm nasm make go openssl@3 osslsigncode)
for f in "${FORMULAE[@]}"; do
    if brew list --formula "$f" >/dev/null 2>&1; then
        ok "已安装: $f"
    else
        if brew install "$f"; then
            ok "安装成功: $f"
        else
            warn "安装失败: $f"
        fi
    fi
done

LLVM_BIN="$(brew --prefix llvm 2>/dev/null)/bin"
GMAKE_BIN="$(brew --prefix make 2>/dev/null)/libexec/gnubin"
if [[ -d "$LLVM_BIN" ]]; then
    export PATH="$LLVM_BIN:$GMAKE_BIN:$PATH"
fi

step "环境自检"
REQ_TOOLS=(x86_64-w64-mingw32-gcc x86_64-w64-mingw32-g++ i686-w64-mingw32-gcc clang++ nasm make go openssl)
MISS=0
for t in "${REQ_TOOLS[@]}"; do
    if p="$(command -v "$t" 2>/dev/null)"; then
        ok "$(printf '%-28s %s' "$t" "$p")"
    else
        fail "缺失工具: $t"
        MISS=$((MISS + 1))
    fi
done

if command -v osslsigncode >/dev/null 2>&1; then
    ok "osslsigncode: $(command -v osslsigncode)"
else
    warn "缺失可选工具: osslsigncode（仅影响 EXE 伪签名）"
fi

echo
if [[ -d "$LLVM_BIN" ]]; then
    echo "建议将以下路径加入 ~/.zshrc 以便服务端优先使用 Homebrew LLVM clang++:"
    echo "  export PATH=\"$LLVM_BIN:\$PATH\""
fi
if [[ "$MISS" -gt 0 ]]; then
    fail "仍有 $MISS 个工具缺失"
    exit 1
fi
ok "macOS Beacon / Agent 生成环境安装完成！"
echo "启动命令示例: ./adaptixserver -profile profile.yaml -web"
