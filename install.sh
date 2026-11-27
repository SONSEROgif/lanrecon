#!/usr/bin/env bash
# install.sh — установка lanrecon (Kali / Debian-based):
#   1) системные тулзы (apt)
#   2) Python-библиотеки в vendor/
#   3) сборка Rust-бинарников (netscan + lanrecon-core)
#   4) конфиги из *.example.json
#   5) проверка deps.py --list
#
# usage:  ./install.sh [--with-ghidra] [--skip-rust] [--dry-run]
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

APT="nmap arp-scan tcpdump tshark httpx-toolkit nuclei gobuster ffuf \
subfinder amass dnsenum theharvester spiderfoot responder sqlmap \
exploitdb enum4linux ssh-audit bettercap dsniff dnsutils hashcat \
hcxdumptool hcxpcapngtool aircrack-ng radare2 binwalk \
libimage-exiftool-perl rclone python3-pip python3-tk git curl xdg-utils"

WITH_GHIDRA=0
WITH_RUST=1
DRY=0

for arg in "$@"; do
    case "$arg" in
        --with-ghidra) WITH_GHIDRA=1 ;;
        --skip-rust)   WITH_RUST=0 ;;
        --dry-run)     DRY=1 ;;
        -h|--help)
            echo "usage: ./install.sh [--with-ghidra] [--skip-rust] [--dry-run]"
            exit 0 ;;
    esac
done

run() {
    echo "» $*"
    [ "$DRY" -eq 1 ] || "$@"
}

if [ "$(id -u)" -eq 0 ]; then
    SUDO=""
else
    SUDO="sudo"
    echo "запуск не от root — apt пойдёт через sudo"
fi

# 1) системные тулзы
if ! command -v apt-get >/dev/null 2>&1; then
    echo "⚠ apt-get не найден: установи тулзы вручную (см. INSTALL.md)"
else
    run $SUDO apt-get update
    PACKAGES="$APT"
    if [ "$WITH_GHIDRA" -eq 1 ]; then
        PACKAGES="$PACKAGES ghidra"
    fi
    if [ "$DRY" -eq 1 ]; then
        echo "» $SUDO apt-get install -y $PACKAGES"
    else
        $SUDO apt-get install -y $PACKAGES \
            || echo "⚠ часть пакетов не найдена (не-Kali?) — см. INSTALL.md"
    fi
fi

# 2) Python-библиотеки в vendor/
run python3 -m pip install --upgrade pip
run python3 -m pip install --target vendor customtkinter tkinterdnd2 \
    scapy maxminddb

# 3) Rust: netscan + lanrecon-core
if [ "$WITH_RUST" -eq 1 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "» ставим rustup (минимальный профиль, без правки ~/.profile)"
        run curl --proto '=https' --tlsv1.2 -sSf \
            https://sh.rustup.rs -o /tmp/lanrecon-rustup.sh
        run sh /tmp/lanrecon-rustup.sh -y --profile minimal \
            --no-modify-path
        export PATH="$HOME/.cargo/bin:$PATH"
    fi
    run cargo build --release --manifest-path rust/core/Cargo.toml
    run rustc -O rust/netscan.rs -o rust/netscan
    echo "» Rust готов: rust/core/target/release/lanrecon-core, rust/netscan"
else
    echo "» Rust пропущен (--skip-rust)"
fi

# 4) конфиги из примеров (не перезаписываем существующие)
for pair in "lanrecon.conf.example.json:lanrecon.conf.json" \
            "scope.example.json:scope.json" \
            "wifi_scope.example.json:wifi_scope.json" \
            "my_objects.example.json:my_objects.json"; do
    src="${pair%%:*}"
    dst="${pair##*:}"
    if [ ! -f "$dst" ]; then
        run cp "$src" "$dst"
        echo "» создан $dst — отредактируй под свою сеть"
    fi
done

# 5) проверка
echo ""
echo "» проверка тулзов:"
python3 deps.py --list || true
echo ""
echo "готово. запуск:"
echo "  ./lanrecon-dashboard          # GUI (запросит sudo)"
echo "  ./lanrecon scan --no-root     # быстрый скан"
