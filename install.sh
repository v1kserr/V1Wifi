#!/bin/bash
# Автоматический установщик системных зависимостей для V1Wifi.
# Поддерживает Arch Linux, Debian / Ubuntu / Kali Linux и Fedora.

set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[!] Запустите установщик с правами суперпользователя: sudo ./install.sh"
    exit 1
fi

if [ ! -r /etc/os-release ]; then
    echo "[!] Не удалось определить дистрибутив (/etc/os-release отсутствует)."
    exit 1
fi

# shellcheck disable=SC1091
. /etc/os-release

DISTRO_ID="${ID:-unknown}"
DISTRO_LIKE="${ID_LIKE:-}"

echo "[*] Обнаружена система: ${PRETTY_NAME:-$DISTRO_ID}"

install_arch() {
    echo "[*] Установка пакетов через pacman (Arch Linux)..."
    pacman -Sy --needed --noconfirm \
        python \
        aircrack-ng \
        iw \
        wireless_tools \
        reaver \
        pixiewps \
        macchanger \
        rfkill \
        hcxtools \
        wireshark-cli
}

install_debian() {
    echo "[*] Установка пакетов через apt (Debian / Ubuntu / Kali)..."
    apt-get update
    apt-get install -y \
        python3 \
        aircrack-ng \
        iw \
        wireless-tools \
        reaver \
        pixiewps \
        macchanger \
        rfkill \
        hcxdumptool \
        tshark
}

install_fedora() {
    echo "[*] Установка пакетов через dnf (Fedora)..."
    dnf install -y \
        python3 \
        aircrack-ng \
        iw \
        wireless-tools \
        reaver \
        pixiewps \
        macchanger \
        rfkill \
        hcxtools \
        wireshark-cli
}

case "$DISTRO_ID" in
    arch|manjaro|endeavouros|garuda)
        install_arch
        ;;
    debian|ubuntu|kali|parrot|linuxmint)
        install_debian
        ;;
    fedora)
        install_fedora
        ;;
    *)
        if [[ "$DISTRO_LIKE" == *arch* ]]; then
            install_arch
        elif [[ "$DISTRO_LIKE" == *debian* ]] || [[ "$DISTRO_LIKE" == *ubuntu* ]]; then
            install_debian
        elif [[ "$DISTRO_LIKE" == *fedora* ]] || [[ "$DISTRO_LIKE" == *rhel* ]]; then
            install_fedora
        else
            echo "[!] Неподдерживаемый дистрибутив: $DISTRO_ID. Установите пакеты вручную согласно README.md."
            exit 1
        fi
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$SCRIPT_DIR/bash.sh" "$SCRIPT_DIR/main.py" "$SCRIPT_DIR/install.sh"

echo "[+] Системные зависимости установлены. Запустите программу: sudo python3 main.py"
