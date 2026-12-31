#!/usr/bin/env bash
# Отдельный скрипт обновления V1Wifi до актуальной версии (из Git) и обновления /opt/v1wifi.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_URL="https://github.com/v1kserr/V1Wifi.git"
INSTALL_DIR="/opt/v1wifi"
AUTO_YES=0

for arg in "$@"; do
    case "$arg" in
        -y|--yes) AUTO_YES=1 ;;
        -h|--help)
            echo "Использование: sudo ./update.sh [-y|--yes]"
            exit 0
            ;;
    esac
done

if [ -d "$SCRIPT_DIR/.git" ]; then
    echo "[*] Обновление репозитория V1Wifi в $SCRIPT_DIR..."
    git -C "$SCRIPT_DIR" pull --ff-only
    echo "[*] Переустановка обновлённых файлов в $INSTALL_DIR..."
    exec bash "$SCRIPT_DIR/install.sh" --no-system-deps --yes
fi

# Если update.sh запущен из /opt/v1wifi (без .git), клонируем во временную папку
if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[!] Запустите с правами root: sudo $0" >&2
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/v1wifi_update_XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[*] Загрузка свежей версии из $REPO_URL..."
git clone --depth 1 "$REPO_URL" "$TMP_DIR/V1Wifi"
echo "[*] Обновление $INSTALL_DIR (config.json, captures и reports сохранятся)..."
bash "$TMP_DIR/V1Wifi/install.sh" --no-system-deps --yes
echo "[+] V1Wifi успешно обновлён!"
