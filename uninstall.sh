#!/usr/bin/env bash
# Отдельный скрипт полного удаления глобальной команды v1wifi и /opt/v1wifi.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/v1wifi"
BIN_DIR="/usr/local/bin"
FORCE_YES=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        -y|--yes) FORCE_YES=1; shift ;;
        --prefix) INSTALL_DIR="${2:-}"; shift 2 ;;
        --bin-dir) BIN_DIR="${2:-}"; shift 2 ;;
        -h|--help)
            echo "Использование: sudo ./uninstall.sh [-y|--yes] [--prefix <dir>] [--bin-dir <dir>]"
            exit 0
            ;;
        *)
            echo "[!] Неизвестная опция: $1" >&2
            exit 2
            ;;
    esac
done

if [ "$FORCE_YES" -eq 0 ] && [ -t 0 ]; then
    read -r -p "Удалить команду $BIN_DIR/v1wifi и директорию $INSTALL_DIR? (y/N): " ans
    case "${ans,,}" in
        y|yes|д|да) ;;
        *)
            echo "Удаление отменено."
            exit 0
            ;;
    esac
fi

exec bash "$SCRIPT_DIR/install.sh" --uninstall --prefix "$INSTALL_DIR" --bin-dir "$BIN_DIR"
