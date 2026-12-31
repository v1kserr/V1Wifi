#!/usr/bin/env bash
# Универсальный автоустановщик V1Wifi:
# 1. Определяет Linux-дистрибутив и устанавливает системные пакеты (aircrack-ng, iw, reaver, pixiewps и др.)
# 2. Разворачивает проект в /opt/v1wifi (или локально с --local) и создаёт изолированное Python-окружение .venv
# 3. Устанавливает глобальную команду `v1wifi` в /usr/local/bin/v1wifi для запуска из любого терминала

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/v1wifi"
BIN_DIR="/usr/local/bin"
LOCAL_MODE=0
SKIP_SYS_DEPS=0
UNINSTALL_MODE=0

usage() {
    cat <<'EOF'
Использование: sudo ./install.sh [опции]

Опции:
  --local            Не копировать проект в /opt/v1wifi, использовать текущую папку
  --prefix <dir>     Директория установки (по умолчанию: /opt/v1wifi)
  --bin-dir <dir>    Директория для команды v1wifi (по умолчанию: /usr/local/bin)
  --no-system-deps   Пропустить установку системных пакетов (только .venv и команда v1wifi)
  --uninstall        Удалить глобальную команду v1wifi и установленную копию
  -h, --help         Показать эту справку
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --local)
            LOCAL_MODE=1
            INSTALL_DIR="$SCRIPT_DIR"
            shift
            ;;
        --prefix)
            INSTALL_DIR="${2:-}"
            [ -n "$INSTALL_DIR" ] || { echo "[!] Укажите путь после --prefix" >&2; exit 2; }
            shift 2
            ;;
        --bin-dir)
            BIN_DIR="${2:-}"
            [ -n "$BIN_DIR" ] || { echo "[!] Укажите путь после --bin-dir" >&2; exit 2; }
            shift 2
            ;;
        --no-system-deps)
            SKIP_SYS_DEPS=1
            shift
            ;;
        --uninstall)
            UNINSTALL_MODE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[!] Неизвестная опция: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

require_root_if_needed() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo "[!] Для установки системных пакетов и команды в $BIN_DIR запустите через sudo:"
        echo "    sudo ./install.sh"
        exit 1
    fi
}

do_uninstall() {
    local target_bin="$BIN_DIR/v1wifi"
    if [ -f "$target_bin" ] || [ -L "$target_bin" ]; then
        rm -f "$target_bin"
        echo "[+] Удалена команда: $target_bin"
    fi
    if [ "$LOCAL_MODE" -eq 0 ] && [ "$INSTALL_DIR" != "$SCRIPT_DIR" ] && [ -d "$INSTALL_DIR" ]; then
        rm -rf "$INSTALL_DIR"
        echo "[+] Удалена директория установки: $INSTALL_DIR"
    fi
    echo "[+] Удаление V1Wifi завершено."
}

# Безопасная установка пакета: обязательные падают при ошибке, опциональные ставятся best-effort
install_optional_with() {
    local mgr="$1"
    shift
    for pkg in "$@"; do
        case "$mgr" in
            pacman) pacman -S --needed --noconfirm "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            dnf)    dnf install -y "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            zypper) zypper --non-interactive install -y "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            xbps)   xbps-install -Sy "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            apk)    apk add --no-cache "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
            eopkg)  eopkg install -y "$pkg" >/dev/null 2>&1 || echo "[!] Опциональный пакет пропущен: $pkg" ;;
        esac
    done
}

install_system_packages() {
    if [ ! -r /etc/os-release ]; then
        echo "[!] Файл /etc/os-release не найден — пропускаем автоустановку системных пакетов."
        return 0
    fi

    # shellcheck disable=SC1091
    . /etc/os-release
    local distro_id="${ID:-unknown}"
    local distro_like="${ID_LIKE:-}"
    echo "[*] Обнаружена ОС: ${PRETTY_NAME:-$distro_id}"

    case "$distro_id" in
        arch|manjaro|endeavouros|garuda|cachyos|blackarch|artix)
            echo "[*] Установка пакетов (pacman)..."
            pacman -Sy --needed --noconfirm python aircrack-ng iw rfkill
            install_optional_with pacman wireless_tools reaver pixiewps bully macchanger hcxtools wireshark-cli libnotify
            ;;
        debian|ubuntu|kali|parrot|linuxmint|pop|devuan|astra|elementary|zorin)
            echo "[*] Установка пакетов (apt)..."
            apt-get update
            DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip aircrack-ng iw rfkill
            install_optional_with apt wireless-tools reaver pixiewps bully macchanger hcxdumptool hcxtools tshark libnotify-bin
            ;;
        fedora|nobara|rhel|rocky|almalinux|centos)
            echo "[*] Установка пакетов (dnf)..."
            dnf install -y python3 aircrack-ng iw rfkill
            install_optional_with dnf wireless-tools reaver pixiewps bully macchanger hcxtools wireshark-cli libnotify
            ;;
        opensuse*|sles|suse)
            echo "[*] Установка пакетов (zypper)..."
            zypper --non-interactive install -y python3 python3-pip aircrack-ng iw rfkill
            install_optional_with zypper wireless-tools reaver pixiewps macchanger hcxtools wireshark libnotify-tools
            ;;
        void)
            echo "[*] Установка пакетов (xbps)..."
            xbps-install -Sy python3 aircrack-ng iw rfkill
            install_optional_with xbps wireless_tools reaver pixiewps macchanger hcxtools libnotify
            ;;
        alpine)
            echo "[*] Установка пакетов (apk)..."
            apk add --no-cache python3 py3-pip bash aircrack-ng iw rfkill iproute2
            install_optional_with apk wireless-tools reaver pixiewps macchanger libnotify
            ;;
        gentoo)
            echo "[*] Установка пакетов (emerge)..."
            emerge --noreplace dev-lang/python net-wireless/aircrack-ng net-wireless/iw net-wireless/rfkill || true
            ;;
        solus)
            echo "[*] Установка пакетов (eopkg)..."
            eopkg install -y python3 aircrack-ng iw rfkill
            install_optional_with eopkg wireless-tools reaver pixiewps macchanger libnotify
            ;;
        *)
            if [[ "$distro_like" == *arch* ]]; then
                pacman -Sy --needed --noconfirm python aircrack-ng iw rfkill
                install_optional_with pacman wireless_tools reaver pixiewps bully macchanger hcxtools wireshark-cli libnotify
            elif [[ "$distro_like" == *debian* ]] || [[ "$distro_like" == *ubuntu* ]]; then
                apt-get update
                DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-venv python3-pip aircrack-ng iw rfkill
                install_optional_with apt wireless-tools reaver pixiewps bully macchanger hcxdumptool hcxtools tshark libnotify-bin
            elif [[ "$distro_like" == *fedora* ]] || [[ "$distro_like" == *rhel* ]]; then
                dnf install -y python3 aircrack-ng iw rfkill
                install_optional_with dnf wireless-tools reaver pixiewps bully macchanger hcxtools wireshark-cli libnotify
            elif [[ "$distro_like" == *suse* ]]; then
                zypper --non-interactive install -y python3 aircrack-ng iw rfkill
                install_optional_with zypper wireless-tools reaver pixiewps macchanger libnotify-tools
            else
                echo "[!] Дистрибутив '$distro_id' не распознан. Продолжаем настройку .venv и команды v1wifi."
                echo "    Убедитесь, что установлены: python3, aircrack-ng, iw, reaver, pixiewps."
            fi
            ;;
    esac
}

deploy_project_files() {
    if [ "$LOCAL_MODE" -eq 1 ] || [ "$SCRIPT_DIR" = "$INSTALL_DIR" ]; then
        echo "[*] Используется директория проекта: $INSTALL_DIR"
        return 0
    fi

    echo "[*] Копирование файлов V1Wifi в $INSTALL_DIR..."
    mkdir -p "$INSTALL_DIR"
    cp -a "$SCRIPT_DIR/main.py" "$SCRIPT_DIR/bash.sh" "$SCRIPT_DIR/requirements.txt" "$SCRIPT_DIR/README.md" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/pyproject.toml" ] && cp -a "$SCRIPT_DIR/pyproject.toml" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/install.sh" ] && cp -a "$SCRIPT_DIR/install.sh" "$INSTALL_DIR/"

    # Сохраняем существующий config.json пользователя при обновлении
    if [ ! -f "$INSTALL_DIR/config.json" ] && [ -f "$SCRIPT_DIR/config.json" ]; then
        cp -a "$SCRIPT_DIR/config.json" "$INSTALL_DIR/config.json"
    fi

    rm -rf "$INSTALL_DIR/v1wifi"
    cp -a "$SCRIPT_DIR/v1wifi" "$INSTALL_DIR/v1wifi"
    find "$INSTALL_DIR/v1wifi" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    mkdir -p "$INSTALL_DIR/captures" "$INSTALL_DIR/reports"
}

setup_python_venv() {
    local py_cmd="python3"
    if ! command -v "$py_cmd" >/dev/null 2>&1; then
        echo "[!] Ошибка: python3 не найден в PATH." >&2
        exit 1
    fi

    local venv_dir="$INSTALL_DIR/.venv"
    if [ ! -d "$venv_dir" ]; then
        echo "[*] Создание изолированного виртуального окружения Python: $venv_dir"
        "$py_cmd" -m venv "$venv_dir"
    else
        echo "[*] Виртуальное окружение уже существует: $venv_dir"
    fi

    if [ -f "$INSTALL_DIR/requirements.txt" ] && [ -x "$venv_dir/bin/pip" ]; then
        echo "[*] Проверка Python-зависимостей из requirements.txt..."
        "$venv_dir/bin/pip" install --disable-pip-version-check -q -r "$INSTALL_DIR/requirements.txt" || \
            echo "[!] Предупреждение: pip не смог обновиться (возможно нет сети) — базовые модули используют stdlib."
    fi
}

install_global_launcher() {
    mkdir -p "$BIN_DIR"
    local launcher="$BIN_DIR/v1wifi"

    cat > "$launcher" <<EOF
#!/usr/bin/env bash
# Глобальный запуск V1Wifi из любого каталога
set -euo pipefail

APP_DIR="$INSTALL_DIR"
PYTHON_BIN="\$APP_DIR/.venv/bin/python"
if [ ! -x "\$PYTHON_BIN" ]; then
    PYTHON_BIN="python3"
fi

if [ "\${EUID:-\$(id -u)}" -ne 0 ]; then
    case "\${1:-}" in
        -h|--help|--version|--check)
            exec "\$PYTHON_BIN" "\$APP_DIR/main.py" "\$@"
            ;;
        *)
            exec sudo "\$PYTHON_BIN" "\$APP_DIR/main.py" "\$@"
            ;;
    esac
fi

exec "\$PYTHON_BIN" "\$APP_DIR/main.py" "\$@"
EOF

    chmod +x "$launcher" "$INSTALL_DIR/bash.sh" "$INSTALL_DIR/main.py"
    [ -f "$INSTALL_DIR/install.sh" ] && chmod +x "$INSTALL_DIR/install.sh"
    echo "[+] Установлена глобальная команда: $launcher"
}

main() {
    if [ "$UNINSTALL_MODE" -eq 1 ]; then
        if { [ -e "$BIN_DIR/v1wifi" ] && [ ! -w "$BIN_DIR" ]; } || \
           { [ "$LOCAL_MODE" -eq 0 ] && [ -d "$INSTALL_DIR" ] && [ ! -w "$(dirname "$INSTALL_DIR")" ]; }; then
            require_root_if_needed
        fi
        do_uninstall
        exit 0
    fi

    # Требуем root только если ставим системные пакеты или пишем в системные пути (/opt, /usr/local/bin)
    if [ "$SKIP_SYS_DEPS" -eq 0 ] || [ ! -w "$(dirname "$BIN_DIR")" ] || { [ "$LOCAL_MODE" -eq 0 ] && [ ! -w "$(dirname "$INSTALL_DIR")" ]; }; then
        require_root_if_needed
    fi

    if [ "$SKIP_SYS_DEPS" -eq 0 ]; then
        install_system_packages
    else
        echo "[*] Установка системных пакетов пропущена (--no-system-deps)."
    fi

    deploy_project_files
    setup_python_venv
    install_global_launcher

    echo ""
    echo "============================================================"
    echo "  V1Wifi успешно установлен!"
    echo "  Директория : $INSTALL_DIR"
    echo "  Окружение  : $INSTALL_DIR/.venv"
    echo "  Команда    : v1wifi (доступна из любого терминала)"
    echo ""
    echo "  Запуск     : v1wifi"
    echo "  Проверка   : v1wifi --check"
    echo "  Удаление   : sudo $INSTALL_DIR/install.sh --uninstall"
    echo "============================================================"
}

main
