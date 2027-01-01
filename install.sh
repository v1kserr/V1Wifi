#!/usr/bin/env bash
# Универсальный автоустановщик V1Wifi:
# - Показывает интерактивное меню с проверкой статуса каждого компонента ([ЕСТЬ] / [НЕТ])
# - Позволяет устанавливать разделы по отдельности или запустить всё сразу
# - Поддерживает неинтерактивный режим (--yes / --auto / --no-system-deps / --uninstall)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/v1wifi"
BIN_DIR="/usr/local/bin"
LOCAL_MODE=0
SKIP_SYS_DEPS=0
UNINSTALL_MODE=0
AUTO_YES=0
FORCE_MENU=0
SELECTED_LANG=""
SELECTED_THEME=""

# Цвета терминала (отключаются автоматически при не-TTY или NO_COLOR)
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_CYAN=$'\033[96m'
    C_GREEN=$'\033[92m'
    C_YELLOW=$'\033[93m'
    C_RED=$'\033[91m'
    C_MAGENTA=$'\033[95m'
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_CYAN=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_MAGENTA=""
fi

usage() {
    cat <<'EOF'
Использование: sudo ./install.sh [опции]

Опции:
  --yes, --auto      Полная автоматическая установка без интерактивного меню
  --menu             Принудительно открыть интерактивное меню установщика
  --local            Не копировать проект в /opt/v1wifi, использовать текущую папку
  --prefix <dir>     Директория установки (по умолчанию: /opt/v1wifi)
  --bin-dir <dir>    Директория для команды v1wifi (по умолчанию: /usr/local/bin)
  --no-system-deps   Пропустить установку системных пакетов (только .venv и команда v1wifi)
  --lang <ru|en>     Задать язык интерфейса по умолчанию
  --theme <key>      Задать тему V1Wifi-UI (winter_concrete, oled_black, slate_blue)
  --uninstall        Удалить глобальную команду v1wifi и установленную копию
  -h, --help         Показать эту справку
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -y|--yes|--auto)
            AUTO_YES=1
            shift
            ;;
        --menu)
            FORCE_MENU=1
            shift
            ;;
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
            AUTO_YES=1
            shift
            ;;
        --lang)
            SELECTED_LANG="${2:-}"
            case "$SELECTED_LANG" in
                ru|en) ;;
                *) echo "[!] Неизвестный язык '$SELECTED_LANG' (допустимо: ru, en)" >&2; exit 2 ;;
            esac
            shift 2
            ;;
        --theme)
            SELECTED_THEME="${2:-}"
            case "$SELECTED_THEME" in
                winter_concrete|oled_black|slate_blue) ;;
                *) echo "[!] Неизвестная тема '$SELECTED_THEME' (winter_concrete, oled_black, slate_blue)" >&2; exit 2 ;;
            esac
            shift 2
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

detect_distro() {
    DISTRO_ID="unknown"
    DISTRO_LIKE=""
    DISTRO_NAME="Linux"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        DISTRO_ID="${ID:-unknown}"
        DISTRO_LIKE="${ID_LIKE:-}"
        DISTRO_NAME="${PRETTY_NAME:-$DISTRO_ID}"
    fi
}

require_root_for() {
    local target_label="$1"
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo "${C_RED}[!] Для '$target_label' требуются права root (запустите: sudo ./install.sh).${C_RESET}" >&2
        return 1
    fi
    return 0
}

# Проверяет список бинарников и выводит [ЕСТЬ], [ЧАСТИЧНО] или [НЕТ]
format_cmds_status() {
    local found=0
    local total=$#
    local missing=()
    for cmd in "$@"; do
        if command -v "$cmd" >/dev/null 2>&1; then
            found=$((found + 1))
        else
            missing+=("$cmd")
        fi
    done

    if [ "$found" -eq "$total" ]; then
        printf "%s[ЕСТЬ]%s" "$C_GREEN" "$C_RESET"
    elif [ "$found" -gt 0 ]; then
        printf "%s[ЧАСТИЧНО: нет %s]%s" "$C_YELLOW" "${missing[*]}" "$C_RESET"
    else
        printf "%s[НЕТ]%s" "$C_RED" "$C_RESET"
    fi
}

status_venv() {
    if [ -x "$INSTALL_DIR/.venv/bin/python" ]; then
        printf "%s[ЕСТЬ]%s" "$C_GREEN" "$C_RESET"
    else
        printf "%s[НЕТ]%s" "$C_RED" "$C_RESET"
    fi
}

status_global_cmd() {
    if [ -x "$BIN_DIR/v1wifi" ] && [ -f "$INSTALL_DIR/main.py" ]; then
        printf "%s[ЕСТЬ]%s" "$C_GREEN" "$C_RESET"
    elif [ -x "$BIN_DIR/v1wifi" ] || [ -f "$INSTALL_DIR/main.py" ]; then
        printf "%s[ЧАСТИЧНО]%s" "$C_YELLOW" "$C_RESET"
    else
        printf "%s[НЕТ]%s" "$C_RED" "$C_RESET"
    fi
}

# Универсальная установка пакетов по группам: core | wps | extra
install_pkg_group() {
    local group="$1"
    require_root_for "установки пакетов ($group)" || return 1
    detect_distro
    echo "[*] ОС: $DISTRO_NAME | Группа пакетов: $group"

    local mgr=""
    case "$DISTRO_ID" in
        arch|manjaro|endeavouros|garuda|cachyos|blackarch|artix) mgr="pacman" ;;
        debian|ubuntu|kali|parrot|linuxmint|pop|devuan|astra|elementary|zorin) mgr="apt" ;;
        fedora|nobara|rhel|rocky|almalinux|centos) mgr="dnf" ;;
        opensuse*|sles|suse) mgr="zypper" ;;
        void) mgr="xbps" ;;
        alpine) mgr="apk" ;;
        gentoo) mgr="emerge" ;;
        solus) mgr="eopkg" ;;
        *)
            if [[ "$DISTRO_LIKE" == *arch* ]]; then mgr="pacman"
            elif [[ "$DISTRO_LIKE" == *debian* ]] || [[ "$DISTRO_LIKE" == *ubuntu* ]]; then mgr="apt"
            elif [[ "$DISTRO_LIKE" == *fedora* ]] || [[ "$DISTRO_LIKE" == *rhel* ]]; then mgr="dnf"
            elif [[ "$DISTRO_LIKE" == *suse* ]]; then mgr="zypper"
            fi
            ;;
    esac

    if [ -z "$mgr" ]; then
        echo "${C_YELLOW}[!] Дистрибутив '$DISTRO_ID' не распознан для автоустановки пакетов.${C_RESET}"
        return 1
    fi

    local pkgs=()
    case "$mgr:$group" in
        pacman:core)   pkgs=(python aircrack-ng iw rfkill wireless_tools) ;;
        pacman:wps)    pkgs=(reaver pixiewps bully) ;;
        pacman:extra)  pkgs=(macchanger hcxtools wireshark-cli libnotify nmap arp-scan netdiscover) ;;

        apt:core)      pkgs=(python3 python3-venv python3-pip aircrack-ng iw rfkill wireless-tools) ;;
        apt:wps)       pkgs=(reaver pixiewps bully) ;;
        apt:extra)     pkgs=(macchanger hcxdumptool hcxtools tshark libnotify-bin nmap arp-scan netdiscover) ;;

        dnf:core)      pkgs=(python3 aircrack-ng iw rfkill wireless-tools) ;;
        dnf:wps)       pkgs=(reaver pixiewps bully) ;;
        dnf:extra)     pkgs=(macchanger hcxtools wireshark-cli libnotify nmap arp-scan netdiscover) ;;

        zypper:core)   pkgs=(python3 python3-pip aircrack-ng iw rfkill wireless-tools) ;;
        zypper:wps)    pkgs=(reaver pixiewps) ;;
        zypper:extra)  pkgs=(macchanger hcxtools wireshark libnotify-tools nmap arp-scan) ;;

        xbps:core)     pkgs=(python3 aircrack-ng iw rfkill wireless_tools) ;;
        xbps:wps)      pkgs=(reaver pixiewps) ;;
        xbps:extra)    pkgs=(macchanger hcxtools libnotify nmap arp-scan netdiscover) ;;

        apk:core)      pkgs=(python3 py3-pip bash aircrack-ng iw rfkill iproute2 wireless-tools) ;;
        apk:wps)       pkgs=(reaver pixiewps) ;;
        apk:extra)     pkgs=(macchanger libnotify nmap arp-scan) ;;

        emerge:core)   pkgs=(dev-lang/python net-wireless/aircrack-ng net-wireless/iw net-wireless/rfkill) ;;
        emerge:wps)    pkgs=(net-wireless/reaver net-wireless/pixiewps) ;;
        emerge:extra)  pkgs=(net-analyzer/macchanger) ;;

        eopkg:core)    pkgs=(python3 aircrack-ng iw rfkill wireless-tools) ;;
        eopkg:wps)     pkgs=(reaver pixiewps) ;;
        eopkg:extra)   pkgs=(macchanger libnotify) ;;
    esac

    if [ "$mgr" = "apt" ]; then
        apt-get update
    elif [ "$mgr" = "pacman" ]; then
        pacman -Sy --noconfirm >/dev/null || true
    fi

    for pkg in "${pkgs[@]}"; do
        echo "  -> Установка: $pkg"
        case "$mgr" in
            pacman) pacman -S --needed --noconfirm "$pkg" || [ "$group" != "core" ] ;;
            apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y "$pkg" || [ "$group" != "core" ] ;;
            dnf)    dnf install -y "$pkg" || [ "$group" != "core" ] ;;
            zypper) zypper --non-interactive install -y "$pkg" || [ "$group" != "core" ] ;;
            xbps)   xbps-install -Sy "$pkg" || [ "$group" != "core" ] ;;
            apk)    apk add --no-cache "$pkg" || [ "$group" != "core" ] ;;
            emerge) emerge --noreplace "$pkg" || [ "$group" != "core" ] ;;
            eopkg)  eopkg install -y "$pkg" || [ "$group" != "core" ] ;;
        esac
    done
}

deploy_project_files() {
    if [ "$LOCAL_MODE" -eq 1 ] || [ "$SCRIPT_DIR" = "$INSTALL_DIR" ]; then
        echo "[*] Используется директория проекта: $INSTALL_DIR"
        return 0
    fi

    if [ ! -w "$(dirname "$INSTALL_DIR")" ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
        require_root_for "копирования в $INSTALL_DIR" || return 1
    fi

    echo "[*] Копирование файлов V1Wifi в $INSTALL_DIR..."
    mkdir -p "$INSTALL_DIR"
    cp -a "$SCRIPT_DIR/main.py" "$SCRIPT_DIR/bash.sh" "$SCRIPT_DIR/requirements.txt" "$SCRIPT_DIR/README.md" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/pyproject.toml" ] && cp -a "$SCRIPT_DIR/pyproject.toml" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/install.sh" ] && cp -a "$SCRIPT_DIR/install.sh" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/update.sh" ] && cp -a "$SCRIPT_DIR/update.sh" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/uninstall.sh" ] && cp -a "$SCRIPT_DIR/uninstall.sh" "$INSTALL_DIR/"

    # Сохраняем существующий config.json пользователя при обновлении
    if [ ! -f "$INSTALL_DIR/config.json" ] && [ -f "$SCRIPT_DIR/config.json" ]; then
        cp -a "$SCRIPT_DIR/config.json" "$INSTALL_DIR/config.json"
    fi

    rm -rf "$INSTALL_DIR/v1wifi"
    cp -a "$SCRIPT_DIR/v1wifi" "$INSTALL_DIR/v1wifi"
    find "$INSTALL_DIR/v1wifi" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
    mkdir -p "$INSTALL_DIR/captures" "$INSTALL_DIR/reports"
}

apply_ui_preferences() {
    if [ -z "$SELECTED_LANG" ] && [ -z "$SELECTED_THEME" ]; then
        return 0
    fi
    local cfg_file="$INSTALL_DIR/config.json"
    [ -f "$cfg_file" ] || return 0
    python3 - "$cfg_file" "$SELECTED_LANG" "$SELECTED_THEME" <<'PYEOF'
import json, sys
from pathlib import Path

cfg_path = Path(sys.argv[1])
lang, theme = sys.argv[2], sys.argv[3]
data = json.loads(cfg_path.read_text(encoding="utf-8"))
if lang:
    data["language"] = lang
if theme:
    data["ui_theme"] = theme
cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PYEOF
    echo "[+] Настройки интерфейса применены в $cfg_file"
}

configure_prefs_interactive() {
    echo ""
    echo "Выберите язык интерфейса (Language):"
    echo "  [1] Русский (ru)"
    echo "  [2] English (en)"
    read -r -p "❯ Язык [1]: " l_ans || true
    case "${l_ans:-1}" in
        2|en) SELECTED_LANG="en" ;;
        *) SELECTED_LANG="ru" ;;
    esac

    echo ""
    echo "Выберите тему V1Wifi-UI:"
    echo "  [1] Winter Concrete (по умолчанию)"
    echo "  [2] OLED Black"
    echo "  [3] Slate Cyan"
    read -r -p "❯ Тема [1]: " t_ans || true
    case "${t_ans:-1}" in
        2|oled_black) SELECTED_THEME="oled_black" ;;
        3|slate_blue) SELECTED_THEME="slate_blue" ;;
        *) SELECTED_THEME="winter_concrete" ;;
    esac

    if [ -f "$INSTALL_DIR/config.json" ]; then
        apply_ui_preferences
    else
        echo "[*] Выбрано: язык=$SELECTED_LANG, тема=$SELECTED_THEME (будут применены при установке)."
    fi
}

setup_python_venv() {
    if [ ! -d "$INSTALL_DIR" ] && [ "$LOCAL_MODE" -eq 0 ]; then
        deploy_project_files || return 1
    fi
    if [ -d "$INSTALL_DIR" ] && [ ! -w "$INSTALL_DIR" ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
        require_root_for "создания $INSTALL_DIR/.venv" || return 1
    fi

    local py_cmd="python3"
    if ! command -v "$py_cmd" >/dev/null 2>&1; then
        echo "${C_RED}[!] Ошибка: python3 не найден в PATH.${C_RESET}" >&2
        return 1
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
    deploy_project_files || return 1
    if [ -d "$BIN_DIR" ] && [ ! -w "$BIN_DIR" ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
        require_root_for "установки команды в $BIN_DIR" || return 1
    elif [ ! -d "$BIN_DIR" ] && [ ! -w "$(dirname "$BIN_DIR")" ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
        require_root_for "создания $BIN_DIR" || return 1
    fi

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
    [ -f "$INSTALL_DIR/update.sh" ] && chmod +x "$INSTALL_DIR/update.sh"
    [ -f "$INSTALL_DIR/uninstall.sh" ] && chmod +x "$INSTALL_DIR/uninstall.sh"
    echo "${C_GREEN}[+] Установлена глобальная команда: $launcher${C_RESET}"
}

do_uninstall() {
    if { [ -e "$BIN_DIR/v1wifi" ] && [ ! -w "$BIN_DIR" ]; } || \
       { [ "$LOCAL_MODE" -eq 0 ] && [ -d "$INSTALL_DIR" ] && [ ! -w "$(dirname "$INSTALL_DIR")" ]; }; then
        require_root_for "удаления V1Wifi" || return 1
    fi

    local target_bin="$BIN_DIR/v1wifi"
    if [ -f "$target_bin" ] || [ -L "$target_bin" ]; then
        rm -f "$target_bin"
        echo "[+] Удалена команда: $target_bin"
    fi
    if [ "$LOCAL_MODE" -eq 0 ] && [ "$INSTALL_DIR" != "$SCRIPT_DIR" ] && [ -d "$INSTALL_DIR" ]; then
        rm -rf "$INSTALL_DIR"
        echo "[+] Удалена директория установки: $INSTALL_DIR"
    fi
    echo "${C_GREEN}[+] Удаление V1Wifi завершено.${C_RESET}"
}

install_all() {
    if [ "$SKIP_SYS_DEPS" -eq 0 ]; then
        install_pkg_group core || return 1
        install_pkg_group wps || true
        install_pkg_group extra || true
    else
        echo "[*] Установка системных пакетов пропущена (--no-system-deps)."
    fi
    deploy_project_files || return 1
    apply_ui_preferences || true
    setup_python_venv || return 1
    install_global_launcher || return 1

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

print_installer_menu() {
    detect_distro
    local root_badge
    if [ "${EUID:-$(id -u)}" -eq 0 ]; then
        root_badge="${C_GREEN}root${C_RESET}"
    else
        root_badge="${C_YELLOW}без root (для установки пакетов нужен sudo)${C_RESET}"
    fi

    echo ""
    echo "${C_CYAN}${C_BOLD}╔════════════════════════════════════════════════════════════════════════╗${C_RESET}"
    echo "${C_CYAN}${C_BOLD}║                   V1Wifi — Интерактивный установщик                    ║${C_RESET}"
    echo "${C_CYAN}${C_BOLD}╚════════════════════════════════════════════════════════════════════════╝${C_RESET}"
    echo "  Система    : $DISTRO_NAME"
    echo "  Права      : $root_badge"
    echo "  Путь       : $INSTALL_DIR  |  Команда: $BIN_DIR/v1wifi"
    echo "──────────────────────────────────────────────────────────────────────────"
    printf "  %s[1]%s Базовые пакеты (python3, aircrack-ng, iw, rfkill)       %s\n" \
        "$C_MAGENTA" "$C_RESET" "$(format_cmds_status python3 airmon-ng airodump-ng aireplay-ng airbase-ng iw rfkill)"
    printf "  %s[2]%s Пакеты WPS / Pixie Dust (wash, reaver, pixiewps, bully)  %s\n" \
        "$C_MAGENTA" "$C_RESET" "$(format_cmds_status wash reaver pixiewps bully)"
    printf "  %s[3]%s Доп. утилиты (hcxdumptool, macchanger, tshark, notify)   %s\n" \
        "$C_MAGENTA" "$C_RESET" "$(format_cmds_status hcxdumptool hcxpcapngtool macchanger tshark notify-send)"
    printf "  %s[4]%s Изолированное Python-окружение (.venv)                   %s\n" \
        "$C_MAGENTA" "$C_RESET" "$(status_venv)"
    printf "  %s[5]%s Файлы проекта и глобальная команда 'v1wifi'              %s\n" \
        "$C_MAGENTA" "$C_RESET" "$(status_global_cmd)"
    echo "──────────────────────────────────────────────────────────────────────────"
    printf "  %s[6]%s %sЗапустить ВСЁ сразу (полная автоустановка)%s\n" \
        "$C_GREEN" "$C_RESET" "$C_BOLD" "$C_RESET"
    printf "  %s[7]%s Проверить готовность системы (диагностика --check)\n" "$C_CYAN" "$C_RESET"
    printf "  %s[8]%s Удалить V1Wifi (--uninstall)\n" "$C_RED" "$C_RESET"
    printf "  %s[9]%s Выбрать язык (RU/EN) и тему V1Wifi-UI\n" "$C_MAGENTA" "$C_RESET"
    printf "  %s[0]%s Выход\n" "$C_DIM" "$C_RESET"
    echo "──────────────────────────────────────────────────────────────────────────"
}

run_interactive_menu() {
    while true; do
        print_installer_menu
        local choice=""
        if ! read -r -p "${C_CYAN}❯ Выберите пункт: ${C_RESET}" choice; then
            echo ""
            return 0
        fi

        case "$choice" in
            1) install_pkg_group core || true ;;
            2) install_pkg_group wps || true ;;
            3) install_pkg_group extra || true ;;
            4) setup_python_venv || true ;;
            5) install_global_launcher || true ;;
            6)
                if [ -t 0 ] && [ -z "$SELECTED_LANG" ] && [ -z "$SELECTED_THEME" ]; then
                    configure_prefs_interactive || true
                fi
                install_all || true
                ;;
            7)
                if [ -x "$BIN_DIR/v1wifi" ]; then
                    "$BIN_DIR/v1wifi" --check || true
                else
                    python3 "$SCRIPT_DIR/main.py" --check || true
                fi
                ;;
            8) do_uninstall || true ;;
            9) configure_prefs_interactive || true ;;
            0)
                echo "Выход из установщика."
                return 0
                ;;
            *)
                echo "${C_RED}[!] Неверный пункт меню.${C_RESET}"
                ;;
        esac

        if [ -t 0 ]; then
            read -r -p "${C_DIM}Нажмите Enter для продолжения...${C_RESET}" _ || true
        fi
    done
}

main() {
    if [ "$UNINSTALL_MODE" -eq 1 ]; then
        do_uninstall
        exit 0
    fi

    # Показываем интерактивное меню при запуске из терминала без --yes/--auto (или с --menu)
    if [ "$FORCE_MENU" -eq 1 ] || { [ "$AUTO_YES" -eq 0 ] && [ -t 0 ]; }; then
        run_interactive_menu
        exit 0
    fi

    install_all
}

main
