"""Модуль диагностики адаптеров, зависимостей, настроек config.json, отчётов и смены MAC."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from v1wifi.core import (
    check_dependencies,
    choose_interface,
    ensure_dir,
    ensure_monitor_interface,
    get_phy_capabilities,
    is_root,
    is_valid_mac,
    list_wireless_interfaces,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    run_bash,
)
from v1wifi.i18n import pick
from v1wifi.settings import main as edit_settings_menu
from v1wifi.ui import CYAN, GRAY, MAGENTA, print_box, style
from v1wifi.web_report import serve_and_open_dashboard


def print_system_status() -> None:
    """Выводит статус прав root, Wi-Fi адаптеров (включая iw phy), rfkill и утилит."""
    print(pick("\n=== Состояние прав и адаптеров ===", "\n=== System, Rights & Adapters ==="))
    print(
        f"{pick('Права суперпользователя (root)', 'Root privileges')}: "
        f"{pick('Да', 'Yes') if is_root() else pick('Нет (команды будут вызываться через sudo)', 'No (commands will run via sudo)')}"
    )

    interfaces = list_wireless_interfaces()
    if not interfaces:
        print(pick("Беспроводные адаптеры: не обнаружены.", "Wireless adapters: none found."))
    else:
        for iface in interfaces:
            bus = "USB" if iface.is_usb else pick("встроенный", "built-in")
            caps = get_phy_capabilities(iface.name)
            cap_info = ""
            if caps is not None:
                bands = []
                if caps.supports_2ghz:
                    bands.append(pick("2.4ГГц", "2.4GHz"))
                if caps.supports_5ghz:
                    bands.append(pick("5ГГц", "5GHz"))
                if caps.supports_6ghz:
                    bands.append(pick("6ГГц", "6GHz"))
                mon_txt = pick("monitor=да", "monitor=yes") if caps.supports_monitor else pick("monitor=нет", "monitor=no")
                cap_info = f", {caps.phy_name}({mon_txt}, {'/'.join(bands) or '-'})"
            print(
                f" - {iface.name} ({bus}): mode={iface.mode}, mac={iface.mac or '-'}, "
                f"channel={iface.channel or '-'}, driver={iface.driver or '-'}{cap_info}"
            )

    if shutil.which("rfkill"):
        print(pick("\n=== Состояние rfkill ===", "\n=== rfkill Status ==="))
        proc = subprocess.run(["rfkill", "list"], capture_output=True, text=True, check=False)
        print(proc.stdout.strip() or pick("Блокировок не найдено.", "No blocks found."))

    print(pick("\n=== Проверка утилит ===", "\n=== Utilities Check ==="))
    missing_names: list[str] = []
    for name, required, found, desc in check_dependencies():
        mark = "OK" if found else (pick("ОТСУТСТВУЕТ (обяз.)", "MISSING (required)") if required else pick("нет (опц.)", "no (opt.)"))
        print(f" - {name:<13} [{mark:<19}] — {desc}")
        if not found:
            missing_names.append(name)

    if missing_names:
        print(pick("\nПодсказка по установке недостающих пакетов:", "\nInstall hint for missing packages:"))
        print("  Arch Linux:          sudo pacman -S aircrack-ng wireless_tools iw reaver pixiewps macchanger")
        print("  Debian/Ubuntu/Kali:  sudo apt install aircrack-ng wireless-tools iw reaver pixiewps macchanger")
        print(f"  {pick('Или автоустановка:', 'Or auto-install:')}   sudo ./install.sh")


def run_injection_test() -> None:
    """Автоматически включает monitor и запускает тест инъекции пакетов (`aireplay-ng --test`)."""
    if not shutil.which("aireplay-ng"):
        print(pick("[!] Утилита aireplay-ng не найдена.", "[!] aireplay-ng utility not found."))
        return

    config = load_config()
    iface = ensure_monitor_interface(config)
    if not iface:
        return

    cmd = ["aireplay-ng", "--test", iface]
    if not is_root():
        cmd.insert(0, "sudo")
    try:
        subprocess.run(cmd, check=False)
    except KeyboardInterrupt:
        print(pick("\nОстановлено пользователем.", "\nStopped by user."))


def run_mac_spoof() -> None:
    """Меняет MAC-адрес выбранного адаптера на случайный или заданный."""
    config = load_config()
    iface = choose_interface(
        prompt=pick("Выберите адаптер для смены MAC-адреса", "Select adapter for MAC spoofing"),
        config_default=str(config.get("default_interface", "")),
        auto_select=bool(config.get("auto_select_adapter", True)),
    )
    raw_mac = prompt_with_default(pick("Введите новый MAC (Enter — сгенерировать случайный)", "Enter new MAC (Enter — generate random)"), "")
    if raw_mac and not is_valid_mac(raw_mac):
        print(pick("[!] Неверный формат MAC-адреса (ожидается AA:BB:CC:DD:EE:FF).", "[!] Invalid MAC format (expected AA:BB:CC:DD:EE:FF)."))
        return
    args = [iface]
    if raw_mac:
        args.append(raw_mac.upper())
    run_bash("mac_spoof", *args)


def view_reports_and_logs() -> None:
    """Показывает список сохранённых отчётов и логов и позволяет просмотреть выбранный файл."""
    config = load_config()
    reports_dir = ensure_dir(str(config.get("reports_dir", "reports")))
    files = sorted(
        [p for p in reports_dir.iterdir() if p.is_file()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not files:
        print(pick(f"\n[!] В папке {reports_dir} пока нет отчётов и логов.", f"\n[!] No reports or logs found in {reports_dir}."))
        return

    print(pick(f"\nФайлы в {reports_dir}:", f"\nFiles in {reports_dir}:"))
    kb_unit = pick("КБ", "KB")
    for idx, f in enumerate(files[:20], start=1):
        size_kb = max(1, (f.stat().st_size + 1023) // 1024)
        print(f"  [{idx}] {f.name} ({size_kb} {kb_unit})")

    raw = input(
        pick(
            f"\nВыберите номер для просмотра (1-{min(len(files), 20)}, 0=назад): ",
            f"\nSelect file number to view (1-{min(len(files), 20)}, 0=back): ",
        )
    ).strip()
    if raw == "0" or not raw:
        return
    idx = parse_int_in_range(raw, 1, min(len(files), 20))
    if idx is None:
        print(pick("[!] Неверный номер файла.", "[!] Invalid file number."))
        return

    target: Path = files[idx - 1]
    lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    print(style(pick(f"\n=== Содержимое {target.name} (последние 60 строк) ===", f"\n=== Contents of {target.name} (last 60 lines) ==="), CYAN))
    for line in lines[-60:]:
        print(line)


def main() -> None:
    """Меню диагностики адаптера, зависимостей, отчётов, настроек и сетевых утилит."""
    while True:
        rows = [
            f"{style('[1]', MAGENTA)}  {pick('Показать состояние адаптеров (iw phy), rfkill и зависимостей', 'Show adapter status (iw phy), rfkill and dependencies')}",
            f"{style('[2]', MAGENTA)}  {pick('Проверить поддержку инъекции пакетов (aireplay-ng --test)', 'Test packet injection support (aireplay-ng --test)')}",
            f"{style('[3]', MAGENTA)}  {pick('Сменить MAC-адрес адаптера (mac_spoof)', 'Spoof adapter MAC address (mac_spoof)')}",
            f"{style('[4]', MAGENTA)}  {pick('Просмотр истории отчётов и логов (reports/)', 'View reports and logs history (reports/)')}",
            f"{style('[5]', MAGENTA)}  {pick('Открыть веб-портал отчётов и загрузок в браузере', 'Open web dashboard & downloads in browser')}",
            f"{style('[6]', MAGENTA)}  {pick('Настройки программы (config.json)', 'Program settings (config.json)')}",
            "---",
            f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
        ]
        print()
        print_box(pick("ДИАГНОСТИКА И НАСТРОЙКИ", "DIAGNOSTICS & SETTINGS"), rows, width=74, border_color=CYAN)
        choice = input(style(pick("\n❯ Выберите действие: ", "\n❯ Select action: "), CYAN)).strip()
        if choice == "1":
            print_system_status()
        elif choice == "2":
            run_injection_test()
        elif choice == "3":
            run_mac_spoof()
        elif choice == "4":
            view_reports_and_logs()
        elif choice == "5":
            serve_and_open_dashboard(block=True)
        elif choice == "6":
            edit_settings_menu()
        elif choice == "0":
            return
        else:
            print(pick("[!] Неверный пункт меню.", "[!] Invalid menu option."))


if __name__ == "__main__":
    main()
