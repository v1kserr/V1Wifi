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
    is_valid_channel,
    is_valid_iface_name,
    is_valid_mac,
    list_wireless_interfaces,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    run_bash,
    save_config,
)
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, WHITE, YELLOW, print_box, style
from v1wifi.web_report import serve_and_open_dashboard


def print_system_status() -> None:
    """Выводит статус прав root, Wi-Fi адаптеров (включая iw phy), rfkill и утилит."""
    print("\n=== Состояние прав и адаптеров ===")
    print(f"Права суперпользователя (root): {'Да' if is_root() else 'Нет (команды будут вызываться через sudo)'}")

    interfaces = list_wireless_interfaces()
    if not interfaces:
        print("Беспроводные адаптеры: не обнаружены.")
    else:
        for iface in interfaces:
            bus = "USB" if iface.is_usb else "встроенный"
            caps = get_phy_capabilities(iface.name)
            cap_info = ""
            if caps is not None:
                bands = []
                if caps.supports_2ghz:
                    bands.append("2.4ГГц")
                if caps.supports_5ghz:
                    bands.append("5ГГц")
                if caps.supports_6ghz:
                    bands.append("6ГГц")
                mon_txt = "monitor=да" if caps.supports_monitor else "monitor=нет"
                cap_info = f", {caps.phy_name}({mon_txt}, {'/'.join(bands) or '-'})"
            print(
                f" - {iface.name} ({bus}): mode={iface.mode}, mac={iface.mac or '-'}, "
                f"channel={iface.channel or '-'}, driver={iface.driver or '-'}{cap_info}"
            )

    if shutil.which("rfkill"):
        print("\n=== Состояние rfkill ===")
        proc = subprocess.run(["rfkill", "list"], capture_output=True, text=True, check=False)
        print(proc.stdout.strip() or "Блокировок не найдено.")

    print("\n=== Проверка утилит ===")
    missing_names: list[str] = []
    for name, required, found, desc in check_dependencies():
        mark = "OK" if found else ("ОТСУТСТВУЕТ (обяз.)" if required else "нет (опц.)")
        print(f" - {name:<13} [{mark:<19}] — {desc}")
        if not found:
            missing_names.append(name)

    if missing_names:
        print("\nПодсказка по установке недостающих пакетов:")
        print("  Arch Linux:          sudo pacman -S aircrack-ng wireless_tools iw reaver pixiewps macchanger")
        print("  Debian/Ubuntu/Kali:  sudo apt install aircrack-ng wireless-tools iw reaver pixiewps macchanger")
        print("  Или автоустановка:   sudo ./install.sh")


def run_injection_test() -> None:
    """Автоматически включает monitor и запускает тест инъекции пакетов (`aireplay-ng --test`)."""
    if not shutil.which("aireplay-ng"):
        print("[!] Утилита aireplay-ng не найдена.")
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
        print("\nОстановлено пользователем.")


def run_mac_spoof() -> None:
    """Меняет MAC-адрес выбранного адаптера на случайный или заданный."""
    config = load_config()
    iface = choose_interface(
        prompt="Выберите адаптер для смены MAC-адреса",
        config_default=str(config.get("default_interface", "")),
        auto_select=bool(config.get("auto_select_adapter", True)),
    )
    raw_mac = prompt_with_default("Введите новый MAC (Enter — сгенерировать случайный)", "")
    if raw_mac and not is_valid_mac(raw_mac):
        print("[!] Неверный формат MAC-адреса (ожидается AA:BB:CC:DD:EE:FF).")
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
        print(f"\n[!] В папке {reports_dir} пока нет отчётов и логов.")
        return

    print(f"\nФайлы в {reports_dir}:")
    for idx, f in enumerate(files[:20], start=1):
        size_kb = max(1, (f.stat().st_size + 1023) // 1024)
        print(f"  [{idx}] {f.name} ({size_kb} КБ)")

    raw = input(f"\nВыберите номер для просмотра (1-{min(len(files), 20)}, 0=назад): ").strip()
    if raw == "0" or not raw:
        return
    idx = parse_int_in_range(raw, 1, min(len(files), 20))
    if idx is None:
        print("[!] Неверный номер файла.")
        return

    target: Path = files[idx - 1]
    lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    print(style(f"\n=== Содержимое {target.name} (последние 60 строк) ===", CYAN))
    for line in lines[-60:]:
        print(line)


def edit_settings_menu() -> None:
    """Интерактивно отображает и изменяет основные параметры config.json."""
    editable: tuple[tuple[str, str, str], ...] = (
        ("default_interface", "str", "Интерфейс по умолчанию (пусто = авто)"),
        ("auto_select_adapter", "bool", "Автовыбор адаптера"),
        ("auto_enable_monitor", "bool", "Автовключение режима monitor"),
        ("auto_restore_managed", "bool", "Автовозврат managed и NetworkManager при выходе"),
        ("auto_kill_conflicts", "bool", "Автоматически запускать airmon-ng check kill"),
        ("enable_notifications", "bool", "Desktop-уведомления (notify-send)"),
        ("check_updates_on_startup", "bool", "Проверять обновления при запуске"),
        ("scan_band", "band", "Диапазон сканирования (bg / a / abg)"),
        ("quick_scan_seconds", "int", "Время быстрого скана сетей (сек, 3-60)"),
        ("pixie_timeout_seconds", "int", "Таймаут Pixie Dust на AP (сек, 10-180)"),
        ("default_channel", "channel", "Канал по умолчанию (пусто или номер)"),
    )

    while True:
        cfg = load_config()
        print(style("\n=== Настройки config.json ===", WHITE))
        for idx, (key, kind, label) in enumerate(editable, start=1):
            val = cfg.get(key)
            if kind == "bool":
                val_str = style("Вкл", GREEN) if val else style("Выкл", YELLOW)
            else:
                val_str = str(val) if val != "" else style("<пусто>", GRAY)
            print(f"  [{idx:>2}] {label:<50} = {val_str}")
        print("  [ 0] Назад")

        raw = input(style("\n❯ Выберите номер параметра для изменения: ", CYAN)).strip()
        if raw == "0" or not raw:
            return
        idx = parse_int_in_range(raw, 1, len(editable))
        if idx is None:
            print("[!] Неверный номер.")
            continue

        key, kind, label = editable[idx - 1]
        if kind == "bool":
            cfg[key] = not bool(cfg.get(key, False))
        elif kind == "band":
            val = prompt_with_default(label, str(cfg.get(key, "bg"))).lower()
            if val not in {"bg", "a", "abg"}:
                print("[!] Допустимы только bg, a или abg.")
                continue
            cfg[key] = val
        elif kind == "int":
            min_v, max_v = (3, 60) if key == "quick_scan_seconds" else (10, 180)
            val = prompt_with_default(label, str(cfg.get(key, min_v)))
            parsed = parse_int_in_range(val, min_v, max_v)
            if parsed is None:
                print(f"[!] Укажите целое число от {min_v} до {max_v}.")
                continue
            cfg[key] = parsed
        elif kind == "channel":
            val = input(f"{label} (Enter = очистить): ").strip()
            if val and not is_valid_channel(val):
                print("[!] Некорректный номер канала.")
                continue
            cfg[key] = val
        else:
            val = input(f"{label} (Enter = очистить): ").strip()
            if val and not is_valid_iface_name(val):
                print("[!] Некорректное имя интерфейса.")
                continue
            cfg[key] = val

        if save_config(cfg):
            print(style(f"[+] Сохранено: {key} = {cfg[key]}", GREEN))


def main() -> None:
    """Меню диагностики адаптера, зависимостей, отчётов, настроек и сетевых утилит."""
    while True:
        rows = [
            f"{style('[1]', MAGENTA)}  Показать состояние адаптеров (iw phy), rfkill и зависимостей",
            f"{style('[2]', MAGENTA)}  Проверить поддержку инъекции пакетов (aireplay-ng --test)",
            f"{style('[3]', MAGENTA)}  Сменить MAC-адрес адаптера (mac_spoof)",
            f"{style('[4]', MAGENTA)}  Просмотр истории отчётов и логов (reports/)",
            f"{style('[5]', MAGENTA)}  Открыть веб-портал отчётов и загрузок в браузере",
            f"{style('[6]', MAGENTA)}  Настройки программы (config.json)",
            "---",
            f"{style('[0]', GRAY)}  Назад",
        ]
        print()
        print_box("ДИАГНОСТИКА И НАСТРОЙКИ", rows, width=74, border_color=CYAN)
        choice = input(style("\n❯ Выберите действие: ", CYAN)).strip()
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
            print("[!] Неверный пункт меню.")


if __name__ == "__main__":
    main()
