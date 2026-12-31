#!/usr/bin/env python3
"""Главная точка входа V1Wifi: интерактивное меню и быстрые CLI-команды."""

from __future__ import annotations

import argparse
import importlib
import shutil
import sys
import time

from v1wifi import __version__
from v1wifi.core import (
    is_root,
    list_wireless_interfaces,
    load_config,
    restore_managed_interfaces,
    set_monitor_mode,
    toggle_monitor_mode,
)
from v1wifi.updater import check_for_updates
from v1wifi.ui import (
    BLUE,
    CYAN,
    DIM,
    GRAY,
    GREEN,
    MAGENTA,
    RED,
    WHITE,
    YELLOW,
    clear_screen,
    pad_visible,
    print_box,
    print_gradient_banner,
    style,
)

BANNER = r"""
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝
"""

# (ключ, название, краткое описание, путь модуля)
MENU_ITEMS: tuple[tuple[str, str, str, str], ...] = (
    ("1", "Создать фейковые сети", "spammer · выбор SSID по №", "v1wifi.spammer"),
    ("2", "Проверка устойчивости / Deauth", "deauth · скан + выбор по №", "v1wifi.deauth"),
    ("3", "Сканер эфира и захват трафика", "scanner · airodump-ng", "v1wifi.scanner"),
    ("4", "Вкл / Выкл режим мониторинга", "monitor · airmon-ng / iw", "v1wifi.monitor"),
    ("5", "Автопроверка WPS / Pixie Dust", "wps · wash + reaver/bully", "v1wifi.wps"),
    ("6", "Захват, проверка и .hc22000", "handshake · cap / hcxpcapngtool", "v1wifi.handshake"),
    ("7", "Анализатор загруженности каналов", "channels · 2.4 / 5 ГГц", "v1wifi.channels"),
    ("8", "Аудит безопасности и отчёт HTML", "audit · JSON / MD / HTML + OUI", "v1wifi.audit"),
    ("9", "Watchlist: новые устр. / Evil Twin", "watchlist · Rogue AP монитор", "v1wifi.watchlist"),
    ("10", "Диагностика, инъекция и MAC", "diagnostics · rfkill / mac", "v1wifi.diagnostics"),
    ("11", "Веб-интерфейс V1Wifi-UI", "web · управление в браузере", "v1wifi.web_report"),
)


def _format_adapters_line() -> str:
    """Формирует цветную строку состояния беспроводных адаптеров."""
    interfaces = list_wireless_interfaces()
    if not interfaces:
        return style("✗ адаптеры не обнаружены", RED)

    parts: list[str] = []
    for iface in interfaces[:2]:
        if iface.mode == "monitor":
            badge = style(f"● {iface.name} [monitor]", GREEN)
        elif iface.mode == "managed":
            badge = style(f"○ {iface.name} [managed]", YELLOW)
        else:
            badge = style(f"○ {iface.name} [{iface.mode}]", GRAY)
        parts.append(badge)

    if len(interfaces) > 2:
        parts.append(style(f"+ ещё {len(interfaces) - 2}", DIM))
    return "  ".join(parts)


def _format_wps_line() -> str:
    """Возвращает краткий статус готовности инструментов WPS / Pixie Dust."""
    has_wash = shutil.which("wash") is not None
    has_attack = shutil.which("reaver") is not None or shutil.which("bully") is not None
    has_pixie = shutil.which("pixiewps") is not None

    if has_wash and has_attack and has_pixie:
        return style("● wash + reaver/bully + pixiewps готовы", GREEN)
    if has_wash and has_attack:
        return style("▲ wash/reaver готовы, pixiewps не найден", YELLOW)
    return style("✗ установите reaver и pixiewps", RED)


def _format_update_line() -> str:
    """Возвращает строку статуса обновлений на GitHub (с кешированием и коротким таймаутом)."""
    upd = check_for_updates(timeout_sec=1.5, force=False)
    if upd.update_available:
        return style(f"▲ {upd.message}", YELLOW)
    if upd.checked_ok:
        return style(f"● {upd.message}", GREEN)
    return style(f"○ {upd.message}", GRAY)


def _render_menu() -> None:
    """Отрисовывает баннер, панель состояния системы и главное меню."""
    clear_screen()
    config = load_config()

    print_gradient_banner(
        BANNER,
        subtitle=f"V1Wifi v{__version__}  ·  Администрирование и аудит сетей 802.11",
    )

    root_status = (
        style("● root (активно)", GREEN)
        if is_root()
        else style("▲ без root (повышение через sudo)", YELLOW)
    )
    auto_parts: list[str] = []
    if config.get("auto_enable_monitor", True):
        auto_parts.append("авто-monitor")
    if config.get("auto_restore_managed", True):
        auto_parts.append("автовозврат managed")
    auto_status = (
        style("● " + " + ".join(auto_parts), GREEN)
        if auto_parts
        else style("○ ручной режим", GRAY)
    )

    status_rows = [
        f"{style('Права     :', GRAY)} {root_status}",
        f"{style('Адаптеры  :', GRAY)} {_format_adapters_line()}",
        f"{style('Авторежим :', GRAY)} {auto_status}",
        f"{style('WPS/Pixie :', GRAY)} {_format_wps_line()}",
        f"{style('Обновления:', GRAY)} {_format_update_line()}",
    ]
    print_box("СОСТОЯНИЕ СИСТЕМЫ", status_rows, width=76, border_color=BLUE)
    print()

    menu_rows: list[str] = []
    for key, title, subtitle, _ in MENU_ITEMS:
        num = pad_visible(style(f"[{key}]", MAGENTA), 4)
        title_col = pad_visible(style(title, WHITE), 34)
        sub_col = style(subtitle, GRAY)
        menu_rows.append(f"{num} {title_col} {sub_col}")

    menu_rows.append("---")
    menu_rows.append(f"{pad_visible(style('[0]', RED), 4)} {style('Выход из программы', WHITE)}")

    print_box("ГЛАВНОЕ МЕНЮ", menu_rows, width=76, border_color=CYAN)
    print()


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Разбирает аргументы командной строки для быстрого запуска без меню."""
    parser = argparse.ArgumentParser(
        prog="v1wifi",
        description="V1Wifi — администрирование, диагностика и аудит беспроводных сетей 802.11.",
    )
    parser.add_argument("--version", action="store_true", help="Показать версию V1Wifi и выйти")
    parser.add_argument("--check", action="store_true", help="Проверить права, адаптеры и зависимости")
    parser.add_argument(
        "--monitor",
        choices=("on", "off", "toggle"),
        help="Включить (on), выключить (off) или переключить (toggle) режим мониторинга",
    )
    parser.add_argument("--iface", default="", help="Имя Wi-Fi интерфейса для --monitor")
    parser.add_argument("--wps-auto", action="store_true", help="Запустить модуль проверки WPS / Pixie Dust")
    parser.add_argument("--channels", action="store_true", help="Запустить анализатор загруженности каналов")
    parser.add_argument("--audit", action="store_true", help="Запустить аудит безопасности с отчётом HTML/MD")
    parser.add_argument("--web", "--ui", dest="web", action="store_true", help="Открыть веб-интерфейс V1Wifi-UI в браузере")
    parser.add_argument("--update-check", action="store_true", help="Проверить наличие новой версии на GitHub")
    parser.add_argument("--band", choices=("bg", "a", "abg"), default=None, help="Диапазон для анализа/аудита")
    return parser.parse_args(argv)


def _handle_cli_args(args: argparse.Namespace) -> int | None:
    """Выполняет быстрые CLI-команды. Возвращает код завершения или None для входа в меню."""
    if args.version:
        print(f"V1Wifi v{__version__}")
        return 0

    if args.check:
        from v1wifi.diagnostics import print_system_status

        print_system_status()
        return 0

    if args.monitor:
        config = load_config()
        iface = args.iface.strip() or None
        if args.monitor == "on":
            res = set_monitor_mode(enable=True, iface_name=iface, config=config)
        elif args.monitor == "off":
            res = set_monitor_mode(enable=False, iface_name=iface, config=config)
        else:
            res = toggle_monitor_mode(iface_name=iface, config=config)
        return 0 if res else 1

    if args.wps_auto:
        importlib.import_module("v1wifi.wps").main()
        restore_managed_interfaces(interactive=sys.stdin.isatty())
        return 0

    if args.channels:
        from v1wifi.channels import main as channels_main

        channels_main(band_override=args.band)
        restore_managed_interfaces(interactive=sys.stdin.isatty())
        return 0

    if args.audit:
        from v1wifi.audit import main as audit_main

        audit_main(band_override=args.band)
        restore_managed_interfaces(interactive=sys.stdin.isatty())
        return 0

    if args.web:
        from v1wifi.web_report import serve_and_open_dashboard

        serve_and_open_dashboard(block=True)
        restore_managed_interfaces(interactive=sys.stdin.isatty())
        return 0

    if args.update_check:
        upd = check_for_updates(timeout_sec=3.0, force=True)
        print(f"Текущая версия: v{upd.current_version}")
        print(f"Последняя версия: v{upd.latest_version} ({upd.source})")
        print(f"Статус: {upd.message}")
        if upd.update_available:
            print(f"Релиз: {upd.release_url}")
        return 0

    return None


def main(argv: list[str] | None = None) -> int:
    """Запускает CLI-режим (при флагах) или интерактивное меню."""
    args = _parse_cli_args(argv)
    cli_exit = _handle_cli_args(args)
    if cli_exit is not None:
        return cli_exit

    module_map = {key: module_name for key, _, _, module_name in MENU_ITEMS}

    try:
        while True:
            _render_menu()
            try:
                prompt = style("❯ Выберите пункт: ", CYAN)
                choice = input(prompt).strip()
            except (KeyboardInterrupt, EOFError):
                print(style("\nВыход из программы...", GRAY))
                return 0

            if choice == "0":
                print(style("Завершение работы...", CYAN))
                time.sleep(0.2)
                return 0

            module_name = module_map.get(choice)
            if not module_name:
                print(style(f"[!] Неверный пункт меню. Выберите от 0 до {len(MENU_ITEMS)}.", RED))
                time.sleep(0.8)
                continue

            clear_screen()
            try:
                importlib.import_module(module_name).main()
            except KeyboardInterrupt:
                print(style("\n[!] Модуль остановлен пользователем.", YELLOW))

            if sys.stdin.isatty():
                try:
                    input(style("\nНажмите Enter, чтобы вернуться в меню...", DIM))
                except (KeyboardInterrupt, EOFError):
                    print()
    finally:
        restore_managed_interfaces(interactive=sys.stdin.isatty())


if __name__ == "__main__":
    sys.exit(main())
