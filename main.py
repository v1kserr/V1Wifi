#!/usr/bin/env python3
"""Главная точка входа V1Wifi: интерактивное меню (RU/EN) и быстрые CLI-команды."""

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
from v1wifi.i18n import normalize_language, pick, tr
from v1wifi.themes import THEMES, normalize_theme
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
from v1wifi.updater import check_for_updates

BANNER = r"""
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝
"""

# (ключ, ключ заголовка i18n, ключ подзаголовка i18n, путь модуля)
MENU_ITEMS: tuple[tuple[str, str, str, str], ...] = (
    ("1", "m_1_title", "m_1_sub", "v1wifi.spammer"),
    ("2", "m_2_title", "m_2_sub", "v1wifi.deauth"),
    ("3", "m_3_title", "m_3_sub", "v1wifi.scanner"),
    ("4", "m_4_title", "m_4_sub", "v1wifi.monitor"),
    ("5", "m_5_title", "m_5_sub", "v1wifi.wps"),
    ("6", "m_6_title", "m_6_sub", "v1wifi.handshake"),
    ("7", "m_7_title", "m_7_sub", "v1wifi.channels"),
    ("8", "m_8_title", "m_8_sub", "v1wifi.audit"),
    ("9", "m_9_title", "m_9_sub", "v1wifi.watchlist"),
    ("10", "m_10_title", "m_10_sub", "v1wifi.diagnostics"),
    ("11", "m_11_title", "m_11_sub", "v1wifi.lan_scan"),
    ("12", "m_12_title", "m_12_sub", "v1wifi.web_report"),
    ("13", "m_13_title", "m_13_sub", "v1wifi.settings"),
)


def _format_adapters_line(lang: str) -> str:
    """Формирует цветную строку состояния беспроводных адаптеров."""
    interfaces = list_wireless_interfaces()
    if not interfaces:
        return style(tr("no_adapters", lang), RED)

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
        parts.append(style(f"+ {len(interfaces) - 2}", DIM))
    return "  ".join(parts)


def _format_wps_line(lang: str) -> str:
    """Возвращает краткий статус готовности инструментов WPS / Pixie Dust."""
    has_wash = shutil.which("wash") is not None
    has_attack = shutil.which("reaver") is not None or shutil.which("bully") is not None
    has_pixie = shutil.which("pixiewps") is not None

    if has_wash and has_attack and has_pixie:
        return style(tr("wps_ready", lang), GREEN)
    if has_wash and has_attack:
        return style(tr("wps_no_pixie", lang), YELLOW)
    return style(tr("wps_missing", lang), RED)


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
    lang = normalize_language(str(config.get("language", "ru")))
    theme_key = normalize_theme(str(config.get("ui_theme", "winter_concrete")))
    theme_name = THEMES[theme_key]["name"]

    print_gradient_banner(
        BANNER,
        subtitle=tr("app_subtitle", lang, version=__version__),
    )

    root_status = (
        style(tr("root_yes", lang), GREEN)
        if is_root()
        else style(tr("root_no", lang), YELLOW)
    )
    auto_parts: list[str] = []
    if config.get("auto_enable_monitor", True):
        auto_parts.append(tr("auto_mon", lang))
    if config.get("auto_restore_managed", True):
        auto_parts.append(tr("auto_restore", lang))
    auto_status = (
        style("● " + " + ".join(auto_parts), GREEN)
        if auto_parts
        else style(tr("manual_mode", lang), GRAY)
    )

    status_rows = [
        f"{style(tr('lbl_rights', lang), GRAY)} {root_status}",
        f"{style(tr('lbl_adapters', lang), GRAY)} {_format_adapters_line(lang)}",
        f"{style(tr('lbl_automode', lang), GRAY)} {auto_status}",
        f"{style(tr('lbl_wps', lang), GRAY)} {_format_wps_line(lang)}",
        f"{style(tr('lbl_updates', lang), GRAY)} {_format_update_line()}",
        f"{style(tr('lbl_lang_theme', lang), GRAY)} {style(f'{lang.upper()} · {theme_name}', CYAN)}",
    ]
    print_box(tr("box_status", lang), status_rows, width=76, border_color=BLUE)
    print()

    menu_rows: list[str] = []
    for key, title_key, sub_key, _ in MENU_ITEMS:
        num = pad_visible(style(f"[{key}]", MAGENTA), 4)
        title_col = pad_visible(style(tr(title_key, lang), WHITE), 34)
        sub_col = style(tr(sub_key, lang), GRAY)
        menu_rows.append(f"{num} {title_col} {sub_col}")

    menu_rows.append("---")
    menu_rows.append(f"{pad_visible(style('[0]', RED), 4)} {style(tr('menu_exit', lang), WHITE)}")

    print_box(tr("box_menu", lang), menu_rows, width=76, border_color=CYAN)
    print()


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Разбирает аргументы командной строки для быстрого запуска без меню."""
    parser = argparse.ArgumentParser(
        prog="v1wifi",
        description="V1Wifi — 802.11 Wireless Administration & Security Audit.",
    )
    parser.add_argument("--version", action="store_true", help="Show V1Wifi version and exit")
    parser.add_argument("--check", action="store_true", help="Check root, adapters and dependencies")
    parser.add_argument(
        "--monitor",
        choices=("on", "off", "toggle"),
        help="Enable (on), disable (off) or toggle monitor mode",
    )
    parser.add_argument("--iface", default="", help="Interface name for --monitor")
    parser.add_argument("--wps-auto", action="store_true", help="Run WPS / Pixie Dust module")
    parser.add_argument("--channels", action="store_true", help="Run channel load analyzer")
    parser.add_argument("--audit", action="store_true", help="Run security audit (HTML/MD/JSON)")
    parser.add_argument("--lan-scan", action="store_true", help="Discover LAN devices via ARP (nmap/arp-scan/netdiscover)")
    parser.add_argument("--web", "--ui", dest="web", action="store_true", help="Launch V1Wifi-UI in browser")
    parser.add_argument("--settings", action="store_true", help="Open settings menu (language, UI theme, config)")
    parser.add_argument("--update-check", action="store_true", help="Check latest release on GitHub")
    parser.add_argument("--band", choices=("bg", "a", "abg"), default=None, help="Band for scan/audit")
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

    if args.lan_scan:
        from v1wifi.lan_scan import main as lan_scan_main

        lan_scan_main()
        return 0

    if args.web:
        from v1wifi.web_report import serve_and_open_dashboard

        serve_and_open_dashboard(block=True)
        restore_managed_interfaces(interactive=sys.stdin.isatty())
        return 0

    if args.settings:
        from v1wifi.settings import main as settings_main

        settings_main()
        return 0

    if args.update_check:
        upd = check_for_updates(timeout_sec=3.0, force=True)
        print(f"{pick('Текущая версия', 'Current version')}: v{upd.current_version}")
        print(f"{pick('Последняя версия', 'Latest version')}: v{upd.latest_version} ({upd.source})")
        print(f"{pick('Статус', 'Status')}: {upd.message}")
        if upd.update_available:
            print(f"{pick('Релиз', 'Release')}: {upd.release_url}")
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
            cfg = load_config()
            lang = normalize_language(str(cfg.get("language", "ru")))
            _render_menu()
            try:
                choice = input(style(tr("prompt_choice", lang), CYAN)).strip()
            except (KeyboardInterrupt, EOFError):
                print(style(f"\n{tr('bye', lang)}", GRAY))
                return 0

            if choice == "0":
                print(style(tr("bye", lang), CYAN))
                time.sleep(0.2)
                return 0

            module_name = module_map.get(choice)
            if not module_name:
                print(style(tr("invalid_choice", lang, max_num=len(MENU_ITEMS)), RED))
                time.sleep(0.8)
                continue

            clear_screen()
            try:
                importlib.import_module(module_name).main()
            except KeyboardInterrupt:
                print(style(tr("stopped", lang), YELLOW))

            if sys.stdin.isatty():
                try:
                    input(style(tr("press_enter", lang), DIM))
                except (KeyboardInterrupt, EOFError):
                    print()
    finally:
        restore_managed_interfaces(interactive=sys.stdin.isatty())


if __name__ == "__main__":
    sys.exit(main())
