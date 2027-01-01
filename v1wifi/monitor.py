"""Модуль управления режимом мониторинга (включение, выключение и быстрый переключатель)."""

from __future__ import annotations

from v1wifi.core import (
    choose_interface,
    ensure_monitor_interface,
    list_wireless_interfaces,
    load_config,
    run_bash,
    set_monitor_mode,
    toggle_monitor_mode,
)
from v1wifi.i18n import pick
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, WHITE, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗░░░░░░███╗░░░███╗░█████╗░███╗░░██╗██╗████████╗░█████╗░██████╗░
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║░░░░░░████╗░████║██╔══██╗████╗░██║██║╚══██╔══╝██╔══██╗██╔══██╗
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║█████╗██╔████╔██║██║░░██║██╔██╗██║██║░░░██║░░░██║░░██║██████╔╝
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║╚════╝██║╚██╔╝██║██║░░██║██║╚████║██║░░░██║░░░██║░░██║██╔══██╗
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║░░░░░░██║░╚═╝░██║╚█████╔╝██║░╚███║██║░░░██║░░░╚█████╔╝██║░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝░░░░░░╚═╝░░░░░╚═╝░╚════╝░╚═╝░░╚══╝╚═╝░░░╚═╝░░░░╚════╝░╚═╝░░╚═╝
'''


def main() -> None:
    """Отдельная функция переключения, включения и выключения режима мониторинга."""
    print_gradient_banner(BANNER, pick(
        "Включение и выключение режима мониторинга (Monitor / Managed)",
        "Enable, disable and toggle Monitor Mode (Monitor / Managed)",
    ))
    config = load_config()

    interfaces = list_wireless_interfaces()
    if interfaces:
        print(style(pick("Текущие адаптеры:", "Current adapters:"), WHITE))
        for iface in interfaces:
            badge = style(iface.mode, GREEN if iface.mode == "monitor" else YELLOW)
            print(f"  ● {iface.name}: mode={badge}, mac={iface.mac or '-'}")
        print()

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Переключить режим (Вкл / Выкл автоматически)', 'Toggle mode (On / Off automatically)')}",
        f"{style('[2]', MAGENTA)}  {pick('Включить режим мониторинга (Monitor)', 'Enable Monitor mode')}",
        f"{style('[3]', MAGENTA)}  {pick('Выключить режим мониторинга (Managed)', 'Disable Monitor mode (Managed)')}",
        f"{style('[4]', MAGENTA)}  {pick('Автоопределить адаптер и включить Monitor', 'Auto-detect adapter and enable Monitor')}",
        f"{style('[5]', MAGENTA)}  {pick('Остановить мешающие процессы (airmon-ng check kill)', 'Stop interfering processes (airmon-ng check kill)')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print_box(pick("РЕЖИМ МОНИТОРИНГА", "MONITOR MODE"), rows, width=72, border_color=CYAN)

    action = input(style(pick("\n❯ Выберите действие [1]: ", "\n❯ Select action [1]: "), CYAN)).strip() or "1"
    if action == "0":
        return

    if action == "1":
        toggle_monitor_mode(config=config)
    elif action == "2":
        iface = choose_interface(
            prompt=pick("Выберите адаптер для включения monitor", "Select adapter to enable monitor"),
            config_default=str(config.get("default_interface", "")),
            prefer_monitor=False,
        )
        set_monitor_mode(enable=True, iface_name=iface, config=config)
    elif action == "3":
        iface = choose_interface(
            prompt=pick("Выберите адаптер для выключения monitor (Managed)", "Select adapter to disable monitor (Managed)"),
            config_default=str(config.get("default_interface", "")),
            prefer_monitor=True,
        )
        set_monitor_mode(enable=False, iface_name=iface, config=config)
    elif action == "4":
        ensure_monitor_interface(config)
    elif action == "5":
        run_bash("monitor", "3")
    else:
        print(pick("[!] Неверное действие.", "[!] Invalid action."))


if __name__ == "__main__":
    main()
