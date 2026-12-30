"""Модуль сканирования эфира Wi-Fi, анализа Probe Requests, выбора сети по номеру и захвата."""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    choose_target_network,
    ensure_dir,
    ensure_monitor_interface,
    load_config,
    parse_probe_requests,
    prompt_with_default,
    run_bash,
    warn_if_unsupported_band,
)
from v1wifi.oui import lookup_vendor
from v1wifi.ui import CYAN, GRAY, MAGENTA, WHITE, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗░░░░░░░██████╗░█████╗░░█████╗░███╗░░██╗███╗░░██╗███████╗██████╗░
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║░░░░░░██╔════╝██╔══██╗██╔══██╗████╗░██║████╗░██║██╔════╝██╔══██╗
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║█████╗╚█████╗░██║░░╚═╝███████║██╔██╗██║██╔██╗██║█████╗░░██████╔╝
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║╚════╝░╚═══██╗██║░░██╗██╔══██║██║╚████║██║╚████║██╔══╝░░██╔══██╗
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║░░░░░░██████╔╝╚█████╔╝██║░░██║██║░╚███║██║░╚███║███████╗██║░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝░░░░░░╚═════╝░╚═════╝░╚═╝░░╚═╝╚═╝░░╚══╝╚═╝░░╚══╝╚══════╝╚═╝░░╚═╝
'''

VALID_BANDS = {"bg", "a", "abg"}


def run_probe_analyzer(iface: str, band: str, duration_sec: int) -> None:
    """Сканирует эфир и показывает Probe Requests (какие SSID ищут устройства поблизости)."""
    with tempfile.TemporaryDirectory(prefix="v1wifi_probes_") as tmp_dir:
        prefix = Path(tmp_dir) / "probes"
        run_bash("net_scan", iface, str(duration_sec), band, str(prefix), quiet=True)
        clients = parse_probe_requests(Path(f"{prefix}-01.csv"))

    if not clients:
        print("[!] Probe Requests за время сканирования не зафиксированы.")
        return

    print(style("\nОбнаруженные Probe Requests (клиенты и искомые ими сети):", WHITE))
    print(f"{'#':<3} {'MAC клиента':<18} {'PWR':<5} {'Вендор':<18} {'Искомые ESSID'}")
    print("-" * 78)
    for idx, cl in enumerate(clients, start=1):
        vendor = lookup_vendor(cl.mac, max_len=17)
        essids = ", ".join(cl.probed_essids)
        print(f"{idx:<3} {cl.mac:<18} {cl.power:<5} {vendor:<18} {essids}")


def main() -> None:
    """Автоматически переводит адаптер в monitor и запускает сканер или анализ Probe Requests."""
    print_gradient_banner(BANNER, "Сканер эфира 802.11, Probe Requests и захват пакетов")
    config = load_config()

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    default_band = str(config.get("scan_band", "bg")).lower()
    if default_band not in VALID_BANDS:
        default_band = "bg"

    print("\nДоступные диапазоны: bg (2.4 ГГц), a (5 ГГц), abg (оба диапазона)")
    band = prompt_with_default("Выберите диапазон", default_band).lower()
    if band not in VALID_BANDS:
        print(f"[!] Неизвестный диапазон '{band}', используется '{default_band}'.")
        band = default_band
    warn_if_unsupported_band(iface, band)

    rows = [
        f"{style('[1]', MAGENTA)}  Сканировать весь эфир в реальном времени",
        f"{style('[2]', MAGENTA)}  Предварительный скан и выбор конкретной сети по номеру",
        f"{style('[3]', MAGENTA)}  Анализатор Probe Requests (кто какие сети ищет)",
        "---",
        f"{style('[0]', GRAY)}  Назад",
    ]
    print()
    print_box("РЕЖИМ СКАНЕРА", rows, width=72, border_color=CYAN)
    mode = input(style("\n❯ Выберите режим [1]: ", CYAN)).strip() or "1"
    if mode == "0":
        return

    if mode == "3":
        scan_sec = int(config.get("quick_scan_seconds", 10))
        run_probe_analyzer(iface, band, scan_sec)
        return

    target_bssid = ""
    target_channel = ""
    if mode == "2":
        selected = choose_target_network(iface, allow_all=True, allow_manual=True, band=band)
        if selected is not None:
            target_bssid = selected.bssid
            target_channel = selected.channel if selected.channel != "?" else ""
            print(f"[+] Фокус на сети: {selected.essid} ({target_bssid}, CH {target_channel or '?'})")

    save_dump = input("Сохранить результаты захвата в папку captures? (y/N): ").strip().lower()
    output_prefix = ""
    if save_dump in {"y", "yes", "д", "да"}:
        captures_dir = ensure_dir(str(config.get("captures_dir", "captures")))
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_prefix = str(captures_dir / f"scan_{stamp}")

    run_bash("scanner", iface, band, output_prefix, target_bssid, target_channel)


if __name__ == "__main__":
    main()
