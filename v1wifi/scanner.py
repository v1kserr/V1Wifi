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
    parse_airodump_csv,
    parse_probe_requests,
    prompt_with_default,
    run_bash,
    warn_if_unsupported_band,
)
from v1wifi.i18n import pick
from v1wifi.lan_scan import read_local_arp_cache
from v1wifi.oui import classify_device_type, is_locally_administered_mac, lookup_vendor
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, WHITE, pad_visible, print_box, print_gradient_banner, style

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
        print(pick("[!] Probe Requests за время сканирования не зафиксированы.", "[!] No Probe Requests captured during scan."))
        return

    print(style(pick("\nОбнаруженные Probe Requests (клиенты и искомые ими сети):", "\nCaptured Probe Requests (clients & probed SSIDs):"), WHITE))
    print(f"{'#':<3} {pick('MAC клиента', 'Client MAC'):<18} {'PWR':<5} {pick('Вендор', 'Vendor'):<18} {pick('Искомые ESSID', 'Probed ESSIDs')}")
    print("-" * 78)
    for idx, cl in enumerate(clients, start=1):
        vendor = lookup_vendor(cl.mac, max_len=17)
        dtype = classify_device_type(cl.mac, vendor=vendor)
        essids = ", ".join(cl.probed_essids)
        print(f"{idx:<3} {cl.mac:<18} {cl.power:<5} {vendor:<18} [{dtype}] -> {essids}")


def run_device_inventory(iface: str, band: str, duration_sec: int) -> None:
    """Сканирует Wi-Fi клиентов и сопоставляет их с типом устройства, Probe и ARP-кешем."""
    with tempfile.TemporaryDirectory(prefix="v1wifi_devices_") as tmp_dir:
        prefix = Path(tmp_dir) / "devices"
        run_bash("net_scan", iface, str(duration_sec), band, str(prefix), quiet=True)
        csv_path = Path(f"{prefix}-01.csv")
        networks = parse_airodump_csv(csv_path)
        probes = parse_probe_requests(csv_path)

    arp_by_mac = {h.mac.upper(): h for h in read_local_arp_cache() if h.mac}
    probe_map = {p.mac: p.probed_essids for p in probes}
    ap_essid = {n.bssid: n.essid for n in networks}

    seen_clients: dict[str, tuple[str, int, str, tuple[str, ...]]] = {}
    for net in networks:
        for cl in net.clients:
            seen_clients[cl.mac] = (net.essid, cl.power, cl.bssid, probe_map.get(cl.mac, cl.probed_essids))
    for p in probes:
        if p.mac not in seen_clients:
            parent = ap_essid.get(p.bssid, pick("<не привязан>", "<unassociated>"))
            seen_clients[p.mac] = (parent, p.power, p.bssid, p.probed_essids)

    if not seen_clients:
        print(pick("[!] Беспроводные клиентские устройства не обнаружены.", "[!] No wireless client devices detected."))
        return

    print(style(pick("\nИнвентаризация беспроводных устройств (Wi-Fi + ARP/OUI):", "\nWireless Device Inventory (Wi-Fi + ARP/OUI):"), WHITE))
    print(
        f"{'#':<3} {'MAC':<18} {'PWR':<5} {pick('Вендор', 'Vendor'):<17} "
        f"{pick('Тип устройства', 'Device Type'):<21} {'IP (ARP)':<16} {pick('Сеть / Probe SSIDs', 'Network / Probed SSIDs')}"
    )
    print("-" * 106)
    ordered = sorted(seen_clients.items(), key=lambda kv: kv[1][1], reverse=True)
    for idx, (mac, (essid, pwr, _bssid, probed)) in enumerate(ordered, start=1):
        arp = arp_by_mac.get(mac)
        ip_col = arp.ip if arp else "-"
        vendor = lookup_vendor(mac, max_len=16)
        dtype = classify_device_type(mac, vendor=vendor, hostname=arp.hostname if arp else "", ip=arp.ip if arp else "")
        if is_locally_administered_mac(mac):
            mac_col = pad_visible(mac, 18)
        else:
            mac_col = pad_visible(style(mac, GREEN), 18)
        info_tail = f"{essid}"
        if probed:
            info_tail += f" | probes: {', '.join(probed[:3])}"
        print(f"{idx:<3} {mac_col} {pwr:<5} {vendor:<17} {dtype[:20]:<21} {ip_col:<16} {info_tail}")


def main() -> None:
    """Автоматически переводит адаптер в monitor и запускает сканер или анализ Probe Requests."""
    print_gradient_banner(BANNER, pick(
        "Сканер эфира 802.11, Probe Requests и захват пакетов",
        "802.11 Spectrum Scanner, Probe Requests & Packet Capture",
    ))
    config = load_config()

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    default_band = str(config.get("scan_band", "bg")).lower()
    if default_band not in VALID_BANDS:
        default_band = "bg"

    print(pick(
        "\nДоступные диапазоны: bg (2.4 ГГц), a (5 ГГц), abg (оба диапазона)",
        "\nAvailable bands: bg (2.4 GHz), a (5 GHz), abg (both bands)",
    ))
    band = prompt_with_default(pick("Выберите диапазон", "Select band"), default_band).lower()
    if band not in VALID_BANDS:
        print(pick(f"[!] Неизвестный диапазон '{band}', используется '{default_band}'.", f"[!] Unknown band '{band}', using '{default_band}'."))
        band = default_band
    warn_if_unsupported_band(iface, band)

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Сканировать весь эфир в реальном времени', 'Scan full spectrum in real time')}",
        f"{style('[2]', MAGENTA)}  {pick('Предварительный скан и выбор конкретной сети по номеру', 'Pre-scan and pick target network by number')}",
        f"{style('[3]', MAGENTA)}  {pick('Анализатор Probe Requests (кто какие сети ищет)', 'Probe Requests analyzer (probed SSIDs)')}",
        f"{style('[4]', MAGENTA)}  {pick('Инвентаризация устройств (клиенты, тип, вендор, IP/ARP)', 'Wireless device inventory (clients, type, vendor, IP/ARP)')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print()
    print_box(pick("РЕЖИМ СКАНЕРА", "SCANNER MODE"), rows, width=74, border_color=CYAN)
    mode = input(style(pick("\n❯ Выберите режим [1]: ", "\n❯ Select mode [1]: "), CYAN)).strip() or "1"
    if mode == "0":
        return

    if mode == "3":
        scan_sec = int(config.get("quick_scan_seconds", 10))
        run_probe_analyzer(iface, band, scan_sec)
        return

    if mode == "4":
        scan_sec = int(config.get("quick_scan_seconds", 10))
        run_device_inventory(iface, band, scan_sec)
        return

    target_bssid = ""
    target_channel = ""
    if mode == "2":
        selected = choose_target_network(iface, allow_all=True, allow_manual=True, band=band)
        if selected is not None:
            target_bssid = selected.bssid
            target_channel = selected.channel if selected.channel != "?" else ""
            print(pick(
                f"[+] Фокус на сети: {selected.essid} ({target_bssid}, CH {target_channel or '?'})",
                f"[+] Focusing on network: {selected.essid} ({target_bssid}, CH {target_channel or '?'})",
            ))

    save_dump = input(pick("Сохранить результаты захвата в папку captures? (y/N): ", "Save capture files to captures/? (y/N): ")).strip().lower()
    output_prefix = ""
    if save_dump in {"y", "yes", "д", "да"}:
        captures_dir = ensure_dir(str(config.get("captures_dir", "captures")))
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_prefix = str(captures_dir / f"scan_{stamp}")

    run_bash("scanner", iface, band, output_prefix, target_bssid, target_channel)


if __name__ == "__main__":
    main()
