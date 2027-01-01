"""Мониторинг эфира на новые устройства, скрытые сети и возможный Evil Twin (Rogue AP)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    WifiNetwork,
    ensure_dir,
    ensure_monitor_interface,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    scan_wifi_networks,
    send_desktop_notification,
)
from v1wifi.i18n import pick
from v1wifi.oui import lookup_vendor
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, RED, WHITE, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
░██╗░░░░░░░██╗░█████╗░████████╗░█████╗░██╗░░██╗██╗░░░░░██╗░██████╗████████╗
░██║░░██╗░░██║██╔══██╗╚══██╔══╝██╔══██╗██║░░██║██║░░░░░██║██╔════╝╚══██╔══╝
░╚██╗████╗██╔╝███████║░░░██║░░░██║░░╚═╝███████║██║░░░░░██║╚█████╗░░░░██║░░░
░░████╔═████║░██╔══██║░░░██║░░░██║░░██╗██╔══██║██║░░░░░██║░╚═══██╗░░░██║░░░
░░╚██╔╝░╚██╔╝░██║░░██║░░░██║░░░╚█████╔╝██║░░██║███████╗██║██████╔╝░░░██║░░░
░░░╚═╝░░░╚═╝░░╚═╝░░╚═╝░░░╚═╝░░░░╚════╝░╚═╝░░╚═╝╚══════╝╚═╝╚═════╝░░░░╚═╝░░░
'''


@dataclass(frozen=True)
class WatchlistAlert:
    """Событие обнаружения аномалии в эфире относительно базового снимка."""

    severity: str
    kind: str
    message: str


def build_baseline(networks: list[WifiNetwork]) -> dict[str, object]:
    """Создаёт словарь эталонного состояния эфира (известные AP и клиенты)."""
    aps: dict[str, dict[str, str]] = {}
    clients: set[str] = set()

    for net in networks:
        enc = f"{net.privacy} {net.cipher}".strip() or "OPEN"
        aps[net.bssid] = {
            "essid": net.essid,
            "channel": net.channel,
            "encryption": enc,
        }
        for client in net.clients:
            clients.add(client.mac)

    return {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "aps": aps,
        "clients": sorted(clients),
    }


def detect_anomalies(baseline: dict[str, object], current_networks: list[WifiNetwork]) -> list[WatchlistAlert]:
    """Сравнивает текущее сканирование с базовым снимком и выявляет аномалии."""
    alerts: list[WatchlistAlert] = []
    known_aps: dict[str, dict[str, str]] = dict(baseline.get("aps", {}))  # type: ignore[arg-type]
    known_clients: set[str] = set(baseline.get("clients", []))  # type: ignore[arg-type]

    # Отображение ESSID -> набор известных BSSID для поиска клонов (Evil Twin)
    essid_to_bssids: dict[str, set[str]] = {}
    for bssid, info in known_aps.items():
        essid = info.get("essid", "")
        if essid and essid not in {"<скрытая сеть>", "<hidden>"}:
            essid_to_bssids.setdefault(essid, set()).add(bssid)

    for net in current_networks:
        vendor = lookup_vendor(net.bssid, max_len=18)
        enc = f"{net.privacy} {net.cipher}".strip() or "OPEN"

        if net.bssid not in known_aps:
            # Проверка: появился ли знакомый ESSID с незнакомым BSSID (возможный Evil Twin)
            if net.essid in essid_to_bssids:
                alerts.append(
                    WatchlistAlert(
                        severity="HIGH",
                        kind="EVIL_TWIN",
                        message=pick(
                            f"Возможный Rogue AP / Evil Twin! ESSID '{net.essid}' появился с новым BSSID {net.bssid} ({vendor}, CH {net.channel}, {enc})",
                            f"Possible Rogue AP / Evil Twin! ESSID '{net.essid}' appeared with new BSSID {net.bssid} ({vendor}, CH {net.channel}, {enc})",
                        ),
                    )
                )
            elif net.essid in {"<скрытая сеть>", "<hidden>"}:
                alerts.append(
                    WatchlistAlert(
                        severity="INFO",
                        kind="HIDDEN_AP",
                        message=pick(
                            f"Новая скрытая сеть: {net.bssid} ({vendor}, CH {net.channel}, PWR {net.power})",
                            f"New hidden network: {net.bssid} ({vendor}, CH {net.channel}, PWR {net.power})",
                        ),
                    )
                )
            else:
                alerts.append(
                    WatchlistAlert(
                        severity="INFO",
                        kind="NEW_AP",
                        message=pick(
                            f"Новая точка доступа: '{net.essid}' ({net.bssid}, {vendor}, CH {net.channel}, {enc})",
                            f"New access point: '{net.essid}' ({net.bssid}, {vendor}, CH {net.channel}, {enc})",
                        ),
                    )
                )
        else:
            prev = known_aps[net.bssid]
            if prev.get("encryption") != enc:
                alerts.append(
                    WatchlistAlert(
                        severity="HIGH",
                        kind="ENC_CHANGED",
                        message=pick(
                            f"Изменилось шифрование {net.essid} ({net.bssid}): {prev.get('encryption')} -> {enc}",
                            f"Encryption changed on {net.essid} ({net.bssid}): {prev.get('encryption')} -> {enc}",
                        ),
                    )
                )

        for client in net.clients:
            if client.mac not in known_clients:
                c_vendor = lookup_vendor(client.mac, max_len=18)
                alerts.append(
                    WatchlistAlert(
                        severity="WARN",
                        kind="NEW_CLIENT",
                        message=pick(
                            f"Новый клиент {client.mac} ({c_vendor}) подключён к {net.essid} ({net.bssid})",
                            f"New client {client.mac} ({c_vendor}) connected to {net.essid} ({net.bssid})",
                        ),
                    )
                )

    return alerts


def main() -> None:
    """Запускает базовый снимок эфира и периодический мониторинг аномалий."""
    print_gradient_banner(BANNER, pick(
        "Watchlist: мониторинг новых устройств и Rogue AP / Evil Twin",
        "Watchlist: Monitor New Devices & Rogue AP / Evil Twin",
    ))
    config = load_config()
    reports_dir = ensure_dir(str(config.get("reports_dir", "reports")))
    baseline_path = reports_dir / "watchlist_baseline.json"

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Запустить мониторинг (с загрузкой или созданием снимка)', 'Start monitoring (load or create baseline)')}",
        f"{style('[2]', MAGENTA)}  {pick('Пересоздать эталонный снимок эфира и запустить мониторинг', 'Recreate baseline snapshot and start monitoring')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print_box("WATCHLIST / ROGUE AP", rows, width=72, border_color=CYAN)
    action = input(style(pick("\n❯ Выберите действие [1]: ", "\n❯ Select action [1]: "), CYAN)).strip() or "1"
    if action == "0":
        return
    if action not in {"1", "2"}:
        print(pick("[!] Неверное действие.", "[!] Invalid action."))
        return

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    baseline: dict[str, object]
    if action == "1" and baseline_path.is_file():
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    else:
        print(pick("[*] Сбор эталонного снимка эфира...", "[*] Capturing baseline spectrum snapshot..."))
        baseline = build_baseline(scan_wifi_networks(iface))
        baseline_path.write_text(json.dumps(baseline, ensure_ascii=False, indent=2), encoding="utf-8")

    aps_count = len(baseline.get("aps", {}))  # type: ignore[arg-type]
    cls_count = len(baseline.get("clients", []))  # type: ignore[arg-type]
    print(style(pick(
        f"[+] Базовый снимок готов: AP={aps_count}, клиентов={cls_count} ({baseline_path.name})",
        f"[+] Baseline ready: APs={aps_count}, clients={cls_count} ({baseline_path.name})",
    ), GREEN))

    raw_rounds = prompt_with_default(pick(
        "Количество циклов мониторинга (0 = непрерывно до Ctrl+C)",
        "Monitoring cycles (0 = continuous until Ctrl+C)",
    ), "3")
    max_rounds = parse_int_in_range(raw_rounds, 0, 1000) or 0

    round_num = 0
    try:
        while max_rounds == 0 or round_num < max_rounds:
            round_num += 1
            print(style(pick(f"\n[*] Цикл проверки #{round_num}...", f"\n[*] Check cycle #{round_num}..."), CYAN))
            current = scan_wifi_networks(iface)
            alerts = detect_anomalies(baseline, current)

            if not alerts:
                print(style(pick("  ✓ Аномалий не обнаружено.", "  ✓ No anomalies detected."), GREEN))
            else:
                for alert in alerts:
                    color = RED if alert.severity == "HIGH" else (YELLOW if alert.severity == "WARN" else WHITE)
                    print(style(f"  [{alert.severity} | {alert.kind}] {alert.message}", color))
                    if alert.severity == "HIGH":
                        send_desktop_notification("V1Wifi Rogue AP Alert", alert.message, urgency="critical")

            if max_rounds == 0 or round_num < max_rounds:
                time.sleep(2)
    except KeyboardInterrupt:
        print(pick("\n[*] Мониторинг Watchlist остановлен.", "\n[*] Watchlist monitoring stopped."))


if __name__ == "__main__":
    main()
