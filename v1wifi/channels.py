"""Анализатор загруженности Wi-Fi каналов с рекомендацией свободных каналов."""

from __future__ import annotations

from dataclasses import dataclass

from v1wifi.core import (
    VALID_5GHZ_CHANNELS,
    WifiNetwork,
    ensure_monitor_interface,
    load_config,
    prompt_with_default,
    scan_wifi_networks,
    warn_if_unsupported_band,
)
from v1wifi.i18n import pick
from v1wifi.ui import CYAN, GRAY, GREEN, WHITE, YELLOW, print_gradient_banner, style

BANNER = r'''
░█████╗░██╗░░██╗░█████╗░███╗░░██╗███╗░░██╗███████╗██╗░░░░░░██████╗
██╔══██╗██║░░██║██╔══██╗████╗░██║████╗░██║██╔════╝██║░░░░░██╔════╝
██║░░╚═╝███████║███████║██╔██╗██║██╔██╗██║█████╗░░██║░░░░░╚█████╗░
██║░░██╗██╔══██║██╔══██║██║╚████║██║╚████║██╔══╝░░██║░░░░░░╚═══██╗
╚█████╔╝██║░░██║██║░░██║██║░╚███║██║░╚███║███████╗███████╗██████╔╝
░╚════╝░╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚══╝╚═╝░░╚══╝╚══════╝╚══════╝╚═════╝░
'''

NON_OVERLAPPING_24 = (1, 6, 11)


@dataclass(frozen=True)
class ChannelStats:
    """Статистика загруженности одного канала."""

    channel: int
    ap_count: int
    client_count: int
    max_power: int


def analyze_channel_load(networks: list[WifiNetwork]) -> list[ChannelStats]:
    """Группирует обнаруженные сети и клиентов по номерам каналов."""
    grouped: dict[int, list[WifiNetwork]] = {}
    for net in networks:
        if not net.channel.isdigit():
            continue
        ch = int(net.channel)
        grouped.setdefault(ch, []).append(net)

    stats: list[ChannelStats] = []
    for ch, nets in sorted(grouped.items()):
        clients = sum(len(n.clients) for n in nets)
        max_pwr = max(n.power for n in nets)
        stats.append(
            ChannelStats(
                channel=ch,
                ap_count=len(nets),
                client_count=clients,
                max_power=max_pwr,
            )
        )
    return stats


def recommend_channels(stats: list[ChannelStats]) -> tuple[list[int], list[int]]:
    """Возвращает рекомендованные свободные каналы для 2.4 ГГц (1/6/11) и 5 ГГц."""
    counts = {item.channel: item.ap_count for item in stats}
    best_24 = sorted(NON_OVERLAPPING_24, key=lambda ch: (counts.get(ch, 0), ch))
    best_5 = sorted((ch for ch in VALID_5GHZ_CHANNELS if ch <= 165), key=lambda ch: (counts.get(ch, 0), ch))[:3]
    return best_24, best_5


def print_channel_report(stats: list[ChannelStats]) -> None:
    """Печатает гистограмму загруженности каналов и рекомендации по выбору канала."""
    if not stats:
        print(pick("[!] Нет данных по каналам (сети не найдены).", "[!] No channel data (no networks found)."))
        return

    max_aps = max(item.ap_count for item in stats) or 1
    print(pick("\nЗагруженность каналов:", "\nChannel Load:"))
    print(f"{'CH':<4} {pick('Диапазон', 'Band'):<9} {'AP':<4} {pick('Клиенты', 'Clients'):<8} {pick('Макс PWR', 'Max PWR'):<9} {pick('График', 'Graph')}")
    print("-" * 64)

    for item in stats:
        band_label = pick("2.4 ГГц", "2.4 GHz") if item.channel <= 14 else pick("5 ГГц", "5 GHz")
        bar_len = max(1, round((item.ap_count / max_aps) * 20))
        color = GREEN if item.ap_count <= 2 else (YELLOW if item.ap_count <= 5 else CYAN)
        bar = style("█" * bar_len, color)
        print(f"{item.channel:<4} {band_label:<9} {item.ap_count:<4} {item.client_count:<8} {item.max_power:<9} {bar}")

    best_24, best_5 = recommend_channels(stats)
    print(style(pick("\nРекомендуемые наименее загруженные каналы:", "\nRecommended least-congested channels:"), WHITE))
    print(f"  ● {pick('2.4 ГГц (непересекающиеся 1/6/11)', '2.4 GHz (non-overlapping 1/6/11)')}: {', '.join(str(c) for c in best_24)}")
    print(f"  ● {pick('5 ГГц', '5 GHz'):<35}: {', '.join(str(c) for c in best_5)}")
    print(style(pick(
        "  (совет: для 2.4 ГГц лучше выбирать 1, 6 или 11, чтобы избежать перекрытия)",
        "  (tip: prefer channels 1, 6 or 11 on 2.4 GHz to avoid overlap)",
    ), GRAY))


def main(band_override: str | None = None) -> None:
    """Сканирует эфир и строит отчёт по загруженности Wi-Fi каналов."""
    print_gradient_banner(BANNER, pick(
        "Анализатор загруженности каналов 2.4 / 5 ГГц",
        "2.4 / 5 GHz Channel Congestion Analyzer",
    ))
    config = load_config()

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    default_band = band_override or str(config.get("scan_band", "bg"))
    band = prompt_with_default(pick(
        "Диапазон анализа (bg=2.4ГГц, a=5ГГц, abg=оба)",
        "Scan band (bg=2.4GHz, a=5GHz, abg=both)",
    ), default_band).lower()
    if band not in {"bg", "a", "abg"}:
        band = "bg"
    warn_if_unsupported_band(iface, band)

    networks = scan_wifi_networks(iface, band=band)
    stats = analyze_channel_load(networks)
    print_channel_report(stats)


if __name__ == "__main__":
    main()
