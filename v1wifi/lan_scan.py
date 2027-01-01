"""Модуль поиска и расширенной идентификации устройств в локальной сети (ARP, hostname, тип устройства)."""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    ensure_dir,
    is_root,
    is_valid_iface_name,
    is_valid_mac,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    run_interruptible_scan,
)
from v1wifi.i18n import pick
from v1wifi.oui import classify_device_type, is_locally_administered_mac, lookup_vendor
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, WHITE, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░░░░░█████╗░███╗░░██╗  ░██████╗░█████╗░░█████╗░███╗░░██╗
██║░░░░░██╔══██╗████╗░██║  ██╔════╝██╔══██╗██╔══██╗████╗░██║
██║░░░░░███████║██╔██╗██║  ╚█████╗░██║░░╚═╝███████║██╔██╗██║
██║░░░░░██╔══██║██║╚████║  ░╚═══██╗██║░░██╗██╔══██║██║╚████║
███████╗██║░░██║██║░╚███║  ██████╔╝╚█████╔╝██║░░██║██║░╚███║
╚══════╝╚═╝░░╚═╝╚═╝░░╚══╝  ╚═════╝░░╚════╝░╚═╝░░╚═╝╚═╝░░╚══╝
'''

IPV4_LINE_RE = re.compile(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)")
DEFAULT_GW_RE = re.compile(r"^default\s+via\s+(\d+\.\d+\.\d+\.\d+)")
NMAP_REPORT_HOST_RE = re.compile(r"^Nmap scan report for\s+(.+?)\s+\((\d+\.\d+\.\d+\.\d+)\)$", re.IGNORECASE)
NMAP_REPORT_IP_RE = re.compile(r"^Nmap scan report for\s+(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE)
NMAP_MAC_RE = re.compile(r"^MAC Address:\s+([0-9A-Fa-f:]{17})\s*(?:\(([^)]+)\))?", re.IGNORECASE)
ARPSCAN_LINE_RE = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:]{17})\s*(.*)$")
NETDISC_LINE_RE = re.compile(r"^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f:]{17})\s+(\S+)\s+\S+\s*(.*)$")


@dataclass(frozen=True)
class LanInterface:
    """Активный сетевой интерфейс с IPv4-адресом и подсетью."""

    name: str
    ip: str
    cidr: str


@dataclass(frozen=True)
class LanHost:
    """Обнаруженное устройство в подключённой локальной сети с расширенным профилем."""

    ip: str
    mac: str
    vendor: str
    source: str
    state: str = ""
    hostname: str = ""
    device_type: str = ""
    is_gateway: bool = False
    randomized_mac: bool = False


def is_valid_cidr(subnet: str) -> bool:
    """Проверяет корректность IPv4-адреса или CIDR-подсети (например 192.168.0.0/24)."""
    try:
        ipaddress.IPv4Network(subnet.strip(), strict=False)
        return True
    except ValueError:
        return False


def detect_ipv4_interfaces() -> list[LanInterface]:
    """Возвращает список активных не-loopback интерфейсов с IPv4-подсетями."""
    if not shutil.which("ip"):
        return []
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return []

    found: list[LanInterface] = []
    seen_ifaces: set[str] = set()
    for line in proc.stdout.splitlines():
        m = IPV4_LINE_RE.match(line.strip())
        if not m:
            continue
        iface, ip_addr, prefix = m.group(1), m.group(2), m.group(3)
        if iface == "lo" or iface in seen_ifaces:
            continue
        try:
            net = ipaddress.IPv4Network(f"{ip_addr}/{prefix}", strict=False)
        except ValueError:
            continue
        seen_ifaces.add(iface)
        found.append(LanInterface(name=iface, ip=ip_addr, cidr=str(net)))
    return found


def detect_default_gateway_ip(iface: str = "") -> str:
    """Определяет IP-адрес шлюза по умолчанию через `ip -4 route show default`."""
    if not shutil.which("ip"):
        return ""
    cmd = ["ip", "-4", "route", "show", "default"]
    if iface and is_valid_iface_name(iface):
        cmd.extend(["dev", iface])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
        for line in proc.stdout.splitlines():
            m = DEFAULT_GW_RE.match(line.strip())
            if m:
                return m.group(1)
    except (subprocess.SubprocessError, OSError):
        pass
    return ""


def _resolve_hostname_ptr(ip_addr: str) -> str:
    """Выполняет быстрый обратный DNS-поиск hostname по IPv4-адресу."""
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(0.4)
        name, _, _ = socket.gethostbyaddr(ip_addr)
        return name.rstrip(".")
    except OSError:
        return ""
    finally:
        socket.setdefaulttimeout(old_timeout)


def _with_priv(cmd: list[str]) -> list[str]:
    """Добавляет sudo перед командой, если текущий процесс запущен без root."""
    return cmd if is_root() else ["sudo", *cmd]


def parse_nmap_arp_output(raw_text: str) -> list[LanHost]:
    """Разбирает вывод `nmap -sn -PR` (включая hostname) в список устройств LAN."""
    hosts: list[LanHost] = []
    current_ip = ""
    current_host = ""

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        m_host = NMAP_REPORT_HOST_RE.match(line)
        m_ip = NMAP_REPORT_IP_RE.match(line)
        if m_host or m_ip:
            if current_ip:
                hosts.append(LanHost(ip=current_ip, mac="", vendor="-", source="nmap", state="UP", hostname=current_host))
            if m_host:
                current_host = m_host.group(1).strip()
                current_ip = m_host.group(2)
            else:
                current_host = ""
                current_ip = m_ip.group(1)  # type: ignore[union-attr]
            continue

        mac_m = NMAP_MAC_RE.match(line)
        if mac_m and current_ip:
            mac = mac_m.group(1).upper()
            vendor = (mac_m.group(2) or "").strip() or lookup_vendor(mac, max_len=20)
            hosts.append(
                LanHost(
                    ip=current_ip,
                    mac=mac,
                    vendor=vendor,
                    source="nmap",
                    state="UP",
                    hostname=current_host,
                )
            )
            current_ip = ""
            current_host = ""

    if current_ip:
        hosts.append(LanHost(ip=current_ip, mac="", vendor="-", source="nmap", state="UP", hostname=current_host))
    return _sort_hosts(hosts)


def parse_arp_scan_output(raw_text: str) -> list[LanHost]:
    """Разбирает вывод `arp-scan` в список устройств LAN."""
    hosts: list[LanHost] = []
    for raw_line in raw_text.splitlines():
        m = ARPSCAN_LINE_RE.match(raw_line.strip())
        if not m:
            continue
        ip_addr, mac, vendor_raw = m.group(1), m.group(2).upper(), m.group(3).strip()
        vendor = vendor_raw if vendor_raw and "unknown" not in vendor_raw.lower() else lookup_vendor(mac, max_len=20)
        hosts.append(LanHost(ip=ip_addr, mac=mac, vendor=vendor[:22], source="arp-scan", state="UP"))
    return _sort_hosts(hosts)


def parse_netdiscover_output(raw_text: str) -> list[LanHost]:
    """Разбирает вывод `netdiscover -P -N` в список устройств LAN."""
    hosts: list[LanHost] = []
    for raw_line in raw_text.splitlines():
        m = NETDISC_LINE_RE.match(raw_line)
        if not m:
            continue
        ip_addr, mac, vendor_raw = m.group(1), m.group(2).upper(), m.group(4).strip()
        vendor = vendor_raw or lookup_vendor(mac, max_len=20)
        hosts.append(LanHost(ip=ip_addr, mac=mac, vendor=vendor[:22], source="netdiscover", state="UP"))
    return _sort_hosts(hosts)


def parse_ip_neigh_output(raw_text: str) -> list[LanHost]:
    """Разбирает вывод `ip -4 neigh show` в список известных ARP-записей."""
    hosts: list[LanHost] = []
    for raw_line in raw_text.splitlines():
        parts = raw_line.strip().split()
        if not parts:
            continue
        ip_addr = parts[0]
        try:
            ipaddress.IPv4Address(ip_addr)
        except ValueError:
            continue
        mac = ""
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            if idx + 1 < len(parts) and is_valid_mac(parts[idx + 1]):
                mac = parts[idx + 1].upper()
        state = parts[-1] if parts else ""
        if not mac and state == "FAILED":
            continue
        vendor = lookup_vendor(mac, max_len=20) if mac else "-"
        hosts.append(LanHost(ip=ip_addr, mac=mac, vendor=vendor, source="ip-neigh", state=state))
    return _sort_hosts(hosts)


def _sort_hosts(hosts: list[LanHost]) -> list[LanHost]:
    """Дедуплицирует и сортирует обнаруженные хосты по IPv4-адресу."""
    merged: dict[str, LanHost] = {}
    for h in hosts:
        prev = merged.get(h.ip)
        if prev is None:
            merged[h.ip] = h
            continue
        mac = prev.mac or h.mac
        vendor = prev.vendor if prev.vendor not in {"", "-", "Unknown"} else (h.vendor or prev.vendor)
        hostname = prev.hostname or h.hostname
        source = prev.source if prev.source == h.source or h.source == "ip-neigh" else f"{prev.source}+{h.source}"
        state = prev.state or h.state
        merged[h.ip] = replace(prev, mac=mac, vendor=vendor, hostname=hostname, source=source, state=state)
    return sorted(merged.values(), key=lambda h: ipaddress.IPv4Address(h.ip))


def enrich_hosts(
    hosts: list[LanHost],
    gateway_ip: str = "",
    resolve_dns: bool = False,
) -> list[LanHost]:
    """Обогащает список устройств: определяет hostname, шлюз, random MAC и тип устройства."""
    enriched: list[LanHost] = []
    for h in _sort_hosts(hosts):
        hostname = h.hostname
        if resolve_dns and not hostname:
            hostname = _resolve_hostname_ptr(h.ip)
        is_gw = bool(gateway_ip and h.ip == gateway_ip)
        rand_mac = bool(h.mac and is_locally_administered_mac(h.mac))
        vendor = h.vendor if h.vendor and h.vendor != "-" else (lookup_vendor(h.mac, max_len=22) if h.mac else "-")
        dev_type = classify_device_type(
            h.mac,
            vendor=vendor,
            hostname=hostname,
            ip=h.ip,
            is_gateway=is_gw,
        )
        enriched.append(
            replace(
                h,
                vendor=vendor,
                hostname=hostname,
                device_type=dev_type,
                is_gateway=is_gw,
                randomized_mac=rand_mac,
            )
        )
    return enriched


def read_local_arp_cache(iface: str = "") -> list[LanHost]:
    """Читает локальный ARP-кеш ядра (`ip -4 neigh show`) без отправки пакетов."""
    if not shutil.which("ip"):
        return []
    cmd = ["ip", "-4", "neigh", "show"]
    if iface and is_valid_iface_name(iface):
        cmd.extend(["dev", iface])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        return parse_ip_neigh_output(proc.stdout)
    except (subprocess.SubprocessError, OSError):
        return []


def run_nmap_arp_scan(iface: str, subnet: str) -> list[LanHost]:
    """Запускает `nmap -sn -PR -e <iface> <subnet>` для ARP-обнаружения хостов."""
    if not shutil.which("nmap"):
        print(pick("[!] Утилита nmap не найдена.", "[!] nmap utility not found."))
        return []
    cmd = _with_priv(["nmap", "-sn", "-PR", "-e", iface, subnet])
    _, out, err = run_interruptible_scan(
        cmd,
        duration_sec=45,
        label=pick(f"Nmap ARP-скан ({iface} · {subnet})", f"Nmap ARP scan ({iface} · {subnet})"),
        capture_stdout=True,
    )
    if err.strip() and not out.strip():
        print(style(f"[!] {err.strip()}", YELLOW))
    return parse_nmap_arp_output(out)


def run_arp_scan_tool(iface: str, subnet: str = "") -> list[LanHost]:
    """Запускает `arp-scan -I <iface> --localnet` (или указанную подсеть)."""
    if not shutil.which("arp-scan"):
        print(pick("[!] Утилита arp-scan не найдена.", "[!] arp-scan utility not found."))
        return []
    target_arg = subnet if subnet else "--localnet"
    cmd = _with_priv(["arp-scan", "-I", iface, target_arg])
    _, out, err = run_interruptible_scan(
        cmd,
        duration_sec=20,
        label=pick(f"ARP-Scan ({iface} · {target_arg})", f"ARP-Scan ({iface} · {target_arg})"),
        capture_stdout=True,
    )
    if err.strip() and not out.strip():
        print(style(f"[!] {err.strip()}", YELLOW))
    return parse_arp_scan_output(out)


def run_netdiscover_scan(iface: str, subnet: str = "", passive: bool = False, duration: int = 15) -> list[LanHost]:
    """Запускает `netdiscover` в активном (-P -N) или пассивном (-p -P -N) режиме."""
    if not shutil.which("netdiscover"):
        print(pick("[!] Утилита netdiscover не найдена.", "[!] netdiscover utility not found."))
        return []
    cmd = _with_priv(["netdiscover", "-i", iface, "-P", "-N"])
    if passive:
        cmd.append("-p")
    elif subnet:
        cmd.extend(["-r", subnet])
    _, out, err = run_interruptible_scan(
        cmd,
        duration_sec=duration,
        label=pick(
            f"Netdiscover {'пассивный' if passive else 'активный'} ({iface})",
            f"Netdiscover {'passive' if passive else 'active'} ({iface})",
        ),
        capture_stdout=True,
    )
    if err.strip() and not out.strip():
        print(style(f"[!] {err.strip()}", YELLOW))
    return parse_netdiscover_output(out)


def run_smart_lan_scan(iface: str, subnet: str) -> list[LanHost]:
    """Комбинированный скан: arp-scan/nmap/netdiscover + ARP-кеш + hostname + классификация устройств."""
    collected: list[LanHost] = []
    if shutil.which("arp-scan"):
        collected.extend(run_arp_scan_tool(iface, subnet))
    if shutil.which("nmap") and subnet:
        collected.extend(run_nmap_arp_scan(iface, subnet))
    if not collected and shutil.which("netdiscover") and subnet:
        collected.extend(run_netdiscover_scan(iface, subnet, passive=False, duration=12))
    collected.extend(read_local_arp_cache(iface))

    gw_ip = detect_default_gateway_ip(iface)
    return enrich_hosts(collected, gateway_ip=gw_ip, resolve_dns=True)


def print_lan_hosts_table(hosts: list[LanHost]) -> None:
    """Выводит подробную таблицу обнаруженных устройств (IP, Hostname, MAC, Вендор, Тип)."""
    if not hosts:
        print(pick("[!] Устройства в локальной сети не обнаружены.", "[!] No LAN devices discovered."))
        return

    print(style(pick("\nОбнаруженные устройства в сети:", "\nDiscovered LAN Devices:"), WHITE))
    print(
        f"{'#':<3} {'IP':<16} {'Hostname':<20} {'MAC':<18} "
        f"{pick('Вендор', 'Vendor'):<20} {pick('Тип устройства', 'Device Type'):<22} {pick('Статус', 'State')}"
    )
    print("-" * 112)
    for idx, host in enumerate(hosts, start=1):
        mac_str = host.mac or "-"
        hname = (host.hostname or "-")[:19]
        dtype = host.device_type or classify_device_type(mac_str, host.vendor, host.hostname, host.ip, host.is_gateway)
        gw_tag = " [GW]" if host.is_gateway else ""
        state_txt = f"{host.state}{gw_tag}".strip()
        print(
            f"{idx:<3} {host.ip:<16} {hname:<20} {mac_str:<18} "
            f"{host.vendor[:19]:<20} {dtype[:21]:<22} {state_txt}"
        )


def _print_device_details(host: LanHost) -> None:
    """Показывает подробную карточку выбранного устройства из таблицы."""
    mac_kind = (
        pick("Локальный / Случайный (Randomized)", "Locally Administered / Randomized")
        if host.randomized_mac
        else pick("Постоянный OUI производителя", "Hardware Manufacturer OUI")
    )
    rows = [
        f"{style('IP        :', WHITE)} {host.ip}" + ("  [DEFAULT GATEWAY]" if host.is_gateway else ""),
        f"{style('Hostname  :', WHITE)} {host.hostname or '-'}",
        f"{style('MAC       :', WHITE)} {host.mac or '-'} ({mac_kind})",
        f"{style(pick('Вендор    :', 'Vendor    :'), WHITE)} {host.vendor or '-'}",
        f"{style(pick('Тип       :', 'Type      :'), WHITE)} {host.device_type or '-'}",
        f"{style(pick('Источник  :', 'Source    :'), WHITE)} {host.source}",
        f"{style(pick('Состояние :', 'State     :'), WHITE)} {host.state or '-'}",
    ]
    print()
    print_box(pick(f"КАРТОЧКА УСТРОЙСТВА · {host.ip}", f"DEVICE PROFILE · {host.ip}"), rows, width=74, border_color=CYAN)


def _save_lan_report(hosts: list[LanHost], iface: str, subnet: str, reports_dir_name: str) -> Path:
    """Сохраняет список обнаруженных устройств с расширенной информацией в JSON-отчёт."""
    reports_dir = ensure_dir(reports_dir_name)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = reports_dir / f"lan_devices_{stamp}.json"
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "interface": iface,
        "subnet": subnet,
        "count": len(hosts),
        "hosts": [asdict(h) for h in hosts],
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path


def main() -> None:
    """Интерактивное меню поиска и идентификации устройств в подключённой сети (ARP)."""
    print_gradient_banner(BANNER, pick(
        "Скан и идентификация устройств в сети (IP, Hostname, MAC, Вендор, Тип)",
        "LAN Device Discovery & Identification (IP, Hostname, MAC, Vendor, Role)",
    ))
    config = load_config()
    ifaces = detect_ipv4_interfaces()

    if ifaces:
        print(style(pick("Активные интерфейсы с IPv4:", "Active IPv4 interfaces:"), WHITE))
        for idx, item in enumerate(ifaces, start=1):
            print(f"  [{idx}] {item.name} — IP={item.ip}, {pick('подсеть', 'subnet')}={item.cidr}")
        print()

    default_iface = ifaces[0].name if ifaces else "wlan0"
    default_subnet = ifaces[0].cidr if ifaces else "192.168.0.0/24"

    raw_iface = prompt_with_default(pick(
        "Интерфейс (номер из списка или имя)",
        "Interface (number from list or name)",
    ), "1" if ifaces else default_iface)
    if raw_iface.isdigit() and ifaces:
        picked_idx = parse_int_in_range(raw_iface, 1, len(ifaces))
        if picked_idx is not None:
            iface = ifaces[picked_idx - 1].name
            default_subnet = ifaces[picked_idx - 1].cidr
        else:
            print(pick("[!] Неверный номер интерфейса.", "[!] Invalid interface number."))
            return
    else:
        iface = raw_iface
        if not is_valid_iface_name(iface):
            print(pick("[!] Некорректное имя интерфейса.", "[!] Invalid interface name."))
            return

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Умный комбо-скан (arp-scan/nmap + ARP-кеш + hostname + тип устр.)', 'Smart combo scan (arp-scan/nmap + ARP cache + hostname + device role)')}",
        f"{style('[2]', MAGENTA)}  {pick('Nmap ARP-скан (nmap -sn -PR -e iface subnet)', 'Nmap ARP scan (nmap -sn -PR -e iface subnet)')}",
        f"{style('[3]', MAGENTA)}  {pick('ARP-Scan (arp-scan -I iface --localnet)', 'ARP-Scan (arp-scan -I iface --localnet)')}",
        f"{style('[4]', MAGENTA)}  {pick('Netdiscover — активный режим (-r subnet)', 'Netdiscover — active mode (-r subnet)')}",
        f"{style('[5]', MAGENTA)}  {pick('Netdiscover — пассивный режим (-p, без отправки пакетов)', 'Netdiscover — passive mode (-p, silent listen)')}",
        f"{style('[6]', MAGENTA)}  {pick('Локальный ARP-кеш ОС (ip neigh, мгновенно и без root)', 'OS ARP cache (ip neigh, instant & no root)')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print()
    print_box(pick("ПОИСК И ОПРЕДЕЛЕНИЕ УСТРОЙСТВ (ARP)", "LAN DEVICE DISCOVERY & PROFILING"), rows, width=78, border_color=CYAN)
    choice = input(style(pick("\n❯ Выберите способ [1]: ", "\n❯ Select method [1]: "), CYAN)).strip() or "1"
    if choice == "0":
        return

    subnet = default_subnet
    hosts: list[LanHost] = []

    if choice in {"1", "2", "4"}:
        subnet = prompt_with_default(pick("Целевая подсеть (CIDR)", "Target subnet (CIDR)"), default_subnet)
        if not is_valid_cidr(subnet):
            print(pick("[!] Неверный формат подсети (ожидается например 192.168.0.0/24).", "[!] Invalid subnet format (expected e.g. 192.168.0.0/24)."))
            return

    gw_ip = detect_default_gateway_ip(iface)
    if choice == "1":
        hosts = run_smart_lan_scan(iface, subnet)
    elif choice == "2":
        hosts = enrich_hosts(run_nmap_arp_scan(iface, subnet), gateway_ip=gw_ip, resolve_dns=True)
    elif choice == "3":
        use_local = prompt_with_default(pick("Сканировать --localnet (l) или ввести подсеть", "Scan --localnet (l) or enter CIDR subnet"), "l").lower()
        sub = "" if use_local in {"l", "localnet"} else use_local
        if sub and not is_valid_cidr(sub):
            print(pick("[!] Неверный формат подсети.", "[!] Invalid subnet format."))
            return
        hosts = enrich_hosts(run_arp_scan_tool(iface, sub), gateway_ip=gw_ip, resolve_dns=True)
    elif choice == "4":
        hosts = enrich_hosts(run_netdiscover_scan(iface, subnet, passive=False, duration=15), gateway_ip=gw_ip, resolve_dns=True)
    elif choice == "5":
        raw_dur = prompt_with_default(pick("Длительность пассивного прослушивания (сек)", "Passive listen duration (sec)"), "15")
        dur = parse_int_in_range(raw_dur, 5, 300) or 15
        hosts = enrich_hosts(run_netdiscover_scan(iface, passive=True, duration=dur), gateway_ip=gw_ip, resolve_dns=True)
    elif choice == "6":
        hosts = enrich_hosts(read_local_arp_cache(iface), gateway_ip=gw_ip, resolve_dns=True)
    else:
        print(pick("[!] Неверный выбор.", "[!] Invalid choice."))
        return

    print_lan_hosts_table(hosts)
    if not hosts:
        return

    report_path = _save_lan_report(hosts, iface, subnet, str(config.get("reports_dir", "reports")))
    print(style(pick(
        f"\n[+] Найдено устройств: {len(hosts)}. Отчёт сохранён: {report_path}",
        f"\n[+] Devices found: {len(hosts)}. Report saved: {report_path}",
    ), GREEN))

    while True:
        raw_pick = input(pick(
            f"\nПосмотреть карточку устройства по № (1-{len(hosts)}, Enter=дальше): ",
            f"\nInspect device profile by # (1-{len(hosts)}, Enter=continue): ",
        )).strip()
        if not raw_pick or raw_pick == "0":
            break
        idx = parse_int_in_range(raw_pick, 1, len(hosts))
        if idx is None:
            print(pick("[!] Неверный номер устройства.", "[!] Invalid device number."))
            continue
        _print_device_details(hosts[idx - 1])


if __name__ == "__main__":
    main()
