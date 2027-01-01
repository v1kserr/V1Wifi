"""Определение производителя (OUI / Vendor) по MAC-адресу."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from v1wifi.i18n import pick

# Пути к системным базам OUI в порядке приоритета (быстрые компактные файлы — первыми)
OUI_CANDIDATE_PATHS: tuple[Path, ...] = (
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/share/hwdata/oui.txt"),
    Path("/usr/share/ieee-data/oui.txt"),
    Path("/etc/aircrack-ng/airodump-ng-oui.txt"),
    Path("/usr/share/wireshark/manuf"),
)

# Резервный встроенный словарь распространённых производителей Wi-Fi (на случай отсутствия системных баз)
BUILTIN_OUI: dict[str, str] = {
    "001A2B": "Ayecom",
    "0014BF": "Cisco-Linksys",
    "00259C": "Cisco-Linksys",
    "18D6C7": "TP-Link",
    "50C7BF": "TP-Link",
    "C025E9": "TP-Link",
    "E8DE27": "TP-Link",
    "50FF20": "Keenetic",
    "E4186B": "Keenetic",
    "04BF6D": "ZyXEL",
    "2C4D54": "ASUSTek",
    "B06EBF": "ASUSTek",
    "647002": "TP-Link",
    "7C8BCA": "TP-Link",
    "F4F26D": "TP-Link",
    "C83A35": "Tenda",
    "0495E6": "Tenda",
    "482254": "Xiaomi",
    "640980": "Xiaomi",
    "7811DC": "Xiaomi",
    "B827EB": "Raspberry Pi",
    "DC4A3E": "HP",
    "3C5AB4": "Google",
    "A483E7": "Apple",
    "F01898": "Apple",
    "001B63": "Apple",
    "000C29": "VMware",
    "080027": "VirtualBox",
    "34E6AD": "Intel",
    "8C8CAA": "Intel",
    "24DF6A": "Samsung",
    "CC07AB": "Samsung",
    "D83ADD": "Raspberry Pi",
    "240AC4": "Espressif",
    "641666": "Nest",
    "D4CA6D": "MikroTik",
}

OUI_BASE16_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")
NMAP_OUI_RE = re.compile(r"^([0-9A-Fa-f]{6})\s+(.+)$")
MANUF_OUI_RE = re.compile(r"^([0-9A-Fa-f]{2}[:\-][0-9A-Fa-f]{2}[:\-][0-9A-Fa-f]{2})\s+(\S+)(?:\s+(.+))?$")


@lru_cache(maxsize=1)
def load_oui_database() -> dict[str, str]:
    """Загружает и кеширует словарь OUI (первые 6 hex-символов MAC -> производитель)."""
    db = dict(BUILTIN_OUI)

    for path in OUI_CANDIDATE_PATHS:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        parsed_count = 0
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if path.name == "nmap-mac-prefixes":
                m = NMAP_OUI_RE.match(line)
                if m:
                    db[m.group(1).upper()] = m.group(2).strip()
                    parsed_count += 1
            elif path.name == "manuf":
                m = MANUF_OUI_RE.match(line)
                if m:
                    prefix = m.group(1).replace(":", "").replace("-", "").upper()
                    vendor = (m.group(3) or m.group(2)).strip()
                    db[prefix] = vendor
                    parsed_count += 1
            else:
                m = OUI_BASE16_RE.match(line)
                if m:
                    db[m.group(1).upper()] = m.group(2).strip()
                    parsed_count += 1

        if parsed_count > 100:
            break

    return db


def normalize_oui_prefix(mac: str) -> str:
    """Извлекает 6 hex-символов OUI-префикса из MAC-адреса."""
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac)
    return cleaned[:6].upper()


def is_locally_administered_mac(mac: str) -> bool:
    """Проверяет бит локально администрируемого (рандомизированного) MAC-адреса."""
    prefix = normalize_oui_prefix(mac)
    if len(prefix) < 2:
        return False
    first_octet = int(prefix[:2], 16)
    return bool(first_octet & 0x02)


def lookup_vendor(mac: str, max_len: int = 20) -> str:
    """Возвращает название производителя по MAC или метку рандомизированного MAC."""
    prefix = normalize_oui_prefix(mac)
    if len(prefix) < 6:
        return "-"

    vendor = load_oui_database().get(prefix)
    if vendor:
        return vendor[:max_len]

    if is_locally_administered_mac(mac):
        return "Random/Local MAC"
    return "Unknown"


def classify_device_type(
    mac: str,
    vendor: str = "",
    hostname: str = "",
    ip: str = "",
    is_gateway: bool = False,
) -> str:
    """Определяет предполагаемый тип/роль устройства по MAC, вендору, hostname и IP."""
    v = (vendor or lookup_vendor(mac, max_len=32)).lower()
    h = (hostname or "").lower()

    if is_gateway:
        return pick("Роутер / Шлюз", "Router / Gateway")

    if any(k in h for k in ("iphone", "ipad", "ipod")):
        return pick("Смартфон Apple", "Apple Mobile")
    if any(k in h for k in ("macbook", "imac", "macmini", "mac-studio")):
        return pick("Компьютер Mac", "Apple Mac")
    if any(k in h for k in ("android", "galaxy", "redmi", "poco", "xiaomi", "pixel", "oneplus")):
        return pick("Смартфон Android", "Android Phone")
    if any(k in h for k in ("bravia", "tizen", "webos", "smarttv", "appletv", "chromecast")):
        return "Smart TV / Media"
    if any(k in h for k in ("printer", "epson", "canon", "brother", "hp-print", "laserjet")):
        return pick("Принтер", "Printer")

    router_vendors = ("keenetic", "tp-link", "mikrotik", "ubiquiti", "zyxel", "tenda", "d-link", "netgear", "cisco", "ayecom")
    if any(rv in v for rv in router_vendors) or ip.endswith(".1") or ip.endswith(".254"):
        return pick("Сетевое устр. / AP", "Router / AP")

    if "apple" in v:
        return pick("Устройство Apple", "Apple Device")
    if any(mv in v for mv in ("samsung", "xiaomi", "huawei", "oneplus", "google", "realme", "oppo", "vivo", "motorola")):
        return pick("Смартфон / Планшет", "Phone / Tablet")
    if any(iv in v for iv in ("raspberry", "espressif", "tuya", "shelly", "sonoff", "nest", "hikvision", "dahua")):
        return pick("IoT / Умный дом", "IoT / Smart Home")
    if any(vm in v for vm in ("vmware", "virtualbox", "qemu", "hyper-v")):
        return pick("Виртуальная машина", "Virtual Machine")
    if any(pc in v for pc in ("intel", "dell", "lenovo", "hp", "hewlett", "asustek", "asus", "acer", "msi", "realtek", "gigabyte")):
        return pick("ПК / Ноутбук", "PC / Laptop")

    if is_locally_administered_mac(mac) or "random/local" in v:
        return pick("Смартфон (Random MAC)", "Mobile (Random MAC)")

    return pick("Устройство сети", "Network Device")
