"""Общее ядро V1Wifi: конфиг, автопоиск адаптера, автовключение monitor, скан и выбор сетей по номеру."""

from __future__ import annotations

import csv
import json
import logging
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from v1wifi.i18n import pick

# Корневая директория проекта (на уровень выше пакета v1wifi)
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
BASH_SCRIPT: Path = PROJECT_ROOT / "bash.sh"
CONFIG_PATH: Path = PROJECT_ROOT / "config.json"

DEFAULT_CONFIG: dict[str, Any] = {
    "default_interface": "",
    "language": "ru",
    "ui_theme": "winter_concrete",
    "auto_select_adapter": True,
    "auto_enable_monitor": True,
    "auto_restore_managed": True,
    "auto_kill_conflicts": False,
    "enable_notifications": True,
    "check_updates_on_startup": True,
    "default_target_bssid": "",
    "default_client_mac": "",
    "default_channel": "",
    "spammer_max_count": 50,
    "deauth_packet_count": 0,
    "scan_band": "bg",
    "quick_scan_seconds": 10,
    "wps_scan_seconds": 15,
    "pixie_timeout_seconds": 45,
    "pixie_tool": "auto",
    "captures_dir": "captures",
    "reports_dir": "reports",
    "log_file": "reports/v1wifi.log",
}

# Интерфейсы, переведённые в режим monitor текущей сессией (для автовозврата в managed при выходе)
_SESSION_MONITOR_IFACES: set[str] = set()
_SESSION_KILLED_SERVICES: bool = False
_LOGGER: logging.Logger | None = None

VALID_5GHZ_CHANNELS: frozenset[int] = frozenset({
    32, 36, 40, 44, 48, 52, 56, 60, 64,
    100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165, 169, 173, 177,
})

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")

TOOLS_CATALOG_I18N: tuple[tuple[str, bool, str, str], ...] = (
    ("airmon-ng", True, "Управление режимом мониторинга (aircrack-ng)", "Monitor mode control (aircrack-ng)"),
    ("airodump-ng", True, "Сканирование Wi-Fi сетей и захват пакетов (aircrack-ng)", "Wi-Fi scanning & packet capture (aircrack-ng)"),
    ("aireplay-ng", True, "Отправка кадров деаутентификации и тест инъекции (aircrack-ng)", "Deauth injection & packet injection test (aircrack-ng)"),
    ("airbase-ng", True, "Создание тестовых точек доступа (aircrack-ng)", "Test Access Point / Rogue AP creation (aircrack-ng)"),
    ("iw", True, "Просмотр и настройка беспроводных интерфейсов", "Wireless interface inspection & configuration"),
    ("iwconfig", False, "Устаревшая утилита настройки Wi-Fi (wireless_tools)", "Legacy Wi-Fi config utility (wireless_tools)"),
    ("wash", False, "Поиск сетей с включённым WPS (reaver)", "WPS-enabled network discovery (reaver)"),
    ("reaver", False, "Аудит WPS и проверка Pixie Dust (-K 1)", "WPS audit & Pixie Dust check (-K 1)"),
    ("bully", False, "Альтернативный аудит WPS / Pixie Dust (-d)", "Alternative WPS / Pixie Dust audit (-d)"),
    ("pixiewps", False, "Офлайн-подбор WPS PIN по уязвимости Pixie Dust", "Offline WPS PIN recovery via Pixie Dust"),
    ("macchanger", False, "Смена MAC-адреса сетевого интерфейса", "Network interface MAC spoofing"),
    ("rfkill", False, "Проверка аппаратной/программной блокировки радиомодулей", "Hardware/software RF switch check"),
    ("hcxdumptool", False, "Продвинутый захват PMKID/EAPOL фреймов", "Advanced PMKID/EAPOL capture"),
    ("nmap", False, "ARP-обнаружение устройств в подключённой сети (-sn -PR)", "LAN host discovery via ARP (-sn -PR)"),
    ("arp-scan", False, "Быстрое L2 ARP-сканирование локальной подсети", "Fast L2 ARP network discovery"),
    ("netdiscover", False, "Активный и пассивный (-p) поиск хостов в сети по ARP", "Active & passive (-p) ARP host discovery"),
)

TOOLS_CATALOG: tuple[tuple[str, bool, str], ...] = tuple(
    (name, req, desc_ru) for name, req, desc_ru, _ in TOOLS_CATALOG_I18N
)


@dataclass(frozen=True)
class WirelessInterface:
    """Описание обнаруженного беспроводного сетевого интерфейса."""

    name: str
    mode: str = "unknown"
    mac: str = ""
    channel: str = ""
    driver: str = ""
    is_usb: bool = False


@dataclass(frozen=True)
class PhyCapabilities:
    """Аппаратные возможности беспроводного чипа из `iw phy`."""

    phy_name: str
    supports_monitor: bool | None = None
    supports_2ghz: bool = True
    supports_5ghz: bool = False
    supports_6ghz: bool = False


@dataclass(frozen=True)
class WifiClient:
    """Клиентская станция, обнаруженная во время сканирования эфира."""

    mac: str
    power: int
    packets: int
    bssid: str
    probed_essids: tuple[str, ...] = ()


@dataclass
class WifiNetwork:
    """Точка доступа Wi-Fi, полученная из CSV-отчёта airodump-ng."""

    bssid: str
    channel: str
    power: int
    privacy: str
    cipher: str
    auth: str
    beacons: int
    essid: str
    clients: list[WifiClient] = field(default_factory=list)


def load_config(config_path: Path = CONFIG_PATH) -> dict[str, Any]:
    """Загружает конфигурацию из config.json и дополняет её значениями по умолчанию."""
    merged = dict(DEFAULT_CONFIG)
    if not config_path.is_file():
        return merged

    try:
        with config_path.open("r", encoding="utf-8") as fh:
            user_data = json.load(fh)
        if isinstance(user_data, dict):
            merged.update(user_data)
    except (OSError, json.JSONDecodeError) as exc:
        print(pick(
            f"[!] Предупреждение: не удалось прочитать {config_path.name}: {exc}",
            f"[!] Warning: failed to read {config_path.name}: {exc}",
        ))

    return merged


def save_config(config: dict[str, Any], config_path: Path = CONFIG_PATH) -> bool:
    """Сохраняет конфигурацию в JSON-файл."""
    merged = dict(DEFAULT_CONFIG)
    merged.update(config)
    try:
        config_path.write_text(
            json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        get_logger().info("Config updated: %s", config_path.name)
        return True
    except OSError as exc:
        print(pick(
            f"[!] Не удалось сохранить {config_path.name}: {exc}",
            f"[!] Failed to save {config_path.name}: {exc}",
        ))
        return False


def send_desktop_notification(title: str, body: str, urgency: str = "normal") -> bool:
    """Отправляет desktop-уведомление через notify-send при наличии графической сессии."""
    cfg = load_config()
    if not cfg.get("enable_notifications", True):
        return False
    if not shutil.which("notify-send"):
        return False
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False

    try:
        subprocess.run(
            ["notify-send", "-u", urgency, "-a", "V1Wifi", title, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
        return True
    except (subprocess.SubprocessError, OSError):
        return False


def is_root() -> bool:
    """Возвращает True, если скрипт запущен с правами суперпользователя (UID 0)."""
    return os.geteuid() == 0


def ensure_dir(path_str: str) -> Path:
    """Создаёт директорию относительно корня проекта (если не абсолютная) и возвращает Path."""
    target = Path(path_str)
    if not target.is_absolute():
        target = PROJECT_ROOT / target
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_logger() -> logging.Logger:
    """Возвращает настроенный файловый логгер проекта (пишет в reports/v1wifi.log)."""
    global _LOGGER
    if _LOGGER is not None:
        return _LOGGER

    logger = logging.getLogger("v1wifi")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if not logger.handlers:
        cfg = load_config()
        raw_log = str(cfg.get("log_file", "reports/v1wifi.log"))
        log_path = Path(raw_log)
        if not log_path.is_absolute():
            log_path = PROJECT_ROOT / log_path
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(
                log_path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(
                logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
            )
            logger.addHandler(handler)
        except OSError:
            logger.addHandler(logging.NullHandler())

    _LOGGER = logger
    return logger


def is_valid_mac(mac: str) -> bool:
    """Проверяет формат MAC-адреса (AA:BB:CC:DD:EE:FF)."""
    return bool(MAC_RE.fullmatch(mac.strip()))


def is_valid_iface_name(name: str) -> bool:
    """Проверяет корректность имени сетевого интерфейса."""
    return bool(IFACE_RE.fullmatch(name.strip()))


def is_valid_channel(channel: str) -> bool:
    """Проверяет номер канала Wi-Fi (2.4 ГГц: 1-14 или стандартные 5 ГГц)."""
    raw = channel.strip()
    if not raw.isdigit():
        return False
    num = int(raw)
    return 1 <= num <= 14 or num in VALID_5GHZ_CHANNELS


def parse_int_in_range(raw: str, min_val: int, max_val: int) -> int | None:
    """Преобразует строку в целое число в диапазоне [min_val, max_val]."""
    cleaned = raw.strip()
    if not cleaned.isdigit():
        return None
    val = int(cleaned)
    return val if min_val <= val <= max_val else None


def prompt_with_default(prompt_text: str, default: str = "") -> str:
    """Запрашивает ввод у пользователя с подстановкой значения по умолчанию."""
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt_text}{suffix}: ").strip()
    return value or default


def check_dependencies() -> list[tuple[str, bool, bool, str]]:
    """Возвращает список (имя, обязателен, найден, описание) для системных инструментов."""
    return [
        (name, required, shutil.which(name) is not None, pick(desc_ru, desc_en))
        for name, required, desc_ru, desc_en in TOOLS_CATALOG_I18N
    ]


def _read_driver_and_usb(iface: str) -> tuple[str, bool]:
    """Определяет драйвер и признак USB-подключения адаптера через sysfs."""
    driver = ""
    is_usb = False
    device_dir = Path(f"/sys/class/net/{iface}/device")

    try:
        resolved = str(device_dir.resolve())
        is_usb = "/usb" in resolved.lower()
    except OSError:
        pass

    uevent_path = device_dir / "uevent"
    if uevent_path.is_file():
        try:
            for line in uevent_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("DRIVER="):
                    driver = line.split("=", 1)[1].strip()
                    break
        except OSError:
            pass

    return driver, is_usb


def parse_iw_phy_info(phy_name: str, raw_text: str) -> PhyCapabilities:
    """Разбирает вывод `iw phy <phy> info` в структуру аппаратных возможностей."""
    if not raw_text.strip():
        return PhyCapabilities(phy_name=phy_name)

    in_modes = False
    supports_monitor = False
    supports_2ghz = False
    supports_5ghz = False
    supports_6ghz = False

    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("Supported interface modes:"):
            in_modes = True
            continue
        if in_modes:
            if stripped.startswith("*"):
                if stripped.lstrip("* ").strip() == "monitor":
                    supports_monitor = True
            elif stripped and not raw_line.startswith("\t\t"):
                in_modes = False

        if stripped.startswith("Band "):
            # В выводах iw: Band 1 часто 2.4 ГГц, Band 2 — 5 ГГц, но точнее проверять частоты MHz ниже
            continue
        if " MHz [" in stripped:
            freq_token = stripped.lstrip("* ").split()[0]
            try:
                mhz = int(float(freq_token))
            except ValueError:
                continue
            if 2400 <= mhz <= 2500:
                supports_2ghz = True
            elif 4900 <= mhz <= 5900:
                supports_5ghz = True
            elif 5925 <= mhz <= 7125:
                supports_6ghz = True

    return PhyCapabilities(
        phy_name=phy_name,
        supports_monitor=supports_monitor,
        supports_2ghz=supports_2ghz,
        supports_5ghz=supports_5ghz,
        supports_6ghz=supports_6ghz,
    )


def get_phy_capabilities(iface_name: str) -> PhyCapabilities | None:
    """Определяет phy-устройство интерфейса и читает его возможности через `iw phy`."""
    phy_name = ""
    phy_file = Path(f"/sys/class/net/{iface_name}/phy80211/name")
    if phy_file.is_file():
        try:
            phy_name = phy_file.read_text(encoding="utf-8", errors="ignore").strip()
        except OSError:
            pass

    if not phy_name or not shutil.which("iw"):
        return None

    try:
        proc = subprocess.run(
            ["iw", "phy", phy_name, "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if not proc.stdout.strip():
            return None
        return parse_iw_phy_info(phy_name, proc.stdout)
    except (subprocess.SubprocessError, OSError):
        return None


def warn_if_unsupported_band(iface_name: str, band: str) -> None:
    """Предупреждает пользователя, если выбранный диапазон 5 ГГц не поддерживается адаптером."""
    if band not in {"a", "abg"}:
        return
    caps = get_phy_capabilities(iface_name)
    if caps is not None and not caps.supports_5ghz:
        print(pick(
            f"[!] Предупреждение: адаптер {iface_name} ({caps.phy_name}) не поддерживает диапазон 5 ГГц.",
            f"[!] Warning: adapter {iface_name} ({caps.phy_name}) does not support 5 GHz band.",
        ))


def list_wireless_interfaces() -> list[WirelessInterface]:
    """Определяет все доступные Wi-Fi адаптеры через `iw dev` или sysfs."""
    interfaces: list[WirelessInterface] = []

    if shutil.which("iw"):
        try:
            proc = subprocess.run(
                ["iw", "dev"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            current: dict[str, str] | None = None
            for raw_line in proc.stdout.splitlines():
                line = raw_line.strip()
                if line.startswith("Interface "):
                    if current and current.get("name"):
                        iface_name = current["name"]
                        driver, is_usb = _read_driver_and_usb(iface_name)
                        interfaces.append(
                            WirelessInterface(
                                name=iface_name,
                                mode=current.get("type", "unknown"),
                                mac=current.get("addr", ""),
                                channel=current.get("channel", ""),
                                driver=driver,
                                is_usb=is_usb,
                            )
                        )
                    current = {"name": line.split()[1]}
                elif current is not None:
                    if line.startswith("type "):
                        current["type"] = line.split()[1]
                    elif line.startswith("addr "):
                        current["addr"] = line.split()[1]
                    elif line.startswith("channel "):
                        current["channel"] = line.split()[1]

            if current and current.get("name"):
                iface_name = current["name"]
                driver, is_usb = _read_driver_and_usb(iface_name)
                interfaces.append(
                    WirelessInterface(
                        name=iface_name,
                        mode=current.get("type", "unknown"),
                        mac=current.get("addr", ""),
                        channel=current.get("channel", ""),
                        driver=driver,
                        is_usb=is_usb,
                    )
                )
        except (subprocess.SubprocessError, OSError):
            pass

    if interfaces:
        return interfaces

    net_dir = Path("/sys/class/net")
    if net_dir.is_dir():
        for entry in sorted(net_dir.iterdir()):
            if (entry / "wireless").exists():
                driver, is_usb = _read_driver_and_usb(entry.name)
                interfaces.append(
                    WirelessInterface(
                        name=entry.name,
                        mode="unknown",
                        driver=driver,
                        is_usb=is_usb,
                    )
                )
    return interfaces


def build_bash_command(func_name: str, *args: str) -> list[str]:
    """Формирует команду запуска функции из bash.sh (добавляет sudo, если не root)."""
    cmd = ["bash", str(BASH_SCRIPT), func_name, *args]
    if not is_root():
        cmd.insert(0, "sudo")
    return cmd


def run_bash(func_name: str, *args: str, quiet: bool = False) -> int:
    """Выполняет функцию из bash.sh с обработкой Ctrl+C и ошибок."""
    if not BASH_SCRIPT.is_file():
        print(pick(f"[!] Не найден файл скрипта: {BASH_SCRIPT}", f"[!] Script not found: {BASH_SCRIPT}"))
        return 1

    cmd = build_bash_command(func_name, *args)
    if not quiet:
        print(pick("\nЗапуск...", "\nStarting..."))
    get_logger().info("run_bash: %s %s", func_name, " ".join(args))
    if func_name == "monitor" and args and args[0] in {"3", "kill"}:
        global _SESSION_KILLED_SERVICES
        _SESSION_KILLED_SERVICES = True
    try:
        completed = subprocess.run(cmd, check=True)
        return completed.returncode
    except KeyboardInterrupt:
        get_logger().info("run_bash interrupted by user: %s", func_name)
        print(pick("\nОстановлено пользователем.", "\nStopped by user."))
        return 0
    except subprocess.CalledProcessError as exc:
        get_logger().warning("run_bash failed (%s): exit=%s", func_name, exc.returncode)
        print(pick(f"\n[!] Скрипт завершился с кодом ошибки: {exc.returncode}", f"\n[!] Script exited with error code: {exc.returncode}"))
        return exc.returncode


def _pick_preferred_interface(
    interfaces: list[WirelessInterface],
    config_default: str = "",
    prefer_monitor: bool | None = True,
) -> WirelessInterface | None:
    """Выбирает наиболее подходящий адаптер (сначала monitor/config/USB, затем остальные)."""
    if not interfaces:
        return None

    if config_default:
        for iface in interfaces:
            if iface.name == config_default:
                return iface

    def score(iface: WirelessInterface) -> tuple[int, int, str]:
        """Ранжирует адаптер по приоритету: целевой режим -> USB-интерфейс -> имя."""
        mode_score = 0
        if prefer_monitor is True and iface.mode == "monitor":
            mode_score = 2
        elif prefer_monitor is False and iface.mode == "managed":
            mode_score = 2
        usb_score = 1 if iface.is_usb else 0
        return (mode_score, usb_score, iface.name)

    return max(interfaces, key=score)


def choose_interface(
    prompt: str = "",
    config_default: str = "",
    prefer_monitor: bool | None = None,
    auto_select: bool = False,
) -> str:
    """Определяет доступные адаптеры, при auto_select=True выбирает лучший автоматически."""
    interfaces = list_wireless_interfaces()
    best = _pick_preferred_interface(interfaces, config_default, prefer_monitor)
    prompt_lbl = prompt or pick("Выберите адаптер", "Select adapter")

    if auto_select and best is not None:
        bus_tag = "USB" if best.is_usb else pick("встроенный", "internal")
        print(pick(
            f"[*] Автоопределение адаптера: {best.name} (mode={best.mode}, {bus_tag})",
            f"[*] Auto-detected adapter: {best.name} (mode={best.mode}, {bus_tag})",
        ))
        return best.name

    suggested = best.name if best else config_default.strip()
    if interfaces:
        print(pick("\nДоступные беспроводные адаптеры:", "\nAvailable wireless adapters:"))
        for idx, iface in enumerate(interfaces, start=1):
            bus = "USB" if iface.is_usb else pick("PCI/встроенный", "PCI/internal")
            extra = [f"mode={iface.mode}", bus]
            if iface.mac:
                extra.append(f"mac={iface.mac}")
            if iface.driver:
                extra.append(f"driver={iface.driver}")
            print(f"  [{idx}] {iface.name} ({', '.join(extra)})")

    while True:
        raw = prompt_with_default(f"{prompt_lbl} {pick('(номер или имя)', '(number or name)')}", suggested)
        if raw.isdigit() and interfaces:
            idx = int(raw)
            if 1 <= idx <= len(interfaces):
                return interfaces[idx - 1].name
            print(pick(f"[!] Укажите номер от 1 до {len(interfaces)}.", f"[!] Enter a number from 1 to {len(interfaces)}."))
            continue
        if is_valid_iface_name(raw):
            return raw
        print(pick("[!] Некорректное имя интерфейса.", "[!] Invalid interface name."))


def ensure_monitor_interface(config: dict[str, Any] | None = None) -> str | None:
    """Автоматически определяет Wi-Fi адаптер и при необходимости переводит его в режим monitor."""
    cfg = config or load_config()
    auto_select = bool(cfg.get("auto_select_adapter", True))
    auto_monitor = bool(cfg.get("auto_enable_monitor", True))
    auto_kill = bool(cfg.get("auto_kill_conflicts", False))
    default_iface = str(cfg.get("default_interface", "")).strip()

    interfaces = list_wireless_interfaces()
    if not interfaces:
        print(pick(
            "[!] Беспроводные Wi-Fi адаптеры не обнаружены. Подключите адаптер и повторите попытку.",
            "[!] No wireless Wi-Fi adapters detected. Connect an adapter and retry.",
        ))
        return None

    # Если в config.json явно задан default_interface и он существует — используем его
    if default_iface and any(i.name == default_iface for i in interfaces):
        selected_name = default_iface
    else:
        # Если уже есть интерфейс в режиме monitor — сразу используем его
        already_monitor = [i for i in interfaces if i.mode == "monitor"]
        if already_monitor and (auto_select or len(already_monitor) == 1):
            chosen = _pick_preferred_interface(already_monitor, default_iface, prefer_monitor=True)
            if chosen:
                print(pick(
                    f"[+] Обнаружен активный интерфейс мониторинга: {chosen.name}",
                    f"[+] Active monitor interface detected: {chosen.name}",
                ))
                return chosen.name

        selected_name = choose_interface(
            prompt=pick("Выберите адаптер", "Select adapter"),
            config_default=default_iface,
            prefer_monitor=True,
            auto_select=auto_select,
        )

    current = next((i for i in interfaces if i.name == selected_name), None)
    if current and current.mode == "monitor":
        print(pick(
            f"[+] Интерфейс {selected_name} уже работает в режиме monitor.",
            f"[+] Interface {selected_name} is already in monitor mode.",
        ))
        return selected_name

    if not auto_monitor:
        prompt_mon = pick(
            f"[?] Интерфейс {selected_name} в режиме '{current.mode if current else '?'}'. Включить monitor? (Y/n): ",
            f"[?] Interface {selected_name} is in '{current.mode if current else '?'}' mode. Enable monitor? (Y/n): ",
        )
        answer = input(prompt_mon).strip().lower()
        if answer in {"n", "no", "н", "нет"}:
            return selected_name

    if auto_kill:
        print(pick("[*] Остановка конфликтующих процессов (airmon-ng check kill)...", "[*] Stopping conflicting services (airmon-ng check kill)..."))
        run_bash("monitor", "3", quiet=True)

    print(pick(f"[*] Автоматическое включение режима мониторинга на {selected_name}...", f"[*] Enabling monitor mode on {selected_name}..."))
    rc = run_bash("monitor", "1", selected_name, quiet=True)
    if rc != 0:
        print(pick("[!] Не удалось автоматически включить режим мониторинга.", "[!] Failed to enable monitor mode."))
        return None

    # После airmon-ng start интерфейс может сменить имя (например wlan0 -> wlan0mon)
    updated = list_wireless_interfaces()
    for iface in updated:
        if iface.mode == "monitor" and (iface.name == selected_name or iface.name.startswith(selected_name)):
            _SESSION_MONITOR_IFACES.add(iface.name)
            get_logger().info("Monitor enabled: %s -> %s", selected_name, iface.name)
            print(pick(f"[+] Режим мониторинга активен: {iface.name}", f"[+] Monitor mode active: {iface.name}"))
            return iface.name

    any_monitor = [i for i in updated if i.mode == "monitor"]
    if any_monitor:
        _SESSION_MONITOR_IFACES.add(any_monitor[0].name)
        get_logger().info("Monitor enabled: %s", any_monitor[0].name)
        print(pick(f"[+] Режим мониторинга активен: {any_monitor[0].name}", f"[+] Monitor mode active: {any_monitor[0].name}"))
        return any_monitor[0].name

    print(pick(f"[!] Предупреждение: не удалось подтвердить режим monitor, используется {selected_name}.", f"[!] Warning: could not verify monitor mode, using {selected_name}."))
    return selected_name


def set_monitor_mode(enable: bool, iface_name: str | None = None, config: dict[str, Any] | None = None) -> str | None:
    """Отдельная функция включения (enable=True) или выключения (enable=False) режима мониторинга."""
    cfg = config or load_config()
    interfaces = list_wireless_interfaces()
    if not interfaces and not iface_name:
        print(pick("[!] Беспроводные Wi-Fi адаптеры не обнаружены.", "[!] No wireless Wi-Fi adapters detected."))
        return None

    target = iface_name
    if not target:
        target = choose_interface(
            prompt=pick("Выберите адаптер", "Select adapter"),
            config_default=str(cfg.get("default_interface", "")),
            prefer_monitor=not enable,
            auto_select=bool(cfg.get("auto_select_adapter", True)),
        )

    action = "1" if enable else "2"
    rc = run_bash("monitor", action, target, quiet=True)
    if rc != 0:
        return None

    updated = list_wireless_interfaces()
    desired_mode = "monitor" if enable else "managed"
    for iface in updated:
        if iface.mode == desired_mode and (iface.name == target or target.startswith(iface.name) or iface.name.startswith(target)):
            if enable:
                _SESSION_MONITOR_IFACES.add(iface.name)
            else:
                _SESSION_MONITOR_IFACES.discard(target)
                _SESSION_MONITOR_IFACES.discard(iface.name)
            get_logger().info("set_monitor_mode(%s): %s -> %s", desired_mode, target, iface.name)
            print(pick(
                f"[+] Интерфейс {iface.name} переведён в режим {desired_mode}.",
                f"[+] Interface {iface.name} switched to {desired_mode} mode.",
            ))
            return iface.name

    print(pick(f"[*] Операция завершена для {target}.", f"[*] Operation completed for {target}."))
    return target


def toggle_monitor_mode(iface_name: str | None = None, config: dict[str, Any] | None = None) -> str | None:
    """Переключает режим адаптера: если monitor -> managed, если managed -> monitor."""
    cfg = config or load_config()
    interfaces = list_wireless_interfaces()
    if not interfaces:
        print(pick("[!] Беспроводные Wi-Fi адаптеры не обнаружены.", "[!] No wireless Wi-Fi adapters detected."))
        return None

    target_iface: WirelessInterface | None = None
    if iface_name:
        target_iface = next((i for i in interfaces if i.name == iface_name), None)
    else:
        chosen_name = choose_interface(
            prompt=pick("Выберите адаптер для переключения режима", "Select adapter to toggle mode"),
            config_default=str(cfg.get("default_interface", "")),
            prefer_monitor=True,
            auto_select=bool(cfg.get("auto_select_adapter", True)),
        )
        target_iface = next((i for i in interfaces if i.name == chosen_name), None)

    if target_iface is None:
        print(pick(f"[!] Интерфейс '{iface_name}' не найден.", f"[!] Interface '{iface_name}' not found."))
        return None

    is_currently_monitor = target_iface.mode == "monitor"
    return set_monitor_mode(enable=not is_currently_monitor, iface_name=target_iface.name, config=cfg)


def _is_network_manager_inactive() -> bool:
    """Проверяет, остановлен ли NetworkManager (если установлен systemd)."""
    if not shutil.which("systemctl"):
        return False
    try:
        unit_exists = subprocess.run(
            ["systemctl", "list-unit-files", "NetworkManager.service"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if "NetworkManager.service" not in unit_exists.stdout:
            return False
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", "NetworkManager"],
            timeout=3,
            check=False,
        )
        return active.returncode != 0
    except (subprocess.SubprocessError, OSError):
        return False


def restore_managed_interfaces(config: dict[str, Any] | None = None, interactive: bool = True) -> None:
    """Возвращает в режим managed адаптеры и предлагает перезапустить NetworkManager при выходе."""
    cfg = config or load_config()
    if not cfg.get("auto_restore_managed", True):
        return

    current_ifaces = {i.name: i for i in list_wireless_interfaces()}
    active_monitors = [
        name for name in sorted(_SESSION_MONITOR_IFACES)
        if name in current_ifaces and current_ifaces[name].mode == "monitor"
    ]

    if active_monitors:
        restore_ifaces = True
        if interactive:
            joined = ", ".join(active_monitors)
            answer = input(pick(
                f"[?] Вернуть адаптер(ы) {joined} в обычный режим managed перед выходом? (Y/n): ",
                f"[?] Restore adapter(s) {joined} back to managed mode before exit? (Y/n): ",
            )).strip().lower()
            restore_ifaces = answer not in {"n", "no", "н", "нет"}

        if restore_ifaces:
            for iface in active_monitors:
                set_monitor_mode(enable=False, iface_name=iface, config=cfg)
    else:
        _SESSION_MONITOR_IFACES.clear()

    if _SESSION_KILLED_SERVICES or (active_monitors and _is_network_manager_inactive()):
        if _is_network_manager_inactive():
            do_restore_net = True
            if interactive:
                ans = input(pick(
                    "[?] Перезапустить службу NetworkManager для восстановления Wi-Fi? (Y/n): ",
                    "[?] Restart NetworkManager service to restore Wi-Fi? (Y/n): ",
                )).strip().lower()
                do_restore_net = ans not in {"n", "no", "н", "нет"}
            if do_restore_net:
                run_bash("monitor", "restore", quiet=True)


def parse_airodump_csv(csv_path: Path) -> list[WifiNetwork]:
    """Разбирает CSV-файл airodump-ng на список сетей и привязанных клиентов."""
    if not csv_path.is_file():
        return []

    raw_text = csv_path.read_text(encoding="utf-8", errors="ignore")
    lines = raw_text.splitlines()

    networks_by_bssid: dict[str, WifiNetwork] = {}
    clients_list: list[WifiClient] = []
    section = "ap"

    reader = csv.reader(lines)
    for row in reader:
        if not row:
            continue
        first = row[0].strip()
        if first == "BSSID":
            section = "ap"
            continue
        if first == "Station MAC":
            section = "client"
            continue

        if section == "ap" and len(row) >= 14 and is_valid_mac(first):
            bssid = first.upper()
            channel = row[3].strip()
            privacy = row[5].strip()
            cipher = row[6].strip()
            auth = row[7].strip()
            try:
                power = int(row[8].strip())
            except ValueError:
                power = -100
            try:
                beacons = int(row[9].strip())
            except ValueError:
                beacons = 0
            # В CSV airodump-ng ESSID может содержать запятые; берём срез до поля Key (последний столбец).
            raw_essid = ",".join(row[13:-1]) if len(row) >= 15 else row[13]
            essid = raw_essid.strip() or pick("<скрытая сеть>", "<hidden>")

            # Пропускаем некорректный канал -1, если встретился без данных
            if channel == "-1":
                channel = "?"

            networks_by_bssid[bssid] = WifiNetwork(
                bssid=bssid,
                channel=channel,
                power=power,
                privacy=privacy,
                cipher=cipher,
                auth=auth,
                beacons=beacons,
                essid=essid,
            )
        elif section == "client" and len(row) >= 6 and is_valid_mac(first):
            station_mac = first.upper()
            try:
                power = int(row[3].strip())
            except ValueError:
                power = -100
            try:
                packets = int(row[4].strip())
            except ValueError:
                packets = 0
            ap_bssid = row[5].strip().upper()
            probed = tuple(
                item.strip() for item in row[6:] if item.strip()
            )
            clients_list.append(
                WifiClient(
                    mac=station_mac,
                    power=power,
                    packets=packets,
                    bssid=ap_bssid if is_valid_mac(ap_bssid) else "",
                    probed_essids=probed,
                )
            )

    for client in clients_list:
        if client.bssid:
            ap = networks_by_bssid.get(client.bssid)
            if ap is not None:
                ap.clients.append(client)

    return sorted(networks_by_bssid.values(), key=lambda net: net.power, reverse=True)


def parse_probe_requests(csv_path: Path) -> list[WifiClient]:
    """Извлекает список клиентов с их Probe Requests (искомыми ESSID) из CSV airodump-ng."""
    if not csv_path.is_file():
        return []

    raw_text = csv_path.read_text(encoding="utf-8", errors="ignore")
    section = "ap"
    probes: list[WifiClient] = []

    for row in csv.reader(raw_text.splitlines()):
        if not row:
            continue
        first = row[0].strip()
        if first == "BSSID":
            section = "ap"
            continue
        if first == "Station MAC":
            section = "client"
            continue
        if section == "client" and len(row) >= 6 and is_valid_mac(first):
            probed = tuple(item.strip() for item in row[6:] if item.strip())
            if not probed:
                continue
            try:
                power = int(row[3].strip())
            except ValueError:
                power = -100
            try:
                packets = int(row[4].strip())
            except ValueError:
                packets = 0
            ap_bssid = row[5].strip().upper()
            probes.append(
                WifiClient(
                    mac=first.upper(),
                    power=power,
                    packets=packets,
                    bssid=ap_bssid if is_valid_mac(ap_bssid) else "",
                    probed_essids=probed,
                )
            )

    return sorted(probes, key=lambda c: c.power, reverse=True)


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    """Надёжно завершает процесс и всю его группу (SIGINT -> SIGTERM -> SIGKILL)."""
    if proc.poll() is not None:
        return
    # Используем os.killpg(), чтобы вместе с bash-обёрткой гарантированно завершились дочерние airodump-ng/airbase-ng.
    try:
        os.killpg(proc.pid, signal.SIGINT)
        proc.wait(timeout=1.5)
        return
    except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
        pass

    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=1.0)
            return
        except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
            pass

    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=1.0)
        except (ProcessLookupError, subprocess.TimeoutExpired, OSError):
            pass


def run_interruptible_scan(
    cmd: list[str],
    duration_sec: int,
    label: str,
    capture_stdout: bool = False,
) -> tuple[int, str, str]:
    """Запускает сканирование в отдельной группе процессов с таймером и кнопкой завершения (Enter)."""
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )

    start_ts = time.monotonic()
    is_tty = sys.stdin.isatty() and sys.stdout.isatty()
    stopped_early = False

    try:
        while proc.poll() is None:
            elapsed = int(time.monotonic() - start_ts)
            if duration_sec > 0 and elapsed >= duration_sec:
                break

            if is_tty:
                hint = pick(" [Enter — завершить скан]", " [Enter — finish scan]")
                unit = pick("с", "s")
                timer_txt = f"{elapsed}/{duration_sec}{unit}" if duration_sec > 0 else f"{elapsed}{unit}"
                print(f"\r[*] {label}: {timer_txt}{hint}   ", end="", flush=True)

            if sys.stdin.isatty():
                ready, _, _ = select.select([sys.stdin], [], [], 0.25)
                if ready:
                    sys.stdin.readline()
                    stopped_early = True
                    break
            else:
                time.sleep(0.25)
    except KeyboardInterrupt:
        stopped_early = True
    finally:
        _terminate_process_group(proc)
        if is_tty:
            print()

    if stopped_early:
        print(pick("[*] Скан завершён досрочно, обрабатываем собранные данные...", "[*] Scan stopped early, processing captured data..."))

    stdout_data = ""
    stderr_data = ""
    if capture_stdout:
        try:
            stdout_data, stderr_data = proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, ValueError, OSError):
            pass

    return (proc.returncode or 0), stdout_data, stderr_data


def scan_wifi_networks(
    iface: str,
    duration_sec: int | None = None,
    band: str | None = None,
) -> list[WifiNetwork]:
    """Выполняет быстрое сканирование Wi-Fi сетей с кнопкой завершения (Enter) и без зависаний."""
    cfg = load_config()
    scan_time = duration_sec if duration_sec is not None else int(cfg.get("quick_scan_seconds", 10))
    scan_band = (band or str(cfg.get("scan_band", "bg"))).lower()
    if scan_band not in {"bg", "a", "abg"}:
        scan_band = "bg"

    with tempfile.TemporaryDirectory(prefix="v1wifi_scan_") as tmp_dir:
        prefix = Path(tmp_dir) / "scan"
        cmd = build_bash_command("net_scan", iface, str(scan_time), scan_band, str(prefix))
        run_interruptible_scan(
            cmd,
            duration_sec=scan_time,
            label=pick(f"Сканирование Wi-Fi на {iface} ({scan_band})", f"Scanning Wi-Fi on {iface} ({scan_band})"),
            capture_stdout=False,
        )
        csv_file = Path(f"{prefix}-01.csv")
        return parse_airodump_csv(csv_file)


def print_networks_table(networks: list[WifiNetwork]) -> None:
    """Выводит нумерованную таблицу обнаруженных Wi-Fi сетей с производителем (OUI)."""
    from v1wifi.oui import lookup_vendor

    print(pick("\nОбнаруженные Wi-Fi сети:", "\nDiscovered Wi-Fi networks:"))
    vendor_hdr = pick("Вендор", "Vendor")
    print(f"{'#':<3} {'BSSID':<18} {'CH':<4} {'PWR':<5} {'ENC':<12} {'CLT':<4} {vendor_hdr:<16} {'ESSID'}")
    print("-" * 88)
    for idx, net in enumerate(networks, start=1):
        enc = f"{net.privacy} {net.cipher}".strip() or "OPEN"
        vendor = lookup_vendor(net.bssid, max_len=15)
        print(
            f"{idx:<3} {net.bssid:<18} {net.channel:<4} {net.power:<5} "
            f"{enc[:12]:<12} {len(net.clients):<4} {vendor:<16} {net.essid}"
        )


def choose_target_network(
    iface: str,
    allow_all: bool = False,
    allow_manual: bool = True,
    duration_sec: int | None = None,
    band: str | None = None,
) -> WifiNetwork | None:
    """Сканирует сети и позволяет выбрать цель по номеру (без ручного ввода SSID/BSSID)."""
    while True:
        networks = scan_wifi_networks(iface, duration_sec=duration_sec, band=band)
        if networks:
            print_networks_table(networks)
        else:
            print(pick("[!] Wi-Fi сети не обнаружены за время сканирования.", "[!] No Wi-Fi networks found during scan."))

        hints: list[str] = []
        if networks:
            hints.append(f"1-{len(networks)} — {pick('выбрать сеть', 'select network')}")
        if allow_all:
            hints.append(f"0 — {pick('все сети', 'all networks')}")
        else:
            hints.append(f"0 — {pick('отмена', 'cancel')}")
        hints.append(f"r — {pick('повторить скан', 'rescan')}")
        if allow_manual:
            hints.append(f"m — {pick('ввести вручную', 'manual input')}")

        print(pick("\nДействия: ", "\nActions: ") + ", ".join(hints))
        choice = input(pick("Выберите номер сети: ", "Select network number: ")).strip().lower()

        if choice == "r":
            continue

        if choice == "0":
            return None

        if choice == "m" and allow_manual:
            bssid = input(pick("Введите BSSID (AA:BB:CC:DD:EE:FF): ", "Enter BSSID (AA:BB:CC:DD:EE:FF): ")).strip().upper()
            if not is_valid_mac(bssid):
                print(pick("[!] Неверный формат BSSID.", "[!] Invalid BSSID format."))
                continue
            channel = input(pick("Введите канал (1-14 или 32-177): ", "Enter channel (1-14 or 32-177): ")).strip()
            if not is_valid_channel(channel):
                print(pick("[!] Некорректный номер канала.", "[!] Invalid channel number."))
                continue
            essid = input(pick("Введите название ESSID (необязательно): ", "Enter ESSID (optional): ")).strip() or "<manual>"
            return WifiNetwork(
                bssid=bssid,
                channel=channel,
                power=0,
                privacy="",
                cipher="",
                auth="",
                beacons=0,
                essid=essid,
            )

        if networks and choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(networks):
                return networks[idx - 1]

        print(pick("[!] Неверный выбор.", "[!] Invalid choice."))
