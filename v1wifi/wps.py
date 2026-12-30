"""Модуль автоматического аудита WPS и проверки уязвимости Pixie Dust."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from v1wifi.core import (
    build_bash_command,
    ensure_dir,
    ensure_monitor_interface,
    is_valid_channel,
    is_valid_mac,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    send_desktop_notification,
)
from v1wifi.oui import lookup_vendor
from v1wifi.ui import CYAN, GRAY, MAGENTA, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗░░░░░░██╗░░░░░░░██╗██████╗░░██████╗
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║░░░░░░██║░░██╗░░██║██╔══██╗██╔════╝
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║█████╗╚██╗████╗██╔╝██████╔╝╚█████╗░
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║╚════╝░████╔═████║░██╔═══╝░░╚═══██╗
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║░░░░░░░██╔╝░╚██╔╝░██║░░░░░░██████╔╝
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝░░░░░░░╚═╝░░░╚═╝░░╚═╝░░░░░░╚═════╝░
'''

PIN_RE = re.compile(r"(?:WPS\s+pin|Pin)\s*[:=]\s*['\"]?(\d{4,8})['\"]?", re.IGNORECASE)
PSK_RE = re.compile(r"(?:WPA\s+PSK|Key)\s*[:=]\s*['\"]?([^\r\n'\"]+)['\"]?", re.IGNORECASE)


@dataclass
class WpsTarget:
    """Обнаруженная точка доступа с активным WPS."""

    bssid: str
    channel: str
    rssi: int
    wps_version: str
    locked: bool
    essid: str


@dataclass
class PixieAuditResult:
    """Результат проверки одной точки доступа на уязвимость Pixie Dust."""

    bssid: str
    essid: str
    channel: str
    status: str
    wps_pin: str = ""
    wpa_psk: str = ""
    details: str = ""


def parse_wash_output(raw_output: str) -> list[WpsTarget]:
    """Разбирает вывод `wash -j` (JSON-строки) или табличный вывод `wash`."""
    by_bssid: dict[str, WpsTarget] = {}

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("{"):
            try:
                item: dict[str, Any] = json.loads(line)
                bssid = str(item.get("bssid", "")).upper().strip()
                if not is_valid_mac(bssid):
                    continue
                channel = str(item.get("channel", "")).strip()
                rssi = int(item.get("rssi", -100))
                wps_ver = str(item.get("wps_version", "?"))
                locked = bool(item.get("wps_locked", False))
                essid = str(item.get("essid", "<скрытая сеть>")) or "<скрытая сеть>"
                by_bssid[bssid] = WpsTarget(
                    bssid=bssid,
                    channel=channel,
                    rssi=rssi,
                    wps_version=wps_ver,
                    locked=locked,
                    essid=essid,
                )
                continue
            except (json.JSONDecodeError, TypeError, ValueError):
                pass

        parts = line.split(maxsplit=6)
        if len(parts) >= 6 and is_valid_mac(parts[0]):
            bssid = parts[0].upper()
            channel = parts[1]
            try:
                rssi = int(parts[2])
            except ValueError:
                rssi = -100
            wps_ver = parts[3]
            locked = parts[4].lower() in {"yes", "true", "1", "locked"}
            essid = parts[6] if len(parts) > 6 else parts[5]
            by_bssid[bssid] = WpsTarget(
                bssid=bssid,
                channel=channel,
                rssi=rssi,
                wps_version=wps_ver,
                locked=locked,
                essid=essid,
            )

    return sorted(by_bssid.values(), key=lambda target: target.rssi, reverse=True)


def analyze_pixie_output(output: str) -> tuple[str, str, str, str]:
    """Анализирует вывод reaver/bully и возвращает (status, pin, psk, details)."""
    lowered = output.lower()

    if "pixiewps" in lowered and ("not found" in lowered or "failed to execute" in lowered):
        return (
            "MISSING_PIXIEWPS",
            "",
            "",
            "Не установлена утилита pixiewps (необходима для расчёта WPS PIN).",
        )

    pin_match = PIN_RE.search(output)
    psk_match = PSK_RE.search(output)
    if pin_match:
        pin = pin_match.group(1)
        psk = psk_match.group(1).strip() if psk_match else ""
        return (
            "VULNERABLE",
            pin,
            psk,
            "Точка доступа уязвима к Pixie Dust. Рекомендуется отключить WPS в настройках роутера.",
        )

    if "ap locked" in lowered or "wps lock" in lowered:
        return ("LOCKED", "", "", "WPS заблокирован точкой доступа (rate-limiting / lock).")

    if "not vulnerable" in lowered or "wps pin not found" in lowered or "pixiewps failed" in lowered:
        return ("NOT_VULNERABLE", "", "", "Уязвимость Pixie Dust не подтвердилась.")

    if "timeout" in lowered or "failed to associate" in lowered:
        return ("TIMEOUT", "", "", "Таймаут обмена кадрами WPS или слабый сигнал.")

    return ("INCONCLUSIVE", "", "", "Не удалось однозначно определить статус (проверьте сигнал/параметры).")


def scan_wps_targets(iface: str, duration: int, band: str = "") -> list[WpsTarget]:
    """Запускает поиск WPS-точек доступа через `bash.sh wps_scan`."""
    cmd = build_bash_command("wps_scan", iface, str(duration), band)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.stderr:
            print(proc.stderr.strip())
        return parse_wash_output(proc.stdout)
    except KeyboardInterrupt:
        print("\n[!] Сканирование WPS прервано пользователем.")
        return []


def run_pixie_check(iface: str, target: WpsTarget, timeout_sec: int, tool: str) -> PixieAuditResult:
    """Выполняет ограниченную по времени проверку Pixie Dust для одной цели."""
    if target.locked:
        return PixieAuditResult(
            bssid=target.bssid,
            essid=target.essid,
            channel=target.channel,
            status="LOCKED",
            details="WPS помечен как заблокированный на уровне маяков (пропущено).",
        )

    print(f"\n[*] Проверка {target.essid} ({target.bssid}, CH {target.channel})...")
    cmd = build_bash_command("pixie_check", iface, target.bssid, target.channel, str(timeout_sec), tool)

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except KeyboardInterrupt:
        print("\n[!] Проверка текущей цели прервана пользователем.")
        return PixieAuditResult(
            bssid=target.bssid,
            essid=target.essid,
            channel=target.channel,
            status="INTERRUPTED",
            details="Прервано пользователем.",
        )

    combined = f"{proc.stdout}\n{proc.stderr}"
    status, pin, psk, details = analyze_pixie_output(combined)
    print(f"    -> Статус: {status} | {details}")
    if status == "VULNERABLE":
        send_desktop_notification(
            "V1Wifi WPS Alert",
            f"Найдена уязвимость Pixie Dust: {target.essid} ({target.bssid})",
            urgency="critical",
        )
    if pin:
        print(f"    -> Восстановленный WPS PIN: {pin}")
    if psk:
        print(f"    -> WPA PSK: {psk}")

    return PixieAuditResult(
        bssid=target.bssid,
        essid=target.essid,
        channel=target.channel,
        status=status,
        wps_pin=pin,
        wpa_psk=psk,
        details=details,
    )


def _print_targets_table(targets: list[WpsTarget]) -> None:
    """Выводит нумерованную таблицу обнаруженных WPS-сетей с вендором."""
    print("\nНайденные сети с WPS:")
    print(f"{'#':<3} {'BSSID':<18} {'CH':<4} {'PWR':<5} {'WPS':<5} {'Locked':<8} {'Вендор':<16} {'ESSID'}")
    print("-" * 86)
    for idx, t in enumerate(targets, start=1):
        locked_str = "Да" if t.locked else "Нет"
        vendor = lookup_vendor(t.bssid, max_len=15)
        print(f"{idx:<3} {t.bssid:<18} {t.channel:<4} {t.rssi:<5} {t.wps_version:<5} {locked_str:<8} {vendor:<16} {t.essid}")


def _save_report(results: list[PixieAuditResult], reports_dir_name: str) -> None:
    """Сохраняет JSON-отчёт аудита Pixie Dust."""
    if not results:
        return
    reports_dir = ensure_dir(reports_dir_name)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = reports_dir / f"pixie_audit_{stamp}.json"
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "total_checked": len(results),
        "vulnerable_count": sum(1 for r in results if r.status == "VULNERABLE"),
        "results": [asdict(r) for r in results],
    }
    report_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[+] Отчёт сохранён: {report_path}")


def _check_wps_tooling() -> bool:
    """Проверяет наличие wash, reaver/bully и pixiewps."""
    missing: list[str] = []
    if not shutil.which("wash"):
        missing.append("wash (пакет reaver)")
    if not shutil.which("reaver") and not shutil.which("bully"):
        missing.append("reaver или bully")

    if missing:
        print(f"[!] Отсутствуют необходимые утилиты: {', '.join(missing)}.")
        return False

    if not shutil.which("pixiewps"):
        print("[!] Внимание: утилита 'pixiewps' не найдена в системе.")
        print("    Без неё расчёт уязвимости Pixie Dust не выполнится.")
        print("    Установка: sudo pacman -S pixiewps  |  sudo apt install pixiewps\n")
    return True


def main() -> None:
    """Автоматически включает monitor, сканирует WPS-сети и проверяет Pixie Dust по номеру или авто."""
    print_gradient_banner(BANNER, "Автопроверка WPS и уязвимости Pixie Dust")
    print(style("[!] Проводите проверку WPS / Pixie Dust только на собственных или разрешённых сетях.\n", YELLOW))

    if not _check_wps_tooling():
        return

    config = load_config()
    iface = ensure_monitor_interface(config)
    if not iface:
        return

    timeout_sec = int(config.get("pixie_timeout_seconds", 45))
    scan_sec = int(config.get("wps_scan_seconds", 15))
    tool = str(config.get("pixie_tool", "auto"))
    reports_dir_name = str(config.get("reports_dir", "reports"))

    band = prompt_with_default("Диапазон WPS-сканирования (пусто=все, 2=2.4ГГц, 5=5ГГц)", "")
    targets = scan_wps_targets(iface, scan_sec, band)
    if not targets:
        print("[!] Сети с активным WPS не обнаружены.")
        return

    _print_targets_table(targets)
    rows = [
        f"{style(f'[1-{len(targets)}]', MAGENTA)}  Проверить конкретную сеть по номеру",
        f"{style('[a]', MAGENTA)}    Автопроверка всех незаблокированных WPS-сетей",
        f"{style('[m]', MAGENTA)}    Ввести BSSID и канал вручную",
        "---",
        f"{style('[0]', GRAY)}    Назад",
    ]
    print()
    print_box("ДЕЙСТВИЯ WPS / PIXIE DUST", rows, width=70, border_color=CYAN)

    choice = input(style("\n❯ Выберите действие [a]: ", CYAN)).strip().lower() or "a"
    if choice == "0":
        return

    results: list[PixieAuditResult] = []
    if choice == "a":
        unlocked = [t for t in targets if not t.locked]
        if not unlocked:
            print("[!] Все обнаруженные WPS-сети заблокированы (Locked).")
            return
        print(f"[*] Запуск автопроверки для {len(unlocked)} незаблокированных сетей...")
        for target in unlocked:
            results.append(run_pixie_check(iface, target, timeout_sec, tool))
    elif choice == "m":
        bssid = prompt_with_default("Введите BSSID точки доступа", str(config.get("default_target_bssid", ""))).upper()
        if not is_valid_mac(bssid):
            print("[!] Неверный формат BSSID.")
            return
        channel = prompt_with_default("Введите канал сети", str(config.get("default_channel", "")))
        if not is_valid_channel(channel):
            print("[!] Некорректный номер канала.")
            return
        manual = WpsTarget(bssid=bssid, channel=channel, rssi=0, wps_version="?", locked=False, essid="manual-target")
        results.append(run_pixie_check(iface, manual, timeout_sec, tool))
    else:
        idx = parse_int_in_range(choice, 1, len(targets))
        if idx is None:
            print("[!] Неверный выбор.")
            return
        results.append(run_pixie_check(iface, targets[idx - 1], timeout_sec, tool))

    if results:
        print("\n=== Итоги проверки Pixie Dust ===")
        for res in results:
            print(f" - {res.bssid} ({res.essid}, CH {res.channel}): {res.status} — {res.details}")
        _save_report(results, reports_dir_name)


if __name__ == "__main__":
    main()
