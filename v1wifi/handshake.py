"""Модуль захвата и проверки целостности 4-way Handshake / PMKID для аудита сетей."""

from __future__ import annotations

import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    build_bash_command,
    choose_target_network,
    ensure_dir,
    ensure_monitor_interface,
    is_valid_channel,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    run_bash,
    send_desktop_notification,
)
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░██╗░█████╗░███╗░░██╗██████╗░░██████╗██╗░░██╗░█████╗░██╗░░██╗███████╗
██║░░██║██╔══██╗████╗░██║██╔══██╗██╔════╝██║░░██║██╔══██╗██║░██╔╝██╔════╝
███████║███████║██╔██╗██║██║░░██║╚█████╗░███████║███████║█████═╝░█████╗░░
██╔══██║██╔══██║██║╚████║██║░░██║░╚═══██╗██╔══██║██╔══██║██╔═██╗░██╔══╝░░
██║░░██║██║░░██║██║░╚███║██████╔╝██████╔╝██║░░██║██║░░██║██║░╚██╗███████╗
╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚══╝╚═════╝░╚═════╝░╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚═╝╚══════╝
'''

HANDSHAKE_RE = re.compile(r"\((\d+)\s+handshake", re.IGNORECASE)


@dataclass(frozen=True)
class CaptureCheckResult:
    """Результат проверки файла захвата (.cap / .pcapng) на наличие Handshake / EAPOL."""

    path: Path
    eapol_frames: int
    handshakes_found: int
    valid: bool
    details: str


def verify_capture_file(cap_path: Path, bssid: str = "") -> CaptureCheckResult:
    """Проверяет целостность дампа на наличие EAPOL / WPA Handshake через tshark и aircrack-ng."""
    if not cap_path.is_file():
        return CaptureCheckResult(cap_path, 0, 0, False, "Файл не найден.")

    eapol_frames = 0
    handshakes_found = 0

    if shutil.which("tshark"):
        try:
            proc = subprocess.run(
                ["tshark", "-r", str(cap_path), "-Y", "eapol"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            eapol_frames = len([line for line in proc.stdout.splitlines() if line.strip()])
        except (subprocess.SubprocessError, OSError):
            pass

    if shutil.which("aircrack-ng"):
        try:
            cmd = ["aircrack-ng"]
            if bssid:
                cmd.extend(["-b", bssid])
            cmd.append(str(cap_path))
            proc = subprocess.run(
                cmd,
                input="\n",
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            matches = [int(m.group(1)) for m in HANDSHAKE_RE.finditer(proc.stdout)]
            if matches:
                handshakes_found = max(matches)
        except (subprocess.SubprocessError, OSError):
            pass

    valid = handshakes_found > 0 or eapol_frames >= 4
    if valid:
        details = f"Валидный дамп: найдено handshake={handshakes_found}, EAPOL-кадров={eapol_frames}."
    elif eapol_frames > 0:
        details = f"Частичный обмен EAPOL ({eapol_frames} кадров), полный handshake не зафиксирован."
    else:
        details = "Handshake / EAPOL-кадры не обнаружены."

    return CaptureCheckResult(
        path=cap_path,
        eapol_frames=eapol_frames,
        handshakes_found=handshakes_found,
        valid=valid,
        details=details,
    )


def convert_to_hc22000(cap_path: Path, out_path: Path | None = None) -> tuple[bool, Path, int, str]:
    """Конвертирует .cap / .pcapng в формат hashcat 22000 (.hc22000) с помощью hcxpcapngtool."""
    if not cap_path.is_file():
        return (False, cap_path, 0, "Исходный файл захвата не найден.")
    if not shutil.which("hcxpcapngtool"):
        return (False, cap_path, 0, "Утилита hcxpcapngtool не установлена (пакет hcxtools).")

    target_out = out_path or cap_path.with_suffix(".hc22000")
    try:
        proc = subprocess.run(
            ["hcxpcapngtool", "-o", str(target_out), str(cap_path)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return (False, target_out, 0, f"Ошибка запуска hcxpcapngtool: {exc}")

    if not target_out.is_file():
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        hint = msg[-1] if msg else "подходящих PMKID/EAPOL-хешей не найдено."
        return (False, target_out, 0, f"Файл .hc22000 не создан: {hint}")

    lines = [line for line in target_out.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()]
    if not lines:
        return (False, target_out, 0, "Файл .hc22000 пуст (EAPOL/PMKID не извлечены).")
    return (True, target_out, len(lines), f"Извлечено хешей: {len(lines)} -> {target_out.name}")


def _list_capture_files(captures_dir: Path) -> list[Path]:
    """Возвращает список файлов .cap и .pcapng в папке captures/, отсортированный по дате."""
    return sorted(
        list(captures_dir.glob("*.cap")) + list(captures_dir.glob("*.pcapng")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def _check_existing_captures(captures_dir: Path) -> None:
    """Показывает файлы захвата в папке captures/ и проверяет выбранный."""
    files = _list_capture_files(captures_dir)
    if not files:
        print(f"[!] В папке {captures_dir} пока нет файлов .cap или .pcapng.")
        return

    print(f"\nФайлы захвата в {captures_dir}:")
    for idx, f in enumerate(files, start=1):
        size_kb = f.stat().st_size // 1024
        print(f"  [{idx}] {f.name} ({size_kb} КБ)")

    raw = input(f"\nВыберите номер файла (1-{len(files)}, 0=проверить все): ").strip()
    if raw == "0":
        for f in files:
            res = verify_capture_file(f)
            badge = style("OK", GREEN) if res.valid else style("НЕТ", YELLOW)
            print(f"  [{badge}] {f.name}: {res.details}")
        return

    idx = parse_int_in_range(raw, 1, len(files))
    if idx is None:
        print("[!] Неверный номер файла.")
        return

    res = verify_capture_file(files[idx - 1])
    badge = style("OK", GREEN) if res.valid else style("НЕТ", YELLOW)
    print(f"\n[{badge}] {res.path.name}: {res.details}")


def _convert_existing_capture(captures_dir: Path) -> None:
    """Интерактивно выбирает .cap/.pcapng файл по номеру и конвертирует его в .hc22000."""
    files = _list_capture_files(captures_dir)
    if not files:
        print(f"[!] В папке {captures_dir} пока нет файлов .cap или .pcapng.")
        return

    print(f"\nФайлы для конвертации в {captures_dir}:")
    for idx, f in enumerate(files, start=1):
        size_kb = f.stat().st_size // 1024
        print(f"  [{idx}] {f.name} ({size_kb} КБ)")

    raw = input(f"\nВыберите номер файла (1-{len(files)}): ").strip()
    idx = parse_int_in_range(raw, 1, len(files))
    if idx is None:
        print("[!] Неверный номер файла.")
        return

    ok, out_path, count, details = convert_to_hc22000(files[idx - 1])
    badge = style("OK", GREEN) if ok else style("ERR", YELLOW)
    print(f"\n[{badge}] {details}")
    if ok:
        print(f"    Путь: {out_path} (записей: {count})")


def run_smart_handshake_capture(
    iface: str,
    bssid: str,
    channel: str,
    prefix: Path,
    timeout_sec: int,
    send_pulse: bool = False,
) -> CaptureCheckResult | None:
    """Захватывает трафик с периодической проверкой .cap и автоостановкой при поимке handshake."""
    if not shutil.which("airodump-ng"):
        print("[!] Утилита airodump-ng не найдена.")
        return None

    cmd = build_bash_command("handshake_capture", iface, bssid, channel, str(prefix), "0")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cap_file = Path(f"{prefix}-01.cap")
    start_ts = time.monotonic()
    pulse_sent = False

    print(f"[*] Умный захват для {bssid} (CH {channel}) — автоостановка при появлении handshake...")
    try:
        while proc.poll() is None:
            time.sleep(3)
            elapsed = time.monotonic() - start_ts

            if send_pulse and not pulse_sent and elapsed >= 4:
                pulse_sent = True
                print("[*] Отправка короткого проверочного импульса переподключения (2 пакета)...")
                run_bash("deauth", bssid, iface, channel, "2", quiet=True)

            if cap_file.is_file():
                check = verify_capture_file(cap_file, bssid=bssid)
                if check.valid:
                    print(style(f"[+] {check.details}", GREEN))
                    send_desktop_notification("V1Wifi Handshake", f"Пойман handshake для {bssid}")
                    return check

            if timeout_sec > 0 and elapsed >= timeout_sec:
                print(f"[!] Достигнут таймаут ожидания ({timeout_sec}с).")
                break
    except KeyboardInterrupt:
        print("\n[*] Захват остановлен пользователем.")
    finally:
        if proc.poll() is None:
            try:
                proc.send_signal(signal.SIGINT)
                proc.wait(timeout=3)
            except (subprocess.SubprocessError, OSError):
                proc.kill()

    return verify_capture_file(cap_file, bssid=bssid) if cap_file.is_file() else None


def main() -> None:
    """Меню захвата и проверки целостности Handshake / PMKID."""
    print_gradient_banner(BANNER, "Захват и проверка целостности WPA Handshake / PMKID")
    config = load_config()
    captures_dir = ensure_dir(str(config.get("captures_dir", "captures")))

    rows = [
        f"{style('[1]', MAGENTA)}  Целевой захват Handshake (airodump-ng + выбор сети по №)",
        f"{style('[2]', MAGENTA)}  Захват PMKID / EAPOL через hcxdumptool",
        f"{style('[3]', MAGENTA)}  Проверить уже сохранённые .cap / .pcapng в captures/",
        f"{style('[4]', MAGENTA)}  Конвертировать .cap / .pcapng в .hc22000 (hcxpcapngtool)",
        "---",
        f"{style('[0]', GRAY)}  Назад",
    ]
    print_box("ЗАХВАТ И ПРОВЕРКА HANDSHAKE", rows, width=74, border_color=CYAN)
    choice = input(style("\n❯ Выберите действие: ", CYAN)).strip()

    if choice == "0":
        return

    if choice == "3":
        _check_existing_captures(captures_dir)
        return

    if choice == "4":
        _convert_existing_capture(captures_dir)
        return

    if choice == "1":
        iface = ensure_monitor_interface(config)
        if not iface:
            return
        net = choose_target_network(iface, allow_all=False, allow_manual=True)
        if net is None:
            return

        channel = net.channel
        while not is_valid_channel(channel):
            channel = prompt_with_default("Введите канал сети (1-14 или 32-177)", "1")

        raw_dur = prompt_with_default("Таймаут ожидания в сек (0 = до поимки или Ctrl+C)", "45")
        duration = parse_int_in_range(raw_dur, 0, 3600) or 0
        pulse_ans = input("Отправить короткий проверочный импульс (2 deauth) для ускорения? (y/N): ").strip().lower()
        send_pulse = pulse_ans in {"y", "yes", "д", "да"}

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_ssid = re.sub(r"[^A-Za-z0-9_-]+", "_", net.essid)[:20] or "net"
        prefix = captures_dir / f"hs_{safe_ssid}_{stamp}"

        res = run_smart_handshake_capture(iface, net.bssid, channel, prefix, duration, send_pulse=send_pulse)
        if res is not None:
            print(f"\n[*] Итог проверки {res.path.name}: {res.details}")
        else:
            print("[!] Файл .cap не сформировался (возможно, захват был прерван слишком рано).")
        return

    if choice == "2":
        if not shutil.which("hcxdumptool"):
            print("[!] Утилита hcxdumptool не установлена (см. install.sh или README.md).")
            return

        iface = ensure_monitor_interface(config)
        if not iface:
            return
        ch_spec = prompt_with_default("Каналы с суффиксом диапазона (a=2.4ГГц, b=5ГГц)", "1a,6a,11a")
        raw_dur = prompt_with_default("Длительность захвата в сек", "30")
        duration = parse_int_in_range(raw_dur, 5, 3600) or 30
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        outfile = captures_dir / f"hcx_{stamp}.pcapng"

        run_bash("hcx_capture", iface, ch_spec, str(outfile), str(duration))
        if outfile.is_file():
            res = verify_capture_file(outfile)
            print(f"\n[*] Результат проверки {outfile.name}: {res.details}")
        return

    print("[!] Неверный выбор.")


if __name__ == "__main__":
    main()
