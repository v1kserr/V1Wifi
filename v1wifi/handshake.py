"""Модуль захвата, очистки (wpaclean), проверки и аудита пароля 4-way Handshake / PMKID."""

from __future__ import annotations

import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    _terminate_process_group,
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
from v1wifi.i18n import pick
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, RED, WHITE, YELLOW, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░██╗░█████╗░███╗░░██╗██████╗░░██████╗██╗░░██╗░█████╗░██╗░░██╗███████╗
██║░░██║██╔══██╗████╗░██║██╔══██╗██╔════╝██║░░██║██╔══██╗██║░██╔╝██╔════╝
███████║███████║██╔██╗██║██║░░██║╚█████╗░███████║███████║█████═╝░█████╗░░
██╔══██║██╔══██║██║╚████║██║░░██║░╚═══██╗██╔══██║██╔══██║██╔═██╗░██╔══╝░░
██║░░██║██║░░██║██║░╚███║██████╔╝██████╔╝██║░░██║██║░░██║██║░╚██╗███████╗
╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚══╝╚═════╝░╚═════╝░╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚═╝╚══════╝
'''

HANDSHAKE_RE = re.compile(r"\((\d+)\s+handshake", re.IGNORECASE)
KEY_FOUND_RE = re.compile(r"KEY FOUND!\s*\[\s*(.+?)\s*\]")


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
        return CaptureCheckResult(cap_path, 0, 0, False, pick("Файл не найден.", "File not found."))

    eapol_frames = 0
    handshakes_found = 0

    if shutil.which("tshark"):
        try:
            proc = subprocess.run(
                ["tshark", "-r", str(cap_path), "-Y", "eapol"],
                stdin=subprocess.DEVNULL,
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
        details = pick(
            f"Валидный дамп: найдено handshake={handshakes_found}, EAPOL-кадров={eapol_frames}.",
            f"Valid capture: handshakes={handshakes_found}, EAPOL frames={eapol_frames}.",
        )
    elif eapol_frames > 0:
        details = pick(
            f"Частичный обмен EAPOL ({eapol_frames} кадров), полный handshake не зафиксирован.",
            f"Partial EAPOL exchange ({eapol_frames} frames), full handshake not confirmed.",
        )
    else:
        details = pick("Handshake / EAPOL-кадры не обнаружены.", "No handshake / EAPOL frames detected.")

    return CaptureCheckResult(
        path=cap_path,
        eapol_frames=eapol_frames,
        handshakes_found=handshakes_found,
        valid=valid,
        details=details,
    )


def clean_handshake_file(cap_path: Path, out_path: Path | None = None, bssid: str = "") -> tuple[bool, Path, str]:
    """Очищает .cap от лишнего трафика через wpaclean (или tshark), оставляя чистый handshake."""
    if not cap_path.is_file():
        return (False, cap_path, pick("Исходный файл захвата не найден.", "Source capture file not found."))

    target_out = out_path or cap_path.with_name(f"{cap_path.stem}_clean.cap")
    if target_out.exists():
        target_out.unlink()

    if shutil.which("wpaclean"):
        try:
            subprocess.run(
                ["wpaclean", str(target_out), str(cap_path)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (subprocess.SubprocessError, OSError):
            pass

    if not target_out.is_file() and shutil.which("tshark"):
        try:
            subprocess.run(
                [
                    "tshark",
                    "-r",
                    str(cap_path),
                    "-Y",
                    "eapol || wlan.fc.type_subtype == 0x08",
                    "-w",
                    str(target_out),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (subprocess.SubprocessError, OSError):
            pass

    if not target_out.is_file() or target_out.stat().st_size == 0:
        return (False, target_out, pick(
            "Не удалось очистить handshake (возможно, в дампе нет полного 4-way обмена).",
            "Failed to clean handshake (capture may lack a complete 4-way exchange).",
        ))

    check = verify_capture_file(target_out, bssid=bssid)
    if not check.valid:
        return (False, target_out, pick(
            f"Очищенный файл создан, но handshake не подтверждён: {check.details}",
            f"Cleaned file created, but handshake not verified: {check.details}",
        ))
    return (True, target_out, pick(
        f"Handshake очищен -> {target_out.name} ({check.details})",
        f"Handshake cleaned -> {target_out.name} ({check.details})",
    ))


def audit_handshake_with_wordlist(
    cap_path: Path,
    wordlist_path: Path,
    bssid: str = "",
) -> tuple[bool, str, str]:
    """Проверяет стойкость пароля захваченного handshake по словарю пользователя через aircrack-ng."""
    if not cap_path.is_file():
        return (False, "", pick("Файл захвата .cap не найден.", "Capture .cap file not found."))
    if not wordlist_path.is_file():
        return (False, "", pick(f"Файл словаря не найден: {wordlist_path}", f"Wordlist file not found: {wordlist_path}"))
    if not shutil.which("aircrack-ng"):
        return (False, "", pick("Утилита aircrack-ng не установлена.", "aircrack-ng utility is not installed."))

    with tempfile.TemporaryDirectory(prefix="v1wifi_key_") as tmp_dir:
        key_out = Path(tmp_dir) / "found_key.txt"
        cmd = ["aircrack-ng", "-w", str(wordlist_path), "-l", str(key_out)]
        if bssid:
            cmd.extend(["-b", bssid])
        cmd.append(str(cap_path))

        print(pick(
            f"[*] Проверка handshake ({cap_path.name}) по словарю {wordlist_path.name}...",
            f"[*] Auditing handshake ({cap_path.name}) with wordlist {wordlist_path.name}...",
        ))
        try:
            proc = subprocess.run(cmd, check=False)
        except KeyboardInterrupt:
            return (False, "", pick("Проверка по словарю остановлена пользователем.", "Wordlist audit stopped by user."))

        if key_out.is_file():
            found_key = key_out.read_text(encoding="utf-8", errors="ignore").strip()
            if found_key:
                send_desktop_notification(
                    "V1Wifi Password Audit",
                    pick(
                        f"Найден пароль в словаре для {cap_path.name}",
                        f"Password found in wordlist for {cap_path.name}",
                    ),
                    urgency="critical",
                )
                return (True, found_key, pick(
                    f"Пароль найден в словаре: {found_key}",
                    f"Password found in wordlist: {found_key}",
                ))

        if proc.returncode != 0:
            return (False, "", pick(
                f"aircrack-ng завершился с кодом {proc.returncode}.",
                f"aircrack-ng exited with code {proc.returncode}.",
            ))
        return (False, "", pick("Пароль в указанном словаре не найден.", "Password not found in the selected wordlist."))


def convert_to_hc22000(cap_path: Path, out_path: Path | None = None) -> tuple[bool, Path, int, str]:
    """Конвертирует .cap / .pcapng в формат hashcat 22000 (.hc22000) с помощью hcxpcapngtool."""
    if not cap_path.is_file():
        return (False, cap_path, 0, pick("Исходный файл захвата не найден.", "Source capture file not found."))
    if not shutil.which("hcxpcapngtool"):
        return (False, cap_path, 0, pick(
            "Утилита hcxpcapngtool не установлена (пакет hcxtools).",
            "hcxpcapngtool is not installed (hcxtools package).",
        ))

    target_out = out_path or cap_path.with_suffix(".hc22000")
    try:
        proc = subprocess.run(
            ["hcxpcapngtool", "-o", str(target_out), str(cap_path)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return (False, target_out, 0, pick(
            f"Ошибка запуска hcxpcapngtool: {exc}",
            f"Failed to run hcxpcapngtool: {exc}",
        ))

    if not target_out.is_file():
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        hint = msg[-1] if msg else pick("подходящих PMKID/EAPOL-хешей не найдено.", "no valid PMKID/EAPOL hashes found.")
        return (False, target_out, 0, pick(
            f"Файл .hc22000 не создан: {hint}",
            f"Failed to create .hc22000 file: {hint}",
        ))

    lines = [line for line in target_out.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()]
    if not lines:
        return (False, target_out, 0, pick("Файл .hc22000 пуст (EAPOL/PMKID не извлечены).", ".hc22000 file is empty (no EAPOL/PMKID extracted)."))
    return (True, target_out, len(lines), pick(
        f"Извлечено хешей: {len(lines)} -> {target_out.name}",
        f"Extracted hashes: {len(lines)} -> {target_out.name}",
    ))


def _list_capture_files(captures_dir: Path) -> list[Path]:
    """Возвращает список файлов .cap и .pcapng в папке captures/, отсортированный по дате."""
    return sorted(
        list(captures_dir.glob("*.cap")) + list(captures_dir.glob("*.pcapng")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )


def _pick_capture_file(captures_dir: Path, title: str) -> Path | None:
    """Позволяет выбрать существующий .cap/.pcapng файл по номеру."""
    files = _list_capture_files(captures_dir)
    if not files:
        print(pick(
            f"[!] В папке {captures_dir} пока нет файлов .cap или .pcapng.",
            f"[!] No .cap or .pcapng files found in {captures_dir}.",
        ))
        return None

    print(f"\n{title} ({captures_dir}):")
    kb_unit = pick("КБ", "KB")
    for idx, f in enumerate(files, start=1):
        size_kb = max(1, (f.stat().st_size + 1023) // 1024)
        print(f"  [{idx}] {f.name} ({size_kb} {kb_unit})")

    raw = input(pick(
        f"\nВыберите номер файла (1-{len(files)}, 0=отмена): ",
        f"\nSelect file number (1-{len(files)}, 0=cancel): ",
    )).strip()
    if raw == "0" or not raw:
        return None
    idx = parse_int_in_range(raw, 1, len(files))
    if idx is None:
        print(pick("[!] Неверный номер файла.", "[!] Invalid file number."))
        return None
    return files[idx - 1]


def _check_existing_captures(captures_dir: Path) -> None:
    """Показывает файлы захвата в папке captures/ и проверяет выбранный (или все)."""
    files = _list_capture_files(captures_dir)
    if not files:
        print(pick(
            f"[!] В папке {captures_dir} пока нет файлов .cap или .pcapng.",
            f"[!] No .cap or .pcapng files found in {captures_dir}.",
        ))
        return

    print(pick(f"\nФайлы захвата в {captures_dir}:", f"\nCapture files in {captures_dir}:"))
    kb_unit = pick("КБ", "KB")
    for idx, f in enumerate(files, start=1):
        size_kb = max(1, (f.stat().st_size + 1023) // 1024)
        print(f"  [{idx}] {f.name} ({size_kb} {kb_unit})")

    raw = input(pick(
        f"\nВыберите номер файла (1-{len(files)}, 0=проверить все): ",
        f"\nSelect file number (1-{len(files)}, 0=check all): ",
    )).strip()
    no_txt = pick("НЕТ", "NO")
    if raw == "0":
        for f in files:
            res = verify_capture_file(f)
            badge = style("OK", GREEN) if res.valid else style(no_txt, YELLOW)
            print(f"  [{badge}] {f.name}: {res.details}")
        return

    idx = parse_int_in_range(raw, 1, len(files))
    if idx is None:
        print(pick("[!] Неверный номер файла.", "[!] Invalid file number."))
        return

    res = verify_capture_file(files[idx - 1])
    badge = style("OK", GREEN) if res.valid else style(no_txt, YELLOW)
    print(f"\n[{badge}] {res.path.name}: {res.details}")


def run_smart_handshake_capture(
    iface: str,
    bssid: str,
    channel: str,
    prefix: Path,
    timeout_sec: int,
    send_pulse: bool = False,
    client_mac: str = "",
) -> CaptureCheckResult | None:
    """Захватывает трафик с таймером, досрочной остановкой по Enter и автоостановкой при поимке handshake."""
    if not shutil.which("airodump-ng"):
        print(pick("[!] Утилита airodump-ng не найдена.", "[!] airodump-ng utility not found."))
        return None

    cmd = build_bash_command("handshake_capture", iface, bssid, channel, str(prefix), "0")
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    cap_file = Path(f"{prefix}-01.cap")
    start_ts = time.monotonic()
    last_check_ts = start_ts
    pulse_sent = False
    is_tty = sys.stdin.isatty() and sys.stdout.isatty()

    print(pick(
        f"[*] Захват handshake для {bssid} (CH {channel}) — автоостановка при поимке [Enter — стоп]...",
        f"[*] Capturing handshake for {bssid} (CH {channel}) — auto-stops on capture [Enter — stop]...",
    ))
    try:
        while proc.poll() is None:
            now = time.monotonic()
            elapsed = int(now - start_ts)

            if is_tty:
                sec_u = pick("с", "s")
                t_txt = f"{elapsed}/{timeout_sec}{sec_u}" if timeout_sec > 0 else f"{elapsed}{sec_u}"
                wait_lbl = pick("Ожидание handshake", "Waiting for handshake")
                stop_hint = pick("[Enter — завершить]", "[Enter — stop]")
                print(f"\r[*] {wait_lbl}: {t_txt} {stop_hint}   ", end="", flush=True)

            if send_pulse and not pulse_sent and elapsed >= 3:
                pulse_sent = True
                if is_tty:
                    print()
                print(pick(
                    "[*] Отправка короткого импульса деаутентификации (3 пакета) для переподключения...",
                    "[*] Sending brief deauth pulse (3 packets) to prompt client reconnect...",
                ))
                args = [bssid, iface, channel, "3"]
                if client_mac:
                    args.append(client_mac)
                run_bash("deauth", *args, quiet=True)

            if now - last_check_ts >= 3:
                last_check_ts = now
                if cap_file.is_file():
                    check = verify_capture_file(cap_file, bssid=bssid)
                    if check.valid:
                        if is_tty:
                            print()
                        print(style(f"[+] {check.details}", GREEN))
                        send_desktop_notification(
                            "V1Wifi Handshake",
                            pick(f"Пойман handshake для {bssid}", f"Handshake captured for {bssid}"),
                        )
                        return check

            if timeout_sec > 0 and elapsed >= timeout_sec:
                if is_tty:
                    print()
                print(pick(
                    f"[!] Достигнут таймаут ожидания ({timeout_sec}с).",
                    f"[!] Wait timeout reached ({timeout_sec}s).",
                ))
                break

            if sys.stdin.isatty():
                ready, _, _ = select.select([sys.stdin], [], [], 0.3)
                if ready:
                    sys.stdin.readline()
                    if is_tty:
                        print()
                    print(pick("[*] Ожидание остановлено пользователем.", "[*] Capture stopped by user."))
                    break
            else:
                time.sleep(0.3)
    except KeyboardInterrupt:
        if is_tty:
            print()
        print(pick("\n[*] Захват остановлен пользователем.", "\n[*] Capture stopped by user."))
    finally:
        _terminate_process_group(proc)

    return verify_capture_file(cap_file, bssid=bssid) if cap_file.is_file() else None


def _prompt_wordlist_and_audit(cap_path: Path, bssid: str = "") -> None:
    """Запрашивает путь к словарю у пользователя и запускает проверку пароля по списку."""
    default_wl = "/usr/share/wordlists/rockyou.txt" if Path("/usr/share/wordlists/rockyou.txt").is_file() else ""
    raw_wl = prompt_with_default(pick(
        "Укажите путь к файлу со словарём паролей (Enter — пропустить)",
        "Enter path to password wordlist file (Enter to skip)",
    ), default_wl)
    if not raw_wl:
        return
    wl_path = Path(raw_wl).expanduser()
    found, key, details = audit_handshake_with_wordlist(cap_path, wl_path, bssid=bssid)
    if found:
        print(style(f"\n[!] {details}", GREEN))
    else:
        print(style(f"\n[*] {details}", YELLOW))


def _run_deauth_capture_clean_bruteforce(config: dict[str, object], captures_dir: Path) -> None:
    """Полный цикл: выбор сети по № -> перехват с deauth -> очистка wpaclean -> проверка по словарю."""
    print(style(pick(
        "[!] Используйте данный режим только для проверки пароля собственной Wi-Fi сети.\n",
        "[!] Use this mode only to test password strength on your own Wi-Fi network.\n",
    ), YELLOW))
    iface = ensure_monitor_interface(config)
    if not iface:
        return

    net = choose_target_network(iface, allow_all=False, allow_manual=True)
    if net is None:
        return

    channel = net.channel
    while not is_valid_channel(channel):
        channel = prompt_with_default(pick("Введите канал сети (1-14 или 32-177)", "Enter channel (1-14 or 32-177)"), "1")

    client_mac = ""
    if net.clients:
        print(pick(f"\nКлиенты в сети {net.essid}:", f"\nClients on {net.essid}:"))
        print(f"  [0] {pick('Все клиенты (broadcast)', 'All clients (broadcast)')}")
        for idx, cl in enumerate(net.clients, start=1):
            print(f"  [{idx}] {cl.mac} (PWR={cl.power})")
        raw_cl = prompt_with_default(pick("Выберите клиента для деаутентификации", "Select client for deauth"), "0")
        c_idx = parse_int_in_range(raw_cl, 1, len(net.clients))
        if c_idx is not None:
            client_mac = net.clients[c_idx - 1].mac

    raw_dur = prompt_with_default(pick(
        "Таймаут ожидания handshake в сек (0 = до поимки/Enter)",
        "Handshake wait timeout in sec (0 = until captured/Enter)",
    ), "45")
    duration = parse_int_in_range(raw_dur, 0, 3600) or 0

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ssid = re.sub(r"[^A-Za-z0-9_-]+", "_", net.essid)[:20] or "net"
    prefix = captures_dir / f"hs_{safe_ssid}_{stamp}"

    res = run_smart_handshake_capture(
        iface,
        net.bssid,
        channel,
        prefix,
        duration,
        send_pulse=True,
        client_mac=client_mac,
    )
    if res is None or not res.valid:
        print(style(pick(
            "[!] Полный handshake не зафиксирован — очистка и проверка по словарю пропущены.",
            "[!] Full handshake not captured — cleaning and wordlist check skipped.",
        ), RED))
        return

    print(style(pick("\n[*] Шаг 2: Очистка handshake (wpaclean)...", "\n[*] Step 2: Cleaning handshake (wpaclean)..."), CYAN))
    cleaned_ok, clean_path, clean_msg = clean_handshake_file(res.path, bssid=net.bssid)
    print(f"    {clean_msg}")
    target_for_audit = clean_path if cleaned_ok else res.path

    print(style(pick("\n[*] Шаг 3: Проверка пароля по словарю (aircrack-ng)...", "\n[*] Step 3: Wordlist password check (aircrack-ng)..."), CYAN))
    _prompt_wordlist_and_audit(target_for_audit, bssid=net.bssid)


def main() -> None:
    """Меню захвата, очистки (wpaclean), конвертации и проверки пароля по словарю."""
    print_gradient_banner(BANNER, pick(
        "Захват, очистка (wpaclean) и аудит пароля Handshake / PMKID",
        "Capture, Clean (wpaclean) & Wordlist Audit for Handshake / PMKID",
    ))
    config = load_config()
    captures_dir = ensure_dir(str(config.get("captures_dir", "captures")))

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Перехват Handshake (Deauth) + Очистка + Проверка по словарю', 'Capture Handshake (Deauth) + Clean + Wordlist Audit')}",
        f"{style('[2]', MAGENTA)}  {pick('Обычный захват Handshake (airodump-ng + выбор сети по №)', 'Passive Handshake Capture (airodump-ng + numbered pick)')}",
        f"{style('[3]', MAGENTA)}  {pick('Захват PMKID / EAPOL через hcxdumptool', 'Capture PMKID / EAPOL via hcxdumptool')}",
        f"{style('[4]', MAGENTA)}  {pick('Проверить целостность .cap / .pcapng в captures/', 'Verify .cap / .pcapng files in captures/')}",
        f"{style('[5]', MAGENTA)}  {pick('Очистить существующий .cap от лишних пакетов (wpaclean)', 'Clean existing .cap file (wpaclean)')}",
        f"{style('[6]', MAGENTA)}  {pick('Проверить существующий .cap по словарю паролей (aircrack-ng)', 'Audit existing .cap against wordlist (aircrack-ng)')}",
        f"{style('[7]', MAGENTA)}  {pick('Конвертировать .cap / .pcapng в .hc22000 (hcxpcapngtool)', 'Convert .cap / .pcapng to .hc22000 (hcxpcapngtool)')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print_box("HANDSHAKE / CLEAN / WORDLIST AUDIT", rows, width=76, border_color=CYAN)
    choice = input(style(pick("\n❯ Выберите действие [1]: ", "\n❯ Select action [1]: "), CYAN)).strip() or "1"

    if choice == "0":
        return

    if choice == "1":
        _run_deauth_capture_clean_bruteforce(config, captures_dir)
        return

    if choice == "2":
        iface = ensure_monitor_interface(config)
        if not iface:
            return
        net = choose_target_network(iface, allow_all=False, allow_manual=True)
        if net is None:
            return
        channel = net.channel
        while not is_valid_channel(channel):
            channel = prompt_with_default(pick("Введите канал сети (1-14 или 32-177)", "Enter channel (1-14 or 32-177)"), "1")
        raw_dur = prompt_with_default(pick(
            "Таймаут ожидания в сек (0 = до поимки или Enter)",
            "Wait timeout in sec (0 = until captured or Enter)",
        ), "45")
        duration = parse_int_in_range(raw_dur, 0, 3600) or 0
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_ssid = re.sub(r"[^A-Za-z0-9_-]+", "_", net.essid)[:20] or "net"
        prefix = captures_dir / f"hs_{safe_ssid}_{stamp}"
        res = run_smart_handshake_capture(iface, net.bssid, channel, prefix, duration, send_pulse=False)
        if res is not None:
            print(f"\n[*] {pick('Итог проверки', 'Verification result')} {res.path.name}: {res.details}")
        return

    if choice == "3":
        if not shutil.which("hcxdumptool"):
            print(pick(
                "[!] Утилита hcxdumptool не установлена (см. install.sh или README.md).",
                "[!] hcxdumptool is not installed (see install.sh or README.md).",
            ))
            return
        iface = ensure_monitor_interface(config)
        if not iface:
            return
        ch_spec = prompt_with_default(pick(
            "Каналы с суффиксом диапазона (a=2.4ГГц, b=5ГГц)",
            "Channels with band suffix (a=2.4GHz, b=5GHz)",
        ), "1a,6a,11a")
        raw_dur = prompt_with_default(pick("Длительность захвата в сек", "Capture duration in sec"), "30")
        duration = parse_int_in_range(raw_dur, 5, 3600) or 30
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        outfile = captures_dir / f"hcx_{stamp}.pcapng"
        run_bash("hcx_capture", iface, ch_spec, str(outfile), str(duration))
        if outfile.is_file():
            res = verify_capture_file(outfile)
            print(f"\n[*] {pick('Результат проверки', 'Verification result')} {outfile.name}: {res.details}")
        return

    if choice == "4":
        _check_existing_captures(captures_dir)
        return

    if choice == "5":
        picked = _pick_capture_file(captures_dir, pick("Выберите .cap для очистки через wpaclean", "Select .cap file to clean via wpaclean"))
        if picked is not None:
            ok, out_p, msg = clean_handshake_file(picked)
            print(style(f"\n[{'OK' if ok else 'ERR'}] {msg}", GREEN if ok else YELLOW))
            if ok:
                print(f"    {pick('Файл:', 'File:')} {out_p}")
        return

    if choice == "6":
        picked = _pick_capture_file(captures_dir, pick("Выберите .cap для проверки по словарю", "Select .cap file for wordlist audit"))
        if picked is not None:
            _prompt_wordlist_and_audit(picked)
        return

    if choice == "7":
        picked = _pick_capture_file(captures_dir, pick("Выберите файл для конвертации в .hc22000", "Select file to convert to .hc22000"))
        if picked is not None:
            ok, out_path, count, details = convert_to_hc22000(picked)
            badge = style("OK", GREEN) if ok else style("ERR", YELLOW)
            print(f"\n[{badge}] {details}")
            if ok:
                print(f"    {pick('Путь', 'Path')}: {out_path} ({pick('записей', 'hashes')}: {count})")
        return

    print(pick("[!] Неверный выбор.", "[!] Invalid choice."))


if __name__ == "__main__":
    main()
