"""Модуль генерации тестовых точек доступа (beacon-фреймов) с чистой остановкой по Enter/Ctrl+C."""

from __future__ import annotations

from v1wifi.core import (
    build_bash_command,
    choose_target_network,
    ensure_monitor_interface,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    run_interruptible_scan,
)
from v1wifi.i18n import pick
from v1wifi.ui import CYAN, GRAY, MAGENTA, print_box, print_gradient_banner, style

BANNER = r'''
██╗░░░██╗░░███╗░░░██╗░░░░░░░██╗██╗███████╗██╗░░░░░░░██████╗██████╗░░█████╗░███╗░░░███╗███╗░░░███╗███████╗██████╗░
██║░░░██║░████║░░░██║░░██╗░░██║██║██╔════╝██║░░░░░░██╔════╝██╔══██╗██╔══██╗████╗░████║████╗░████║██╔════╝██╔══██╗
╚██╗░██╔╝██╔██║░░░╚██╗████╗██╔╝██║█████╗░░██║█████╗╚█████╗░██████╔╝███████║██╔████╔██║██╔████╔██║█████╗░░██████╔╝
░╚████╔╝░╚═╝██║░░░░████╔═████║░██║██╔══╝░░██║╚════╝░╚═══██╗██╔═══╝░██╔══██║██║╚██╔╝██║██║╚██╔╝██║██╔══╝░░██╔══██╗
░░╚██╔╝░░███████╗░░╚██╔╝░╚██╔╝░██║██║░░░░░██║░░░░░░██████╔╝██║░░░░░██║░░██║██║░╚═╝░██║██║░╚═╝░██║███████╗██║░░██║
░░░╚═╝░░░╚══════╝░░░╚═╝░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝░░░░░░╚═════╝░╚═╝░░░░░╚═╝░░╚═╝╚═╝░░░░░╚═╝╚═╝░░░░░╚═╝╚══════╝╚═╝░░╚═╝
'''


def main() -> None:
    """Автоматически включает monitor, предлагает выбор базового SSID и запускает спамер."""
    print_gradient_banner(BANNER, pick(
        "Генератор тестовых точек доступа (Beacon Spammer)",
        "Test Access Point Generator (Beacon Spammer)",
    ))
    config = load_config()
    max_count = int(config.get("spammer_max_count", 50))

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    rows = [
        f"{style('[1]', MAGENTA)}  {pick('Просканировать сети и выбрать базовый SSID по номеру', 'Scan networks and pick base SSID by number')}",
        f"{style('[2]', MAGENTA)}  {pick('Ввести свой префикс вручную', 'Enter custom prefix manually')}",
        "---",
        f"{style('[0]', GRAY)}  {pick('Назад', 'Back')}",
    ]
    print()
    print_box(pick("ВЫБОР ИМЕНИ СЕТИ", "SELECT NETWORK NAME"), rows, width=70, border_color=CYAN)
    mode = input(style(pick("\n❯ Выберите вариант [1]: ", "\n❯ Select option [1]: "), CYAN)).strip() or "1"
    if mode == "0":
        return

    ssid_prefix = ""
    if mode == "1":
        selected = choose_target_network(iface, allow_all=False, allow_manual=False)
        if selected is not None and selected.essid not in {"<скрытая сеть>", "<hidden>"}:
            ssid_prefix = selected.essid[:24]
            print(pick(f"[+] Выбран базовый SSID: {ssid_prefix}", f"[+] Selected base SSID: {ssid_prefix}"))

    if not ssid_prefix:
        while True:
            ssid_prefix = prompt_with_default(pick("Введите префикс названия сетей", "Enter network name prefix"), "V1TestNet")
            if ssid_prefix and len(ssid_prefix) <= 24:
                break
            print(pick("[!] Префикс не должен быть пустым или длиннее 24 символов.", "[!] Prefix must be 1-24 characters."))

    while True:
        raw_count = prompt_with_default(pick(f"Введите количество фейковых сетей (1-{max_count})", f"Enter number of fake APs (1-{max_count})"), "5")
        count = parse_int_in_range(raw_count, 1, max_count)
        if count is not None:
            break
        print(pick(f"[!] Укажите целое число от 1 до {max_count}.", f"[!] Enter an integer from 1 to {max_count}."))

    cmd = build_bash_command("spammer", str(count), ssid_prefix, iface)
    print(pick(
        f"\n[*] Запуск {count} тестовых точек доступа '{ssid_prefix}-*' на {iface}...",
        f"\n[*] Starting {count} test APs '{ssid_prefix}-*' on {iface}...",
    ))
    run_interruptible_scan(cmd, duration_sec=0, label=pick("Рассылка beacon-фреймов", "Broadcasting beacon frames"), capture_stdout=False)
    print(pick(
        "[+] Генерация остановлена. Примечание: клиенты могут кэшировать старые SSID ещё ~30-60 сек.",
        "[+] Beacon spam stopped. Note: clients may cache old SSIDs for ~30-60s.",
    ))


if __name__ == "__main__":
    main()
