"""Модуль настроек config.json: язык (RU/EN), тема V1Wifi-UI и параметры работы."""

from __future__ import annotations

from v1wifi.core import (
    is_valid_channel,
    is_valid_iface_name,
    load_config,
    parse_int_in_range,
    prompt_with_default,
    save_config,
)
from v1wifi.i18n import SUPPORTED_LANGUAGES, normalize_language, pick
from v1wifi.themes import THEMES, normalize_theme
from v1wifi.ui import CYAN, GRAY, GREEN, MAGENTA, WHITE, YELLOW, print_box, style


def main() -> None:
    """Интерактивное меню настроек языка, темы интерфейса и параметров config.json."""
    editable: tuple[tuple[str, str, str, str], ...] = (
        ("language", "lang", "Язык интерфейса (ru / en)", "Interface language (ru / en)"),
        ("ui_theme", "theme", "Тема V1Wifi-UI", "V1Wifi-UI Theme"),
        ("default_interface", "iface", "Интерфейс по умолчанию", "Default interface"),
        ("auto_select_adapter", "bool", "Автовыбор адаптера", "Auto-select adapter"),
        ("auto_enable_monitor", "bool", "Автовключение режима monitor", "Auto-enable monitor mode"),
        ("auto_restore_managed", "bool", "Автовозврат managed и NetworkManager", "Auto-restore managed & NetworkManager"),
        ("auto_kill_conflicts", "bool", "Авто-запуск airmon-ng check kill", "Auto-run airmon-ng check kill"),
        ("enable_notifications", "bool", "Desktop-уведомления (notify-send)", "Desktop notifications (notify-send)"),
        ("check_updates_on_startup", "bool", "Проверять обновления при запуске", "Check GitHub updates on startup"),
        ("scan_band", "band", "Диапазон сканирования (bg / a / abg)", "Scan band (bg / a / abg)"),
        ("quick_scan_seconds", "int", "Время быстрого скана (сек, 3-60)", "Quick scan duration (sec, 3-60)"),
        ("pixie_timeout_seconds", "int", "Таймаут Pixie Dust на AP (сек, 10-180)", "Pixie Dust timeout per AP (sec, 10-180)"),
        ("default_channel", "channel", "Канал по умолчанию", "Default channel"),
    )

    while True:
        cfg = load_config()
        lang = normalize_language(str(cfg.get("language", "ru")))
        title = "НАСТРОЙКИ V1WIFI (config.json)" if lang == "ru" else "V1WIFI SETTINGS (config.json)"

        rows: list[str] = []
        for idx, (key, kind, label_ru, label_en) in enumerate(editable, start=1):
            label = label_ru if lang == "ru" else label_en
            val = cfg.get(key)
            if kind == "bool":
                on_txt = "Вкл" if lang == "ru" else "On"
                off_txt = "Выкл" if lang == "ru" else "Off"
                val_str = style(on_txt, GREEN) if val else style(off_txt, YELLOW)
            elif kind == "theme":
                t_key = normalize_theme(str(val))
                val_str = style(f"{THEMES[t_key]['name']} ({t_key})", CYAN)
            elif kind == "lang":
                val_str = style(str(val).upper(), CYAN)
            else:
                empty_txt = "<авто>" if lang == "ru" else "<auto>"
                val_str = str(val) if val != "" else style(empty_txt, GRAY)
            rows.append(f"{style(f'[{idx:>2}]', MAGENTA)} {label:<42} = {val_str}")

        rows.append("---")
        back_txt = "Назад в главное меню" if lang == "ru" else "Back to main menu"
        rows.append(f"{style('[ 0]', GRAY)} {back_txt}")

        print()
        print_box(title, rows, width=76, border_color=CYAN)
        prompt_txt = "\n❯ Выберите номер параметра: " if lang == "ru" else "\n❯ Select setting number: "
        raw = input(style(prompt_txt, CYAN)).strip()
        if raw == "0" or not raw:
            return

        idx = parse_int_in_range(raw, 1, len(editable))
        if idx is None:
            print("[!] Неверный номер." if lang == "ru" else "[!] Invalid number.")
            continue

        key, kind, label_ru, label_en = editable[idx - 1]
        label = label_ru if lang == "ru" else label_en

        if kind == "bool":
            cfg[key] = not bool(cfg.get(key, False))
        elif kind == "lang":
            current_lang = normalize_language(str(cfg.get("language", "ru")))
            next_lang = "en" if current_lang == "ru" else "ru"
            print(f"{pick('Доступные языки', 'Available languages', lang=lang)}: {', '.join(SUPPORTED_LANGUAGES)}")
            picked = prompt_with_default(label, next_lang).lower()
            if picked not in SUPPORTED_LANGUAGES:
                print(pick("[!] Допустимо только ru или en.", "[!] Only 'ru' or 'en' allowed.", lang=lang))
                continue
            cfg[key] = picked
        elif kind == "theme":
            theme_keys = list(THEMES.keys())
            print(pick("\nТемы оформления:", "\nThemes:", lang=lang))
            for t_idx, t_key in enumerate(theme_keys, start=1):
                print(f"  [{t_idx}] {THEMES[t_key]['name']} ({t_key})")
            t_raw = input(pick(f"Выберите номер темы (1-{len(theme_keys)}): ", f"Select theme number (1-{len(theme_keys)}): ", lang=lang)).strip()
            t_idx_val = parse_int_in_range(t_raw, 1, len(theme_keys))
            if t_idx_val is None:
                print(pick("[!] Неверный номер темы.", "[!] Invalid theme number.", lang=lang))
                continue
            cfg[key] = theme_keys[t_idx_val - 1]
        elif kind == "band":
            val = prompt_with_default(label, str(cfg.get(key, "bg"))).lower()
            if val not in {"bg", "a", "abg"}:
                print(pick("[!] Допустимы только bg, a или abg.", "[!] Only 'bg', 'a', or 'abg' allowed.", lang=lang))
                continue
            cfg[key] = val
        elif kind == "int":
            min_v, max_v = (3, 60) if key == "quick_scan_seconds" else (10, 180)
            val = prompt_with_default(label, str(cfg.get(key, min_v)))
            parsed = parse_int_in_range(val, min_v, max_v)
            if parsed is None:
                print(pick(f"[!] Укажите целое число от {min_v} до {max_v}.", f"[!] Enter an integer between {min_v} and {max_v}.", lang=lang))
                continue
            cfg[key] = parsed
        elif kind == "channel":
            clear_hint = pick("Enter = очистить", "Enter = clear", lang=lang)
            val = input(f"{label} ({clear_hint}): ").strip()
            if val and not is_valid_channel(val):
                print(pick("[!] Некорректный номер канала.", "[!] Invalid channel number.", lang=lang))
                continue
            cfg[key] = val
        else:
            clear_hint = pick("Enter = очистить", "Enter = clear", lang=lang)
            val = input(f"{label} ({clear_hint}): ").strip()
            if val and not is_valid_iface_name(val):
                print(pick("[!] Некорректное имя интерфейса.", "[!] Invalid interface name.", lang=lang))
                continue
            cfg[key] = val

        if save_config(cfg):
            saved_lang = normalize_language(str(cfg.get("language", lang)))
            print(style(f"[+] {pick('Сохранено', 'Saved', lang=saved_lang)}: {key} = {cfg[key]}", GREEN))


if __name__ == "__main__":
    main()
