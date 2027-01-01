"""Двуязычная локализация интерфейса V1Wifi (RU / EN)."""

from __future__ import annotations

from typing import Any

SUPPORTED_LANGUAGES: tuple[str, ...] = ("ru", "en")

TRANSLATIONS: dict[str, dict[str, str]] = {
    "ru": {
        "app_subtitle": "V1Wifi v{version}  ·  Администрирование и аудит сетей 802.11",
        "box_status": "СОСТОЯНИЕ СИСТЕМЫ",
        "box_menu": "ГЛАВНОЕ МЕНЮ",
        "lbl_rights": "Права     :",
        "lbl_adapters": "Адаптеры  :",
        "lbl_automode": "Авторежим :",
        "lbl_wps": "WPS/Pixie :",
        "lbl_updates": "Обновления:",
        "lbl_lang_theme": "Язык/Тема :",
        "root_yes": "● root (активно)",
        "root_no": "▲ без root (повышение через sudo)",
        "no_adapters": "✗ адаптеры не обнаружены",
        "auto_mon": "авто-monitor",
        "auto_restore": "автовозврат managed",
        "manual_mode": "○ ручной режим",
        "wps_ready": "● wash + reaver/bully + pixiewps готовы",
        "wps_no_pixie": "▲ wash/reaver готовы, pixiewps не найден",
        "wps_missing": "✗ установите reaver и pixiewps",
        "menu_exit": "Выход из программы",
        "prompt_choice": "❯ Выберите пункт: ",
        "invalid_choice": "[!] Неверный пункт меню. Выберите от 0 до {max_num}.",
        "bye": "Завершение работы...",
        "stopped": "\n[!] Модуль остановлен пользователем.",
        "press_enter": "\nНажмите Enter, чтобы вернуться в меню...",
        "m_1_title": "Создать фейковые сети",
        "m_1_sub": "spammer · выбор SSID по №",
        "m_2_title": "Проверка устойчивости / Deauth",
        "m_2_sub": "deauth · скан + выбор по №",
        "m_3_title": "Сканер эфира и захват трафика",
        "m_3_sub": "scanner · airodump-ng",
        "m_4_title": "Вкл / Выкл режим мониторинга",
        "m_4_sub": "monitor · airmon-ng / iw",
        "m_5_title": "Автопроверка WPS / Pixie Dust",
        "m_5_sub": "wps · wash + reaver/bully",
        "m_6_title": "Handshake, очистка и брутфорс",
        "m_6_sub": "handshake · deauth + словарь",
        "m_7_title": "Анализатор загруженности каналов",
        "m_7_sub": "channels · 2.4 / 5 ГГц",
        "m_8_title": "Аудит безопасности и отчёт HTML",
        "m_8_sub": "audit · JSON / MD / HTML + OUI",
        "m_9_title": "Watchlist: новые устр. / Evil Twin",
        "m_9_sub": "watchlist · Rogue AP монитор",
        "m_10_title": "Диагностика, инъекция и MAC",
        "m_10_sub": "diagnostics · rfkill / mac",
        "m_11_title": "Поиск устройств в сети (ARP)",
        "m_11_sub": "lan_scan · nmap / arp-scan",
        "m_12_title": "Веб-интерфейс V1Wifi-UI",
        "m_12_sub": "web · управление в браузере",
        "m_13_title": "Настройки (язык, тема UI, конфиг)",
        "m_13_sub": "settings · config.json",
    },
    "en": {
        "app_subtitle": "V1Wifi v{version}  ·  802.11 Wireless Administration & Audit",
        "box_status": "SYSTEM STATUS",
        "box_menu": "MAIN MENU",
        "lbl_rights": "Rights    :",
        "lbl_adapters": "Adapters  :",
        "lbl_automode": "Auto-mode :",
        "lbl_wps": "WPS/Pixie :",
        "lbl_updates": "Updates   :",
        "lbl_lang_theme": "Lang/Theme:",
        "root_yes": "● root (active)",
        "root_no": "▲ non-root (sudo elevation)",
        "no_adapters": "✗ no wireless adapters found",
        "auto_mon": "auto-monitor",
        "auto_restore": "auto-restore managed",
        "manual_mode": "○ manual mode",
        "wps_ready": "● wash + reaver/bully + pixiewps ready",
        "wps_no_pixie": "▲ wash/reaver ready, pixiewps missing",
        "wps_missing": "✗ install reaver and pixiewps",
        "menu_exit": "Exit",
        "prompt_choice": "❯ Select option: ",
        "invalid_choice": "[!] Invalid menu item. Choose 0 to {max_num}.",
        "bye": "Shutting down...",
        "stopped": "\n[!] Module interrupted by user.",
        "press_enter": "\nPress Enter to return to menu...",
        "m_1_title": "Create fake networks",
        "m_1_sub": "spammer · numbered SSID pick",
        "m_2_title": "Connection resilience / Deauth",
        "m_2_sub": "deauth · scan + numbered pick",
        "m_3_title": "Wi-Fi scanner & packet capture",
        "m_3_sub": "scanner · airodump-ng",
        "m_4_title": "Toggle Monitor Mode (On / Off)",
        "m_4_sub": "monitor · airmon-ng / iw",
        "m_5_title": "WPS / Pixie Dust auto-check",
        "m_5_sub": "wps · wash + reaver/bully",
        "m_6_title": "Handshake, clean & wordlist audit",
        "m_6_sub": "handshake · deauth + wordlist",
        "m_7_title": "Channel load analyzer",
        "m_7_sub": "channels · 2.4 / 5 GHz",
        "m_8_title": "Security audit & HTML report",
        "m_8_sub": "audit · JSON / MD / HTML + OUI",
        "m_9_title": "Watchlist: new devices / Evil Twin",
        "m_9_sub": "watchlist · Rogue AP monitor",
        "m_10_title": "Diagnostics, injection & MAC",
        "m_10_sub": "diagnostics · rfkill / mac",
        "m_11_title": "LAN device discovery (ARP)",
        "m_11_sub": "lan_scan · nmap / arp-scan",
        "m_12_title": "Web Interface V1Wifi-UI",
        "m_12_sub": "web · browser control panel",
        "m_13_title": "Settings (language, UI theme, config)",
        "m_13_sub": "settings · config.json",
    },
}


def normalize_language(lang: str | None) -> str:
    """Нормализует код языка до поддерживаемых ('ru' или 'en')."""
    code = (lang or "ru").strip().lower()
    return code if code in SUPPORTED_LANGUAGES else "ru"


def get_language(config: dict[str, Any] | None = None) -> str:
    """Возвращает активный язык из переданной или загруженной конфигурации."""
    if config is not None:
        return normalize_language(str(config.get("language", "ru")))
    from v1wifi.core import load_config

    return normalize_language(str(load_config().get("language", "ru")))


def tr(key: str, lang: str | None = None, **kwargs: Any) -> str:
    """Возвращает локализованную строку по ключу с подстановкой параметров."""
    code = normalize_language(lang) if lang else get_language()
    template = TRANSLATIONS.get(code, TRANSLATIONS["ru"]).get(key) or TRANSLATIONS["ru"].get(key, key)
    return template.format(**kwargs) if kwargs else template


def pick(ru_text: str, en_text: str, lang: str | None = None) -> str:
    """Возвращает русскую или английскую строку согласно активному языку в config.json."""
    code = normalize_language(lang) if lang else get_language()
    return en_text if code == "en" else ru_text
