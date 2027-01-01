# 📡 V1Wifi

[![CI](https://github.com/v1kserr/V1Wifi/actions/workflows/ci.yml/badge.svg)](https://github.com/v1kserr/V1Wifi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/v1kserr/V1Wifi?label=Release)](https://github.com/v1kserr/V1Wifi/releases)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)](https://github.com/v1kserr/V1Wifi)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Набор консольных утилит на Python и Bash и локальный веб-интерфейс V1Wifi-UI для администрирования, диагностики и аудита беспроводных сетей 802.11.**

> ⚠️ **Важно:** Инструмент предназначен исключительно для администрирования, диагностики и тестирования **собственных** беспроводных сетей или сетей, на аудит которых у вас есть явное разрешение владельца.

![V1Wifi Preview](image.png)

---

## 📋 Содержание

- [Превью интерфейса](#-превью-интерфейса)
- [Функционал](#-функционал)
- [Структура проекта](#-структура-проекта)
- [Конфигурация (`config.json`)](#-конфигурация-configjson)
- [Гайд по библиотекам и зависимостям](#-гайд-по-библиотекам-и-зависимостям)
- [Установка](#-установка)
- [Автовыбор адаптера, режима Monitor и сканирование](#-автовыбор-адаптера-режима-monitor-и-сканирование)
- [Автопроверка WPS и Pixie Dust](#-автопроверка-wps-и-pixie-dust)
- [Запуск и использование](#-запуск-и-использование)
- [Устранение неполадок](#-устранение-неполадок)
- [Контакты](#-контакты)

---

## 🖼 Превью интерфейса

- **Терминальное меню (`v1wifi`)** — цветной ASCII-баннер, панель состояния системы (права `root`, адаптеры `[monitor]`/`[managed]`, авторежим, WPS/Pixie, статус обновлений GitHub, язык/тема) и 13 модулей с выбором сетей и устройств по номеру.
- **Веб-панель `V1Wifi-UI` (`v1wifi --web`)** — единый стиль *Winter Concrete* (а также *OLED Black* и *Slate Cyan*), палитра команд `Ctrl+K`, живое управление адаптерами, скан, аудит, `wpaclean` + проверка по словарю и загрузка отчётов.

---

## 🧭 Функционал

Проект объединяет 13 модулей в едином пакете `v1wifi/`, общее интерактивное меню с CLI-флагами (`main.py`), автоустановщик (`install.sh`) и Bash-обработчик (`bash.sh`):

1. **`v1wifi.spammer`** — генерация тестовых точек доступа (beacon-фреймов) через `airbase-ng`: позволяет выбрать имя сети по номеру из скана или задать свой префикс, корректно очищает фоновые процессы при `Ctrl+C`.
2. **`v1wifi.deauth`** — проверка устойчивости подключений (`aireplay-ng`): автоматически сканирует сети и подключённых клиентов, выбор цели и клиента выполняется **по номеру** (без ручного ввода BSSID/SSID/канала).
3. **`v1wifi.scanner`** — мониторинг эфира (`airodump-ng`), анализатор `Probe Requests`, **инвентаризация Wi-Fi устройств** (тип устройства, вендор OUI, сопоставление с ARP), выбор диапазона (`bg`, `a`, `abg`) и сохранение дампов в `captures/`.
4. **`v1wifi.monitor`** — отдельная функция включения, выключения и быстрого переключения режима мониторинга (`Monitor` / `Managed`), автоопределение адаптера, `airmon-ng check kill` и восстановление `NetworkManager` при выходе.
5. **`v1wifi.wps`** — поиск сетей с WPS (`wash`) и **автопроверка уязвимости Pixie Dust** (`reaver -K 1` / `bully -d` + `pixiewps`) по номеру сети или автоматически по всем незаблокированным AP с отчётом в `reports/` и desktop-уведомлением.
6. **`v1wifi.handshake`** — умный захват 4-way Handshake с автоостановкой (и опциональным коротким проверочным импульсом), захват PMKID (`hcxdumptool`), очистка через `wpaclean`, проверка по словарю (`aircrack-ng`) и конвертация в `.hc22000` (`hcxpcapngtool`).
7. **`v1wifi.channels`** — анализатор загруженности каналов (2.4 ГГц и 5 ГГц) с ASCII-гистограммой и рекомендацией наименее загруженных каналов.
8. **`v1wifi.audit`** — аудит безопасности Wi-Fi сетей (Open/WEP/WPA/WPA2/WPA3, PMF 802.11w, открытый WPS, вендор OUI) с экспортом отчёта в **JSON, Markdown и HTML**.
9. **`v1wifi.watchlist`** — мониторинг эфира относительно базового снимка: обнаружение новых устройств/скрытых сетей и возможного Rogue AP / Evil Twin с desktop-уведомлениями.
10. **`v1wifi.diagnostics`** — проверка прав `root`, возможностей `iw phy`, утилит, `rfkill`, тест инъекции, смена MAC, просмотр отчётов/логов и редактирование `config.json` из меню.
11. **`v1wifi.lan_scan`** — поиск и профилирование устройств в подключённой сети (`nmap -sn -PR`, `arp-scan`, `netdiscover`, `ip neigh`, `avahi-browse`): IP, Hostname, MAC (включая отметку Randomized MAC), OUI-вендор, тип/роль устройства, шлюз `[GW]` и карточка устройства с JSON-отчётом.
12. **`v1wifi.web_report` (V1Wifi-UI)** — лёгкий веб-интерфейс в браузере (`v1wifi --web` / `--ui`) с единой системой тем (`Winter Concrete`, `OLED Black`, `Slate Cyan`), полным переключением языка `RU / EN`, палитрой команд `Ctrl+K`, сканированием, аудитом, проверкой по словарю и скачиванием отчётов/дампов.
13. **`v1wifi.settings`** — отдельный пункт настроек в меню (`v1wifi --settings`): смена языка (`ru` / `en`), темы V1Wifi-UI и всех параметров `config.json`.

---

## 📁 Структура проекта

```text
V1Wifi/
├── main.py             # Точка входа, главное меню и CLI-флаги (--check, --monitor, --channels)
├── bash.sh             # Bash-обработчик команд airmon/airodump/aireplay/airbase/wash/reaver
├── install.sh          # Автоустановщик (пакеты, .venv, язык/тема и глобальная команда v1wifi)
├── update.sh           # Отдельный скрипт обновления V1Wifi из Git
├── uninstall.sh        # Отдельный скрипт удаления V1Wifi и команды v1wifi
├── pyproject.toml      # Метаданные пакета v1wifi
├── LICENSE             # Лицензия MIT
├── CONTRIBUTING.md     # Гайд для контрибьюторов
├── config.json         # Именованные параметры, таймауты и автовозврат managed
├── requirements.txt    # Описание Python-зависимостей (только стандартная библиотека)
├── README.md
├── .gitignore
├── image.png
├── tests/
│   └── test_v1wifi.py  # Автотесты (unittest)
└── v1wifi/             # Единый пакет Python-модулей
    ├── __init__.py
    ├── ui.py           # Терминальный интерфейс: ANSI-цвета, рамки, градиентные баннеры
    ├── i18n.py         # Двуязычная локализация интерфейса (RU / EN)
    ├── themes.py       # Единая система тем (Winter Concrete / OLED Black / Slate Cyan)
    ├── settings.py     # Меню настроек config.json (язык, тема, параметры)
    ├── oui.py          # Определение производителя (OUI) и классификация типа устройства
    ├── core.py         # Конфиг, логирование, автоадаптер, авто-monitor и выбор по номеру
    ├── monitor.py      # Включение/выключение и переключение режима мониторинга
    ├── scanner.py      # Сканирование эфира, Probe Requests и инвентаризация Wi-Fi устройств
    ├── deauth.py       # Проверка устойчивости (Deauth)
    ├── spammer.py      # Генератор тестовых точек доступа
    ├── wps.py          # Автопроверка WPS и Pixie Dust
    ├── handshake.py    # Захват, очистка (wpaclean), проверка по словарю и .hc22000
    ├── channels.py     # Анализатор загруженности Wi-Fi каналов
    ├── audit.py        # Аудит безопасности сетей и экспорт отчёта (JSON / MD / HTML)
    ├── lan_scan.py     # Поиск и профилирование LAN-устройств (ARP, mDNS, Hostname, OUI)
    ├── web_report.py   # Локальный веб-портал в браузере для просмотра и скачивания
    ├── watchlist.py    # Мониторинг новых устройств и Rogue AP / Evil Twin
    └── diagnostics.py  # Диагностика, настройки config.json, отчёты и веб-портал
```

---

## ⚙️ Конфигурация (`config.json`)

Все изменяемые параметры, таймауты и значения сессии по умолчанию вынесены в [`config.json`](config.json):

| Параметр | По умолчанию | Описание |
| --- | --- | --- |
| `default_interface` | `""` | Имя Wi-Fi адаптера по умолчанию (если пусто — автоопределение через `iw dev`) |
| `language` | `"ru"` | Язык интерфейса (`"ru"` или `"en"`) |
| `ui_theme` | `"winter_concrete"` | Тема V1Wifi-UI и HTML-отчётов (`winter_concrete`, `oled_black`, `slate_blue`) |
| `auto_select_adapter` | `true` | Автоматически выбирать адаптер (приоритет: `monitor` -> USB -> встроенный) |
| `auto_enable_monitor` | `true` | Автоматически переводить выбранный адаптер в режим `monitor` |
| `auto_restore_managed` | `true` | Автоматически предлагать возврат адаптера в `managed` при выходе |
| `auto_kill_conflicts` | `false` | Автоматически выполнять `airmon-ng check kill` перед включением `monitor` |
| `enable_notifications` | `true` | Отправлять desktop-уведомления через `notify-send` |
| `check_updates_on_startup` | `true` | Проверять наличие новой версии на GitHub при запуске (терминал + V1Wifi-UI) |
| `default_target_bssid` | `""` | BSSID целевой точки доступа при ручном вводе |
| `default_client_mac` | `""` | MAC клиента по умолчанию для точечного `deauth` |
| `default_channel` | `""` | Канал Wi-Fi по умолчанию (`1–14` или `32–177`) |
| `spammer_max_count` | `50` | Ограничение максимального числа создаваемых тестовых AP |
| `deauth_packet_count` | `0` | Число пакетов `deauth` по умолчанию (`0` = непрерывно до `Ctrl+C`) |
| `scan_band` | `"bg"` | Диапазон сканирования (`bg`, `a`, `abg`) |
| `quick_scan_seconds` | `10` | Длительность быстрого сканирования сетей для нумерованного выбора |
| `wps_scan_seconds` | `15` | Длительность автопоиска WPS-сетей через `wash` (в секундах) |
| `pixie_timeout_seconds` | `45` | Таймаут проверки Pixie Dust на одну точку доступа |
| `pixie_tool` | `"auto"` | Инструмент для Pixie Dust (`auto`, `reaver`, `bully`) |
| `captures_dir` | `"captures"` | Папка для сохранения дампов `airodump-ng` |
| `reports_dir` | `"reports"` | Папка для сохранения JSON-отчётов аудита WPS / Pixie Dust |
| `log_file` | `"reports/v1wifi.log"` | Журнал запусков и ошибок команд |

---

## 📦 Гайд по библиотекам и зависимостям

### 1. Python-библиотеки (`requirements.txt`)

Проект **не требует установки сторонних пакетов через `pip`**: весь код написан на стандартной библиотеке Python 3.10+ (`json`, `csv`, `re`, `subprocess`, `pathlib`, `dataclasses`, `tempfile`, `unicodedata`). Это сделано специально, чтобы `sudo python3 main.py` работал сразу на Arch Linux, Kali, Ubuntu и Debian без ошибок `externally-managed-environment`.

При желании создать виртуальное окружение (например, для запуска тестов):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Системные пакеты и утилиты Linux

Основная работа с Wi-Fi адаптером и 802.11-фреймами выполняется через системные пакеты:

| Пакет | Утилиты внутри | Назначение в проекте | Статус |
| --- | --- | --- | --- |
| `aircrack-ng` | `airmon-ng`, `airodump-ng`, `aireplay-ng`, `airbase-ng` | Мониторинг, сканирование, deauth, фейковые AP, тест инъекции | **Обязателен** |
| `iw` | `iw` | Автоопределение адаптеров, режима (`managed`/`monitor`) и каналов 2.4/5 ГГц | **Обязателен** |
| `wireless_tools` / `wireless-tools` | `iwconfig` | Резервное переключение каналов | Рекомендуется |
| `reaver` | `wash`, `reaver` | Поиск сетей с WPS и проверка Pixie Dust (`-K 1`) | Для `v1wifi.wps` |
| `pixiewps` | `pixiewps` | Офлайн-расчёт WPS PIN при проверке Pixie Dust | Для `v1wifi.wps` |
| `bully` | `bully` | Альтернативный движок WPS / Pixie Dust (`-d`) | Опционально |
| `macchanger` | `macchanger` | Смена MAC-адреса (иначе используется встроенный `ip link`) | Опционально |
| `rfkill` | `rfkill` | Проверка программной/аппаратной блокировки Wi-Fi | Опционально |
| `hcxtools` / `hcxdumptool` | `hcxdumptool` | Отображается в диагностике для захвата PMKID/EAPOL | Опционально |
| `nmap`, `arp-scan`, `netdiscover` | `nmap`, `arp-scan`, `netdiscover` | Поиск и профилирование устройств в подключённой LAN (`lan_scan`) | Опционально |

### 3. Установка системных библиотек

```bash
# Arch Linux
sudo pacman -S aircrack-ng wireless_tools iw reaver pixiewps macchanger python

# Debian / Ubuntu / Kali Linux
sudo apt update && sudo apt install -y aircrack-ng wireless-tools iw reaver pixiewps macchanger python3

# Fedora
sudo dnf install -y aircrack-ng wireless-tools iw reaver pixiewps macchanger python3
```

### 4. Требования к оборудованию и правам

* **Оборудование:** Wi-Fi адаптер с поддержкой режима `Monitor` и инъекции пакетов (например, чипсеты Ralink RT3070/MT7601U, Atheros AR9271, Realtek RTL8812AU/RTL8814AU).
* **Права:** запуск с правами `root` / `sudo`.
* **Быстрая самопроверка:** выберите пункт **6 → 1** в главном меню — модуль покажет, какие утилиты найдены, а каких не хватает.

---

## 📥 Автоматическая установка (глобальная команда `v1wifi`)

Скрипт `install.sh` автоматически определяет дистрибутив (**Arch, Manjaro, EndeavourOS, Kali, Debian, Ubuntu, Mint, Fedora, openSUSE, Void, Alpine, Gentoo, Solus**), ставит системные пакеты, создаёт изолированное Python-окружение `.venv` в `/opt/v1wifi/.venv` и добавляет глобальную команду `v1wifi` в `/usr/local/bin/v1wifi`:

```bash
git clone https://github.com/v1kserr/V1Wifi.git
cd V1Wifi
chmod +x install.sh
sudo ./install.sh
```

После этого программу можно запускать **из любого терминала и любой папки** одной командой:

```bash
v1wifi
```

При запуске `sudo ./install.sh` открывается интерактивное меню установщика со статусами каждого раздела (`[ЕСТЬ]` / `[ЧАСТИЧНО]` / `[НЕТ]`): можно установить компоненты по отдельности (базовые пакеты, WPS/Pixie Dust, доп. утилиты, `.venv`, команду `v1wifi`) или выбрать пункт **`[6] Запустить ВСЁ сразу`**.

Дополнительные режимы установщика:

```bash
sudo ./install.sh --yes             # полная автоустановка без интерактивного меню
sudo ./install.sh --lang en --theme oled_black --yes  # сразу выбрать язык и тему UI
sudo ./install.sh --local           # создать .venv в текущей папке репозитория
sudo ./install.sh --no-system-deps  # без системных пакетов (только .venv и команда v1wifi)
sudo ./update.sh                    # обновить V1Wifi из GitHub
sudo ./uninstall.sh                 # удалить команду v1wifi и /opt/v1wifi
```

---

## 🛰 Автовыбор адаптера, режима Monitor и сканирование

При запуске любого рабочего модуля (`Spammer`, `Deauth`, `Scanner`, `WPS`, `Тест инъекции`):

1. **Автоопределение адаптера** — `v1wifi.core.ensure_monitor_interface()` ищет Wi-Fi интерфейсы через `iw dev`, отдавая приоритет адаптерам уже в режиме `monitor`, затем внешним USB-адаптерам.
2. **Автовключение режима мониторинга** — если адаптер находится в `managed`, автоматически запускается `airmon-ng start` (с откатом на `iw dev <iface> set type monitor`), после чего определяется итоговое имя интерфейса (`wlan0` или `wlan0mon`).
3. **Выбор сети по номеру** — в `Deauth`, `Scanner`, `Spammer` и `WPS` перед работой можно просканировать эфир и выбрать целевую сеть (а в `Deauth` — и клиента) **просто по номеру из таблицы** (`1`, `2`, `3`...), без ручного ввода SSID, BSSID и канала.

---

## 🔐 Автопроверка WPS и Pixie Dust

Модуль **`v1wifi.wps`** (пункт 5 главного меню):

1. Сканирует WPS-сети через `wash -i <iface> -j` и выводит нумерованную таблицу (BSSID, канал, сигнал, версия WPS, статус `Locked`, ESSID).
2. Позволяет выбрать конкретную сеть по номеру (`1..N`) или запустить автопроверку (`a`) по всем незаблокированным (`Locked = Нет`) WPS-сетям с таймаутом `pixie_timeout_seconds`.
3. Выявляет уязвимость Pixie Dust (`reaver -K 1` / `bully -d`) и сохраняет JSON-отчёт в `reports/pixie_audit_<timestamp>.json`.

> 💡 Если проверка выявила уязвимость Pixie Dust на вашей точке доступа, **отключите WPS в настройках роутера** и обновите прошивку устройства.

---

## 🚀 Запуск и использование

```bash
# Интерактивное меню из любого терминала (после install.sh)
v1wifi

# Быстрые CLI-команды (без меню)
v1wifi --version
v1wifi --check
v1wifi --monitor on --iface wlan1
v1wifi --monitor off --iface wlan1mon
v1wifi --monitor toggle
v1wifi --channels --band abg
v1wifi --audit --band bg
v1wifi --lan-scan
v1wifi --web
v1wifi --update-check
v1wifi --wps-auto

# Или локальный запуск из папки репозитория
sudo python3 main.py

# Запуск автотестов
python3 -m unittest discover -s tests -v
```

### Прямой вызов функций через `bash.sh`:

```bash
sudo ./bash.sh monitor 1 wlan1
sudo ./bash.sh monitor 2 wlan1mon
sudo ./bash.sh monitor toggle wlan1
sudo ./bash.sh monitor 3
sudo ./bash.sh scanner wlan1mon abg
sudo ./bash.sh net_scan wlan1mon 10 bg /tmp/scan
sudo ./bash.sh handshake_capture wlan1mon AA:BB:CC:DD:EE:FF 6 /tmp/hs 30
sudo ./bash.sh spammer 10 TestNet wlan1mon
sudo ./bash.sh deauth AA:BB:CC:DD:EE:FF wlan1mon 6 20
sudo ./bash.sh wps_scan wlan1mon 15
sudo ./bash.sh pixie_check wlan1mon AA:BB:CC:DD:EE:FF 6 45 auto
sudo ./bash.sh mac_spoof wlan1
```

### Публикация релиза на GitHub

В репозитории настроен workflow [`.github/workflows/release.yml`](.github/workflows/release.yml). Чтобы выпустить новый релиз (например, `v2.0.0`):

```bash
git tag -a v2.0.0 -m "V1Wifi v2.0.0"
git push origin v2.0.0
```

После пуша тега GitHub Actions автоматически создаст Release с архивом `V1Wifi-v2.0.0.tar.gz`, а программа начнёт видеть новую версию через встроенную проверку обновлений.

---

## 🛠 Устранение неполадок

* **`Device or resource busy` при переключении канала/мониторинга**
  Включите `auto_kill_conflicts: true` в `config.json` или выполните пункт `4 -> 4` (`sudo ./bash.sh monitor 3`).
* **Ошибка `pixiewps не найдена` при проверке WPS**
  Установите `pixiewps` через пакетный менеджер (`pacman -S pixiewps` или `apt install pixiewps`).
* **Интерфейс не переходит в режим `Monitor`**
  Проверьте поддержку monitor-режима драйвером и отсутствие блокировки `rfkill` в пункте 6 меню.

---

## 📞 Контакты

* **Автор (Telegram):** [@v1kserr](https://t.me/v1kserr)
* **Telegram-канал:** [V1TEAM_IT](https://t.me/V1TEAM_IT)

---

> ❗ **Отказ от ответственности:** Разработчик не несет ответственности за неправомерное использование программного обеспечения. Используйте утилиту только на оборудовании и в сетях, на тестирование которых у вас есть явное разрешение.
