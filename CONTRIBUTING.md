# Contributing to V1Wifi

Спасибо за интерес к развитию **V1Wifi**! / Thank you for contributing to **V1Wifi**!

## Как внести изменения / How to contribute

1. Форкните репозиторий и создайте ветку от `main`:
   ```bash
   git checkout -b feature/my-improvement
   ```
2. Соблюдайте общую структуру:
   - Python-модули — в `v1wifi/` (без обязательных сторонних PyPI-зависимостей).
   - Bash-команды для адаптеров — в `bash.sh`.
   - Настройки по умолчанию — в `config.json`.
   - Строки интерфейса — в `v1wifi/i18n.py` (`ru` и `en`).
3. Обязательно проверьте код перед коммитом / PR:
   ```bash
   bash -n bash.sh install.sh update.sh uninstall.sh
   python3 -m py_compile main.py tests/test_v1wifi.py v1wifi/*.py
   python3 -m unittest discover -s tests -v
   ```
4. Откройте Pull Request с кратким описанием изменений.

> ⚠️ Используйте проект исключительно для легального администрирования и тестирования собственных сетей.
