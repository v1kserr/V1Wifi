"""Утилиты оформления терминального интерфейса V1Wifi (ANSI-цвета, рамки, баннеры)."""

from __future__ import annotations

import os
import re
import sys
import unicodedata

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Базовая ANSI-палитра (отключается автоматически при NO_COLOR или не-TTY выводе)
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

CYAN = "\033[96m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
WHITE = "\033[97m"
GRAY = "\033[90m"


def supports_color() -> bool:
    """Возвращает True, если вывод поддерживает ANSI-цвета."""
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def style(text: str, *codes: str) -> str:
    """Оборачивает текст в ANSI-последовательности, если цвета поддерживаются."""
    if not codes or not supports_color():
        return text
    return f"{''.join(codes)}{text}{RESET}"


def display_width(text: str) -> int:
    """Вычисляет видимую ширину строки в терминале без учёта ANSI-кодов."""
    plain = ANSI_RE.sub("", text)
    width = 0
    for ch in plain:
        eaw = unicodedata.east_asian_width(ch)
        width += 2 if eaw in {"W", "F"} else 1
    return width


def pad_visible(text: str, target_width: int) -> str:
    """Дополняет строку пробелами справа до нужной видимой ширины."""
    extra = max(0, target_width - display_width(text))
    return f"{text}{' ' * extra}"


def clear_screen() -> None:
    """Очищает экран терминала, если программа запущена в интерактивном TTY."""
    if sys.stdout.isatty():
        os.system("clear")


def print_gradient_banner(banner: str, subtitle: str = "") -> None:
    """Печатает многострочный ASCII-баннер с мягким цветовым градиентом."""
    palette = (CYAN, CYAN, BLUE, BLUE, MAGENTA, MAGENTA)
    lines = [line for line in banner.strip("\n").splitlines()]
    print()
    for idx, line in enumerate(lines):
        color = palette[min(idx, len(palette) - 1)]
        print(f"  {style(line, BOLD, color)}")
    if subtitle:
        print(f"  {style(subtitle, DIM, WHITE)}")
    print()


def print_box(title: str, rows: list[str], width: int = 70, border_color: str = CYAN) -> None:
    """Печатает аккуратно выровненную рамку с заголовком и набором строк."""
    inner = width - 2
    top = f"╭{'─' * inner}╮"
    sep = f"├{'─' * inner}┤"
    bottom = f"╰{'─' * inner}╯"

    print(style(top, border_color))
    if title:
        title_str = style(title, BOLD, WHITE)
        left_pad = max(1, (inner - display_width(title_str)) // 2)
        centered = f"{' ' * left_pad}{title_str}"
        print(
            f"{style('│', border_color)}"
            f"{pad_visible(centered, inner)}"
            f"{style('│', border_color)}"
        )
        print(style(sep, border_color))

    for row in rows:
        if row == "---":
            print(style(sep, border_color))
            continue
        content = f"  {row}"
        print(
            f"{style('│', border_color)}"
            f"{pad_visible(content, inner)}"
            f"{style('│', border_color)}"
        )

    print(style(bottom, border_color))
