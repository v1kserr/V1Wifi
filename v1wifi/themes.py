"""Единая система тем оформления для V1Wifi-UI и HTML-отчётов."""

from __future__ import annotations

from dataclasses import dataclass

THEMES: dict[str, dict[str, str]] = {
    "winter_concrete": {
        "name": "Winter Concrete",
        "bg_radial": "#13161d",
        "bg": "#090a0d",
        "nav_bg": "rgba(11, 12, 16, 0.88)",
        "surface": "#111318",
        "surface_2": "#0c0d11",
        "border": "#22252e",
        "border_strong": "#323744",
        "text": "#eceef2",
        "text_dim": "#8b919e",
        "text_muted": "#5d6370",
        "ice": "#e8ecf2",
        "ice_text": "#090a0d",
        "bar_fill": "#e8ecf2",
        "tag": "WINTER CONCRETE",
    },
    "oled_black": {
        "name": "OLED Black",
        "bg_radial": "#09090b",
        "bg": "#000000",
        "nav_bg": "rgba(4, 4, 6, 0.92)",
        "surface": "#08090c",
        "surface_2": "#030305",
        "border": "#1b1d24",
        "border_strong": "#2b2f3a",
        "text": "#f4f4f5",
        "text_dim": "#a1a1aa",
        "text_muted": "#71717a",
        "ice": "#ffffff",
        "ice_text": "#000000",
        "bar_fill": "#ffffff",
        "tag": "OLED BLACK",
    },
    "slate_blue": {
        "name": "Slate Cyan",
        "bg_radial": "#172554",
        "bg": "#0b1120",
        "nav_bg": "rgba(11, 17, 32, 0.90)",
        "surface": "#111827",
        "surface_2": "#0f172a",
        "border": "#1f2937",
        "border_strong": "#334155",
        "text": "#e5e7eb",
        "text_dim": "#9ca3af",
        "text_muted": "#64748b",
        "ice": "#38bdf8",
        "ice_text": "#080d1a",
        "bar_fill": "#38bdf8",
        "tag": "SLATE CYAN",
    },
}

DEFAULT_THEME = "winter_concrete"


@dataclass(frozen=True)
class ThemeSpec:
    """Описание одной темы оформления."""

    key: str
    tokens: dict[str, str]


def normalize_theme(theme_key: str | None) -> str:
    """Возвращает валидный ключ темы (по умолчанию winter_concrete)."""
    cleaned = (theme_key or DEFAULT_THEME).strip().lower()
    return cleaned if cleaned in THEMES else DEFAULT_THEME


def get_theme_tokens(theme_key: str | None = None) -> dict[str, str]:
    """Возвращает словарь CSS-переменных для выбранной темы."""
    return dict(THEMES[normalize_theme(theme_key)])
