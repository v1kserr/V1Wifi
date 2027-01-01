"""Локальный веб-интерфейс V1Wifi-UI в стиле Winter Concrete: адаптеры, скан, аудит, обновления и загрузки."""

from __future__ import annotations

import html
import json
import os
import pwd
import secrets
import shutil
import subprocess
import threading
import webbrowser
from dataclasses import asdict
from datetime import datetime
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from v1wifi import __version__
from v1wifi.core import (
    ensure_dir,
    ensure_monitor_interface,
    is_root,
    is_valid_channel,
    is_valid_iface_name,
    is_valid_mac,
    list_wireless_interfaces,
    load_config,
    run_bash,
    save_config,
    scan_wifi_networks,
    set_monitor_mode,
    toggle_monitor_mode,
)
from v1wifi.i18n import SUPPORTED_LANGUAGES, normalize_language, pick
from v1wifi.oui import lookup_vendor
from v1wifi.themes import THEMES, get_theme_tokens, normalize_theme
from v1wifi.updater import check_for_updates

_ACTION_LOCK = threading.Lock()
_LAST_SCAN_CACHE: list[dict[str, Any]] = []
_LAST_CHANNELS_CACHE: dict[str, Any] = {}


def open_url_in_browser(url: str) -> bool:
    """Открывает URL в браузере пользователя (корректно работает и при запуске под sudo)."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    xdg = shutil.which("xdg-open")

    if sudo_user and sudo_user != "root" and xdg:
        try:
            pw = pwd.getpwnam(sudo_user)
            env = dict(os.environ)
            env.setdefault("DISPLAY", ":0")
            runtime_dir = f"/run/user/{pw.pw_uid}"
            if Path(runtime_dir).is_dir():
                env.setdefault("XDG_RUNTIME_DIR", runtime_dir)
                bus_sock = Path(runtime_dir) / "bus"
                if bus_sock.exists():
                    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={bus_sock}")
            subprocess.Popen(
                ["sudo", "-u", sudo_user, xdg, url],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        except (KeyError, subprocess.SubprocessError, OSError):
            pass

    if xdg and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        try:
            subprocess.Popen(
                [xdg, url],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
        except (subprocess.SubprocessError, OSError):
            pass

    try:
        return bool(webbrowser.open(url))
    except webbrowser.Error:
        return False


def _safe_resolve(base_dir: Path, filename: str) -> Path | None:
    """Безопасно разрешает имя файла внутри целевой папки без выхода за её пределы."""
    clean_name = Path(unquote(filename)).name
    if not clean_name or clean_name in {".", ".."}:
        return None
    candidate = (base_dir / clean_name).resolve()
    base_resolved = base_dir.resolve()
    if candidate.parent != base_resolved or not candidate.is_file():
        return None
    return candidate


def _load_latest_audit_json(reports_dir: Path) -> dict[str, Any] | None:
    """Загружает самый свежий JSON-отчёт security_audit_*.json, если он есть."""
    audits = sorted(
        reports_dir.glob("security_audit_*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not audits:
        return None
    try:
        data = json.loads(audits[0].read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _read_recent_log_lines(reports_dir: Path, limit: int = 6) -> list[str]:
    """Читает последние строки журнала v1wifi.log для ленты событий."""
    log_path = reports_dir / "v1wifi.log"
    if not log_path.is_file():
        return []
    try:
        lines = [line.strip() for line in log_path.read_text(encoding="utf-8", errors="ignore").splitlines() if line.strip()]
        return list(reversed(lines[-limit:]))
    except OSError:
        return []


def _collect_state_payload(reports_dir: Path, captures_dir: Path, force_update: bool = False) -> dict[str, Any]:
    """Собирает текущее состояние адаптеров, обновлений, журнала, отчётов и последнего аудита."""
    interfaces = [
        {
            "name": i.name,
            "mode": i.mode,
            "mac": i.mac,
            "channel": i.channel,
            "driver": i.driver,
            "is_usb": i.is_usb,
        }
        for i in list_wireless_interfaces()
    ]
    upd = asdict(check_for_updates(timeout_sec=2.0, force=force_update))

    report_files = [
        {
            "name": p.name,
            "size_kb": max(1, (p.stat().st_size + 1023) // 1024),
            "mtime": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "viewable": p.suffix.lower() in {".html", ".md", ".json", ".txt", ".log", ".csv"},
        }
        for p in sorted(
            [f for f in reports_dir.iterdir() if f.is_file()],
            key=lambda f: f.stat().st_mtime,
            reverse=True,
        )
    ] if reports_dir.is_dir() else []

    capture_files = [
        {
            "name": p.name,
            "size_kb": max(1, (p.stat().st_size + 1023) // 1024),
            "mtime": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            "viewable": p.suffix.lower() in {".csv", ".txt", ".hc22000"},
        }
        for p in sorted(
            [f for f in captures_dir.iterdir() if f.is_file()],
            key=lambda f: f.stat().st_mtime,
            reverse=True,
        )
    ] if captures_dir.is_dir() else []

    cfg = load_config()
    lang = normalize_language(str(cfg.get("language", "ru")))
    latest_audit = _load_latest_audit_json(reports_dir)
    return {
        "version": __version__,
        "is_root": is_root(),
        "language": lang,
        "theme": normalize_theme(str(cfg.get("ui_theme", "winter_concrete"))),
        "themes": THEMES,
        "interfaces": interfaces,
        "update": upd,
        "networks": _LAST_SCAN_CACHE,
        "channels": _LAST_CHANNELS_CACHE,
        "latest_audit": latest_audit or {"generated_at": pick("нет данных", "no data", lang=lang), "entries": []},
        "logs": _read_recent_log_lines(reports_dir),
        "reports": report_files,
        "captures": capture_files,
    }


def render_dashboard_html(reports_dir: Path, captures_dir: Path, api_token: str = "") -> str:
    """Формирует интерактивный веб-интерфейс V1Wifi-UI с единой системой тем и RU/EN."""
    state = _collect_state_payload(reports_dir, captures_dir, force_update=False)
    initial_json = json.dumps(state, ensure_ascii=False).replace("</", "<\\/")
    ver = html.escape(__version__)
    root_label = "ROOT" if state["is_root"] else "USER"
    t = get_theme_tokens(state["theme"])

    return f"""<!DOCTYPE html>
<html lang="{html.escape(state['language'])}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>v1wifi // {html.escape(t['tag'])} v{ver}</title>
<style>
  :root {{
    --bg: {t['bg']};
    --bg-radial: {t['bg_radial']};
    --nav-bg: {t['nav_bg']};
    --surface: {t['surface']};
    --surface-2: {t['surface_2']};
    --surface-hover: #171a21;
    --border: {t['border']};
    --border-strong: {t['border_strong']};
    --text: {t['text']};
    --text-dim: {t['text_dim']};
    --text-muted: {t['text_muted']};
    --ice: {t['ice']};
    --ice-text: {t['ice_text']};
    --ice-hover: #ffffff;
    --ok: #86efac;
    --warn: #fcd34d;
    --danger: #fca5a5;
  }}
  * {{ box-sizing: border-box; }}
  html {{ scroll-behavior: smooth; }}
  body {{
    margin: 0;
    min-height: 100vh;
    background: radial-gradient(circle at 50% 0%, var(--bg-radial) 0%, var(--bg) 62%);
    color: var(--text);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    font-size: 14px;
    line-height: 1.5;
  }}
  .mono {{ font-family: "JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, monospace; }}
  a {{ color: inherit; text-decoration: none; }}

  /* Top Navbar */
  .navbar {{
    position: sticky; top: 0; z-index: 40;
    background: var(--nav-bg);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }}
  .nav-inner {{
    max-width: 1320px; margin: 0 auto; padding: 10px 20px;
    display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap;
  }}
  .nav-left {{ display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }}
  .brand {{ display: inline-flex; align-items: center; gap: 9px; font-weight: 700; font-size: 15px; letter-spacing: -0.2px; }}
  .brand-mark {{
    display: inline-flex; align-items: center; justify-content: center;
    width: 26px; height: 26px; border-radius: 7px;
    background: #171a22; border: 1px solid var(--border-strong);
    font-size: 11px; color: var(--ice);
  }}
  .nav-links {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }}
  .nav-link {{
    padding: 6px 10px; border-radius: 8px; color: var(--text-dim); font-size: 13px;
    transition: background 0.15s, color 0.15s;
  }}
  .nav-link:hover {{ background: #161920; color: var(--text); }}
  .nav-right {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}

  /* Buttons & Pills */
  .btn {{
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 7px 13px; border-radius: 8px; font-size: 13px; font-weight: 500;
    border: 1px solid var(--border-strong); background: #151820; color: var(--text);
    cursor: pointer; transition: background 0.15s, border-color 0.15s, opacity 0.15s;
  }}
  .btn:hover:not(:disabled) {{ background: #1c202a; border-color: #464d5e; }}
  .btn:disabled {{ opacity: 0.45; cursor: not-allowed; }}
  .btn-ice {{
    background: var(--ice); color: var(--ice-text); border-color: var(--ice); font-weight: 600;
  }}
  .btn-ice:hover:not(:disabled) {{ background: var(--ice-hover); border-color: var(--ice-hover); }}
  .btn-sm {{ padding: 4px 10px; font-size: 12px; border-radius: 7px; }}

  .pill {{
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 7px; font-size: 11px;
    background: #14171e; border: 1px solid var(--border); color: var(--text-dim);
  }}
  .pill.ok {{ border-color: rgba(134, 239, 172, 0.25); color: var(--ok); }}
  .pill.warn {{ border-color: rgba(252, 211, 77, 0.35); color: var(--warn); }}
  .pill.danger {{ border-color: rgba(252, 165, 165, 0.35); color: var(--danger); }}

  /* Main Container */
  .wrap {{ max-width: 1320px; margin: 0 auto; padding: 22px 20px 44px; }}

  .micro-head {{
    display: flex; align-items: center; justify-content: space-between;
    font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--text-muted); margin-bottom: 14px;
  }}

  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }}
  .subcard {{
    background: var(--surface-2);
    border: 1px solid #1c1f27;
    border-radius: 10px;
    padding: 13px 15px;
    transition: border-color 0.15s;
  }}
  .subcard:hover {{ border-color: #2c313d; }}

  /* Hero Row */
  .hero-grid {{
    display: grid; grid-template-columns: 1.7fr 1fr; gap: 16px; margin-bottom: 16px;
  }}
  @media (max-width: 960px) {{ .hero-grid {{ grid-template-columns: 1fr; }} }}
  .hero-title {{
    margin: 0 0 12px; font-size: 29px; line-height: 1.18; font-weight: 700; letter-spacing: -0.02em; color: #f8fafc;
  }}
  .hero-desc {{ margin: 0 0 18px; color: var(--text-dim); max-width: 68ch; font-size: 14px; }}
  .telemetry-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
  .metric-val {{ font-size: 23px; font-weight: 700; color: #f8fafc; margin-bottom: 2px; }}
  .metric-lbl {{ font-size: 12px; color: var(--text-dim); }}

  /* 3-Column Bento Row */
  .bento-grid {{
    display: grid; grid-template-columns: 1.15fr 1fr 0.9fr; gap: 16px; margin-bottom: 16px;
  }}
  @media (max-width: 1050px) {{ .bento-grid {{ grid-template-columns: 1fr; }} }}
  .section-title {{ margin: 0 0 12px; font-size: 17px; font-weight: 600; color: #f1f5f9; }}
  .stack {{ display: flex; flex-direction: column; gap: 9px; }}
  .row-between {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }}

  .tag-cloud {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .tag-chip {{
    padding: 5px 10px; border-radius: 7px; font-size: 12px;
    background: var(--surface-2); border: 1px solid #232732; color: var(--text-dim);
    cursor: pointer; transition: border-color 0.15s, color 0.15s;
  }}
  .tag-chip:hover, .tag-chip.active {{ border-color: var(--ice); color: var(--ice); }}

  /* Controls & Inputs */
  .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  select, input[type="text"] {{
    background: var(--surface-2); color: var(--text);
    border: 1px solid var(--border-strong); border-radius: 8px;
    padding: 7px 11px; font-size: 13px; font-family: inherit; outline: none;
  }}
  select:focus, input[type="text"]:focus {{ border-color: #64748b; }}
  input[type="text"] {{ min-width: 240px; }}

  /* Tables */
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1b1e26; text-align: left; font-size: 13px; }}
  th {{ color: var(--text-muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: rgba(255, 255, 255, 0.015); }}
  .muted {{ color: var(--text-muted); text-align: center; padding: 18px; }}

  .status-banner {{
    margin-bottom: 14px; padding: 10px 14px; border-radius: 9px;
    background: var(--surface); border: 1px solid var(--border-strong);
    color: var(--text-dim); font-size: 13px; display: none;
  }}
  .status-banner.show {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; }}

  .bar-track {{ width: 160px; height: 8px; border-radius: 99px; background: #1a1d24; overflow: hidden; display: inline-block; }}
  .bar-fill {{ height: 100%; background: var(--ice); border-radius: 99px; }}

  /* Ctrl+K Command Palette */
  .modal-backdrop {{
    position: fixed; inset: 0; z-index: 90; background: rgba(0,0,0,0.68);
    backdrop-filter: blur(4px); display: none; align-items: flex-start; justify-content: center; padding-top: 12vh;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal {{
    width: min(560px, 92vw); background: #12141a; border: 1px solid var(--border-strong);
    border-radius: 12px; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.65);
  }}
  .modal input {{
    width: 100%; border: none; border-bottom: 1px solid var(--border); border-radius: 0;
    padding: 14px 16px; font-size: 14px; background: #0e1015;
  }}
  .cmd-list {{ max-height: 320px; overflow-y: auto; padding: 8px; }}
  .cmd-item {{
    width: 100%; text-align: left; padding: 10px 12px; border-radius: 8px; border: none;
    background: transparent; color: var(--text); cursor: pointer;
    display: flex; justify-content: space-between; align-items: center; font-size: 13px;
  }}
  .cmd-item:hover {{ background: #1b1f29; }}
</style>
</head>
<body>

<header class="navbar">
  <div class="nav-inner">
    <div class="nav-left">
      <a href="#top" class="brand">
        <span class="brand-mark mono">V1</span>
        <span>v1wifi</span>
      </a>
      <nav class="nav-links">
        <a id="nav-scanner" class="nav-link" href="#scanner">Сканер</a>
        <a id="nav-handshake" class="nav-link" href="#handshake">Handshake</a>
        <a id="nav-audit" class="nav-link" href="#audit">Аудит</a>
        <a id="nav-files" class="nav-link" href="#files">Отчёты и Дампы</a>
      </nav>
    </div>
    <div class="nav-right">
      <button class="btn btn-sm mono" onclick="openPalette()">⌕ Ctrl+K</button>
      <select id="theme-select" class="btn-sm" onchange="saveUiPrefs()" title="Тема оформления">
        <option value="winter_concrete">Winter Concrete</option>
        <option value="oled_black">OLED Black</option>
        <option value="slate_blue">Slate Cyan</option>
      </select>
      <select id="lang-select" class="btn-sm mono" onchange="saveUiPrefs()" title="Язык / Language">
        <option value="ru">RU</option>
        <option value="en">EN</option>
      </select>
      <button id="btn-top-scan" class="btn btn-ice btn-sm" onclick="runScan()">+ Скан</button>
      <span id="update-pill" class="pill mono">...</span>
      <button id="btn-refresh-upd" class="btn btn-sm" onclick="checkUpdates(true)" title="Проверить обновления">↻</button>
      <span class="pill mono">{root_label}</span>
    </div>
  </div>
</header>

<main id="top" class="wrap">
  <div id="status-banner" class="status-banner mono">
    <span id="status-msg"></span>
    <span id="status-hint" style="color:var(--text-muted)"></span>
  </div>

  <!-- HERO ROW -->
  <section class="hero-grid">
    <div class="card">
      <div class="micro-head mono">
        <span>802.11 AUDIT // {html.escape(t['tag'])}</span>
        <span>BUILD {ver}</span>
      </div>
      <h1 id="hero-title" class="hero-title">Аудит Wi-Fi сетей, перехват Handshake и чистая диагностика без визуального шума.</h1>
      <p id="hero-desc" class="hero-desc">
        Локальная панель управления V1Wifi: автоматический перевод адаптера в режим мониторинга, скан эфира,
        проверка WPS Pixie Dust, очистка handshake и экспорт отчётов.
      </p>
      <div class="controls">
        <button id="btn-hero-scan" class="btn btn-ice" onclick="runScan()">+ Сканировать эфир</button>
        <button id="btn-hero-audit" class="btn" onclick="runAudit()">&gt;_ Запустить аудит</button>
        <button id="btn-hero-channels" class="btn" onclick="runChannels()">Анализ каналов</button>
      </div>
    </div>

    <div class="card">
      <div class="micro-head mono">
        <span id="hdr-telemetry">ТЕЛЕМЕТРИЯ</span>
        <span id="sys-badge">SYS // OK</span>
      </div>
      <div class="telemetry-grid">
        <div class="subcard">
          <div class="metric-val mono" id="card-ifaces">0</div>
          <div id="lbl-ifaces" class="metric-lbl">Адаптеров</div>
        </div>
        <div class="subcard">
          <div class="metric-val mono" id="card-nets">0</div>
          <div id="lbl-nets" class="metric-lbl">Сетей в эфире</div>
        </div>
        <div class="subcard">
          <div class="metric-val mono" id="card-reports">0</div>
          <div id="lbl-reports" class="metric-lbl">Отчётов</div>
        </div>
        <div class="subcard">
          <div class="metric-val mono" id="card-captures">0</div>
          <div id="lbl-captures" class="metric-lbl">Захватов</div>
        </div>
      </div>
    </div>
  </section>

  <!-- 3-COLUMN BENTO ROW -->
  <section class="bento-grid">
    <div class="card">
      <div class="micro-head mono">
        <span id="hdr-adapters">АДАПТЕРЫ И МОНИТОР</span>
        <a href="#" onclick="runMonitor('kill', ''); return false;">CHECK KILL</a>
      </div>
      <h2 id="title-adapters" class="section-title">Беспроводные интерфейсы</h2>
      <div id="ifaces-list" class="stack"></div>
    </div>

    <div class="card">
      <div class="micro-head mono">
        <span id="hdr-logs">ЖУРНАЛ СОБЫТИЙ</span>
        <a id="lnk-logs" href="#files">ЛОГИ</a>
      </div>
      <h2 id="title-logs" class="section-title">Последние действия</h2>
      <div id="logs-list" class="stack"></div>
    </div>

    <div class="card">
      <div class="micro-head mono">
        <span id="hdr-tags">ТЕГИ ЭФИРА</span>
        <a id="lnk-reset" href="#scanner" onclick="setFilter(''); return false;">СБРОС</a>
      </div>
      <h2 id="title-tags" class="section-title">Протоколы и вендоры</h2>
      <div id="tags-cloud" class="tag-cloud"></div>
    </div>
  </section>

  <!-- SCANNER & CHANNELS -->
  <section id="scanner" class="card" style="margin-bottom:16px">
    <div class="micro-head mono">
      <span>802.11 SCANNER</span>
      <span>ENTERPRISE / HOME AUDIT</span>
    </div>
    <div class="row-between" style="margin-bottom:14px">
      <h2 id="title-scanner" class="section-title" style="margin:0">Сканер сетей и проверка WPS Pixie Dust</h2>
      <div class="controls">
        <select id="scan-band">
          <option id="opt-band-bg" value="bg">2.4 ГГц (bg)</option>
          <option id="opt-band-a" value="a">5 ГГц (a)</option>
          <option id="opt-band-abg" value="abg">Все диапазоны (abg)</option>
        </select>
        <select id="scan-sec">
          <option id="opt-sec-6" value="6">6 сек</option>
          <option id="opt-sec-10" value="10" selected>10 сек</option>
          <option id="opt-sec-15" value="15">15 сек</option>
        </select>
        <button id="btn-scan-run" class="btn btn-ice" onclick="runScan()">Сканировать</button>
        <button id="btn-scan-channels" class="btn" onclick="runChannels()">Каналы</button>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>#</th><th>ESSID</th><th>BSSID</th><th>CH</th><th>PWR</th><th id="th-enc">Шифрование</th><th id="th-clients">Клиенты</th><th id="th-vendor">Вендор</th><th>WPS</th></tr></thead>
        <tbody id="nets-body"></tbody>
      </table>
    </div>
    <div id="channels-box" style="margin-top:16px"></div>
  </section>

  <!-- HANDSHAKE CLEAN & WORDLIST AUDIT -->
  <section id="handshake" class="card" style="margin-bottom:16px">
    <div class="micro-head mono">
      <span>HANDSHAKE // WORDLIST</span>
      <span>WPACLEAN + AIRCRACK-NG</span>
    </div>
    <h2 id="title-handshake" class="section-title">Очистка Handshake и проверка пароля по словарю</h2>
    <div class="controls" style="margin-bottom:10px">
      <select id="cap-select"></select>
      <input id="wordlist-path" type="text" value="/usr/share/wordlists/rockyou.txt" placeholder="Путь к словарю паролей">
      <button id="btn-hs-clean" class="btn" onclick="cleanCap()">Очистить (wpaclean)</button>
      <button id="btn-hs-crack" class="btn btn-ice" onclick="runWordlist()">Проверить по словарю</button>
    </div>
    <div id="wordlist-result" class="mono" style="font-size:12px;color:var(--text-dim)">Выберите .cap из captures/ и укажите путь к словарю.</div>
  </section>

  <!-- SECURITY AUDIT -->
  <section id="audit" class="card" style="margin-bottom:16px">
    <div class="micro-head mono">
      <span>SECURITY AUDIT</span>
      <span id="audit-time">нет данных</span>
    </div>
    <div class="row-between" style="margin-bottom:14px">
      <h2 id="title-audit" class="section-title" style="margin:0">Результаты аудита безопасности</h2>
      <button id="btn-audit-refresh" class="btn" onclick="runAudit()">Обновить аудит</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th id="th-a-risk">Риск</th><th>ESSID</th><th>BSSID</th><th id="th-a-vendor">Вендор</th><th>CH</th><th id="th-a-enc">Шифрование</th><th>WPS</th><th id="th-a-recs">Рекомендации</th></tr></thead>
        <tbody id="audit-body"></tbody>
      </table>
    </div>
  </section>

  <!-- REPORTS & CAPTURES -->
  <section id="files" class="hero-grid" style="grid-template-columns:1fr 1fr">
    <div class="card">
      <div class="micro-head mono"><span>REPORTS/</span><span>JSON · MD · HTML · LOG</span></div>
      <h2 id="title-reports" class="section-title">Отчёты и логи</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th id="th-r-file">Файл</th><th id="th-r-size">Размер</th><th id="th-r-actions">Действия</th></tr></thead>
          <tbody id="reports-body"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="micro-head mono"><span>CAPTURES/</span><span>CAP · PCAPNG · HC22000</span></div>
      <h2 id="title-captures" class="section-title">Захваты трафика</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th id="th-c-file">Файл</th><th id="th-c-size">Размер</th><th id="th-c-actions">Действия</th></tr></thead>
          <tbody id="captures-body"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>

<!-- Ctrl+K Command Palette -->
<div id="cmd-backdrop" class="modal-backdrop" onclick="if(event.target===this) closePalette()">
  <div class="modal">
    <input id="cmd-search" type="text" placeholder="Команда или фильтр... (Esc чтобы закрыть)" oninput="renderPalette()">
    <div id="cmd-list" class="cmd-list"></div>
  </div>
</div>

<script>
const API_TOKEN = {json.dumps(api_token)};
let CURRENT_STATE = {initial_json};
let ACTIVE_FILTER = '';

function curLang() {{
  return (CURRENT_STATE && CURRENT_STATE.language === 'en') ? 'en' : 'ru';
}}

const COMMANDS = {{
  ru: [
    {{ label: 'Сканировать Wi-Fi эфир', hint: 'Scan', fn: () => runScan() }},
    {{ label: 'Запустить аудит безопасности (HTML/MD/JSON)', hint: 'Audit', fn: () => runAudit() }},
    {{ label: 'Анализ загруженности каналов', hint: 'Channels', fn: () => runChannels() }},
    {{ label: 'Остановить конфликтующие процессы (check kill)', hint: 'Monitor', fn: () => runMonitor('kill', '') }},
    {{ label: 'Проверить обновления на GitHub', hint: 'Updates', fn: () => checkUpdates(true) }},
    {{ label: 'Перейти к отчётам и загрузкам', hint: '#files', fn: () => location.hash = '#files' }}
  ],
  en: [
    {{ label: 'Scan Wi-Fi spectrum', hint: 'Scan', fn: () => runScan() }},
    {{ label: 'Run security audit (HTML/MD/JSON)', hint: 'Audit', fn: () => runAudit() }},
    {{ label: 'Analyze channel load', hint: 'Channels', fn: () => runChannels() }},
    {{ label: 'Stop conflicting services (check kill)', hint: 'Monitor', fn: () => runMonitor('kill', '') }},
    {{ label: 'Check GitHub updates', hint: 'Updates', fn: () => checkUpdates(true) }},
    {{ label: 'Jump to reports & downloads', hint: '#files', fn: () => location.hash = '#files' }}
  ]
}};

function esc(val) {{
  return String(val ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function setStatus(msg, hint = '') {{
  const box = document.getElementById('status-banner');
  document.getElementById('status-msg').textContent = msg;
  document.getElementById('status-hint').textContent = hint;
  box.classList.toggle('show', Boolean(msg));
}}

function setFilter(tag) {{
  ACTIVE_FILTER = (ACTIVE_FILTER === tag) ? '' : tag;
  renderAll();
}}

function openPalette() {{
  document.getElementById('cmd-backdrop').classList.add('open');
  const inp = document.getElementById('cmd-search');
  inp.value = '';
  renderPalette();
  inp.focus();
}}
function closePalette() {{ document.getElementById('cmd-backdrop').classList.remove('open'); }}
function renderPalette() {{
  const lang = curLang();
  const txt = UI_TEXT[lang] || UI_TEXT.ru;
  const cmds = COMMANDS[lang] || COMMANDS.ru;
  const q = document.getElementById('cmd-search').value.trim().toLowerCase();
  const list = document.getElementById('cmd-list');
  const matched = cmds.filter(c => !q || c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q));
  list.innerHTML = matched.map(c =>
    '<button class="cmd-item" onclick="execPalette(' + cmds.indexOf(c) + ')"><span>' + esc(c.label) + '</span><span class="mono" style="color:var(--text-muted)">' + esc(c.hint) + '</span></button>'
  ).join('') || '<div class="muted">' + esc(txt.cmdEmpty) + '</div>';
}}
function execPalette(idx) {{
  const cmds = COMMANDS[curLang()] || COMMANDS.ru;
  closePalette();
  if (cmds[idx]) cmds[idx].fn();
}}
document.addEventListener('keydown', e => {{
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {{ e.preventDefault(); openPalette(); }}
  else if (e.key === 'Escape') closePalette();
}});

async function apiPost(path, payload) {{
  const txt = UI_TEXT[curLang()] || UI_TEXT.ru;
  setStatus(txt.opRunning, path);
  const buttons = document.querySelectorAll('button');
  buttons.forEach(b => b.disabled = true);
  try {{
    const res = await fetch(path, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json', 'X-V1Wifi-Token': API_TOKEN }},
      body: JSON.stringify(payload || {{}})
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || txt.reqErr);
    if (data.state) CURRENT_STATE = data.state;
    renderAll();
    const afterTxt = UI_TEXT[curLang()] || UI_TEXT.ru;
    setStatus(data.message || afterTxt.opDone, new Date().toLocaleTimeString());
    return data;
  }} catch (err) {{
    setStatus(txt.errPrefix + err.message);
  }} finally {{
    buttons.forEach(b => b.disabled = false);
  }}
}}

async function checkUpdates(force) {{
  const txt = UI_TEXT[curLang()] || UI_TEXT.ru;
  setStatus(txt.checkingUpd);
  const res = await fetch('/api/updates?force=' + (force ? '1' : '0'));
  const upd = await res.json();
  CURRENT_STATE.update = upd;
  renderAll();
  setStatus(upd.update_available ? (txt.updAvail + upd.latest_version) : upd.message);
}}

function runMonitor(action, iface) {{ return apiPost('/api/monitor', {{ action, iface }}); }}
function runScan() {{
  return apiPost('/api/scan', {{
    band: document.getElementById('scan-band').value,
    duration: Number(document.getElementById('scan-sec').value)
  }});
}}
function runChannels() {{
  return apiPost('/api/channels', {{
    band: document.getElementById('scan-band').value,
    duration: Number(document.getElementById('scan-sec').value)
  }});
}}
function runAudit() {{
  return apiPost('/api/audit', {{
    band: document.getElementById('scan-band').value,
    duration: Number(document.getElementById('scan-sec').value)
  }});
}}
function runWps(bssid, channel) {{ return apiPost('/api/wps', {{ bssid, channel }}); }}
function cleanCap() {{
  const file = document.getElementById('cap-select').value;
  return apiPost('/api/clean', {{ file }}).then(d => {{
    if (d && d.message) {{
      const el = document.getElementById('wordlist-result');
      el.dataset.custom = '1';
      el.textContent = d.message;
    }}
  }});
}}
function runWordlist() {{
  const file = document.getElementById('cap-select').value;
  const wordlist = document.getElementById('wordlist-path').value;
  return apiPost('/api/wordlist', {{ file, wordlist }}).then(d => {{
    if (d && d.message) {{
      const el = document.getElementById('wordlist-result');
      el.dataset.custom = '1';
      el.textContent = d.message;
    }}
  }});
}}

function saveUiPrefs() {{
  return apiPost('/api/settings', {{
    ui_theme: document.getElementById('theme-select').value,
    language: document.getElementById('lang-select').value
  }});
}}

const UI_TEXT = {{
  ru: {{
    heroTitle: 'Аудит Wi-Fi сетей, перехват Handshake и чистая диагностика без визуального шума.',
    heroDesc: 'Локальная панель управления V1Wifi: автоматический перевод адаптера в режим мониторинга, скан эфира, проверка WPS Pixie Dust, очистка handshake и экспорт отчётов.',
    scanBtn: '+ Сканировать эфир',
    topScan: '+ Скан',
    auditBtn: '>_ Запустить аудит',
    chanBtn: 'Анализ каналов',
    navScanner: 'Сканер',
    navHandshake: 'Handshake',
    navAudit: 'Аудит',
    navFiles: 'Отчёты и Дампы',
    lblIfaces: 'Адаптеров',
    lblNets: 'Сетей в эфире',
    lblReports: 'Отчётов',
    lblCaptures: 'Захватов',
    hdrTelemetry: 'ТЕЛЕМЕТРИЯ',
    hdrAdapters: 'АДАПТЕРЫ И МОНИТОР',
    titleAdapters: 'Беспроводные интерфейсы',
    hdrLogs: 'ЖУРНАЛ СОБЫТИЙ',
    lnkLogs: 'ЛОГИ',
    titleLogs: 'Последние действия',
    hdrTags: 'ТЕГИ ЭФИРА',
    lnkReset: 'СБРОС',
    titleTags: 'Протоколы и вендоры',
    titleScanner: 'Сканер сетей и проверка WPS Pixie Dust',
    optBandBg: '2.4 ГГц (bg)',
    optBandA: '5 ГГц (a)',
    optBandAbg: 'Все диапазоны (abg)',
    secSuffix: ' сек',
    btnScanRun: 'Сканировать',
    btnScanChannels: 'Каналы',
    thEnc: 'Шифрование',
    thClients: 'Клиенты',
    thVendor: 'Вендор',
    titleHandshake: 'Очистка Handshake и проверка пароля по словарю',
    phWordlist: 'Путь к словарю паролей',
    btnHsClean: 'Очистить (wpaclean)',
    btnHsCrack: 'Проверить по словарю',
    wordlistHint: 'Выберите .cap из captures/ и укажите путь к словарю.',
    noData: 'нет данных',
    titleAudit: 'Результаты аудита безопасности',
    btnAuditRefresh: 'Обновить аудит',
    thRisk: 'Риск',
    thRecs: 'Рекомендации',
    titleReports: 'Отчёты и логи',
    titleCaptures: 'Захваты трафика',
    thFile: 'Файл',
    thSize: 'Размер',
    thActions: 'Действия',
    phCmd: 'Команда или фильтр... (Esc чтобы закрыть)',
    cmdEmpty: 'Ничего не найдено',
    opRunning: 'Выполнение операции...',
    reqErr: 'Ошибка запроса',
    opDone: 'Готово',
    errPrefix: 'Ошибка: ',
    checkingUpd: 'Проверка обновлений на GitHub...',
    updAvail: 'Доступно обновление v',
    titleTheme: 'Тема оформления',
    titleRefresh: 'Проверить обновления',
    btnOn: 'Вкл',
    btnOff: 'Выкл',
    noMac: 'нет MAC',
    noIfaces: 'Wi-Fi адаптеры не обнаружены',
    noLogs: 'Журнал пока пуст — выполните скан или аудит.',
    noTags: 'Запустите сканирование для сбора тегов протоколов и вендоров.',
    noNets: 'Нажмите «Сканировать», чтобы увидеть сети рядом.',
    chHdr: 'ЗАГРУЖЕННОСТЬ КАНАЛОВ',
    chBest: 'ЛУЧШИЕ 2.4ГГЦ',
    ch5g: '5ГГЦ',
    chClients: 'Клиенты',
    chLoad: 'Нагрузка',
    noAudit: 'Нет данных аудита — нажмите «Обновить аудит».',
    btnView: 'Открыть',
    btnDownload: 'Скачать',
    kbUnit: 'КБ',
    noFiles: 'Файлов пока нет.',
    noCapsOpt: 'Нет .cap файлов в captures/'
  }},
  en: {{
    heroTitle: '802.11 Wi-Fi audit, Handshake capture and clean diagnostics without visual clutter.',
    heroDesc: 'Local V1Wifi control panel: automatic monitor mode, spectrum scan, WPS Pixie Dust check, handshake cleaning and report export.',
    scanBtn: '+ Scan Wi-Fi',
    topScan: '+ Scan',
    auditBtn: '>_ Run Audit',
    chanBtn: 'Channel Load',
    navScanner: 'Scanner',
    navHandshake: 'Handshake',
    navAudit: 'Audit',
    navFiles: 'Reports & Captures',
    lblIfaces: 'Adapters',
    lblNets: 'Networks',
    lblReports: 'Reports',
    lblCaptures: 'Captures',
    hdrTelemetry: 'TELEMETRY',
    hdrAdapters: 'ADAPTERS & MONITOR',
    titleAdapters: 'Wireless Interfaces',
    hdrLogs: 'EVENT LOG',
    lnkLogs: 'LOGS',
    titleLogs: 'Recent Activity',
    hdrTags: 'SPECTRUM TAGS',
    lnkReset: 'RESET',
    titleTags: 'Protocols & Vendors',
    titleScanner: 'Network Scanner & WPS Pixie Dust Check',
    optBandBg: '2.4 GHz (bg)',
    optBandA: '5 GHz (a)',
    optBandAbg: 'All bands (abg)',
    secSuffix: 's',
    btnScanRun: 'Scan',
    btnScanChannels: 'Channels',
    thEnc: 'Encryption',
    thClients: 'Clients',
    thVendor: 'Vendor',
    titleHandshake: 'Handshake Clean & Wordlist Password Audit',
    phWordlist: 'Path to password wordlist',
    btnHsClean: 'Clean (wpaclean)',
    btnHsCrack: 'Run Wordlist Audit',
    wordlistHint: 'Select a .cap file from captures/ and specify wordlist path.',
    noData: 'no data',
    titleAudit: 'Security Audit Results',
    btnAuditRefresh: 'Refresh Audit',
    thRisk: 'Risk',
    thRecs: 'Recommendations',
    titleReports: 'Reports & Logs',
    titleCaptures: 'Packet Captures',
    thFile: 'File',
    thSize: 'Size',
    thActions: 'Actions',
    phCmd: 'Command or filter... (Esc to close)',
    cmdEmpty: 'No matching commands',
    opRunning: 'Running operation...',
    reqErr: 'Request failed',
    opDone: 'Done',
    errPrefix: 'Error: ',
    checkingUpd: 'Checking GitHub updates...',
    updAvail: 'Update available v',
    titleTheme: 'UI Theme',
    titleRefresh: 'Check updates',
    btnOn: 'On',
    btnOff: 'Off',
    noMac: 'no mac',
    noIfaces: 'No Wi-Fi adapters detected',
    noLogs: 'Event log is empty — run a scan or audit.',
    noTags: 'Run a scan to collect protocol and vendor tags.',
    noNets: 'Click "Scan" to discover nearby networks.',
    chHdr: 'CHANNEL CONGESTION',
    chBest: 'BEST 2.4GHZ',
    ch5g: '5GHZ',
    chClients: 'Clients',
    chLoad: 'Load',
    noAudit: 'No audit data yet — click "Refresh Audit".',
    btnView: 'Open',
    btnDownload: 'Download',
    kbUnit: 'KB',
    noFiles: 'No files yet.',
    noCapsOpt: 'No .cap files in captures/'
  }}
}};

function applyThemeAndLang(s) {{
  const themes = s.themes || {{}};
  const t = themes[s.theme];
  if (t) {{
    const root = document.documentElement.style;
    root.setProperty('--bg', t.bg);
    root.setProperty('--bg-radial', t.bg_radial);
    root.setProperty('--nav-bg', t.nav_bg);
    root.setProperty('--surface', t.surface);
    root.setProperty('--surface-2', t.surface_2);
    root.setProperty('--border', t.border);
    root.setProperty('--border-strong', t.border_strong);
    root.setProperty('--text', t.text);
    root.setProperty('--text-dim', t.text_dim);
    root.setProperty('--text-muted', t.text_muted);
    root.setProperty('--ice', t.ice);
    root.setProperty('--ice-text', t.ice_text);
  }}
  const lang = s.language === 'en' ? 'en' : 'ru';
  document.documentElement.lang = lang;
  document.getElementById('theme-select').value = s.theme || 'winter_concrete';
  document.getElementById('lang-select').value = lang;
  const txt = UI_TEXT[lang] || UI_TEXT.ru;
  document.getElementById('theme-select').title = txt.titleTheme;
  document.getElementById('btn-refresh-upd').title = txt.titleRefresh;
  document.getElementById('hero-title').textContent = txt.heroTitle;
  document.getElementById('hero-desc').textContent = txt.heroDesc;
  document.getElementById('btn-hero-scan').textContent = txt.scanBtn;
  document.getElementById('btn-top-scan').textContent = txt.topScan;
  document.getElementById('btn-hero-audit').textContent = txt.auditBtn;
  document.getElementById('btn-hero-channels').textContent = txt.chanBtn;
  document.getElementById('nav-scanner').textContent = txt.navScanner;
  document.getElementById('nav-handshake').textContent = txt.navHandshake;
  document.getElementById('nav-audit').textContent = txt.navAudit;
  document.getElementById('nav-files').textContent = txt.navFiles;
  document.getElementById('lbl-ifaces').textContent = txt.lblIfaces;
  document.getElementById('lbl-nets').textContent = txt.lblNets;
  document.getElementById('lbl-reports').textContent = txt.lblReports;
  document.getElementById('lbl-captures').textContent = txt.lblCaptures;
  document.getElementById('hdr-telemetry').textContent = txt.hdrTelemetry;
  document.getElementById('hdr-adapters').textContent = txt.hdrAdapters;
  document.getElementById('title-adapters').textContent = txt.titleAdapters;
  document.getElementById('hdr-logs').textContent = txt.hdrLogs;
  document.getElementById('lnk-logs').textContent = txt.lnkLogs;
  document.getElementById('title-logs').textContent = txt.titleLogs;
  document.getElementById('hdr-tags').textContent = txt.hdrTags;
  document.getElementById('lnk-reset').textContent = txt.lnkReset;
  document.getElementById('title-tags').textContent = txt.titleTags;
  document.getElementById('title-scanner').textContent = txt.titleScanner;
  document.getElementById('opt-band-bg').textContent = txt.optBandBg;
  document.getElementById('opt-band-a').textContent = txt.optBandA;
  document.getElementById('opt-band-abg').textContent = txt.optBandAbg;
  document.getElementById('opt-sec-6').textContent = '6' + txt.secSuffix;
  document.getElementById('opt-sec-10').textContent = '10' + txt.secSuffix;
  document.getElementById('opt-sec-15').textContent = '15' + txt.secSuffix;
  document.getElementById('btn-scan-run').textContent = txt.btnScanRun;
  document.getElementById('btn-scan-channels').textContent = txt.btnScanChannels;
  document.getElementById('th-enc').textContent = txt.thEnc;
  document.getElementById('th-clients').textContent = txt.thClients;
  document.getElementById('th-vendor').textContent = txt.thVendor;
  document.getElementById('title-handshake').textContent = txt.titleHandshake;
  document.getElementById('wordlist-path').placeholder = txt.phWordlist;
  document.getElementById('btn-hs-clean').textContent = txt.btnHsClean;
  document.getElementById('btn-hs-crack').textContent = txt.btnHsCrack;
  const wlRes = document.getElementById('wordlist-result');
  if (wlRes.dataset.custom !== '1') wlRes.textContent = txt.wordlistHint;
  document.getElementById('title-audit').textContent = txt.titleAudit;
  document.getElementById('btn-audit-refresh').textContent = txt.btnAuditRefresh;
  document.getElementById('th-a-risk').textContent = txt.thRisk;
  document.getElementById('th-a-vendor').textContent = txt.thVendor;
  document.getElementById('th-a-enc').textContent = txt.thEnc;
  document.getElementById('th-a-recs').textContent = txt.thRecs;
  document.getElementById('title-reports').textContent = txt.titleReports;
  document.getElementById('title-captures').textContent = txt.titleCaptures;
  document.getElementById('th-r-file').textContent = txt.thFile;
  document.getElementById('th-r-size').textContent = txt.thSize;
  document.getElementById('th-r-actions').textContent = txt.thActions;
  document.getElementById('th-c-file').textContent = txt.thFile;
  document.getElementById('th-c-size').textContent = txt.thSize;
  document.getElementById('th-c-actions').textContent = txt.thActions;
  document.getElementById('cmd-search').placeholder = txt.phCmd;
}}

function renderAll() {{
  const s = CURRENT_STATE;
  const txt = UI_TEXT[curLang()] || UI_TEXT.ru;
  applyThemeAndLang(s);
  const upd = s.update || {{}};
  const pill = document.getElementById('update-pill');
  if (upd.update_available) {{
    pill.className = 'pill mono warn';
    pill.innerHTML = '▲ <a target="_blank" href="' + esc(upd.release_url) + '">v' + esc(upd.latest_version) + '</a>';
  }} else if (upd.checked_ok) {{
    pill.className = 'pill mono ok';
    pill.textContent = '● v' + esc(s.version);
  }} else {{
    pill.className = 'pill mono';
    pill.textContent = '○ v' + esc(s.version);
  }}

  const nets = s.networks || [];
  document.getElementById('card-ifaces').textContent = (s.interfaces || []).length;
  document.getElementById('card-nets').textContent = nets.length;
  document.getElementById('card-reports').textContent = (s.reports || []).length;
  document.getElementById('card-captures').textContent = (s.captures || []).length;
  document.getElementById('audit-time').textContent = (s.latest_audit || {{}}).generated_at || txt.noData;

  // Adapters bento list
  const ifacesList = document.getElementById('ifaces-list');
  ifacesList.innerHTML = (s.interfaces || []).length ? s.interfaces.map(i => {{
    const cls = i.mode === 'monitor' ? 'ok' : 'warn';
    return '<div class="subcard">' +
      '<div class="row-between" style="margin-bottom:6px">' +
        '<div><b>' + esc(i.name) + '</b> <span class="mono" style="color:var(--text-muted);font-size:11px">' + (i.is_usb ? 'USB' : 'INTERNAL') + ' · ' + esc(i.driver || '-') + '</span></div>' +
        '<span class="pill mono ' + cls + '">' + esc(i.mode.toUpperCase()) + '</span>' +
      '</div>' +
      '<div class="row-between">' +
        '<span class="mono" style="font-size:12px;color:var(--text-dim)">' + esc(i.mac || txt.noMac) + '</span>' +
        '<div class="controls">' +
          '<button class="btn btn-sm" onclick="runMonitor(\\'on\\', \\'' + esc(i.name) + '\\')">' + esc(txt.btnOn) + '</button>' +
          '<button class="btn btn-sm" onclick="runMonitor(\\'off\\', \\'' + esc(i.name) + '\\')">' + esc(txt.btnOff) + '</button>' +
        '</div>' +
      '</div>' +
    '</div>';
  }}).join('') : '<div class="subcard muted">' + esc(txt.noIfaces) + '</div>';

  // Logs bento list
  const logsList = document.getElementById('logs-list');
  const logs = s.logs || [];
  logsList.innerHTML = logs.length ? logs.map(line =>
    '<div class="subcard mono" style="font-size:12px;color:var(--text-dim);word-break:break-word">' + esc(line) + '</div>'
  ).join('') : '<div class="subcard muted">' + esc(txt.noLogs) + '</div>';

  // Tags bento cloud
  const tagCounts = {{}};
  nets.forEach(n => {{
    const encTag = (n.encryption || 'OPEN').split(' ')[0];
    tagCounts['#' + encTag] = (tagCounts['#' + encTag] || 0) + 1;
    if (n.vendor && n.vendor !== 'Unknown') {{
      const v = '#' + n.vendor.split(' ')[0];
      tagCounts[v] = (tagCounts[v] || 0) + 1;
    }}
  }});
  const tagKeys = Object.keys(tagCounts);
  document.getElementById('tags-cloud').innerHTML = tagKeys.length ? tagKeys.map(t =>
    '<span class="tag-chip mono ' + (ACTIVE_FILTER === t ? 'active' : '') + '" onclick="setFilter(\\'' + esc(t) + '\\')">' + esc(t) + ' (' + tagCounts[t] + ')</span>'
  ).join('') : '<span class="muted" style="padding:0">' + esc(txt.noTags) + '</span>';

  // Scanner table
  const filteredNets = ACTIVE_FILTER ? nets.filter(n =>
    ('#' + (n.encryption || '').split(' ')[0] === ACTIVE_FILTER) ||
    ('#' + (n.vendor || '').split(' ')[0] === ACTIVE_FILTER)
  ) : nets;
  document.getElementById('nets-body').innerHTML = filteredNets.length ? filteredNets.map((n, idx) =>
    '<tr>' +
      '<td class="mono">' + (idx + 1) + '</td>' +
      '<td><b>' + esc(n.essid) + '</b></td>' +
      '<td class="mono">' + esc(n.bssid) + '</td>' +
      '<td class="mono">' + esc(n.channel) + '</td>' +
      '<td class="mono">' + esc(n.power) + '</td>' +
      '<td class="mono">' + esc(n.encryption) + '</td>' +
      '<td class="mono">' + esc(n.clients_count) + '</td>' +
      '<td>' + esc(n.vendor) + '</td>' +
      '<td><button class="btn btn-sm" onclick="runWps(\\'' + esc(n.bssid) + '\\', \\'' + esc(n.channel) + '\\')">WPS Pixie</button></td>' +
    '</tr>'
  ).join('') : '<tr><td colspan="9" class="muted">' + esc(txt.noNets) + '</td></tr>';

  // Channels
  const chBox = document.getElementById('channels-box');
  const chData = s.channels || {{}};
  if ((chData.stats || []).length) {{
    const maxAps = Math.max(...chData.stats.map(x => x.ap_count), 1);
    chBox.innerHTML = '<div class="subcard"><div class="micro-head mono" style="margin-bottom:8px"><span>' + esc(txt.chHdr) + '</span><span>' + esc(txt.chBest) + ': ' + esc((chData.best_24 || []).join(', ')) + ' · ' + esc(txt.ch5g) + ': ' + esc((chData.best_5 || []).join(', ')) + '</span></div>' +
      '<table><thead><tr><th>CH</th><th>AP</th><th>' + esc(txt.chClients) + '</th><th>' + esc(txt.chLoad) + '</th></tr></thead><tbody>' +
      chData.stats.map(c => '<tr><td class="mono">' + c.channel + '</td><td class="mono">' + c.ap_count + '</td><td class="mono">' + c.client_count + '</td><td><span class="bar-track"><span class="bar-fill" style="width:' + Math.max(8, Math.round(c.ap_count / maxAps * 100)) + '%"></span></span></td></tr>').join('') +
      '</tbody></table></div>';
  }} else {{
    chBox.innerHTML = '';
  }}

  // Audit table
  const riskCls = {{ CRITICAL:'danger', HIGH:'danger', MEDIUM:'warn', LOW:'ok', OK:'ok' }};
  const auditEntries = (s.latest_audit || {{}}).entries || [];
  document.getElementById('audit-body').innerHTML = auditEntries.length ? auditEntries.map(e =>
    '<tr>' +
      '<td><span class="pill mono ' + (riskCls[e.risk] || '') + '">' + esc(e.risk) + '</span></td>' +
      '<td><b>' + esc(e.essid) + '</b></td>' +
      '<td class="mono">' + esc(e.bssid) + '</td>' +
      '<td>' + esc(e.vendor) + '</td>' +
      '<td class="mono">' + esc(e.channel) + '</td>' +
      '<td class="mono">' + esc(e.encryption) + '</td>' +
      '<td>' + esc(e.wps_status) + '</td>' +
      '<td style="color:var(--text-dim)">' + esc(e.recommendation) + '</td>' +
    '</tr>'
  ).join('') : '<tr><td colspan="8" class="muted">' + esc(txt.noAudit) + '</td></tr>';

  // Files tables
  const renderFiles = (items, bucket) => items.length ? items.map(f => {{
    const viewBtn = f.viewable ? '<a class="btn btn-sm" href="/view/' + bucket + '/' + encodeURIComponent(f.name) + '" target="_blank">' + esc(txt.btnView) + '</a> ' : '';
    const dlBtn = '<a class="btn btn-ice btn-sm" href="/download/' + bucket + '/' + encodeURIComponent(f.name) + '" download>' + esc(txt.btnDownload) + '</a>';
    return '<tr><td class="mono">' + esc(f.name) + '</td><td class="mono">' + esc(f.size_kb) + ' ' + esc(txt.kbUnit) + '</td><td>' + viewBtn + dlBtn + '</td></tr>';
  }}).join('') : '<tr><td colspan="3" class="muted">' + esc(txt.noFiles) + '</td></tr>';

  document.getElementById('reports-body').innerHTML = renderFiles(s.reports || [], 'reports');
  document.getElementById('captures-body').innerHTML = renderFiles(s.captures || [], 'captures');

  const capSel = document.getElementById('cap-select');
  const prevCap = capSel.value;
  const caps = (s.captures || []).filter(c => c.name.endsWith('.cap') || c.name.endsWith('.pcapng'));
  capSel.innerHTML = caps.length
    ? caps.map(c => '<option value="' + esc(c.name) + '">' + esc(c.name) + '</option>').join('')
    : '<option value="">' + esc(txt.noCapsOpt) + '</option>';
  if (prevCap && caps.some(c => c.name === prevCap)) capSel.value = prevCap;
}}

renderAll();
</script>
</body>
</html>
"""


class _DashboardHandler(BaseHTTPRequestHandler):
    """HTTP-обработчик локального веб-интерфейса V1Wifi-UI."""

    def __init__(
        self,
        *args: Any,
        reports_dir: Path,
        captures_dir: Path,
        api_token: str = "",
        **kwargs: Any,
    ) -> None:
        """Сохраняет рабочие директории и токен сессии перед инициализацией BaseHTTPRequestHandler."""
        self.reports_dir = reports_dir
        self.captures_dir = captures_dir
        self.api_token = api_token
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        """Подавляет стандартный access-лог HTTPServer в терминал CLI."""
        return

    def _send_security_headers(self, no_store: bool = False) -> None:
        """Добавляет базовые заголовки защиты от MIME-sniffing и clickjacking."""
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        if no_store:
            self.send_header("Cache-Control", "no-store")

    def _send_bytes(self, body: bytes, content_type: str, download_name: str | None = None) -> None:
        """Отправляет бинарный или HTML/текстовый ответ с безопасными заголовками."""
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(no_store=False)
        if download_name:
            # Убираем кавычки и переводы строк из имени файла для защиты от header injection.
            safe_name = download_name.replace('"', "").replace("\r", "").replace("\n", "")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        """Сериализует ответ в JSON с запретом кеширования динамического состояния."""
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(no_store=True)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        """Безопасно читает и декодирует JSON-тело запроса с ограничением размера (64 КБ)."""
        raw_len = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_len)
        except ValueError:
            return {}
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def do_GET(self) -> None:
        """Обслуживает главную страницу, JSON-эндпоинты состояния и скачивание отчётов."""
        parsed = urlparse(self.path)
        path = parsed.path

        if path in {"/", "/index.html"}:
            body = render_dashboard_html(self.reports_dir, self.captures_dir, api_token=self.api_token).encode("utf-8")
            self._send_bytes(body, "text/html; charset=utf-8")
            return

        if path == "/api/state":
            self._send_json(_collect_state_payload(self.reports_dir, self.captures_dir))
            return

        if path == "/api/updates":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            self._send_json(asdict(check_for_updates(timeout_sec=3.0, force=force)))
            return

        parts = [p for p in path.split("/") if p]
        if len(parts) == 3 and parts[0] in {"view", "download"}:
            action, bucket, raw_name = parts
            base_dir = self.reports_dir if bucket == "reports" else (self.captures_dir if bucket == "captures" else None)
            if base_dir is None:
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            file_path = _safe_resolve(base_dir, raw_name)
            if file_path is None:
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            data = file_path.read_bytes()
            if action == "download":
                self._send_bytes(data, "application/octet-stream", download_name=file_path.name)
                return

            content_types = {
                ".html": "text/html; charset=utf-8",
                ".json": "application/json; charset=utf-8",
            }
            self._send_bytes(data, content_types.get(file_path.suffix.lower(), "text/plain; charset=utf-8"))
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        """Авторизует POST-запрос по X-V1Wifi-Token и сериализует доступ к адаптеру."""
        cfg = load_config()
        lang = normalize_language(str(cfg.get("language", "ru")))
        supplied_token = self.headers.get("X-V1Wifi-Token", "")
        # Constant-time сравнение защищает токен локальной сессии от side-channel атак.
        if self.api_token and not secrets.compare_digest(supplied_token, self.api_token):
            self._send_json({"error": pick("Неверный токен сессии", "Invalid session token", lang=lang)}, HTTPStatus.FORBIDDEN)
            return

        path = urlparse(self.path).path
        data = self._read_json_body()

        # Не допускаем одновременный запуск двух операций с Wi-Fi адаптером.
        if not _ACTION_LOCK.acquire(blocking=False):
            self._send_json({"error": pick("Другая операция уже выполняется", "Another operation is already running", lang=lang)}, HTTPStatus.CONFLICT)
            return

        try:
            message = self._dispatch_post(path, data, cfg)
            state = _collect_state_payload(self.reports_dir, self.captures_dir)
            self._send_json({"message": message, "state": state})
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        finally:
            _ACTION_LOCK.release()

    def _resolve_capture_from_body(self, data: dict[str, Any], lang: str) -> Path:
        """Проверяет и возвращает путь к файлу захвата внутри captures/ или бросает ValueError."""
        raw_file = str(data.get("file", "")).strip()
        cap_path = _safe_resolve(self.captures_dir, raw_file)
        if cap_path is None:
            raise ValueError(
                pick(
                    "Файл захвата не выбран или не найден в captures/",
                    "Capture file not selected or not found in captures/",
                    lang=lang,
                )
            )
        return cap_path

    def _handle_monitor_post(self, data: dict[str, Any], cfg: dict[str, Any], lang: str) -> str:
        """Обрабатывает переключение monitor/managed и check kill."""
        action = str(data.get("action", "toggle"))
        iface = str(data.get("iface", "")).strip()
        if iface and not is_valid_iface_name(iface):
            raise ValueError(pick("Некорректное имя интерфейса", "Invalid interface name", lang=lang))
        if action == "kill":
            run_bash("monitor", "3", quiet=True)
            return pick("Мешающие сетевые процессы остановлены.", "Conflicting network processes stopped.", lang=lang)
        if action == "on":
            res = set_monitor_mode(enable=True, iface_name=iface or None, config=cfg)
            return pick(f"Режим monitor включён: {res}", f"Monitor mode enabled: {res}", lang=lang)
        if action == "off":
            res = set_monitor_mode(enable=False, iface_name=iface or None, config=cfg)
            return pick(f"Режим managed включён: {res}", f"Managed mode enabled: {res}", lang=lang)
        res = toggle_monitor_mode(iface_name=iface or None, config=cfg)
        return pick(f"Режим переключён: {res}", f"Mode toggled: {res}", lang=lang)

    def _handle_scan_flow_post(self, path: str, data: dict[str, Any], cfg: dict[str, Any], lang: str) -> str:
        """Выполняет скан эфира и обновляет результаты сканера, каналов или аудита."""
        global _LAST_SCAN_CACHE, _LAST_CHANNELS_CACHE
        band = str(data.get("band", cfg.get("scan_band", "bg"))).lower()
        if band not in {"bg", "a", "abg"}:
            band = "bg"
        try:
            raw_dur = int(data.get("duration", cfg.get("quick_scan_seconds", 10)))
        except (TypeError, ValueError) as exc:
            raise ValueError(pick("Некорректная длительность скана", "Invalid scan duration", lang=lang)) from exc
        duration = max(3, min(30, raw_dur))

        iface = ensure_monitor_interface(cfg)
        if not iface:
            raise ValueError(pick("Не найден Wi-Fi адаптер для режима monitor", "No Wi-Fi adapter found for monitor mode", lang=lang))

        nets = scan_wifi_networks(iface, duration_sec=duration, band=band)
        _LAST_SCAN_CACHE = [
            {
                "essid": n.essid,
                "bssid": n.bssid,
                "channel": n.channel,
                "power": n.power,
                "encryption": f"{n.privacy} {n.cipher}".strip() or "OPEN",
                "clients_count": len(n.clients),
                "vendor": lookup_vendor(n.bssid, max_len=18),
            }
            for n in nets
        ]

        if path == "/api/scan":
            return pick(f"Найдено сетей: {len(nets)} (диапазон {band})", f"Networks found: {len(nets)} (band {band})", lang=lang)

        if path == "/api/channels":
            from v1wifi.channels import analyze_channel_load, recommend_channels

            stats = analyze_channel_load(nets)
            best_24, best_5 = recommend_channels(stats)
            _LAST_CHANNELS_CACHE = {
                "stats": [asdict(s) for s in stats],
                "best_24": best_24,
                "best_5": best_5,
            }
            return pick(f"Проанализировано каналов: {len(stats)}", f"Channels analyzed: {len(stats)}", lang=lang)

        from v1wifi.audit import build_audit_entries, export_audit_reports

        entries = build_audit_entries(nets)
        export_audit_reports(entries, str(cfg.get("reports_dir", "reports")))
        return pick(
            f"Аудит завершён ({len(entries)} сетей), отчёты JSON/MD/HTML обновлены.",
            f"Audit finished ({len(entries)} networks), JSON/MD/HTML reports updated.",
            lang=lang,
        )

    def _handle_wps_post(self, data: dict[str, Any], cfg: dict[str, Any], lang: str) -> str:
        """Запускает проверку Pixie Dust для указанного BSSID и канала."""
        from v1wifi.wps import WpsTarget, run_pixie_check

        bssid = str(data.get("bssid", "")).strip().upper()
        channel = str(data.get("channel", "")).strip()
        if not is_valid_mac(bssid) or not is_valid_channel(channel):
            raise ValueError(pick("Некорректные BSSID или канал для проверки WPS", "Invalid BSSID or channel for WPS check", lang=lang))
        iface = ensure_monitor_interface(cfg)
        if not iface:
            raise ValueError(pick("Не найден Wi-Fi адаптер для режима monitor", "No Wi-Fi adapter found for monitor mode", lang=lang))
        timeout_sec = int(cfg.get("pixie_timeout_seconds", 45))
        tool = str(cfg.get("pixie_tool", "auto"))
        res = run_pixie_check(iface, WpsTarget(bssid, channel, 0, "?", False, bssid), timeout_sec, tool)
        return f"WPS {bssid}: {res.status} — {res.details}"

    def _handle_clean_post(self, data: dict[str, Any], lang: str) -> str:
        """Очищает выбранный .cap-файл через wpaclean."""
        from v1wifi.handshake import clean_handshake_file

        cap_path = self._resolve_capture_from_body(data, lang)
        _, _, msg = clean_handshake_file(cap_path)
        return msg

    def _handle_wordlist_post(self, data: dict[str, Any], lang: str) -> str:
        """Проверяет пароль для выбранного .cap-файла по словарю пользователя."""
        from v1wifi.handshake import audit_handshake_with_wordlist

        cap_path = self._resolve_capture_from_body(data, lang)
        raw_wl = str(data.get("wordlist", "")).strip()
        if not raw_wl:
            raise ValueError(pick("Укажите путь к словарю паролей", "Specify path to password wordlist", lang=lang))
        wl_path = Path(raw_wl).expanduser()
        if not wl_path.is_file():
            raise ValueError(pick(f"Словарь не найден: {wl_path}", f"Wordlist not found: {wl_path}", lang=lang))
        _, _, msg = audit_handshake_with_wordlist(cap_path, wl_path)
        return msg

    def _handle_settings_post(self, data: dict[str, Any], cfg: dict[str, Any], lang: str) -> str:
        """Обновляет тему UI и язык интерфейса в config.json."""
        updated_keys: list[str] = []
        active_lang = lang
        if "ui_theme" in data:
            t_key = normalize_theme(str(data.get("ui_theme", "")))
            cfg["ui_theme"] = t_key
            updated_keys.append(f"ui_theme={t_key}")
        if "language" in data:
            req_lang = str(data.get("language", "")).strip().lower()
            if req_lang not in SUPPORTED_LANGUAGES:
                raise ValueError(pick("Поддерживаются только языки ru или en", "Only 'ru' or 'en' languages supported", lang=active_lang))
            cfg["language"] = req_lang
            active_lang = req_lang
            updated_keys.append(f"language={req_lang}")
        if not updated_keys:
            raise ValueError(pick("Нет параметров для сохранения", "No parameters to save", lang=active_lang))
        save_config(cfg)
        return pick(
            f"Настройки сохранены: {', '.join(updated_keys)}",
            f"Settings saved: {', '.join(updated_keys)}",
            lang=active_lang,
        )

    def _dispatch_post(self, path: str, data: dict[str, Any], cfg: dict[str, Any]) -> str:
        """Маршрутизирует POST-эндпоинты в профильные обработчики."""
        lang = normalize_language(str(cfg.get("language", "ru")))
        if path in {"/api/scan", "/api/channels", "/api/audit"}:
            return self._handle_scan_flow_post(path, data, cfg, lang)
        routes = {
            "/api/monitor": lambda: self._handle_monitor_post(data, cfg, lang),
            "/api/wps": lambda: self._handle_wps_post(data, cfg, lang),
            "/api/clean": lambda: self._handle_clean_post(data, lang),
            "/api/wordlist": lambda: self._handle_wordlist_post(data, lang),
            "/api/settings": lambda: self._handle_settings_post(data, cfg, lang),
        }
        handler_fn = routes.get(path)
        if handler_fn is None:
            raise ValueError(pick("Неизвестный API endpoint", "Unknown API endpoint", lang=lang))
        return handler_fn()


def serve_and_open_dashboard(block: bool = True, preferred_port: int = 8765) -> str:
    """Поднимает локальный веб-сервер V1Wifi-UI, открывает его в браузере и ждёт Enter."""
    cfg = load_config()
    reports_dir = ensure_dir(str(cfg.get("reports_dir", "reports")))
    captures_dir = ensure_dir(str(cfg.get("captures_dir", "captures")))
    token = secrets.token_hex(16)

    handler = partial(_DashboardHandler, reports_dir=reports_dir, captures_dir=captures_dir, api_token=token)
    try:
        server = ThreadingHTTPServer(("127.0.0.1", preferred_port), handler)
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    print(pick(
        f"[+] V1Wifi-UI запущен в браузере: {url}",
        f"[+] V1Wifi-UI launched in browser: {url}",
    ))
    print(pick(
        "[!] НЕ нажимайте Ctrl+C или Enter, пока работаете на сайте — иначе сервер остановится.",
        "[!] Do NOT press Ctrl+C or Enter while using the web UI — otherwise the server stops.",
    ))
    opened = open_url_in_browser(url)
    if not opened:
        print(pick(
            f"[*] Откройте эту ссылку вручную в браузере: {url}",
            f"[*] Open this URL manually in your browser: {url}",
        ))

    if block:
        try:
            input(pick(
                "[*] Нажмите Enter, когда закончите работу в браузере, чтобы остановить сервер...",
                "[*] Press Enter when finished in browser to stop the server...",
            ))
        except (KeyboardInterrupt, EOFError):
            print()
        finally:
            server.shutdown()
            server.server_close()
    else:
        server.shutdown()
        server.server_close()

    return url


def main() -> None:
    """Точка входа для запуска V1Wifi-UI из главного меню."""
    serve_and_open_dashboard(block=True)


if __name__ == "__main__":
    main()
