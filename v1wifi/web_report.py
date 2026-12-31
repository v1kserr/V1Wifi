"""Локальный веб-интерфейс V1Wifi-UI: управление адаптерами, скан, аудит, обновления и загрузки."""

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
    scan_wifi_networks,
    set_monitor_mode,
    toggle_monitor_mode,
)
from v1wifi.oui import lookup_vendor
from v1wifi.updater import check_for_updates

# Защита от одновременного запуска нескольких сканов из разных запросов браузера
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


def _collect_state_payload(reports_dir: Path, captures_dir: Path, force_update: bool = False) -> dict[str, Any]:
    """Собирает текущее состояние адаптеров, обновлений, отчётов и последнего аудита."""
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

    latest_audit = _load_latest_audit_json(reports_dir)
    return {
        "version": __version__,
        "is_root": is_root(),
        "interfaces": interfaces,
        "update": upd,
        "networks": _LAST_SCAN_CACHE,
        "channels": _LAST_CHANNELS_CACHE,
        "latest_audit": latest_audit or {"generated_at": "нет данных", "entries": []},
        "reports": report_files,
        "captures": capture_files,
    }


def render_dashboard_html(reports_dir: Path, captures_dir: Path, api_token: str = "") -> str:
    """Формирует интерактивный веб-интерфейс V1Wifi-UI (HTML + CSS + JS без внешних библиотек)."""
    state = _collect_state_payload(reports_dir, captures_dir, force_update=False)
    initial_json = json.dumps(state, ensure_ascii=False).replace("</", "<\\/")

    report_files = state["reports"]
    capture_files = state["captures"]
    audit_entries = state["latest_audit"].get("entries", [])
    audit_time = str(state["latest_audit"].get("generated_at", "нет данных"))

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>V1Wifi-UI v{html.escape(__version__)} — Веб-панель</title>
<style>
  :root {{
    --bg: #080d1a; --card: #111827; --card-2: #0f172a; --border: #1f2937;
    --accent: #38bdf8; --accent-2: #818cf8; --text: #e5e7eb; --muted: #9ca3af;
    --green: #22c55e; --yellow: #eab308; --red: #ef4444; --orange: #f97316;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 24px; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }}
  .container {{ max-width: 1260px; margin: 0 auto; }}
  .topbar {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; margin-bottom: 20px; }}
  h1 {{ margin: 0; color: var(--accent); font-size: 26px; letter-spacing: 0.4px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .pill {{ display: inline-flex; align-items: center; gap: 8px; padding: 7px 12px; border-radius: 999px; font-size: 13px; border: 1px solid var(--border); background: var(--card); }}
  .pill.ok {{ border-color: rgba(34,197,94,0.4); color: #86efac; }}
  .pill.warn {{ border-color: rgba(234,179,8,0.5); color: #fde047; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; }}
  .card span {{ color: var(--muted); font-size: 12px; display: block; }}
  .card strong {{ font-size: 22px; color: #fff; margin-top: 4px; display: block; }}
  .panel {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 18px; }}
  .panel-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px; }}
  h2 {{ margin: 0; font-size: 16px; color: #f8fafc; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
  select, input, button {{ font-family: inherit; font-size: 13px; border-radius: 8px; border: 1px solid #334155; padding: 7px 12px; background: var(--card-2); color: var(--text); }}
  select, button {{ cursor: pointer; }}
  input {{ min-width: 240px; cursor: text; }}
  button.primary {{ background: #0284c7; border-color: #0284c7; color: #fff; font-weight: 600; }}
  button.success {{ background: #15803d; border-color: #16a34a; color: #fff; font-weight: 600; }}
  button.warn {{ background: #92400e; border-color: #d97706; color: #fff; }}
  button:disabled {{ opacity: 0.5; cursor: not-allowed; }}
  button:hover:not(:disabled) {{ filter: brightness(1.1); }}
  table {{ width: 100%; border-collapse: collapse; overflow: hidden; }}
  th, td {{ padding: 9px 12px; border-bottom: 1px solid var(--border); text-align: left; font-size: 13px; }}
  th {{ background: var(--card-2); color: var(--accent); font-weight: 600; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ color: #080d1a; font-weight: 700; padding: 2px 8px; border-radius: 6px; font-size: 11px; display: inline-block; }}
  .btn {{ display: inline-block; padding: 4px 9px; border-radius: 6px; text-decoration: none; font-size: 12px; font-weight: 600; }}
  .btn-view {{ background: #1e293b; color: #38bdf8; border: 1px solid #334155; }}
  .btn-dl {{ background: #0284c7; color: #fff; }}
  .muted {{ color: var(--muted); text-align: center; padding: 14px; }}
  .status-line {{ font-size: 13px; color: var(--accent); min-height: 20px; margin-bottom: 12px; }}
  .bar {{ height: 10px; border-radius: 5px; background: linear-gradient(90deg, #22c55e, #38bdf8); display: inline-block; }}
  code {{ color: #7dd3fc; }}
</style>
</head>
<body>
<div class="container">
  <div class="topbar">
    <div>
      <h1>📡 V1Wifi-UI <span style="font-size:14px;color:var(--muted)">v{html.escape(__version__)}</span></h1>
      <div class="sub">Локальная веб-панель управления, сканирования, аудита и загрузок · Аудит: <span id="audit-time">{html.escape(audit_time)}</span></div>
    </div>
    <div class="controls">
      <div id="update-pill" class="pill">Проверка обновлений...</div>
      <button onclick="checkUpdates(true)">Проверить обновления</button>
    </div>
  </div>

  <div id="status-msg" class="status-line"></div>

  <div class="cards">
    <div class="card"><span>Wi-Fi адаптеры</span><strong id="card-ifaces">{len(state['interfaces'])}</strong></div>
    <div class="card"><span>Сетей в последнем аудите</span><strong id="card-audit">{len(audit_entries)}</strong></div>
    <div class="card"><span>Файлов отчётов (reports/)</span><strong id="card-reports">{len(report_files)}</strong></div>
    <div class="card"><span>Захватов (captures/)</span><strong id="card-captures">{len(capture_files)}</strong></div>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h2>🛰️ Беспроводные адаптеры и режим мониторинга</h2>
      <div class="controls">
        <button class="warn" onclick="runMonitor('kill', '')">Остановить мешающие процессы (check kill)</button>
        <button onclick="refreshState()">Обновить статус</button>
      </div>
    </div>
    <table>
      <thead><tr><th>Интерфейс</th><th>Тип</th><th>Режим</th><th>MAC</th><th>Драйвер</th><th>Управление</th></tr></thead>
      <tbody id="ifaces-body"></tbody>
    </table>
  </div>

  <div class="panel">
    <div class="panel-head">
      <h2>📶 Сканер сетей, каналы и проверка WPS</h2>
      <div class="controls">
        <select id="scan-band">
          <option value="bg">2.4 ГГц (bg)</option>
          <option value="a">5 ГГц (a)</option>
          <option value="abg">Оба диапазона (abg)</option>
        </select>
        <select id="scan-sec">
          <option value="6">6 сек</option>
          <option value="10" selected>10 сек</option>
          <option value="15">15 сек</option>
        </select>
        <button class="primary" onclick="runScan()">Сканировать эфир</button>
        <button onclick="runChannels()">Анализ каналов</button>
        <button class="success" onclick="runAudit()">Запустить аудит безопасности</button>
      </div>
    </div>
    <table>
      <thead><tr><th>#</th><th>ESSID</th><th>BSSID</th><th>CH</th><th>PWR</th><th>Шифрование</th><th>Клиенты</th><th>Вендор</th><th>WPS Pixie</th></tr></thead>
      <tbody id="nets-body"></tbody>
    </table>
    <div id="channels-box" style="margin-top:14px"></div>
  </div>

  <div class="panel">
    <div class="panel-head"><h2>🔐 Очистка Handshake и проверка пароля по словарю</h2></div>
    <div class="controls" style="margin-bottom:10px">
      <select id="cap-select"></select>
      <input id="wordlist-path" type="text" value="/usr/share/wordlists/rockyou.txt" placeholder="Путь к словарю паролей">
      <button onclick="cleanCap()">Очистить (wpaclean)</button>
      <button class="primary" onclick="runWordlist()">Проверить по словарю (aircrack-ng)</button>
    </div>
    <div id="wordlist-result" class="sub">Выберите захваченный .cap файл и укажите путь к словарю.</div>
  </div>

  <div class="panel">
    <div class="panel-head"><h2>🛡️ Результаты последнего аудита безопасности</h2></div>
    <table>
      <thead><tr><th>Риск</th><th>ESSID</th><th>BSSID</th><th>Вендор</th><th>CH</th><th>Шифрование</th><th>WPS</th><th>Рекомендации</th></tr></thead>
      <tbody id="audit-body"></tbody>
    </table>
  </div>

  <div class="panel">
    <div class="panel-head"><h2>📄 Отчёты и логи (reports/)</h2></div>
    <table>
      <thead><tr><th>Файл</th><th>Размер</th><th>Изменён</th><th>Действия</th></tr></thead>
      <tbody id="reports-body"></tbody>
    </table>
  </div>

  <div class="panel">
    <div class="panel-head"><h2>📦 Захваты трафика и хеши (captures/)</h2></div>
    <table>
      <thead><tr><th>Файл</th><th>Размер</th><th>Изменён</th><th>Действия</th></tr></thead>
      <tbody id="captures-body"></tbody>
    </table>
  </div>
</div>

<script>
const API_TOKEN = {json.dumps(api_token)};
let CURRENT_STATE = {initial_json};

function esc(val) {{
  return String(val ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}

function setStatus(msg) {{
  document.getElementById('status-msg').textContent = msg;
}}

async function apiPost(path, payload) {{
  setStatus('Выполнение запроса...');
  const buttons = document.querySelectorAll('button');
  buttons.forEach(b => b.disabled = true);
  try {{
    const res = await fetch(path, {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json', 'X-V1Wifi-Token': API_TOKEN }},
      body: JSON.stringify(payload || {{}})
    }});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Ошибка запроса');
    if (data.state) CURRENT_STATE = data.state;
    renderAll();
    setStatus(data.message || 'Готово');
  }} catch (err) {{
    setStatus('Ошибка: ' + err.message);
  }} finally {{
    buttons.forEach(b => b.disabled = false);
  }}
}}

async function refreshState() {{
  const res = await fetch('/api/state');
  CURRENT_STATE = await res.json();
  renderAll();
}}

async function checkUpdates(force) {{
  setStatus('Проверка обновлений на GitHub...');
  const res = await fetch('/api/updates?force=' + (force ? '1' : '0'));
  const upd = await res.json();
  CURRENT_STATE.update = upd;
  renderAll();
  setStatus(upd.update_available ? ('Доступно обновление v' + upd.latest_version) : upd.message);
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
  return apiPost('/api/clean', {{ file }}).then(() => {{
    document.getElementById('wordlist-result').textContent = document.getElementById('status-msg').textContent;
  }});
}}
function runWordlist() {{
  const file = document.getElementById('cap-select').value;
  const wordlist = document.getElementById('wordlist-path').value;
  return apiPost('/api/wordlist', {{ file, wordlist }}).then(() => {{
    document.getElementById('wordlist-result').textContent = document.getElementById('status-msg').textContent;
  }});
}}

function renderAll() {{
  const s = CURRENT_STATE;
  const upd = s.update || {{}};
  const pill = document.getElementById('update-pill');
  if (upd.update_available) {{
    pill.className = 'pill warn';
    pill.innerHTML = '▲ Доступна <b>v' + esc(upd.latest_version) + '</b> · <a style="color:#fff" target="_blank" href="' + esc(upd.release_url) + '">GitHub</a>';
  }} else if (upd.checked_ok) {{
    pill.className = 'pill ok';
    pill.textContent = '● ' + upd.message;
  }} else {{
    pill.className = 'pill';
    pill.textContent = '○ ' + (upd.message || 'оффлайн');
  }}

  document.getElementById('card-ifaces').textContent = (s.interfaces || []).length;
  document.getElementById('card-audit').textContent = ((s.latest_audit || {{}}).entries || []).length;
  document.getElementById('card-reports').textContent = (s.reports || []).length;
  document.getElementById('card-captures').textContent = (s.captures || []).length;
  document.getElementById('audit-time').textContent = (s.latest_audit || {{}}).generated_at || 'нет данных';

  const ifacesBody = document.getElementById('ifaces-body');
  ifacesBody.innerHTML = (s.interfaces || []).length ? s.interfaces.map(i => {{
    const badgeColor = i.mode === 'monitor' ? '#22c55e' : '#eab308';
    return '<tr>' +
      '<td><b>' + esc(i.name) + '</b></td>' +
      '<td>' + (i.is_usb ? 'USB' : 'Встроенный') + '</td>' +
      '<td><span class="badge" style="background:' + badgeColor + '">' + esc(i.mode) + '</span></td>' +
      '<td><code>' + esc(i.mac || '-') + '</code></td>' +
      '<td>' + esc(i.driver || '-') + '</td>' +
      '<td>' +
        '<button onclick="runMonitor(\\'on\\', \\'' + esc(i.name) + '\\')">Вкл Monitor</button> ' +
        '<button onclick="runMonitor(\\'off\\', \\'' + esc(i.name) + '\\')">Выкл Monitor</button>' +
      '</td></tr>';
  }}).join('') : '<tr><td colspan="6" class="muted">Wi-Fi адаптеры не обнаружены.</td></tr>';

  const netsBody = document.getElementById('nets-body');
  netsBody.innerHTML = (s.networks || []).length ? s.networks.map((n, idx) => {{
    return '<tr>' +
      '<td>' + (idx + 1) + '</td>' +
      '<td><b>' + esc(n.essid) + '</b></td>' +
      '<td><code>' + esc(n.bssid) + '</code></td>' +
      '<td>' + esc(n.channel) + '</td>' +
      '<td>' + esc(n.power) + '</td>' +
      '<td>' + esc(n.encryption) + '</td>' +
      '<td>' + esc(n.clients_count) + '</td>' +
      '<td>' + esc(n.vendor) + '</td>' +
      '<td><button onclick="runWps(\\'' + esc(n.bssid) + '\\', \\'' + esc(n.channel) + '\\')">Проверить WPS</button></td>' +
    '</tr>';
  }}).join('') : '<tr><td colspan="9" class="muted">Нажмите «Сканировать эфир», чтобы увидеть сети рядом.</td></tr>';

  const chBox = document.getElementById('channels-box');
  const chData = s.channels || {{}};
  if ((chData.stats || []).length) {{
    const maxAps = Math.max(...chData.stats.map(x => x.ap_count), 1);
    chBox.innerHTML = '<b>Загруженность каналов</b> (лучшие 2.4ГГц: <code>' + esc((chData.best_24 || []).join(', ')) + '</code> · 5ГГц: <code>' + esc((chData.best_5 || []).join(', ')) + '</code>)' +
      '<table style="margin-top:8px"><thead><tr><th>CH</th><th>AP</th><th>Клиенты</th><th>Нагрузка</th></tr></thead><tbody>' +
      chData.stats.map(c => '<tr><td>' + c.channel + '</td><td>' + c.ap_count + '</td><td>' + c.client_count + '</td><td><span class="bar" style="width:' + Math.max(12, Math.round(c.ap_count / maxAps * 180)) + 'px"></span></td></tr>').join('') +
      '</tbody></table>';
  }} else {{
    chBox.innerHTML = '';
  }}

  const riskColors = {{ CRITICAL:'#ef4444', HIGH:'#f97316', MEDIUM:'#eab308', LOW:'#38bdf8', OK:'#22c55e' }};
  const auditEntries = (s.latest_audit || {{}}).entries || [];
  document.getElementById('audit-body').innerHTML = auditEntries.length ? auditEntries.map(e => {{
    const col = riskColors[e.risk] || '#94a3b8';
    return '<tr>' +
      '<td><span class="badge" style="background:' + col + '">' + esc(e.risk) + '</span></td>' +
      '<td>' + esc(e.essid) + '</td>' +
      '<td><code>' + esc(e.bssid) + '</code></td>' +
      '<td>' + esc(e.vendor) + '</td>' +
      '<td>' + esc(e.channel) + '</td>' +
      '<td>' + esc(e.encryption) + '</td>' +
      '<td>' + esc(e.wps_status) + '</td>' +
      '<td>' + esc(e.recommendation) + '</td></tr>';
  }}).join('') : '<tr><td colspan="8" class="muted">Нет данных аудита — нажмите «Запустить аудит безопасности».</td></tr>';

  const renderFiles = (items, bucket) => items.length ? items.map(f => {{
    const viewBtn = f.viewable ? '<a class="btn btn-view" href="/view/' + bucket + '/' + encodeURIComponent(f.name) + '" target="_blank">Открыть</a> ' : '';
    const dlBtn = '<a class="btn btn-dl" href="/download/' + bucket + '/' + encodeURIComponent(f.name) + '" download>Скачать</a>';
    return '<tr><td><code>' + esc(f.name) + '</code></td><td>' + esc(f.size_kb) + ' КБ</td><td>' + esc(f.mtime) + '</td><td>' + viewBtn + dlBtn + '</td></tr>';
  }}).join('') : '<tr><td colspan="4" class="muted">Файлов пока нет.</td></tr>';

  document.getElementById('reports-body').innerHTML = renderFiles(s.reports || [], 'reports');
  document.getElementById('captures-body').innerHTML = renderFiles(s.captures || [], 'captures');

  const capSel = document.getElementById('cap-select');
  const prevCap = capSel.value;
  const caps = (s.captures || []).filter(c => c.name.endsWith('.cap') || c.name.endsWith('.pcapng'));
  capSel.innerHTML = caps.length
    ? caps.map(c => '<option value="' + esc(c.name) + '">' + esc(c.name) + '</option>').join('')
    : '<option value="">Нет .cap файлов в captures/</option>';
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
        self.reports_dir = reports_dir
        self.captures_dir = captures_dir
        self.api_token = api_token
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(self, body: bytes, content_type: str, download_name: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def do_GET(self) -> None:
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

            ext = file_path.suffix.lower()
            if ext == ".html":
                self._send_bytes(data, "text/html; charset=utf-8")
            elif ext == ".json":
                self._send_bytes(data, "application/json; charset=utf-8")
            else:
                self._send_bytes(data, "text/plain; charset=utf-8")
            return

        self.send_error(HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        if self.api_token and self.headers.get("X-V1Wifi-Token", "") != self.api_token:
            self._send_json({"error": "Неверный токен сессии"}, HTTPStatus.FORBIDDEN)
            return

        path = urlparse(self.path).path
        data = self._read_json_body()
        cfg = load_config()

        if not _ACTION_LOCK.acquire(blocking=False):
            self._send_json({"error": "Другая операция уже выполняется"}, HTTPStatus.CONFLICT)
            return

        try:
            message = self._dispatch_post(path, data, cfg)
            state = _collect_state_payload(self.reports_dir, self.captures_dir)
            self._send_json({"message": message, "state": state})
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        finally:
            _ACTION_LOCK.release()

    def _dispatch_post(self, path: str, data: dict[str, Any], cfg: dict[str, Any]) -> str:
        global _LAST_SCAN_CACHE, _LAST_CHANNELS_CACHE

        if path == "/api/monitor":
            action = str(data.get("action", "toggle"))
            iface = str(data.get("iface", "")).strip()
            if iface and not is_valid_iface_name(iface):
                raise ValueError("Некорректное имя интерфейса")
            if action == "kill":
                run_bash("monitor", "3", quiet=True)
                return "Мешающие сетевые процессы остановлены."
            if action == "on":
                res = set_monitor_mode(enable=True, iface_name=iface or None, config=cfg)
                return f"Режим monitor включён: {res}"
            if action == "off":
                res = set_monitor_mode(enable=False, iface_name=iface or None, config=cfg)
                return f"Режим managed включён: {res}"
            res = toggle_monitor_mode(iface_name=iface or None, config=cfg)
            return f"Режим переключён: {res}"

        if path in {"/api/scan", "/api/channels", "/api/audit"}:
            band = str(data.get("band", cfg.get("scan_band", "bg"))).lower()
            if band not in {"bg", "a", "abg"}:
                band = "bg"
            duration = max(3, min(30, int(data.get("duration", cfg.get("quick_scan_seconds", 10)))))
            iface = ensure_monitor_interface(cfg)
            if not iface:
                raise ValueError("Не найден Wi-Fi адаптер для режима monitor")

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
                return f"Найдено сетей: {len(nets)} (диапазон {band})"

            if path == "/api/channels":
                from v1wifi.channels import analyze_channel_load, recommend_channels

                stats = analyze_channel_load(nets)
                best_24, best_5 = recommend_channels(stats)
                _LAST_CHANNELS_CACHE = {
                    "stats": [asdict(s) for s in stats],
                    "best_24": best_24,
                    "best_5": best_5,
                }
                return f"Проанализировано каналов: {len(stats)}"

            from v1wifi.audit import build_audit_entries, export_audit_reports

            entries = build_audit_entries(nets)
            export_audit_reports(entries, str(cfg.get("reports_dir", "reports")))
            return f"Аудит завершён ({len(entries)} сетей), отчёты JSON/MD/HTML обновлены."

        if path == "/api/wps":
            from v1wifi.wps import WpsTarget, run_pixie_check

            bssid = str(data.get("bssid", "")).strip().upper()
            channel = str(data.get("channel", "")).strip()
            if not is_valid_mac(bssid) or not is_valid_channel(channel):
                raise ValueError("Некорректные BSSID или канал для проверки WPS")
            iface = ensure_monitor_interface(cfg)
            if not iface:
                raise ValueError("Не найден Wi-Fi адаптер для режима monitor")
            timeout_sec = int(cfg.get("pixie_timeout_seconds", 45))
            tool = str(cfg.get("pixie_tool", "auto"))
            res = run_pixie_check(iface, WpsTarget(bssid, channel, 0, "?", False, bssid), timeout_sec, tool)
            return f"WPS {bssid}: {res.status} — {res.details}"

        if path == "/api/clean":
            from v1wifi.handshake import clean_handshake_file

            raw_file = str(data.get("file", "")).strip()
            cap_path = _safe_resolve(self.captures_dir, raw_file)
            if cap_path is None:
                raise ValueError("Файл захвата не выбран или не найден в captures/")
            _, _, msg = clean_handshake_file(cap_path)
            return msg

        if path == "/api/wordlist":
            from v1wifi.handshake import audit_handshake_with_wordlist

            raw_file = str(data.get("file", "")).strip()
            raw_wl = str(data.get("wordlist", "")).strip()
            cap_path = _safe_resolve(self.captures_dir, raw_file)
            if cap_path is None:
                raise ValueError("Файл захвата не выбран или не найден в captures/")
            if not raw_wl:
                raise ValueError("Укажите путь к словарю паролей")
            wl_path = Path(raw_wl).expanduser()
            if not wl_path.is_file():
                raise ValueError(f"Словарь не найден: {wl_path}")
            _, _, msg = audit_handshake_with_wordlist(cap_path, wl_path)
            return msg

        raise ValueError("Неизвестный API endpoint")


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

    print(f"[+] V1Wifi-UI запущен в браузере: {url}")
    print("[!] НЕ нажимайте Ctrl+C или Enter, пока работаете на сайте — иначе сервер остановится.")
    opened = open_url_in_browser(url)
    if not opened:
        print(f"[*] Откройте эту ссылку вручную в браузере: {url}")

    if block:
        try:
            input("[*] Нажмите Enter, когда закончите работу в браузере, чтобы остановить сервер...")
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
