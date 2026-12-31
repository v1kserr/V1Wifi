"""Локальный веб-интерфейс для просмотра и скачивания отчётов и дампов V1Wifi в браузере."""

from __future__ import annotations

import html
import json
import os
import pwd
import shutil
import subprocess
import threading
import webbrowser
from datetime import datetime
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from v1wifi.core import ensure_dir, load_config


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


def render_dashboard_html(reports_dir: Path, captures_dir: Path) -> str:
    """Формирует HTML-страницу локального портала отчётов и загрузок V1Wifi."""
    report_files = sorted(
        [p for p in reports_dir.iterdir() if p.is_file()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ) if reports_dir.is_dir() else []

    capture_files = sorted(
        [p for p in captures_dir.iterdir() if p.is_file()],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ) if captures_dir.is_dir() else []

    latest_audit = _load_latest_audit_json(reports_dir)
    audit_entries = latest_audit.get("entries", []) if latest_audit else []
    audit_time = str(latest_audit.get("generated_at", "")) if latest_audit else "нет данных"

    risk_colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#38bdf8",
        "OK": "#22c55e",
    }

    audit_rows = ""
    for e in audit_entries:
        risk = str(e.get("risk", "LOW"))
        color = risk_colors.get(risk, "#94a3b8")
        audit_rows += (
            "<tr>"
            f"<td><span class='badge' style='background:{color}'>{html.escape(risk)}</span></td>"
            f"<td>{html.escape(str(e.get('essid', '')))}</td>"
            f"<td><code>{html.escape(str(e.get('bssid', '')))}</code></td>"
            f"<td>{html.escape(str(e.get('vendor', '')))}</td>"
            f"<td>{html.escape(str(e.get('channel', '')))}</td>"
            f"<td>{html.escape(str(e.get('encryption', '')))}</td>"
            f"<td>{html.escape(str(e.get('wps_status', '')))}</td>"
            f"<td>{html.escape(str(e.get('recommendation', '')))}</td>"
            "</tr>"
        )

    if not audit_rows:
        audit_rows = "<tr><td colspan='8' class='muted'>Пока нет данных аудита — запустите пункт [8] Аудит безопасности.</td></tr>"

    def build_file_rows(files: list[Path], bucket: str) -> str:
        if not files:
            return "<tr><td colspan='4' class='muted'>Файлов пока нет.</td></tr>"
        rows: list[str] = []
        for f in files:
            stat = f.stat()
            size_kb = max(1, (stat.st_size + 1023) // 1024)
            mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            qname = html.escape(f.name)
            view_btn = (
                f"<a class='btn btn-view' href='/view/{bucket}/{qname}' target='_blank'>Открыть</a> "
                if f.suffix.lower() in {".html", ".md", ".json", ".txt", ".log", ".csv"}
                else ""
            )
            dl_btn = f"<a class='btn btn-dl' href='/download/{bucket}/{qname}' download>Скачать</a>"
            rows.append(
                "<tr>"
                f"<td><code>{qname}</code></td>"
                f"<td>{size_kb} КБ</td>"
                f"<td>{mtime}</td>"
                f"<td>{view_btn}{dl_btn}</td>"
                "</tr>"
            )
        return "".join(rows)

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>V1Wifi — Центр отчётов и загрузок</title>
<style>
  :root {{ --bg: #0b1120; --card: #111827; --border: #1f2937; --accent: #38bdf8; --text: #e5e7eb; --muted: #9ca3af; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 28px; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ margin: 0 0 6px; color: var(--accent); font-size: 28px; }}
  h2 {{ margin: 28px 0 12px; font-size: 18px; color: #f8fafc; }}
  .sub {{ color: var(--muted); margin-bottom: 22px; font-size: 14px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 20px; }}
  .card span {{ color: var(--muted); font-size: 13px; display: block; }}
  .card strong {{ font-size: 24px; color: #fff; margin-top: 4px; display: block; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }}
  th, td {{ padding: 10px 14px; border-bottom: 1px solid var(--border); text-align: left; font-size: 14px; }}
  th {{ background: #0f172a; color: var(--accent); font-weight: 600; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ color: #0b1120; font-weight: 700; padding: 2px 8px; border-radius: 6px; font-size: 12px; }}
  .btn {{ display: inline-block; padding: 5px 10px; border-radius: 6px; text-decoration: none; font-size: 12px; font-weight: 600; }}
  .btn-view {{ background: #1e293b; color: #38bdf8; border: 1px solid #334155; }}
  .btn-dl {{ background: #0284c7; color: #fff; }}
  .btn:hover {{ opacity: 0.88; }}
  .muted {{ color: var(--muted); text-align: center; padding: 18px; }}
  code {{ color: #7dd3fc; }}
</style>
</head>
<body>
<div class="container">
  <h1>📡 V1Wifi — Центр отчётов и данных</h1>
  <div class="sub">Последний аудит: {html.escape(audit_time)}</div>

  <div class="cards">
    <div class="card"><span>Сетей в последнем аудите</span><strong>{len(audit_entries)}</strong></div>
    <div class="card"><span>Файлов отчётов (reports/)</span><strong>{len(report_files)}</strong></div>
    <div class="card"><span>Захватов (captures/)</span><strong>{len(capture_files)}</strong></div>
  </div>

  <h2>🛡️ Результаты последнего аудита безопасности</h2>
  <table>
    <thead><tr><th>Риск</th><th>ESSID</th><th>BSSID</th><th>Вендор</th><th>CH</th><th>Шифрование</th><th>WPS</th><th>Рекомендации</th></tr></thead>
    <tbody>{audit_rows}</tbody>
  </table>

  <h2>📄 Отчёты и логи (reports/)</h2>
  <table>
    <thead><tr><th>Файл</th><th>Размер</th><th>Изменён</th><th>Действия</th></tr></thead>
    <tbody>{build_file_rows(report_files, 'reports')}</tbody>
  </table>

  <h2>📦 Захваты трафика и хеши (captures/)</h2>
  <table>
    <thead><tr><th>Файл</th><th>Размер</th><th>Изменён</th><th>Действия</th></tr></thead>
    <tbody>{build_file_rows(capture_files, 'captures')}</tbody>
  </table>
</div>
</body>
</html>
"""


class _DashboardHandler(BaseHTTPRequestHandler):
    """HTTP-обработчик локального портала отчётов и загрузок."""

    def __init__(self, *args: Any, reports_dir: Path, captures_dir: Path, **kwargs: Any) -> None:
        self.reports_dir = reports_dir
        self.captures_dir = captures_dir
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        # Подавляем лишний HTTP-спам в терминал
        return

    def _send_bytes(self, body: bytes, content_type: str, download_name: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in {"/", "/index.html"}:
            body = render_dashboard_html(self.reports_dir, self.captures_dir).encode("utf-8")
            self._send_bytes(body, "text/html; charset=utf-8")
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


def serve_and_open_dashboard(block: bool = True) -> str:
    """Поднимает локальный веб-сервер отчётов, открывает его в браузере и ждёт Enter."""
    cfg = load_config()
    reports_dir = ensure_dir(str(cfg.get("reports_dir", "reports")))
    captures_dir = ensure_dir(str(cfg.get("captures_dir", "captures")))

    handler = partial(_DashboardHandler, reports_dir=reports_dir, captures_dir=captures_dir)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    print(f"[+] Локальный сайт отчётов запущен: {url}")
    opened = open_url_in_browser(url)
    if not opened:
        print(f"[*] Откройте эту ссылку вручную в браузере: {url}")

    if block:
        try:
            input("[*] Нажмите Enter, чтобы остановить веб-сервер и вернуться...")
        except (KeyboardInterrupt, EOFError):
            print()
        finally:
            server.shutdown()
            server.server_close()
    else:
        server.shutdown()
        server.server_close()

    return url
