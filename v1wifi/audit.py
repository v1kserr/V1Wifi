"""Модуль аудита безопасности Wi-Fi сетей с экспортом отчётов в JSON, Markdown и HTML."""

from __future__ import annotations

import html
import json
import shutil
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from v1wifi.core import (
    WifiNetwork,
    ensure_dir,
    ensure_monitor_interface,
    load_config,
    prompt_with_default,
    scan_wifi_networks,
    warn_if_unsupported_band,
)
from v1wifi.i18n import pick
from v1wifi.oui import lookup_vendor
from v1wifi.themes import get_theme_tokens
from v1wifi.ui import CYAN, GREEN, RED, WHITE, YELLOW, print_gradient_banner, style
from v1wifi.web_report import serve_and_open_dashboard
from v1wifi.wps import WpsTarget, scan_wps_targets

BANNER = r'''
░█████╗░██╗░░░██╗██████╗░██╗████████╗
██╔══██╗██║░░░██║██╔══██╗██║╚══██╔══╝
███████║██║░░░██║██║░░██║██║░░░██║░░░
██╔══██║██║░░░██║██║░░██║██║░░░██║░░░
██║░░██║╚██████╔╝██████╔╝██║░░░██║░░░
╚═╝░░╚═╝░╚═════╝░╚═════╝░╚═╝░░░╚═╝░░░
'''

RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "OK": 4}


@dataclass(frozen=True)
class NetworkAuditEntry:
    """Результат оценки безопасности одной точки доступа."""

    bssid: str
    essid: str
    vendor: str
    channel: str
    power: int
    encryption: str
    wps_status: str
    pmf_note: str
    risk: str
    findings: list[str]
    recommendation: str


def evaluate_network_security(
    net: WifiNetwork,
    wps_target: WpsTarget | None = None,
) -> NetworkAuditEntry:
    """Оценивает уровень защищённости точки доступа и формирует рекомендации."""
    enc_raw = f"{net.privacy} {net.cipher} {net.auth}".upper()
    enc_display = f"{net.privacy} {net.cipher}".strip() or "OPEN"
    vendor = lookup_vendor(net.bssid, max_len=24)

    findings: list[str] = []
    recs: list[str] = []
    risk = "LOW"
    pmf_note = pick("Не требуется/опц. (802.11w)", "Optional / N/A (802.11w)")

    if "OPN" in enc_raw or not net.privacy.strip():
        risk = "CRITICAL"
        findings.append(pick("Сеть без шифрования (Open)", "Unencrypted network (Open)"))
        recs.append(pick("Включите шифрование WPA2-PSK (AES/CCMP) или WPA3-SAE", "Enable WPA2-PSK (AES/CCMP) or WPA3-SAE encryption"))
    elif "WEP" in enc_raw:
        risk = "CRITICAL"
        findings.append(pick("Устаревший и взламываемый протокол WEP", "Deprecated & broken WEP protocol"))
        recs.append(pick("Срочно перейдите с WEP на WPA2/WPA3-AES", "Immediately upgrade from WEP to WPA2/WPA3-AES"))
    elif "SAE" in enc_raw or "WPA3" in enc_raw:
        risk = "OK"
        pmf_note = pick("Защищён (PMF 802.11w)", "Protected (PMF 802.11w)")
        findings.append(pick("Современный стандарт WPA3 / SAE (PMF обязателен)", "Modern WPA3 / SAE standard (PMF required)"))
    elif "TKIP" in enc_raw or ("WPA" in enc_raw and "WPA2" not in enc_raw):
        risk = "MEDIUM"
        findings.append(pick("Устаревший режим WPA/TKIP", "Legacy WPA/TKIP mode"))
        recs.append(pick("Переключите роутер на чистый WPA2-CCMP (AES) или WPA3", "Switch router to pure WPA2-CCMP (AES) or WPA3"))
    else:
        risk = "LOW"
        findings.append("WPA2-AES (CCMP)")
        recs.append(pick("При поддержке роутером включите PMF (802.11w) / WPA3", "If supported by router, enable PMF (802.11w) / WPA3"))

    if wps_target is None:
        wps_status = pick("Не проверен / Выкл", "Not checked / Off")
    elif wps_target.locked:
        wps_status = f"WPS {wps_target.wps_version} (Locked)"
        findings.append(pick("WPS включён, но заблокирован (Locked)", "WPS enabled, currently locked"))
    else:
        wps_status = f"WPS {wps_target.wps_version} ({pick('Открыт', 'Open')})"
        findings.append(pick("WPS активен и не заблокирован (риск Pixie Dust / PIN)", "WPS active & unlocked (Pixie Dust / PIN risk)"))
        recs.append(pick("Отключите WPS в веб-интерфейсе роутера", "Disable WPS in router admin panel"))
        if risk in {"LOW", "OK"}:
            risk = "HIGH"

    if net.essid in {"<скрытая сеть>", "<hidden>"}:
        findings.append(pick("Скрытый ESSID (не защищает от обнаружения)", "Hidden ESSID (does not prevent discovery)"))

    recommendation = "; ".join(dict.fromkeys(recs)) if recs else pick("Конфигурация соответствует рекомендациям.", "Configuration meets security best practices.")
    return NetworkAuditEntry(
        bssid=net.bssid,
        essid=net.essid,
        vendor=vendor,
        channel=net.channel,
        power=net.power,
        encryption=enc_display,
        wps_status=wps_status,
        pmf_note=pmf_note,
        risk=risk,
        findings=findings,
        recommendation=recommendation,
    )


def build_audit_entries(
    networks: list[WifiNetwork],
    wps_targets: list[WpsTarget] | None = None,
) -> list[NetworkAuditEntry]:
    """Строит отсортированный по уровню риска список аудита для всех сетей."""
    wps_map = {t.bssid: t for t in (wps_targets or [])}
    entries = [evaluate_network_security(net, wps_map.get(net.bssid)) for net in networks]
    return sorted(entries, key=lambda e: (RISK_ORDER.get(e.risk, 9), -e.power))


def render_markdown_report(entries: list[NetworkAuditEntry], generated_at: str) -> str:
    """Генерирует отчёт аудита безопасности в формате Markdown."""
    lines = [
        pick("# Отчёт аудита безопасности Wi-Fi (V1Wifi)", "# Wi-Fi Security Audit Report (V1Wifi)"),
        "",
        f"- **{pick('Дата:', 'Date:')}** {generated_at}",
        f"- **{pick('Проверено сетей:', 'Networks audited:')}** {len(entries)}",
        f"- **{pick('С высоким/критическим риском:', 'High / Critical risk:')}** {sum(1 for e in entries if e.risk in {'CRITICAL', 'HIGH'})}",
        "",
        pick(
            "| Риск | ESSID | BSSID | Вендор | CH | Шифрование | WPS | Рекомендация |",
            "| Risk | ESSID | BSSID | Vendor | CH | Encryption | WPS | Recommendation |",
        ),
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        lines.append(
            f"| **{e.risk}** | {e.essid} | `{e.bssid}` | {e.vendor} | {e.channel} | "
            f"{e.encryption} | {e.wps_status} | {e.recommendation} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_html_report(entries: list[NetworkAuditEntry], generated_at: str) -> str:
    """Генерирует автономный HTML-отчёт аудита безопасности в выбранной теме (config.json)."""
    cfg = load_config()
    t = get_theme_tokens(str(cfg.get("ui_theme", "winter_concrete")))
    html_lang = "en" if str(cfg.get("language", "ru")).lower() == "en" else "ru"
    risk_styles = {
        "CRITICAL": ("rgba(252,165,165,0.35)", "#fca5a5"),
        "HIGH": ("rgba(252,165,165,0.35)", "#fca5a5"),
        "MEDIUM": ("rgba(252,211,77,0.35)", "#fcd34d"),
        "LOW": ("rgba(134,239,172,0.25)", "#86efac"),
        "OK": ("rgba(134,239,172,0.25)", "#86efac"),
    }
    rows_html: list[str] = []
    for e in entries:
        bdr, txt = risk_styles.get(e.risk, (t["border_strong"], t["text_dim"]))
        rows_html.append(
            "<tr>"
            f"<td><span class='pill mono' style='border-color:{bdr};color:{txt}'>{html.escape(e.risk)}</span></td>"
            f"<td><b>{html.escape(e.essid)}</b></td>"
            f"<td class='mono'>{html.escape(e.bssid)}</td>"
            f"<td>{html.escape(e.vendor)}</td>"
            f"<td class='mono'>{html.escape(e.channel)}</td>"
            f"<td class='mono'>{html.escape(e.encryption)}</td>"
            f"<td>{html.escape(e.wps_status)}</td>"
            f"<td style='color:{t['text_dim']}'>{html.escape(e.recommendation)}</td>"
            "</tr>"
        )

    high_count = sum(1 for e in entries if e.risk in {"CRITICAL", "HIGH"})
    page_title = pick("v1wifi // Отчёт аудита безопасности", "v1wifi // Security Audit Report", lang=html_lang)
    h1_txt = pick("Отчёт аудита безопасности 802.11", "802.11 Security Audit Report", lang=html_lang)
    gen_lbl = pick("Сформирован:", "Generated at:", lang=html_lang)
    card_total_lbl = pick("Проверено сетей", "Networks audited", lang=html_lang)
    card_high_lbl = pick("Высокий / Критический риск", "High / Critical risk", lang=html_lang)
    th_row = (
        f"<tr><th>{pick('Риск', 'Risk', lang=html_lang)}</th><th>ESSID</th><th>BSSID</th>"
        f"<th>{pick('Вендор', 'Vendor', lang=html_lang)}</th><th>CH</th>"
        f"<th>{pick('Шифрование', 'Encryption', lang=html_lang)}</th><th>WPS</th>"
        f"<th>{pick('Рекомендации', 'Recommendations', lang=html_lang)}</th></tr>"
    )
    return f"""<!DOCTYPE html>
<html lang="{html_lang}">
<head>
<meta charset="utf-8">
<title>{page_title}</title>
<style>
  body {{ font-family: Inter, system-ui, -apple-system, sans-serif; background: radial-gradient(circle at 50% 0%, {t['bg_radial']} 0%, {t['bg']} 65%); color: {t['text']}; margin: 0; padding: 28px; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; }}
  .mono {{ font-family: "JetBrains Mono", ui-monospace, monospace; }}
  .micro {{ font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: {t['text_muted']}; margin-bottom: 10px; }}
  h1 {{ margin: 0 0 6px; font-size: 26px; color: {t['text']}; }}
  .meta {{ color: {t['text_dim']}; margin-bottom: 20px; font-size: 13px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .card {{ background: {t['surface']}; border: 1px solid {t['border']}; border-radius: 12px; padding: 16px 20px; }}
  .card span {{ color: {t['text_dim']}; font-size: 12px; display: block; }}
  .card strong {{ font-size: 24px; color: {t['text']}; margin-top: 4px; display: block; }}
  .panel {{ background: {t['surface']}; border: 1px solid {t['border']}; border-radius: 12px; padding: 18px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid {t['border']}; text-align: left; font-size: 13px; }}
  th {{ color: {t['text_muted']}; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }}
  tr:last-child td {{ border-bottom: none; }}
  .pill {{ display: inline-block; padding: 3px 9px; border-radius: 7px; font-size: 11px; border: 1px solid {t['border_strong']}; background: {t['surface_2']}; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="micro mono">V1WIFI // {html.escape(t['tag'])} · SECURITY AUDIT</div>
  <h1>{h1_txt}</h1>
  <div class="meta mono">{gen_lbl} {html.escape(generated_at)}</div>
  <div class="cards">
    <div class="card"><span>{card_total_lbl}</span><strong class="mono">{len(entries)}</strong></div>
    <div class="card"><span>{card_high_lbl}</span><strong class="mono">{high_count}</strong></div>
  </div>
  <div class="panel">
    <table>
      <thead>
        {th_row}
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def export_audit_reports(entries: list[NetworkAuditEntry], reports_dir_name: str) -> tuple[Path, Path, Path]:
    """Сохраняет отчёт аудита в форматах JSON, Markdown и HTML."""
    reports_dir = ensure_dir(reports_dir_name)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    now_iso = datetime.now().isoformat(timespec="seconds")

    json_path = reports_dir / f"security_audit_{stamp}.json"
    md_path = reports_dir / f"security_audit_{stamp}.md"
    html_path = reports_dir / f"security_audit_{stamp}.html"

    json_path.write_text(
        json.dumps({"generated_at": now_iso, "entries": [asdict(e) for e in entries]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    md_path.write_text(render_markdown_report(entries, now_iso), encoding="utf-8")
    html_path.write_text(render_html_report(entries, now_iso), encoding="utf-8")
    return json_path, md_path, html_path


def main(band_override: str | None = None) -> None:
    """Сканирует сети, оценивает их безопасность и сохраняет отчёт в JSON/MD/HTML."""
    print_gradient_banner(BANNER, pick(
        "Аудит безопасности сетей и экспорт отчёта (HTML / Markdown)",
        "Wi-Fi Security Audit & Report Export (HTML / Markdown)",
    ))
    config = load_config()

    iface = ensure_monitor_interface(config)
    if not iface:
        return

    default_band = band_override or str(config.get("scan_band", "bg"))
    band = prompt_with_default(pick(
        "Диапазон аудита (bg=2.4ГГц, a=5ГГц, abg=оба)",
        "Audit band (bg=2.4GHz, a=5GHz, abg=both)",
    ), default_band).lower()
    if band not in {"bg", "a", "abg"}:
        band = "bg"
    warn_if_unsupported_band(iface, band)

    networks = scan_wifi_networks(iface, band=band)
    if not networks:
        print(pick("[!] Сети не обнаружены.", "[!] No networks found."))
        return

    wps_targets: list[WpsTarget] = []
    if shutil.which("wash"):
        check_wps = input(pick(
            "Проверить также наличие открытого WPS (через wash)? (Y/n): ",
            "Also check for open WPS (via wash)? (Y/n): ",
        )).strip().lower()
        if check_wps not in {"n", "no", "н", "нет"}:
            wps_sec = int(config.get("wps_scan_seconds", 12))
            wps_targets = scan_wps_targets(iface, min(wps_sec, 12))

    entries = build_audit_entries(networks, wps_targets)

    print(pick("\nРезультаты аудита безопасности:", "\nSecurity Audit Results:"))
    print(f"{pick('РИСК', 'RISK'):<9} {'BSSID':<18} {'CH':<4} {'ENC':<12} {pick('Вендор', 'Vendor'):<15} {'ESSID'}")
    print("-" * 82)
    for e in entries:
        color = RED if e.risk in {"CRITICAL", "HIGH"} else (YELLOW if e.risk == "MEDIUM" else GREEN)
        print(f"{style(f'{e.risk:<9}', color)} {e.bssid:<18} {e.channel:<4} {e.encryption[:12]:<12} {e.vendor[:15]:<15} {e.essid}")

    json_p, md_p, html_p = export_audit_reports(entries, str(config.get("reports_dir", "reports")))
    print(style(pick("\n[+] Отчёты сохранены:", "\n[+] Reports saved:"), WHITE))
    print(f"  ● JSON     : {json_p}")
    print(f"  ● Markdown : {md_p}")
    print(f"  ● HTML     : {html_p}")

    open_web = input(pick(
        "\nОткрыть сайт с отчётами и скачиванием в браузере? (Y/n): ",
        "\nOpen web portal with reports & downloads in browser? (Y/n): ",
    )).strip().lower()
    if open_web not in {"n", "no", "н", "нет"}:
        serve_and_open_dashboard(block=True)


if __name__ == "__main__":
    main()
