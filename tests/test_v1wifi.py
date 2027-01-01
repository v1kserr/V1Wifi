"""Автотесты основных модулей, парсеров, OUI, аудита, Watchlist, CLI и UI V1Wifi."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import main
import v1wifi.audit as audit
import v1wifi.channels as channels
import v1wifi.core as core
import v1wifi.handshake as handshake
import v1wifi.i18n as i18n
import v1wifi.lan_scan as lan_scan
import v1wifi.oui as oui
import v1wifi.themes as themes
import v1wifi.ui as ui
import v1wifi.updater as updater
import v1wifi.watchlist as watchlist
import v1wifi.web_report as web_report
import v1wifi.wps as wps


class V1WifiCoreTests(unittest.TestCase):
    """Тесты валидации, выбора адаптера, CSV-парсера, OUI и переключателя monitor."""

    def test_validators(self) -> None:
        self.assertTrue(core.is_valid_mac("AA:BB:CC:DD:EE:FF"))
        self.assertFalse(core.is_valid_mac("invalid-mac"))
        self.assertTrue(core.is_valid_channel("6"))
        self.assertTrue(core.is_valid_channel("36"))
        self.assertFalse(core.is_valid_channel("999"))
        self.assertTrue(core.is_valid_iface_name("wlan0mon"))
        self.assertFalse(core.is_valid_iface_name("wlan0;ls"))
        self.assertEqual(core.parse_int_in_range("12", 1, 50), 12)
        self.assertIsNone(core.parse_int_in_range("99", 1, 50))

    def test_oui_lookup_and_random_mac(self) -> None:
        self.assertEqual(oui.normalize_oui_prefix("aa:bb:cc:dd:ee:ff"), "AABBCC")
        self.assertTrue(oui.is_locally_administered_mac("02:11:22:33:44:55"))
        self.assertFalse(oui.is_locally_administered_mac("00:11:22:33:44:55"))
        self.assertNotEqual(oui.lookup_vendor("50:FF:20:11:22:33"), "Unknown")
        self.assertEqual(oui.lookup_vendor("02:99:88:77:66:55"), "Random/Local MAC")

    def test_pick_preferred_interface_priority(self) -> None:
        managed = [
            core.WirelessInterface(name="wlan0", mode="managed", is_usb=False),
            core.WirelessInterface(name="wlan1", mode="managed", is_usb=True),
        ]
        self.assertEqual(core._pick_preferred_interface(managed, prefer_monitor=True).name, "wlan1")

        with_mon = [
            core.WirelessInterface(name="wlan0", mode="monitor", is_usb=False),
            core.WirelessInterface(name="wlan1", mode="managed", is_usb=True),
        ]
        self.assertEqual(core._pick_preferred_interface(with_mon, prefer_monitor=True).name, "wlan0")

    def test_parse_airodump_csv_and_numbered_choice(self) -> None:
        sample_csv = (
            "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
            "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
            "AA:BB:CC:DD:EE:01, 2026-01-01 00:00:00, 2026-01-01 00:00:10, 6, 130, WPA2, CCMP, PSK, -40, 20, 0, 0.0.0.0, 7, HomeNet,\n"
            "AA:BB:CC:DD:EE:02, 2026-01-01 00:00:00, 2026-01-01 00:00:10, 11, 130, WPA2, CCMP, PSK, -65, 10, 0, 0.0.0.0, 8, OfficeAP,\n"
            "\n"
            "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
            "11:22:33:44:55:66, 2026-01-01 00:00:01, 2026-01-01 00:00:09, -50, 12, AA:BB:CC:DD:EE:01, HomeNet\n"
        )
        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "scan-01.csv"
            csv_path.write_text(sample_csv, encoding="utf-8")
            nets = core.parse_airodump_csv(csv_path)

        self.assertEqual(len(nets), 2)
        self.assertEqual(nets[0].essid, "HomeNet")
        self.assertEqual(len(nets[0].clients), 1)
        self.assertEqual(nets[0].clients[0].mac, "11:22:33:44:55:66")

        with patch.object(core, "scan_wifi_networks", return_value=nets), patch("builtins.input", return_value="2"):
            picked = core.choose_target_network("wlan0mon")
        self.assertIsNotNone(picked)
        assert picked is not None
        self.assertEqual(picked.essid, "OfficeAP")

        with tempfile.TemporaryDirectory() as td:
            csv_path = Path(td) / "probes-01.csv"
            csv_path.write_text(
                sample_csv + "22:33:44:55:66:77, 2026-01-01 00:00:01, 2026-01-01 00:00:05, -48, 4, (not associated), CorpGuest, Home5G\n",
                encoding="utf-8",
            )
            probes = core.parse_probe_requests(csv_path)
        self.assertEqual(len(probes), 2)
        self.assertIn("CorpGuest", probes[0].probed_essids)

    def test_iw_phy_parser_save_config_and_notifications(self) -> None:
        phy_sample = """Wiphy phy1
\tSupported interface modes:
\t\t * managed
\t\t * monitor
\tBand 1:
\t\tFrequencies:
\t\t\t* 2412 MHz [1] (20.0 dBm)
\tBand 2:
\t\tFrequencies:
\t\t\t* 5180 MHz [36] (20.0 dBm)
"""
        caps = core.parse_iw_phy_info("phy1", phy_sample)
        self.assertTrue(caps.supports_monitor)
        self.assertTrue(caps.supports_2ghz)
        self.assertTrue(caps.supports_5ghz)
        self.assertFalse(caps.supports_6ghz)

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            self.assertTrue(core.save_config({"scan_band": "abg"}, config_path=cfg_path))
            loaded = core.load_config(config_path=cfg_path)
            self.assertEqual(loaded["scan_band"], "abg")

        with patch.dict("os.environ", {"DISPLAY": ":0"}), \
             patch("shutil.which", return_value="/usr/bin/notify-send"), \
             patch("subprocess.run") as mock_run:
            self.assertTrue(core.send_desktop_notification("Test", "Body"))
        mock_run.assert_called_once()

    def test_toggle_and_restore_with_network_manager(self) -> None:
        ifaces_managed = [core.WirelessInterface(name="wlan0", mode="managed")]
        ifaces_monitor = [core.WirelessInterface(name="wlan0mon", mode="monitor")]

        with patch.object(core, "list_wireless_interfaces", side_effect=[ifaces_managed, ifaces_managed, ifaces_monitor]), \
             patch.object(core, "run_bash", return_value=0) as mock_run:
            result = core.toggle_monitor_mode(iface_name="wlan0", config={"default_interface": ""})

        mock_run.assert_called_once_with("monitor", "1", "wlan0", quiet=True)
        self.assertEqual(result, "wlan0mon")

        core._SESSION_KILLED_SERVICES = True
        with patch.object(core, "list_wireless_interfaces", return_value=ifaces_monitor), \
             patch.object(core, "set_monitor_mode", return_value="wlan0"), \
             patch.object(core, "_is_network_manager_inactive", return_value=True), \
             patch.object(core, "run_bash", return_value=0) as mock_restore:
            core.restore_managed_interfaces(config={"auto_restore_managed": True}, interactive=False)
        mock_restore.assert_called_once_with("monitor", "restore", quiet=True)
        core._SESSION_MONITOR_IFACES.clear()
        core._SESSION_KILLED_SERVICES = False


class V1WifiModulesTests(unittest.TestCase):
    """Тесты WPS, каналов, handshake/.hc22000, Security Audit, Watchlist и UI/CLI."""

    def test_wps_wash_and_pixie_analysis(self) -> None:
        wash_sample = "\n".join([
            json.dumps({"bssid": "AA:BB:CC:DD:EE:01", "channel": 6, "rssi": -45, "wps_version": "2.0", "wps_locked": False, "essid": "LabAP"}),
            json.dumps({"bssid": "AA:BB:CC:DD:EE:02", "channel": 11, "rssi": -70, "wps_version": "1.0", "wps_locked": True, "essid": "LockedAP"}),
        ])
        targets = wps.parse_wash_output(wash_sample)
        self.assertEqual(len(targets), 2)
        self.assertFalse(targets[0].locked)
        self.assertTrue(targets[1].locked)

        self.assertEqual(wps.analyze_pixie_output("[+] WPS pin: 12345670\n[+] WPA PSK: secret")[0], "VULNERABLE")
        self.assertEqual(wps.analyze_pixie_output("[-] WPS pin not found")[0], "NOT_VULNERABLE")
        self.assertEqual(wps.analyze_pixie_output("[!] AP locked")[0], "LOCKED")
        self.assertEqual(wps.analyze_pixie_output("pixiewps: command not found")[0], "MISSING_PIXIEWPS")

    def test_channel_analyzer_and_recommendations(self) -> None:
        nets = [
            core.WifiNetwork("AA:BB:CC:DD:EE:01", "1", -45, "WPA2", "CCMP", "PSK", 10, "Net1"),
            core.WifiNetwork("AA:BB:CC:DD:EE:02", "1", -55, "WPA2", "CCMP", "PSK", 10, "Net2"),
            core.WifiNetwork("AA:BB:CC:DD:EE:03", "6", -60, "WPA2", "CCMP", "PSK", 10, "Net3"),
            core.WifiNetwork("AA:BB:CC:DD:EE:04", "36", -50, "WPA2", "CCMP", "PSK", 10, "Net5G"),
        ]
        stats = channels.analyze_channel_load(nets)
        self.assertEqual(len(stats), 3)
        best_24, best_5 = channels.recommend_channels(stats)
        self.assertEqual(best_24[0], 11)
        self.assertIn(40, best_5)

    def test_handshake_verify_and_hc22000_missing_file(self) -> None:
        res = handshake.verify_capture_file(Path("/nonexistent/file.cap"))
        self.assertFalse(res.valid)
        ok, _, count, _ = handshake.convert_to_hc22000(Path("/nonexistent/file.cap"))
        self.assertFalse(ok)
        self.assertEqual(count, 0)

    def test_security_audit_and_html_markdown_export(self) -> None:
        nets = [
            core.WifiNetwork("50:FF:20:00:00:01", "6", -40, "OPN", "", "", 10, "OpenCafe"),
            core.WifiNetwork("50:FF:20:00:00:02", "11", -55, "WPA3", "CCMP", "SAE", 10, "SecureHome"),
        ]
        wps_open = [wps.WpsTarget("50:FF:20:00:00:02", "11", -55, "2.0", False, "SecureHome")]
        entries = audit.build_audit_entries(nets, wps_open)
        self.assertEqual(entries[0].risk, "CRITICAL")
        self.assertEqual(entries[1].risk, "HIGH")  # Из-за незаблокированного WPS

        with tempfile.TemporaryDirectory() as td:
            json_p, md_p, html_p = audit.export_audit_reports(entries, td)
            self.assertTrue(json_p.is_file())
            self.assertIn("OpenCafe", md_p.read_text(encoding="utf-8"))
            self.assertIn("<html", html_p.read_text(encoding="utf-8"))

    def test_watchlist_anomaly_detection(self) -> None:
        base_nets = [
            core.WifiNetwork(
                "50:FF:20:00:00:01",
                "6",
                -45,
                "WPA2",
                "CCMP",
                "PSK",
                10,
                "CorpWiFi",
                [core.WifiClient("A4:83:E7:00:00:01", -50, 5, "50:FF:20:00:00:01")],
            )
        ]
        baseline = watchlist.build_baseline(base_nets)
        current_nets = [
            core.WifiNetwork(
                "02:AA:BB:CC:DD:EE",
                "6",
                -35,
                "OPN",
                "",
                "",
                10,
                "CorpWiFi",
                [core.WifiClient("B8:27:EB:00:00:02", -55, 3, "02:AA:BB:CC:DD:EE")],
            )
        ]
        alerts = watchlist.detect_anomalies(baseline, current_nets)
        kinds = {a.kind for a in alerts}
        self.assertIn("EVIL_TWIN", kinds)
        self.assertIn("NEW_CLIENT", kinds)

    def test_menu_box_alignment_and_cli_version(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            main._render_menu()
        box_lines = [line for line in buf.getvalue().splitlines() if line.startswith(("╭", "│", "├", "╰"))]
        self.assertEqual({ui.display_width(line) for line in box_lines}, {76})

        with redirect_stdout(io.StringIO()):
            rc = main.main(["--version"])
        self.assertEqual(rc, 0)

    def test_installer_creates_venv_and_global_command(self) -> None:
        install_script = core.PROJECT_ROOT / "install.sh"
        with tempfile.TemporaryDirectory() as td:
            prefix = Path(td) / "opt_v1wifi"
            bin_dir = Path(td) / "bin"

            proc = subprocess.run(
                [
                    "bash",
                    str(install_script),
                    "--no-system-deps",
                    "--lang",
                    "en",
                    "--theme",
                    "oled_black",
                    "--prefix",
                    str(prefix),
                    "--bin-dir",
                    str(bin_dir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            launcher = bin_dir / "v1wifi"
            self.assertTrue(launcher.is_file())
            self.assertTrue((prefix / ".venv" / "bin" / "python").is_file())
            installed_cfg = json.loads((prefix / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(installed_cfg["language"], "en")
            self.assertEqual(installed_cfg["ui_theme"], "oled_black")

            # Запуск из другой директории (/tmp), чтобы убедиться, что глобальная команда работает везде
            ver = subprocess.run(
                [str(launcher), "--version"],
                cwd="/tmp",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver.returncode, 0, msg=ver.stderr)
            self.assertIn("V1Wifi v", ver.stdout)

            # Проверка удаления через отдельный скрипт uninstall.sh
            uninst_script = core.PROJECT_ROOT / "uninstall.sh"
            uninst = subprocess.run(
                ["bash", str(uninst_script), "-y", "--prefix", str(prefix), "--bin-dir", str(bin_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninst.returncode, 0, msg=uninst.stderr)
            self.assertFalse(launcher.exists())
            self.assertFalse(prefix.exists())

    def test_interruptible_scan_terminates_cleanly(self) -> None:
        _, out, _ = core.run_interruptible_scan(
            ["bash", "-c", "echo ready; sleep 10"],
            duration_sec=1,
            label="TestScan",
            capture_stdout=True,
        )
        self.assertIn("ready", out)

    def test_handshake_clean_and_wordlist_audit(self) -> None:
        self.assertFalse(handshake.clean_handshake_file(Path("/no/such/file.cap"))[0])
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "test.cap"
            wl = Path(td) / "words.txt"
            cap.write_bytes(b"dummy")
            wl.write_text("password123\n", encoding="utf-8")

            def fake_aircrack(cmd, **_kwargs):
                if cmd and cmd[0] == "aircrack-ng":
                    key_idx = cmd.index("-l") + 1
                    Path(cmd[key_idx]).write_text("password123\n", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0)

            with patch("shutil.which", return_value="/usr/bin/aircrack-ng"), \
                 patch.object(handshake, "send_desktop_notification", return_value=False), \
                 patch("subprocess.run", side_effect=fake_aircrack):
                ok, key, _ = handshake.audit_handshake_with_wordlist(cap, wl)
            self.assertTrue(ok)
            self.assertEqual(key, "password123")

    def test_web_report_dashboard_and_download(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td) / "reports"
            captures = Path(td) / "captures"
            reports.mkdir()
            captures.mkdir()
            (reports / "audit_test.md").write_text("# Report", encoding="utf-8")
            (captures / "hs_test.cap").write_bytes(b"CAPDATA")

            handler = partial(web_report._DashboardHandler, reports_dir=reports, captures_dir=captures)
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                page = opener.open(f"http://127.0.0.1:{port}/").read().decode("utf-8")
                self.assertIn("WINTER CONCRETE", page)
                self.assertIn("Ctrl+K", page)
                self.assertIn("audit_test.md", page)
                self.assertIn("hs_test.cap", page)

                dl = opener.open(f"http://127.0.0.1:{port}/download/captures/hs_test.cap").read()
                self.assertEqual(dl, b"CAPDATA")

                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(f"http://127.0.0.1:{port}/download/reports/..%2Fetc%2Fpasswd")
                self.assertEqual(ctx.exception.code, 404)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_updater_semver_and_github_checks(self) -> None:
        self.assertGreater(updater.parse_semver("v2.1.0"), updater.parse_semver("2.0.0"))
        self.assertEqual(updater.parse_semver("v2.0.0"), (2, 0, 0))

        with patch.object(updater, "_fetch_text", return_value=json.dumps({"tag_name": "v9.9.9", "html_url": "https://example.com/rel"})), \
             patch.object(updater, "_write_cache"):
            res = updater.check_for_updates(force=True)
        self.assertTrue(res.checked_ok)
        self.assertTrue(res.update_available)
        self.assertEqual(res.latest_version, "9.9.9")

        with patch.object(updater, "_fetch_text", side_effect=OSError("offline")):
            off = updater.check_for_updates(force=True)
        self.assertFalse(off.checked_ok)
        self.assertFalse(off.update_available)

        with self.assertRaises(ValueError):
            updater._fetch_text("http://example.com/insecure", 1.0)

    def test_web_ui_api_token_and_state_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reports = Path(td) / "reports"
            captures = Path(td) / "captures"
            reports.mkdir()
            captures.mkdir()
            token = "test-secret-token"

            handler = partial(
                web_report._DashboardHandler,
                reports_dir=reports,
                captures_dir=captures,
                api_token=token,
            )
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with patch("v1wifi.web_report.check_for_updates") as mock_upd:
                    mock_upd.return_value = updater.UpdateStatus(main.__version__, main.__version__, False, "release", "", True, "актуальная")
                    resp_obj = opener.open(f"http://127.0.0.1:{port}/api/state")
                    self.assertEqual(resp_obj.headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(resp_obj.headers.get("Cache-Control"), "no-store")
                    state_raw = resp_obj.read().decode("utf-8")
                    state = json.loads(state_raw)
                    self.assertEqual(state["version"], main.__version__)

                    # POST без токена должен вернуть 403
                    bad_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/monitor",
                        data=b'{"action":"toggle"}',
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        opener.open(bad_req)
                    self.assertEqual(ctx.exception.code, 403)

                    # POST /api/wordlist с валидным токеном
                    (captures / "demo.cap").write_bytes(b"CAP")
                    wl = Path(td) / "wl.txt"
                    wl.write_text("12345678\n", encoding="utf-8")
                    good_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/wordlist",
                        data=json.dumps({"file": "demo.cap", "wordlist": str(wl)}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-V1Wifi-Token": token},
                        method="POST",
                    )
                    with patch("v1wifi.handshake.audit_handshake_with_wordlist", return_value=(True, "12345678", "Найден пароль")):
                        resp = json.loads(opener.open(good_req).read().decode("utf-8"))
                        self.assertEqual(resp["message"], "Найден пароль")

                    # POST /api/settings смена темы и языка
                    with tempfile.TemporaryDirectory() as cfg_td:
                        tmp_cfg = Path(cfg_td) / "config.json"
                        tmp_cfg.write_text('{"language":"ru","ui_theme":"winter_concrete"}', encoding="utf-8")
                        set_req = urllib.request.Request(
                            f"http://127.0.0.1:{port}/api/settings",
                            data=json.dumps({"ui_theme": "slate_blue", "language": "en"}).encode("utf-8"),
                            headers={"Content-Type": "application/json", "X-V1Wifi-Token": token},
                            method="POST",
                        )
                        with patch("v1wifi.web_report.load_config", return_value=core.load_config(tmp_cfg)), \
                             patch("v1wifi.web_report.save_config") as mock_save:
                            set_resp = json.loads(opener.open(set_req).read().decode("utf-8"))
                            self.assertIn("slate_blue", set_resp["message"])
                            mock_save.assert_called_once()

                    # Неизвестный endpoint возвращает 400 JSON вместо 500
                    unknown_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/unknown_endpoint",
                        data=b"{}",
                        headers={"Content-Type": "application/json", "X-V1Wifi-Token": token},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_unknown:
                        opener.open(unknown_req)
                    self.assertEqual(ctx_unknown.exception.code, 400)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_i18n_and_themes_catalog(self) -> None:
        self.assertEqual(i18n.tr("box_menu", "ru"), "ГЛАВНОЕ МЕНЮ")
        self.assertEqual(i18n.tr("box_menu", "en"), "MAIN MENU")
        self.assertEqual(i18n.pick("Привет", "Hello", lang="ru"), "Привет")
        self.assertEqual(i18n.pick("Привет", "Hello", lang="en"), "Hello")
        self.assertEqual(i18n.normalize_language("de"), "ru")
        self.assertEqual(themes.get_theme_tokens("oled_black")["bg"], "#000000")
        self.assertEqual(themes.get_theme_tokens("unknown_theme")["tag"], "WINTER CONCRETE")

        # Проверяем, что модули и отчёты корректно локализуются в английском языке
        with patch("v1wifi.i18n.get_language", return_value="en"), \
             patch("builtins.input", return_value="0"), \
             redirect_stdout(io.StringIO()) as buf:
            import v1wifi.monitor as mon
            mon.main()
        self.assertIn("MONITOR MODE", buf.getvalue())

        with patch("v1wifi.i18n.get_language", return_value="en"):
            res = handshake.verify_capture_file(Path("/no/such/file.cap"))
            self.assertEqual(res.details, "File not found.")
            entries_en = audit.build_audit_entries([core.WifiNetwork("50:FF:20:00:00:01", "6", -40, "OPN", "", "", 10, "Cafe")])
            self.assertIn("Unencrypted network (Open)", entries_en[0].findings)
            md_en = audit.render_markdown_report(entries_en, "2026-01-01")
            self.assertIn("Wi-Fi Security Audit Report", md_en)
            self.assertIn("Enable WPA2-PSK (AES/CCMP) or WPA3-SAE encryption", md_en)

        with patch("main.load_config", return_value={"language": "en", "ui_theme": "oled_black", "check_updates_on_startup": False}), \
             redirect_stdout(io.StringIO()) as menu_buf:
            main._render_menu()
        menu_out = menu_buf.getvalue()
        self.assertIn("MAIN MENU", menu_out)
        self.assertIn("LAN device discovery (ARP)", menu_out)
        en_boxes = [line for line in menu_out.splitlines() if line.startswith(("╭", "│", "├", "╰"))]
        self.assertEqual({ui.display_width(line) for line in en_boxes}, {76})

    def test_lan_scan_parsers_and_cidr_validation(self) -> None:
        self.assertTrue(lan_scan.is_valid_cidr("192.168.0.0/24"))
        self.assertFalse(lan_scan.is_valid_cidr("not-a-subnet"))

        nmap_sample = "\n".join([
            "Starting Nmap 7.95",
            "Nmap scan report for router.lan (192.168.0.1)",
            "Host is up (0.0020s latency).",
            "MAC Address: 50:FF:20:11:22:33 (TP-Link Systems)",
            "Nmap scan report for 192.168.0.42",
            "Host is up (0.010s latency).",
            "MAC Address: A4:83:E7:00:00:01 (Apple)",
        ])
        nmap_hosts = lan_scan.parse_nmap_arp_output(nmap_sample)
        self.assertEqual(len(nmap_hosts), 2)
        self.assertEqual(nmap_hosts[0].ip, "192.168.0.1")
        self.assertEqual(nmap_hosts[0].hostname, "router.lan")
        self.assertEqual(nmap_hosts[1].vendor, "Apple")

        enriched = lan_scan.enrich_hosts(nmap_hosts, gateway_ip="192.168.0.1", resolve_dns=False)
        self.assertTrue(enriched[0].is_gateway)
        self.assertIn(enriched[0].device_type, {"Роутер / Шлюз", "Router / Gateway"})
        self.assertEqual(oui.classify_device_type("02:11:22:33:44:55"), "Смартфон (Random MAC)")
        with patch("v1wifi.i18n.get_language", return_value="en"):
            self.assertEqual(oui.classify_device_type("B8:27:EB:12:34:56"), "IoT / Smart Home")
            self.assertEqual(oui.classify_device_type("50:FF:20:11:22:33", hostname="my-iphone.local"), "Apple Mobile")

        arpscan_sample = "192.168.0.1\t50:ff:20:11:22:33\tTP-Link\n192.168.0.25\t02:aa:bb:cc:dd:ee\t(Unknown)\n"
        arp_hosts = lan_scan.parse_arp_scan_output(arpscan_sample)
        self.assertEqual(len(arp_hosts), 2)
        self.assertEqual(arp_hosts[0].mac, "50:FF:20:11:22:33")
        self.assertEqual(arp_hosts[1].vendor, "Random/Local MAC")

        netdisc_sample = " 192.168.0.10     b8:27:eb:12:34:56     1      60  Raspberry Pi Foundation\n"
        nd_hosts = lan_scan.parse_netdiscover_output(netdisc_sample)
        self.assertEqual(len(nd_hosts), 1)
        self.assertEqual(nd_hosts[0].source, "netdiscover")

        neigh_sample = "192.168.0.1 lladdr 50:ff:20:11:22:33 REACHABLE\n192.168.0.99 INCOMPLETE\n"
        neigh_hosts = lan_scan.parse_ip_neigh_output(neigh_sample)
        self.assertEqual(len(neigh_hosts), 2)
        self.assertEqual(neigh_hosts[0].state, "REACHABLE")

        avahi_sample = "\n".join([
            "+;wlan0;IPv4;MyMacBook;_airplay._tcp;local",
            "=;wlan0;IPv4;MyMacBook;_airplay._tcp;local;MyMacBook.local;192.168.1.44;7000;",
        ])
        avahi_hosts = lan_scan.parse_avahi_output(avahi_sample)
        self.assertEqual(len(avahi_hosts), 1)
        self.assertEqual(avahi_hosts[0].hostname, "MyMacBook.local")
        self.assertEqual(avahi_hosts[0].ip, "192.168.1.44")

        import v1wifi.scanner as scanner_mod

        fake_client = core.WifiClient("A4:83:E7:00:00:01", -42, 10, "50:FF:20:11:22:33", ("HomeNet",))
        fake_net = core.WifiNetwork("50:FF:20:11:22:33", "6", -38, "WPA2", "CCMP", "PSK", 20, "HomeNet", [fake_client])
        with patch.object(scanner_mod, "run_bash", return_value=0), \
             patch.object(scanner_mod, "parse_airodump_csv", return_value=[fake_net]), \
             patch.object(scanner_mod, "parse_probe_requests", return_value=[fake_client]), \
             patch.object(scanner_mod, "read_local_arp_cache", return_value=[lan_scan.LanHost("192.168.0.55", "A4:83:E7:00:00:01", "Apple", "ip-neigh", "REACHABLE")]), \
             redirect_stdout(io.StringIO()) as inv_buf:
            scanner_mod.run_device_inventory("wlan0mon", "bg", 1)
        self.assertIn("192.168.0.55", inv_buf.getvalue())
        self.assertIn("Apple", inv_buf.getvalue())

    def test_installer_interactive_menu_statuses_and_steps(self) -> None:
        install_script = core.PROJECT_ROOT / "install.sh"
        with tempfile.TemporaryDirectory() as td:
            prefix = Path(td) / "opt_v1wifi"
            bin_dir = Path(td) / "bin"

            proc = subprocess.run(
                ["bash", str(install_script), "--menu", "--prefix", str(prefix), "--bin-dir", str(bin_dir)],
                input="4\n5\n0\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            self.assertIn("Запустить ВСЁ сразу", proc.stdout)
            self.assertIn("[НЕТ]", proc.stdout)
            self.assertIn("[ЕСТЬ]", proc.stdout)
            self.assertTrue((prefix / ".venv" / "bin" / "python").is_file())
            self.assertTrue((bin_dir / "v1wifi").is_file())


if __name__ == "__main__":
    unittest.main()
