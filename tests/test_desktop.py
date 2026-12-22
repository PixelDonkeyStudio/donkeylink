"""Desktop wiring tests: settings, autostart, controller, i18n, installer."""
import json
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "installer"))

from donkeylink.autostart import Autostart, default_command
from donkeylink.desktop import DesktopController
from donkeylink.i18n import STRINGS, tr
from donkeylink.settings import (FULL_ACCESS_HOURS, LANGUAGES, Settings,
                                   SettingsStore)


class SettingsTests(unittest.TestCase):
    def test_defaults_english_system_theme(self):
        s = Settings()
        self.assertEqual(s.language, "en")
        self.assertEqual(s.theme, "system")
        self.assertFalse(s.autostart)  # opt-in only
        self.assertTrue(s.minimize_to_tray)
        self.assertEqual(s.full_access_hours, 0.5)
        self.assertEqual(s.scan_mode, "scheduled")

    def test_roundtrip_and_atomic_save(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp) / "settings.json")
            store.update(language="zh-CN", theme="dark", scan_mode="resident")
            again = SettingsStore(Path(tmp) / "settings.json")
            self.assertEqual(again.settings.language, "zh-CN")
            self.assertEqual(again.settings.theme, "dark")
            self.assertEqual(again.settings.scan_mode, "resident")

    def test_corrupt_and_invalid_fall_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text("{not json", encoding="utf-8")
            self.assertEqual(SettingsStore(path).settings.language, "en")
            path.write_text(json.dumps(
                {"language": "xx", "theme": "neon", "port": 80,
                 "full_access_hours": 999, "unknown_key": 1}), encoding="utf-8")
            s = SettingsStore(path).settings
            self.assertEqual((s.language, s.theme, s.port, s.full_access_hours),
                             ("en", "system", 8765, 0.5))

    def test_full_access_presets_custom_and_legacy_8h(self):
        self.assertEqual(FULL_ACCESS_HOURS, (0.25, 0.5, 1, 6, 12, 24))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            store = SettingsStore(path)
            store.update(full_access_hours=2.5, full_access_custom=True)
            again = SettingsStore(path).settings
            self.assertEqual(again.full_access_hours, 2.5)
            self.assertTrue(again.full_access_custom)
            # Existing 8h installs keep 8h, now shown as Custom.
            path.write_text(json.dumps({"full_access_hours": 8}),
                            encoding="utf-8")
            legacy = SettingsStore(path).settings
            self.assertEqual(legacy.full_access_hours, 8)
            self.assertTrue(legacy.full_access_custom)
            # Missing key migrates to the safer 30-minute default, but
            # an explicitly saved 24h choice is preserved untouched.
            path.write_text(json.dumps({"language": "en"}), encoding="utf-8")
            self.assertEqual(SettingsStore(path).settings.full_access_hours, 0.5)
            path.write_text(json.dumps({"full_access_hours": 24}),
                            encoding="utf-8")
            explicit = SettingsStore(path).settings
            self.assertEqual(explicit.full_access_hours, 24)
            self.assertFalse(explicit.full_access_custom)
            for bad in (0, -1, 24.01, 999, "abc", True, float("inf")):
                path.write_text(json.dumps({"full_access_hours": bad}),
                                encoding="utf-8")
                self.assertEqual(SettingsStore(path).settings.full_access_hours,
                                 0.5, bad)

    def test_custom_hours_parser_never_exceeds_24(self):
        from donkeylink.app import DonkeyLinkApp
        self.assertEqual(DonkeyLinkApp.parse_custom_hours("2.5"), 2.5)
        self.assertEqual(DonkeyLinkApp.parse_custom_hours("2,5"), 2.5)
        self.assertEqual(DonkeyLinkApp.parse_custom_hours("24"), 24)
        for bad in ("", "0", "-1", "24.01", "25", "nan", "inf", "abc"):
            self.assertIsNone(DonkeyLinkApp.parse_custom_hours(bad), bad)


class AutostartTests(unittest.TestCase):
    def test_linux_enable_disable(self):
        with tempfile.TemporaryDirectory() as tmp:
            auto = Autostart(command=["/usr/bin/python3", "-m", "donkeylink", "app"],
                             system="Linux", home=Path(tmp),
                             config_home=Path(tmp) / ".config")
            self.assertFalse(auto.is_enabled())
            self.assertTrue(auto.enable())
            self.assertTrue(auto.is_enabled())
            self.assertIn("donkeylink", auto.linux_file.read_text())
            self.assertTrue(auto.disable())
            self.assertFalse(auto.is_enabled())

    def test_macos_plist(self):
        with tempfile.TemporaryDirectory() as tmp:
            auto = Autostart(command=["/Applications/DonkeyLink.app/Contents/MacOS/DonkeyLink"],
                             system="Darwin", home=Path(tmp))
            self.assertTrue(auto.enable())
            self.assertTrue(auto.is_enabled())
            import plistlib
            payload = plistlib.loads(auto.mac_file.read_bytes())
            self.assertTrue(payload["RunAtLoad"])
            auto.disable()
            self.assertFalse(auto.is_enabled())


class I18nTests(unittest.TestCase):
    def test_seven_languages_complete(self):
        self.assertEqual(set(STRINGS), set(LANGUAGES))
        keys = set(STRINGS["en"])
        for lang, table in STRINGS.items():
            self.assertEqual(set(table), keys, lang)
            self.assertTrue(all(table.values()), lang)
        self.assertEqual(tr("zh-CN", "settings"), "设置")
        self.assertEqual(tr("xx", "settings"), "Settings")

    def test_full_access_preset_name_seven_languages(self):
        self.assertEqual(
            {lang: table["owner"] for lang, table in STRINGS.items()},
            {"en": "Full access", "zh-CN": "完全放行",
             "ja": "フルアクセス", "ko": "전체 액세스",
             "fr": "Accès total", "es": "Acceso total",
             "pt-BR": "Acesso total"})
        banned = ("主人全权", "Owner full access", "Owner (full access)",
                  "オーナー（全権限）", "소유자 (전체 권한)",
                  "Propriétaire (accès total)",
                  "Propietario (acceso total)",
                  "Proprietário (acesso total)", "确认完全接管")
        for lang, table in STRINGS.items():
            copy = " ".join(table.values())
            self.assertFalse(any(word in copy for word in banned), lang)

    def test_preset_descriptions_seven_languages(self):
        for lang, table in STRINGS.items():
            for preset in ("readonly", "code", "studio", "owner"):
                self.assertTrue(table[f"preset_desc_{preset}"], (lang, preset))
        self.assertIn("Cannot write", STRINGS["en"]["preset_desc_readonly"])
        self.assertIn("Cannot read audit", STRINGS["en"]["preset_desc_code"])
        self.assertIn("audit logs", STRINGS["en"]["preset_desc_studio"])
        self.assertIn("all scopes", STRINGS["en"]["preset_desc_owner"])
        self.assertIn("不能写文件", STRINGS["zh-CN"]["preset_desc_readonly"])
        self.assertIn("风险最高", STRINGS["zh-CN"]["preset_desc_owner"])

    def test_copy_pairing_link_copy_and_wiring(self):
        # Scan-first pairing UX (2026-12-21): one-click copy of the full
        # link, and honest copy that the 6-digit code alone is local-only.
        self.assertIn("Copy pairing link", STRINGS["en"]["copy_link"])
        self.assertIn("复制配对链接", STRINGS["zh-CN"]["copy_link"])
        self.assertIn("6-digit code alone", STRINGS["en"]["pair_hint"])
        self.assertIn("6 位码单独", STRINGS["zh-CN"]["pair_hint"])
        app_source = (ROOT / "src" / "donkeylink" / "app.py").read_text(
            encoding="utf-8")
        self.assertIn("_copy_pairing_link", app_source)
        self.assertIn("clipboard_append(payload)", app_source)
        # The link is a credential: never printed/logged by the copy path.
        copy_block = app_source.split("def _copy_pairing_link", 1)[1] \
            .split("def _apply", 1)[0]
        self.assertNotIn("print(", copy_block)

    def test_scope_copy_promises_only_current_scope(self):
        banned = ("all-in-one", "全家桶", "オールインワン", "올인원",
                  "tout-en-un", "todo en uno", "tudo-em-um", "tudo em um")
        for lang, table in STRINGS.items():
            copy = f"{table['tagline']} {table['scope_note']}".lower()
            self.assertFalse(any(word in copy for word in banned), lang)
            self.assertIn("vpn", copy, lang)


class ControllerTests(unittest.TestCase):
    def make(self, tmp):
        store = SettingsStore(Path(tmp) / "config" / "settings.json")
        store.update(workspace=str(Path(tmp) / "ws"), machine_name="test-pc",
                     port=18765, scan_mode="off")
        auto = Autostart(system="Linux", home=Path(tmp),
                         config_home=Path(tmp) / ".config")
        return DesktopController(store=store, autostart=auto)

    def test_pair_devices_countdown_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.make(tmp)
            info = c.new_pairing_code("owner")
            self.assertEqual(info["grant_seconds"], 1800)
            paired = c.agent.pairing.confirm(info["code"], "Lina",
                                             confirm_machine_name="test-pc")
            devices = c.devices()
            self.assertEqual(len(devices), 1)
            self.assertEqual(devices[0]["name"], "Lina")
            left = c.full_access_seconds_left()
            self.assertTrue(29 * 60 < left <= 30 * 60)
            self.assertEqual(c.revoke_full_access(), 1)
            self.assertEqual(c.devices(), [])
            self.assertIsNone(c.agent.pairing.authenticate(paired["token"]))

    def test_settings_apply_autostart_and_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.make(tmp)
            c.apply_settings(autostart=True)
            self.assertTrue(c.autostart.is_enabled())
            c.apply_settings(autostart=False, language="ja", theme="light")
            self.assertFalse(c.autostart.is_enabled())
            self.assertEqual(c.settings.language, "ja")
            result = c.scanner.scan_once()
            self.assertTrue(result["audit_valid"])
            self.assertIn("services", result)

    def test_pause_freeze_and_approvals(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.make(tmp)
            c.set_paused(True)
            self.assertTrue(c.agent.frozen)
            c.set_paused(False)
            req = c.agent.approvals.request("publish release", source="external")
            pending = c.pending_approvals()
            self.assertEqual(len(pending), 1)
            self.assertTrue(c.decide_approval(req["request_id"], True))
            self.assertEqual(c.pending_approvals(), [])

    def test_server_real_http_pair_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.make(tmp)
            port = c.start_server()
            try:
                info = c.new_pairing_code("readonly")
                body = json.dumps({"code": info["code"], "device_name": "phone",
                                   "confirm_machine_name": "test-pc"}).encode()
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/pair", data=body,
                    headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    paired = json.loads(resp.read())
                self.assertEqual(paired["preset"], "readonly")
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/status",
                    headers={"Authorization": f"Bearer {paired['token']}"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    status = json.loads(resp.read())
                self.assertEqual(status["machine_name"], "test-pc")
                self.assertEqual(len(c.devices()), 1)
            finally:
                c.stop_server()
            self.assertFalse(c.is_running)


class InstallerTests(unittest.TestCase):
    def test_install_uninstall_linux_temp(self):
        import install as installer
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            target = Path(tmp) / "app"
            result = installer.install(system="Linux", home=home, target=target,
                                       autostart=True)  # explicit opt-in
            self.assertTrue((target / "src" / "donkeylink" / "app.py").exists())
            self.assertTrue((target / "donkeylink_launcher.py").exists())
            self.assertTrue(result["autostart"])
            self.assertTrue((home / ".local" / "share" / "applications"
                             / "donkeylink.desktop").exists())
            out = installer.uninstall(system="Linux", home=home, target=target)
            self.assertTrue(out["removed"])
            self.assertFalse(target.exists())


class CrossReviewDesktopTests(unittest.TestCase):
    def test_default_command_works_without_pip_install(self):
        # Login autostart has no PYTHONPATH/cwd guarantees: the command
        # must embed the package parent, not rely on `-m donkeylink`.
        cmd = default_command()
        self.assertNotIn("-m", cmd)
        import re as _re
        norm = lambda t: _re.sub(r"[/\\]+", "/", t)
        needle = norm(str(ROOT / "src"))
        self.assertTrue(any(needle in norm(part) for part in cmd), cmd)

    def test_settings_relative_workspace_and_bool_strings(self):
        s = Settings(workspace="relative/ws", autostart="false").validate()
        self.assertTrue(s.workspace_path.is_absolute())
        self.assertFalse(s.autostart)  # non-bool falls back to opt-in default
        s2 = Settings(autostart=False).validate()
        self.assertFalse(s2.autostart)

    def test_scan_settings_while_stopped_do_not_start_scanner(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.apply_settings(scan_mode="resident")
            self.assertIsNone(c.scanner._thread)

    def test_port_busy_falls_back_without_displacing_occupant(self):
        # Coexistence (2026-12-21): if MuseLink/Tailscale/anything
        # holds the configured loopback port, DonkeyLink takes the
        # next free one and reports it — never fights or kills.
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.apply_settings(relay_url="")
            blocker = socket.socket()
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", c.settings.port))
            blocker.listen(1)
            try:
                port = c.start_server()
                self.assertTrue(c.is_running)
                self.assertNotEqual(port, c.settings.port)
                self.assertTrue(c.snapshot()["coexistence"]["port_fallback"])
                # Occupant untouched: still bound to its own port.
                self.assertEqual(blocker.getsockname()[1],
                                 c.settings.port)
            finally:
                c.stop_server()
                blocker.close()

    def test_installer_replace_stale_and_uninstall_guard(self):
        import install as installer
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            target = Path(tmp) / "donkeylink"
            installer.install(system="Linux", home=home, target=target)
            stale = target / "src" / "donkeylink" / "stale_old_module.py"
            stale.write_text("x=1")
            installer.install(system="Linux", home=home, target=target)
            self.assertFalse(stale.exists(), "upgrade must replace, not merge")
            # Uninstall removes shortcut too.
            shortcut = home / ".local" / "share" / "applications" / "donkeylink.desktop"
            self.assertTrue(shortcut.exists())
            installer.uninstall(system="Linux", home=home, target=target)
            self.assertFalse(shortcut.exists())
            # Guard: refuse deleting a dir with no DonkeyLink marker.
            innocent = Path(tmp) / "donkeylink"
            innocent.mkdir()
            (innocent / "keep.txt").write_text("keep")
            with self.assertRaises(SystemExit):
                installer.uninstall(system="Linux", home=home, target=innocent)
            self.assertTrue((innocent / "keep.txt").exists())


class LogoTests(unittest.TestCase):
    def test_tray_donkey_logo_image(self):
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow not installed")
        from donkeylink.tray import Tray
        tray = Tray(lambda: None, lambda: None, lambda: None, {})
        image = tray._make_image()
        self.assertEqual(image.size, (64, 64))
        self.assertEqual(image.mode, "RGBA")
        # Studio pixel donkey: green background corner, brown donkey centre.
        corner = image.getpixel((2, 2))
        self.assertGreater(corner[1], corner[0] + 30)  # green-dominant
        self.assertGreater(corner[1], corner[2] + 30)
        get = getattr(image, "get_flattened_data", image.getdata)
        colors = set(get())
        self.assertGreater(len(colors), 20)

    def test_embedded_studio_logo_png(self):
        from donkeylink.logo import logo_png_bytes
        data = logo_png_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertGreater(len(data), 5000)




class FontDpiButtonTests(unittest.TestCase):
    def test_pick_font_prefers_installed_cjk_ui_font(self):
        from donkeylink.app import FONT_CANDIDATES, pick_font
        win = FONT_CANDIDATES["Windows"]
        self.assertEqual(pick_font(["Segoe UI", "Microsoft YaHei UI"], win),
                         "Microsoft YaHei UI")
        self.assertEqual(pick_font(["segoe ui"], win), "segoe ui")
        self.assertEqual(pick_font([], win), win[-1])

    def test_dpi_awareness_noop_off_windows(self):
        from donkeylink.app import enable_dpi_awareness
        self.assertFalse(enable_dpi_awareness(system="Linux"))
        self.assertFalse(enable_dpi_awareness(system="Darwin"))

    @unittest.skipUnless(__import__("os").environ.get("DISPLAY")
                         or sys.platform == "win32",
                         "needs a display (Xvfb in CI)")
    def test_dashboard_buttons_act_and_report_feedback(self):
        import tkinter as tk
        from donkeylink.app import DonkeyLinkApp
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp) / "config" / "settings.json")
            store.update(workspace=str(Path(tmp) / "ws"),
                         machine_name="test-pc", port=18767,
                         scan_mode="off", language="zh-CN",
                         autostart=False)
            auto = Autostart(system="Linux", home=Path(tmp),
                             config_home=Path(tmp) / ".config")
            controller = DesktopController(store=store, autostart=auto)
            app = DonkeyLinkApp(controller)
            try:
                app.root.update_idletasks(); app.root.update()
                self.assertGreaterEqual(app.ui_scale, 1.0)
                self.assertTrue(app.font_family)

                def click(text):
                    found = []
                    def walk(w):
                        for ch in w.winfo_children():
                            if isinstance(ch, tk.Button) and \
                                    ch.cget("text") == text:
                                found.append(ch)
                            walk(ch)
                    walk(app.root)
                    self.assertEqual(len(found), 1, text)
                    found[0].invoke()
                    app.root.update_idletasks(); app.root.update()

                old_code = app.pairing["code"]
                click("生成配对码")
                self.assertIn(app.pairing["code"][:3], app.feedback)
                click("紧急冻结（全部）")
                self.assertTrue(controller.agent.frozen)
                self.assertIn("冻结", app.feedback)
                click("解除冻结")
                self.assertFalse(controller.agent.frozen)
                click("撤销全部设备")
                self.assertIn("撤销", app.feedback)
                click("立即扫描")
                self.assertIsNotNone(controller.scanner.last_scan_at)
                self.assertIn("扫描完成", app.feedback)
            finally:
                app.quit()

    @unittest.skipUnless(__import__("os").environ.get("DISPLAY")
                         or sys.platform == "win32",
                         "needs a display (Xvfb in CI)")
    def test_owner_preset_requires_warning_checkbox_countdown_typing(self):
        from donkeylink.app import DonkeyLinkApp
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp) / "config" / "settings.json")
            store.update(workspace=str(Path(tmp) / "ws"),
                         machine_name="test-pc", port=18770,
                         scan_mode="off", autostart=False, relay_url="",
                         full_access_hours=6, full_access_custom=False)
            auto = Autostart(system="Linux", home=Path(tmp),
                             config_home=Path(tmp) / ".config")
            controller = DesktopController(store=store, autostart=auto)
            app = DonkeyLinkApp(controller)
            try:
                old_code = app.pairing["code"]
                app._pick_preset("owner")
                app.root.update()
                self.assertTrue(app._owner_dialog.winfo_exists())
                # Modal preselects 30m even though saved setting is 6h;
                # opening/cancelling must not rewrite the saved value.
                self.assertEqual(app._owner_hours, 0.5)
                self.assertFalse(app._owner_custom)
                app._owner_pick_duration(6, False)
                self.assertEqual(controller.settings.default_preset, "readonly")
                self.assertEqual(app.pairing["code"], old_code)
                self.assertEqual(str(app._owner_confirm_btn.cget("state")),
                                 "disabled")
                app._owner_understand_var.set(True)
                app._owner_countdown = 0
                app._owner_refresh()
                # >4h also requires typing the exact hour count.
                self.assertEqual(str(app._owner_confirm_btn.cget("state")),
                                 "disabled")
                app._owner_type_var.set("5")
                app.root.update()
                self.assertEqual(str(app._owner_confirm_btn.cget("state")),
                                 "disabled")
                app._owner_type_var.set("6")
                app.root.update()
                self.assertEqual(str(app._owner_confirm_btn.cget("state")),
                                 "normal")
                app._owner_cancel_btn.invoke()
                app.root.update()
                self.assertEqual(controller.settings.default_preset, "readonly")
                self.assertEqual(controller.settings.full_access_hours, 6)
                # Reopen: 30m is preselected; checkbox + countdown only.
                app._pick_preset("owner")
                app.root.update()
                self.assertEqual(app._owner_hours, 0.5)
                app._owner_understand_var.set(True)
                app._owner_countdown = 0
                app._owner_refresh()
                self.assertEqual(str(app._owner_confirm_btn.cget("state")),
                                 "normal")
                app._owner_confirm_btn.invoke()
                app.root.update()
                self.assertEqual(controller.settings.default_preset, "owner")
                self.assertEqual(controller.settings.full_access_hours, 0.5)
                self.assertFalse(controller.settings.full_access_custom)
                self.assertEqual(app.pairing["grant_seconds"], 1800)
            finally:
                app.quit()




    @unittest.skipUnless(__import__("os").environ.get("DISPLAY")
                         or sys.platform == "win32",
                         "needs a display (Xvfb in CI)")
    def test_startup_saved_full_access_is_calm_banner_no_modal(self):
        from donkeylink.app import DonkeyLinkApp
        from donkeylink.i18n import tr
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp) / "config" / "settings.json")
            store.update(workspace=str(Path(tmp) / "ws"),
                         machine_name="test-pc", port=18772,
                         scan_mode="off", autostart=False, relay_url="",
                         language="zh-CN", default_preset="owner",
                         full_access_hours=24, full_access_custom=False)
            auto = Autostart(system="Linux", home=Path(tmp),
                             config_home=Path(tmp) / ".config")
            controller = DesktopController(store=store, autostart=auto)
            app = DonkeyLinkApp(controller)
            try:
                app.root.update()
                self.assertIsNone(app.pairing)
                self.assertFalse(hasattr(app, "_owner_dialog")
                                 and app._owner_dialog.winfo_exists())
                self.assertEqual(controller.settings.default_preset, "owner")
                self.assertEqual(controller.settings.full_access_hours, 24)
                texts=[]
                def walk(w):
                    try: texts.append(str(w.cget("text")))
                    except Exception: pass
                    for c in w.winfo_children(): walk(c)
                walk(app.root)
                self.assertIn(tr("zh-CN", "startup_full_banner"), texts)
                # Explicit generate is what opens the modal.
                app._new_code_clicked(); app.root.update()
                self.assertTrue(app._owner_dialog.winfo_exists())
                app._owner_cancel_btn.invoke(); app.root.update()
                self.assertIsNone(app.pairing)
                self.assertEqual(controller.settings.default_preset, "owner")
            finally:
                app.quit()

    @unittest.skipUnless(__import__("os").environ.get("DISPLAY")
                         or sys.platform == "win32",
                         "needs a display (Xvfb in CI)")
    def test_settings_preset_description_updates_dynamically(self):
        from donkeylink.app import DonkeyLinkApp
        from donkeylink.i18n import tr
        with tempfile.TemporaryDirectory() as tmp:
            store = SettingsStore(Path(tmp) / "config" / "settings.json")
            store.update(workspace=str(Path(tmp) / "ws"),
                         machine_name="test-pc", port=18771,
                         scan_mode="off", autostart=False, relay_url="",
                         language="zh-CN", default_preset="readonly")
            auto = Autostart(system="Linux", home=Path(tmp),
                             config_home=Path(tmp) / ".config")
            controller = DesktopController(store=store, autostart=auto)
            app = DonkeyLinkApp(controller)
            try:
                app._goto("settings")
                app.root.update()
                self.assertEqual(app._preset_desc_label.cget("text"),
                                 tr("zh-CN", "preset_desc_readonly"))
                app._settings_preset_var.set(tr("zh-CN", "studio"))
                app._settings_preset_combo.event_generate(
                    "<<ComboboxSelected>>")
                app.root.update()
                self.assertEqual(controller.settings.default_preset, "studio")
                self.assertEqual(app._preset_desc_label.cget("text"),
                                 tr("zh-CN", "preset_desc_studio"))
                app._settings_preset_var.set(tr("zh-CN", "owner"))
                app._settings_preset_combo.event_generate(
                    "<<ComboboxSelected>>")
                app.root.update()
                self.assertEqual(app._preset_desc_label.cget("text"),
                                 tr("zh-CN", "preset_desc_owner"))
                self.assertTrue(app._owner_dialog.winfo_exists())
                self.assertEqual(app._owner_hours, 0.5)
                app._owner_cancel_btn.invoke()
                app.root.update()
                self.assertEqual(controller.settings.default_preset, "studio")
                self.assertEqual(app._preset_desc_label.cget("text"),
                                 tr("zh-CN", "preset_desc_studio"))
            finally:
                app.quit()


class ButtonSettingAuditTests(unittest.TestCase):
    """2026-12-21 owner audit: every button/setting must really work."""

    def test_rebuild_preserves_devices_freeze_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            info = c.new_pairing_code("owner")
            paired = c.agent.pairing.confirm(
                info["code"], "Lina", confirm_machine_name="test-pc")
            c.generate_recovery_codes()
            req = c.agent.approvals.request("publish", source="external")
            c.set_paused(True)
            # Changing relay/machine/workspace rebuilds the agent.
            c.apply_settings(machine_name="renamed-pc")
            self.assertEqual(len(c.devices()), 1)
            self.assertIsNotNone(c.agent.pairing.authenticate(paired["token"]))
            self.assertTrue(c.agent.frozen)
            self.assertEqual(c.agent.recovery.remaining, 8)
            self.assertEqual(len(c.pending_approvals()), 1)
            self.assertTrue(c.decide_approval(req["request_id"], False))

    def test_restart_keeps_paused_and_port_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.start_server()
            try:
                c.set_paused(True)
                c.apply_settings(port=18766)
                self.assertTrue(c.is_running)
                self.assertEqual(c.port, 18766)
                self.assertTrue(c.agent.frozen)
                self.assertTrue(c.paused)
            finally:
                c.stop_server()

    def test_default_preset_and_full_hours_apply_to_new_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.apply_settings(default_preset="studio", full_access_hours=1)
            self.assertEqual(c.new_pairing_code()["preset"], "studio")
            self.assertEqual(c.new_pairing_code("owner")["grant_seconds"], 3600)
            c.apply_settings(full_access_hours=2.5, full_access_custom=True)
            self.assertEqual(c.new_pairing_code("owner")["grant_seconds"], 9000)
            c.apply_settings(full_access_hours=999, full_access_custom=True)
            self.assertEqual(c.settings.full_access_hours, 0.5)
            self.assertEqual(c.new_pairing_code("owner")["grant_seconds"], 1800)

    def test_autostart_failure_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.autostart.apply = lambda enabled: False
            c.apply_settings(autostart=True)
            self.assertFalse(c.autostart_ok)


if __name__ == "__main__":
    unittest.main()
