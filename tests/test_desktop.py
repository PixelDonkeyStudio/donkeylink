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
from donkeylink.settings import LANGUAGES, Settings, SettingsStore


class SettingsTests(unittest.TestCase):
    def test_defaults_english_system_theme(self):
        s = Settings()
        self.assertEqual(s.language, "en")
        self.assertEqual(s.theme, "system")
        self.assertTrue(s.autostart)
        self.assertTrue(s.minimize_to_tray)
        self.assertEqual(s.full_access_hours, 24)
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
                             ("en", "system", 8765, 24))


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


class ControllerTests(unittest.TestCase):
    def make(self, tmp):
        store = SettingsStore(Path(tmp) / "settings.json")
        store.update(workspace=str(Path(tmp) / "ws"), machine_name="test-pc",
                     port=18765, scan_mode="off")
        auto = Autostart(system="Linux", home=Path(tmp),
                         config_home=Path(tmp) / ".config")
        return DesktopController(store=store, autostart=auto)

    def test_pair_devices_countdown_revoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.make(tmp)
            info = c.new_pairing_code("owner")
            self.assertEqual(info["grant_seconds"], 24 * 3600)
            paired = c.agent.pairing.confirm(info["code"], "Lina",
                                             confirm_machine_name="test-pc")
            devices = c.devices()
            self.assertEqual(len(devices), 1)
            self.assertEqual(devices[0]["name"], "Lina")
            left = c.full_access_seconds_left()
            self.assertTrue(23 * 3600 < left <= 24 * 3600)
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
            result = installer.install(system="Linux", home=home, target=target)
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
        self.assertTrue(s.autostart)  # non-bool falls back, never "false"->on/off guess
        s2 = Settings(autostart=False).validate()
        self.assertFalse(s2.autostart)

    def test_scan_settings_while_stopped_do_not_start_scanner(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            c.apply_settings(scan_mode="resident")
            self.assertIsNone(c.scanner._thread)

    def test_port_busy_raises_and_stays_stopped(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            c = ControllerTests().make(tmp)
            blocker = socket.socket()
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            blocker.bind(("127.0.0.1", c.settings.port))
            blocker.listen(1)
            try:
                with self.assertRaises(OSError):
                    c.start_server()
                self.assertFalse(c.is_running)
            finally:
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


if __name__ == "__main__":
    unittest.main()
