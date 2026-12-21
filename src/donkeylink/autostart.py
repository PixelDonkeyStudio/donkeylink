"""Start-at-login (autostart) for Windows / macOS / Linux. / 开机自启。

- Windows: HKCU\\...\\Run registry value (per-user, no admin needed).
- macOS:   ~/Library/LaunchAgents/com.pixeldonkeystudio.donkeylink.plist
- Linux:   $XDG_CONFIG_HOME/autostart/donkeylink.desktop

Everything is injectable (home/platform/command) so tests never touch the
real registry or the real home directory.
"""
from __future__ import annotations

import os
import platform
import plistlib
import shlex
import sys
from pathlib import Path

APP_NAME = "DonkeyLink"
MAC_LABEL = "com.pixeldonkeystudio.donkeylink"
WIN_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _windowed_python() -> str:
    """pythonw.exe on Windows so login start opens no console window."""
    exe = Path(sys.executable)
    if platform.system() == "Windows" and exe.name.lower() == "python.exe":
        candidate = exe.with_name("pythonw.exe")
        if candidate.exists():
            return str(candidate)
    return sys.executable


def default_command() -> list[str]:
    """Command that launches the desktop app. / 启动桌面版的命令。

    Must work from a source/installer layout where the package is NOT
    pip-installed: at login there is no PYTHONPATH and cwd is unknown,
    so embed the package parent dir explicitly instead of relying on
    ``-m donkeylink`` being importable. (Cross-review fix: the desktop
    app re-syncs autostart on every launch, which previously overwrote
    the installer's working launcher with an unimportable command.)
    """
    if getattr(sys, "frozen", False):  # PyInstaller bundle
        return [sys.executable]
    package_parent = str(Path(__file__).resolve().parent.parent)
    code = (f"import sys; sys.path.insert(0, {package_parent!r}); "
            "from donkeylink.app import main; main()")
    return [_windowed_python(), "-c", code]


class Autostart:
    def __init__(self, command: list[str] | None = None,
                 system: str | None = None, home: Path | None = None,
                 config_home: Path | None = None):
        self.command = list(command) if command else default_command()
        self.system = system or platform.system()
        self.home = Path(home) if home else Path.home()
        self.config_home = Path(config_home) if config_home else (
            Path(os.environ.get("XDG_CONFIG_HOME") or self.home / ".config"))

    # -- paths -------------------------------------------------------------
    @property
    def linux_file(self) -> Path:
        return self.config_home / "autostart" / "donkeylink.desktop"

    @property
    def mac_file(self) -> Path:
        return self.home / "Library" / "LaunchAgents" / f"{MAC_LABEL}.plist"

    # -- public API ----------------------------------------------------------
    def is_enabled(self) -> bool:
        if self.system == "Windows":
            return self._win_get() is not None
        if self.system == "Darwin":
            return self.mac_file.exists()
        return self.linux_file.exists()

    def enable(self) -> bool:
        if self.system == "Windows":
            return self._win_set(subprocess_list2cmdline(self.command))
        if self.system == "Darwin":
            self.mac_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {"Label": MAC_LABEL, "ProgramArguments": self.command,
                       "RunAtLoad": True, "KeepAlive": False}
            with self.mac_file.open("wb") as fh:
                plistlib.dump(payload, fh)
            return True
        self.linux_file.parent.mkdir(parents=True, exist_ok=True)
        exec_line = " ".join(shlex.quote(part) for part in self.command)
        self.linux_file.write_text(
            "[Desktop Entry]\nType=Application\nName=DonkeyLink\n"
            "Comment=All-in-One Local AI / 本地 AI 全家桶\n"
            f"Exec={exec_line}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            encoding="utf-8")
        return True

    def disable(self) -> bool:
        if self.system == "Windows":
            return self._win_set(None)
        target = self.mac_file if self.system == "Darwin" else self.linux_file
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        return True

    def apply(self, enabled: bool) -> bool:
        return self.enable() if enabled else self.disable()

    # -- Windows registry (guarded; only runs on Windows) --------------------
    def _win_get(self):
        try:
            import winreg
        except ImportError:
            return None
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_RUN_KEY) as key:
                value, _ = winreg.QueryValueEx(key, APP_NAME)
                return value
        except OSError:
            return None

    def _win_set(self, value: str | None) -> bool:
        try:
            import winreg
        except ImportError:
            return False
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, WIN_RUN_KEY) as key:
                if value is None:
                    try:
                        winreg.DeleteValue(key, APP_NAME)
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, value)
            return True
        except OSError:
            return False


def subprocess_list2cmdline(parts: list[str]) -> str:
    """Quote a command line the Windows way without importing subprocess API
    differences across versions (list2cmdline exists on all platforms)."""
    import subprocess
    return subprocess.list2cmdline(parts)
