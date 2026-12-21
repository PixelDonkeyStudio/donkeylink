#!/usr/bin/env python3
"""Foolproof DonkeyLink installer prototype. / 傻瓜式安装器原型。

    python installer/install.py            # install for current user
    python installer/install.py --no-autostart
    python installer/install.py --uninstall

Per-user install, no admin, no ports opened, no router changes.
Windows: %LOCALAPPDATA%\\DonkeyLink + Desktop launcher + Run-key autostart
macOS:   ~/Applications/DonkeyLink.app + LaunchAgent autostart
Linux:   ~/.local/share/donkeylink + .desktop launcher + XDG autostart

Honest scope: this prototype installs from source with the system
Python. The signed one-click installer is built by build_windows.ps1
(PyInstaller + Inno Setup + signtool when a cert is provided).
Never disable your antivirus; if it blocks an unsigned build, wait for
the signed release.
"""
from __future__ import annotations

import argparse
import os
import platform
import shutil
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def install_dir(system: str, home: Path) -> Path:
    if system == "Windows":
        base = Path(os.environ.get("LOCALAPPDATA") or home / "AppData" / "Local")
        return base / "DonkeyLink"
    if system == "Darwin":
        return home / "Applications" / "DonkeyLink.app" / "Contents" / "Resources"
    return home / ".local" / "share" / "donkeylink"


def _windowed_python() -> str:
    exe = Path(sys.executable)
    if platform.system() == "Windows" and exe.name.lower() == "python.exe":
        candidate = exe.with_name("pythonw.exe")
        if candidate.exists():
            return str(candidate)
    return sys.executable


def launcher_command(target: Path) -> list[str]:
    return [_windowed_python(), str(target / "donkeylink_launcher.py")]


def write_launcher(target: Path) -> Path:
    launcher = target / "donkeylink_launcher.py"
    launcher.write_text(
        '"""DonkeyLink launcher (installed)."""\n'
        "import sys\nfrom pathlib import Path\n"
        f"sys.path.insert(0, {str(target / 'src')!r})\n"
        "from donkeylink.app import main\n"
        "if __name__ == '__main__':\n    main()\n",
        encoding="utf-8")
    return launcher


def make_shortcut(system: str, home: Path, target: Path) -> Path | None:
    cmd = launcher_command(target)
    if system == "Windows":
        desktop = home / "Desktop"
        desktop.mkdir(parents=True, exist_ok=True)
        bat = desktop / "DonkeyLink.bat"
        bat.write_text('@echo off\r\nstart "" "{}" "{}"\r\n'.format(
            cmd[0].replace("%", "%%"), cmd[1].replace("%", "%%")),
                       encoding="utf-8")
        return bat
    if system == "Darwin":
        macos = target.parent / "MacOS"
        macos.mkdir(parents=True, exist_ok=True)
        script = macos / "DonkeyLink"
        script.write_text(f'#!/bin/sh\nexec "{cmd[0]}" "{cmd[1]}"\n',
                          encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IXUSR)
        plist = target.parent / "Info.plist"
        plist.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<plist version="1.0"><dict>'
            '<key>CFBundleName</key><string>DonkeyLink</string>'
            '<key>CFBundleExecutable</key><string>DonkeyLink</string>'
            '<key>CFBundleIdentifier</key>'
            '<string>com.pixeldonkeystudio.donkeylink</string>'
            '</dict></plist>\n', encoding="utf-8")
        return target.parent.parent
    apps = home / ".local" / "share" / "applications"
    apps.mkdir(parents=True, exist_ok=True)
    desktop_file = apps / "donkeylink.desktop"
    desktop_file.write_text(
        "[Desktop Entry]\nType=Application\nName=DonkeyLink\n"
        "Comment=All-in-One Local AI\n"
        f'Exec="{cmd[0]}" "{cmd[1]}"\nTerminal=false\nCategories=Utility;\n',
        encoding="utf-8")
    return desktop_file


def install(system: str | None = None, home: Path | None = None,
            target: Path | None = None, autostart: bool = True,
            shortcut: bool = True) -> dict:
    system = system or platform.system()
    home = Path(home) if home else Path.home()
    target = Path(target) if target else install_dir(system, home)
    target.mkdir(parents=True, exist_ok=True)
    # Replace, don't merge: stale modules from an older version must not
    # survive an upgrade. Only trees this installer owns are removed.
    for name in ("src", "ui"):
        stale = target / name
        if stale.exists():
            shutil.rmtree(stale)
    for name in ("src", "ui"):
        src = ROOT / name
        if src.exists():
            shutil.copytree(src, target / name, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("README.md", "README.zh-CN.md", "LICENSE", "SPEC.md"):
        if (ROOT / name).exists():
            shutil.copy2(ROOT / name, target / name)
    write_launcher(target)
    shortcut_path = make_shortcut(system, home, target) if shortcut else None
    autostart_on = False
    if autostart:
        from donkeylink.autostart import Autostart
        config_home = home / ".config" if system not in ("Windows", "Darwin") else None
        autostart_on = Autostart(command=launcher_command(target),
                                 system=system, home=home,
                                 config_home=config_home).enable()
    return {"target": str(target), "shortcut": str(shortcut_path or ""),
            "autostart": autostart_on,
            "launch": " ".join(launcher_command(target))}


def uninstall(system: str | None = None, home: Path | None = None,
              target: Path | None = None) -> dict:
    system = system or platform.system()
    home = Path(home) if home else Path.home()
    target = Path(target) if target else install_dir(system, home)
    from donkeylink.autostart import Autostart
    config_home = home / ".config" if system not in ("Windows", "Darwin") else None
    Autostart(system=system, home=home, config_home=config_home).disable()
    # Remove the launcher shortcut this installer created.
    for shortcut in (home / "Desktop" / "DonkeyLink.bat",
                     home / ".local" / "share" / "applications"
                     / "donkeylink.desktop"):
        try:
            shortcut.unlink()
        except OSError:
            pass
    removed = target.exists()
    if removed:
        bundle = target.parent.parent if system == "Darwin" else target
        _assert_safe_removal(bundle, home)
        shutil.rmtree(bundle)
    return {"removed": removed, "target": str(target)}


def _assert_safe_removal(path: Path, home: Path) -> None:
    """Refuse recursive delete of anything that is not a DonkeyLink
    install dir (a mistyped --target must never wipe a home/root)."""
    resolved = path.resolve()
    if resolved in (Path(resolved.anchor), home.resolve()):
        raise SystemExit(f"refusing to delete {resolved}")
    if resolved.name.lower() not in ("donkeylink", "donkeylink.app", "app"):
        raise SystemExit(
            f"refusing to delete {resolved}: not a DonkeyLink install dir")
    marker = resolved / "donkeylink_launcher.py"
    bundle_marker = (resolved / "Contents" / "Resources"
                     / "donkeylink_launcher.py")
    if not (marker.exists() or bundle_marker.exists()):
        raise SystemExit(
            f"refusing to delete {resolved}: no DonkeyLink launcher found")


def main() -> None:
    parser = argparse.ArgumentParser(description="Install DonkeyLink / 安装 DonkeyLink")
    parser.add_argument("--no-autostart", action="store_true")
    parser.add_argument("--no-shortcut", action="store_true")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--target", default=None)
    args = parser.parse_args()
    if args.uninstall:
        print(uninstall(target=Path(args.target) if args.target else None))
        return
    result = install(target=Path(args.target) if args.target else None,
                     autostart=not args.no_autostart,
                     shortcut=not args.no_shortcut)
    print("DonkeyLink installed / 已安装:", result["target"])
    print("Autostart / 开机自启:", result["autostart"])
    print("Launch / 启动:", result["launch"])


if __name__ == "__main__":
    main()
