# DonkeyLink installer / 安装器

**Foolproof target:** double-click, next, done. No admin, no open ports,
no router changes. / **傻瓜目标：** 双击、下一步、完成。不用管理员权限、
不开端口、不改路由器。

## Prototype install (from source, today)

```bash
python installer/install.py              # per-user install + autostart
python installer/install.py --no-autostart
python installer/install.py --uninstall
```

- Windows: `%LOCALAPPDATA%\DonkeyLink`, Desktop launcher, HKCU Run autostart
- macOS: `~/Applications/DonkeyLink.app`, LaunchAgent autostart
- Linux: `~/.local/share/donkeylink`, `.desktop` launcher, XDG autostart

Then launch DonkeyLink: pairing code on screen, choose permission preset,
Settings for language (English default, 7 languages), appearance
(System/Light/Dark), autostart, minimize-to-tray, full-access duration,
resident/scheduled scan. About links https://pixeldonkeystudio.com/

## Signed release build

- Windows: `installer/build_windows.ps1` — PyInstaller (windowed, tray
  bundled via pystray+Pillow) → Inno Setup (`DonkeyLink.iss`, 7 installer
  languages, autostart task) → signtool when
  `DONKEYLINK_CERT_THUMBPRINT` or `DONKEYLINK_PFX` is set.
- macOS/Linux: `installer/build_macos_linux.sh` — PyInstaller bundle;
  macOS codesign when `DONKEYLINK_MAC_IDENTITY` is set, then notarize +
  staple before release.

## Honest scope / 丑话

Unsigned prototype builds will trigger SmartScreen/Gatekeeper warnings.
**Never disable your antivirus or Gatekeeper** — wait for the signed
release. Tray needs pystray+Pillow (bundled in release builds;
`pip install donkeylink[desktop]` from source); without it the window
minimizes instead of hiding. Relay/E2E/mesh are still roadmap: the
desktop app serves 127.0.0.1 only.
