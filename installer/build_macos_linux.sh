#!/bin/sh
# Build DonkeyLink desktop bundle for macOS / Linux. / 构建 macOS/Linux 版。
# Prereqs: Python 3.11+, pip install pyinstaller pystray Pillow
# macOS signing/notarization: set DONKEYLINK_MAC_IDENTITY to a Developer ID;
# without it the build is an unsigned prototype (Gatekeeper will warn —
# never tell users to disable Gatekeeper).
set -eu
cd "$(dirname "$0")/.."
python3 -m pip install --upgrade pyinstaller "pystray>=0.19" "Pillow>=10"
if [ "$(uname)" = "Darwin" ]; then
  python3 -m PyInstaller --noconfirm --windowed --name DonkeyLink \
    --paths src --collect-submodules donkeylink src/donkeylink/app.py
  if [ -n "${DONKEYLINK_MAC_IDENTITY:-}" ]; then
    codesign --deep --force --options runtime \
      --sign "$DONKEYLINK_MAC_IDENTITY" dist/DonkeyLink.app
    echo "Signed. Next: xcrun notarytool submit + stapler (see README)."
  else
    echo "UNSIGNED prototype build (no DONKEYLINK_MAC_IDENTITY)."
  fi
else
  python3 -m PyInstaller --noconfirm --onefile --windowed --name DonkeyLink \
    --paths src --collect-submodules donkeylink src/donkeylink/app.py
  sha256sum dist/DonkeyLink || true
fi
