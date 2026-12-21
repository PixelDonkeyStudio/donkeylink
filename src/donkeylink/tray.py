"""System tray icon. / 系统托盘。

Stdlib has no tray API, so this uses pystray+Pillow when available
(bundled by the Windows/macOS installer; `pip install donkeylink[desktop]`
elsewhere). Without it, Tray.available is False and the window falls back
to minimizing — the owner is never locked out of a hidden app.
"""
from __future__ import annotations

import threading


class Tray:
    def __init__(self, on_open, on_pause_toggle, on_quit, labels: dict):
        self.on_open = on_open
        self.on_pause_toggle = on_pause_toggle
        self.on_quit = on_quit
        self.labels = labels
        self._icon = None
        self._thread: threading.Thread | None = None

    @property
    def available(self) -> bool:
        try:
            import pystray  # noqa: F401
            from PIL import Image  # noqa: F401
            return True
        except Exception:
            return False

    def _make_image(self):
        """PixelDonkeyStudio logo (studio pixel donkey) for the tray."""
        import io

        from PIL import Image

        from .logo import logo_png_bytes
        image = Image.open(io.BytesIO(logo_png_bytes())).convert("RGBA")
        return image.resize((64, 64), Image.LANCZOS)

    def start(self) -> bool:
        if not self.available or self._icon is not None:
            return self._icon is not None
        import pystray
        menu = pystray.Menu(
            pystray.MenuItem(self.labels.get("open", "Open DonkeyLink"),
                             lambda *_: self.on_open(), default=True),
            pystray.MenuItem(self.labels.get("pause", "Pause connection"),
                             lambda *_: self.on_pause_toggle()),
            pystray.MenuItem(self.labels.get("quit", "Quit DonkeyLink"),
                             lambda *_: self.on_quit()),
        )
        self._icon = pystray.Icon("donkeylink", self._make_image(),
                                  "DonkeyLink", menu)
        self._thread = threading.Thread(target=self._icon.run, daemon=True,
                                        name="donkeylink-tray")
        self._thread.start()
        return True

    def notify(self, title: str, message: str) -> bool:
        if self._icon is None:
            return False
        try:
            self._icon.notify(message, title)
            return True
        except Exception:
            return False

    def stop(self) -> None:
        icon, self._icon = self._icon, None
        if icon is not None:
            try:
                icon.stop()
            except Exception:
                pass
