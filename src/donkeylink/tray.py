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
        """Donkey head logo: long ears, grey head, cream muzzle."""
        from PIL import Image, ImageDraw
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle([2, 2, 62, 62], radius=14,
                               fill=(124, 92, 255, 255))
        grey, dark, cream, pink = ((203, 205, 224, 255), (70, 72, 96, 255),
                                   (245, 240, 230, 255), (244, 172, 183, 255))
        # Long ears
        draw.polygon([(20, 26), (13, 5), (24, 8), (27, 24)], fill=grey)
        draw.polygon([(44, 26), (51, 5), (40, 8), (37, 24)], fill=grey)
        draw.polygon([(20, 22), (16, 9), (22, 11), (24, 21)], fill=pink)
        draw.polygon([(44, 22), (48, 9), (42, 11), (40, 21)], fill=pink)
        # Head + muzzle
        draw.ellipse([17, 18, 47, 52], fill=grey)
        draw.ellipse([23, 38, 41, 56], fill=cream)
        # Eyes + nostrils + forelock
        draw.ellipse([24, 30, 29, 36], fill=dark)
        draw.ellipse([35, 30, 40, 36], fill=dark)
        draw.ellipse([27, 47, 30, 51], fill=dark)
        draw.ellipse([34, 47, 37, 51], fill=dark)
        draw.polygon([(27, 20), (32, 13), (37, 20), (34, 24), (30, 24)],
                     fill=dark)
        return image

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
