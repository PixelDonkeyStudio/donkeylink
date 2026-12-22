"""DonkeyLink desktop window (Tk, stdlib). / DonkeyLink 桌面窗口。

Thin view over DesktopController: every control is wired to the real
backend — pairing codes, devices, approvals, kill switch, settings
(language/theme/autostart/tray/scan), recovery codes, diagnostics.
Default language English; switching re-renders the whole interface.
Appearance: System (default) / Light / Dark.
"""
from __future__ import annotations

import json
import math
import platform
import subprocess
import time
import tkinter as tk
import tkinter.font as tkfont
import traceback
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .desktop import DesktopController
from .logo import LOGO_PNG_B64
from .i18n import tr
from .settings import (FULL_ACCESS_HOURS, LANGUAGE_LABELS, LANGUAGES,
                       PRESET_NAMES, SCAN_INTERVALS_MIN, SCAN_MODES, THEMES)
from .tray import Tray

WEBSITE = "https://pixeldonkeystudio.com/"
PALETTES = {
    "dark": {"bg": "#0b0b1c", "panel": "#14142e", "card": "#1b1b33",
             "text": "#f4f4fb", "muted": "#a5a7c4", "accent": "#7c5cff",
             "good": "#34d399", "bad": "#f87171", "warn_bg": "#7f1d1d"},
    "light": {"bg": "#eef1f8", "panel": "#ffffff", "card": "#f4f6ff",
              "text": "#17182b", "muted": "#5b5e7a", "accent": "#6d4aff",
              "good": "#059669", "bad": "#dc2626", "warn_bg": "#991b1b"},
}


def system_theme() -> str:
    system = platform.system()
    try:
        if system == "Windows":
            import winreg
            with winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if value else "dark"
        if system == "Darwin":
            out = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"],
                                 capture_output=True, text=True, timeout=2)
            return "dark" if "Dark" in out.stdout else "light"
    except Exception:
        pass
    return "dark"

# Crisp text: native UI fonts (CJK-capable first on Windows, where the
# default Tk font renders Chinese thin/blurry), never bitmap scaling.
FONT_CANDIDATES = {
    "Windows": ["Microsoft YaHei UI", "Segoe UI Variable Text", "Segoe UI"],
    "Darwin": ["PingFang SC", "Helvetica Neue", "SF Pro Text"],
}
FONT_CANDIDATES_DEFAULT = ["Noto Sans CJK SC", "Noto Sans", "DejaVu Sans"]
MONO_CANDIDATES = ["Cascadia Mono", "Consolas", "SF Mono", "Menlo",
                   "DejaVu Sans Mono", "Courier New"]


def enable_dpi_awareness(system: str | None = None) -> bool:
    """Per-monitor DPI awareness on Windows; MUST run before tk.Tk().

    Without it Windows bitmap-stretches the whole window on scaled
    displays (125%/150%) — the blurry/pixelated fonts the owner saw.
    No-op elsewhere. / Windows 高分屏:建窗前声明 DPI 感知,否则整窗被
    位图拉伸,字体发糊。
    """
    if (system or platform.system()) != "Windows":
        return False
    try:
        import ctypes
        # PROCESS_PER_MONITOR_DPI_AWARE = 2 (Win 8.1+)
        if ctypes.windll.shcore.SetProcessDpiAwareness(2) == 0:
            return True
    except Exception:
        pass
    try:
        import ctypes
        return bool(ctypes.windll.user32.SetProcessDPIAware())
    except Exception:
        return False


def pick_font(families, candidates) -> str:
    """First candidate actually installed (case-insensitive)."""
    by_lower = {f.lower(): f for f in families}
    for cand in candidates:
        if cand.lower() in by_lower:
            return by_lower[cand.lower()]
    return candidates[-1] if candidates else "TkDefaultFont"


class DonkeyLinkApp:
    def __init__(self, controller: DesktopController | None = None):
        enable_dpi_awareness()
        self.controller = controller or DesktopController()
        self.feedback = ""
        self.root = tk.Tk()
        self._setup_fonts_and_scaling()
        self.root.title("DonkeyLink — Local AI Access + Security Checks")
        try:
            self._icon_image = tk.PhotoImage(data=LOGO_PNG_B64)
            self.root.iconphoto(True, self._icon_image)
        except Exception:
            self._icon_image = None
        scale = self.ui_scale
        self.root.geometry(f"{int(1060 * scale)}x{int(720 * scale)}")
        self.root.minsize(int(860 * scale), int(560 * scale))
        self.page = "dashboard"
        self.saved_label = None
        self.pairing: dict | None = None
        self.tray = Tray(on_open=self._tray_open,
                         on_pause_toggle=self._tray_pause,
                         on_quit=self._tray_quit,
                         labels={"open": self.t("open"), "pause": self.t("pause"),
                                 "quit": self.t("quit")})
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._seen_approvals: set[str] = set()
        self._expiry_notified_for: float | None = None
        self._build()
        try:
            self.controller.start_server()
        except OSError:
            # Port busy (e.g. headless DonkeyLink already running, or a
            # second window): open anyway and say so, never crash.
            pass
        try:
            self.controller.sync_autostart()
        except Exception:
            pass
        # Resident tray from launch (Windows bottom-right), not only
        # after the first close. If the backend is unavailable the
        # window stays visible and feedback says so honestly.
        if self.settings.minimize_to_tray and not self.tray.start():
            self.feedback = self.t("tray_unavailable")
            self._build()
        if self.settings.default_preset == "owner":
            # Startup must be calm: saved full-access default alone never
            # pops the warning modal and never mints a code. Dashboard
            # shows a banner; modal only on explicit select/generate.
            self.pairing = None
            self._build()
        else:
            self.new_pairing_code()
        if self.controller.server_error:
            messagebox.showwarning(
                "DonkeyLink",
                f"{self.t('server_error')}\n{self.controller.server_error}",
                parent=self.root)
        self._tick()

    # -- helpers -------------------------------------------------------------
    @property
    def settings(self):
        return self.controller.settings

    def t(self, key: str) -> str:
        return tr(self.settings.language, key)

    @property
    def palette(self) -> dict:
        theme = self.settings.theme
        if theme == "system":
            theme = system_theme()
        return PALETTES[theme]

    def _setup_fonts_and_scaling(self) -> None:
        """Match Tk scaling to the real display DPI and use native fonts."""
        try:
            dpi = float(self.root.winfo_fpixels("1i"))
        except Exception:
            dpi = 96.0
        if not (48.0 <= dpi <= 480.0):
            dpi = 96.0
        self.ui_scale = max(1.0, min(3.0, dpi / 96.0))
        try:
            self.root.tk.call("tk", "scaling", dpi / 72.0)
        except Exception:
            pass
        try:
            families = tkfont.families(self.root)
        except Exception:
            families = []
        candidates = FONT_CANDIDATES.get(platform.system(),
                                         FONT_CANDIDATES_DEFAULT)
        self.font_family = pick_font(families, candidates)
        self.mono_family = pick_font(families, MONO_CANDIDATES)
        for name, family, size in (("TkDefaultFont", self.font_family, 10),
                                   ("TkTextFont", self.font_family, 10),
                                   ("TkMenuFont", self.font_family, 10),
                                   ("TkHeadingFont", self.font_family, 10),
                                   ("TkFixedFont", self.mono_family, 10)):
            try:
                tkfont.nametofont(name, root=self.root).configure(
                    family=family, size=size)
            except Exception:
                pass
        try:
            style = ttk.Style(self.root)
            style.configure(".", font=(self.font_family, 10))
            style.configure("TCombobox", font=(self.font_family, 10))
            style.configure("TEntry", font=(self.font_family, 10))
        except Exception:
            pass

    def _safe(self, fn):
        """Button commands must never fail silently (pythonw swallows
        tracebacks — a raised callback looks exactly like a dead button).
        Surface the error in a dialog + feedback bar instead."""
        def wrapper(*args):
            try:
                return fn(*args)
            except Exception:
                traceback.print_exc()
                self.feedback = self.t("fb_error")
                try:
                    self._build()
                    messagebox.showerror("DonkeyLink", self.feedback,
                                         parent=self.root)
                except Exception:
                    pass
        return wrapper

    def _label(self, parent, text, size=11, bold=False, muted=False, **kw):
        p = self.palette
        return tk.Label(parent, text=text, bg=kw.pop("bg", p["panel"]),
                        fg=p["muted"] if muted else p["text"],
                        font=(self.font_family, size, "bold" if bold else "normal"),
                        **kw)

    def _button(self, parent, text, command, accent=False, danger=False):
        p = self.palette
        bg = p["bad"] if danger else p["accent"] if accent else p["card"]
        fg = "#ffffff" if (accent or danger) else p["text"]
        hover = p["accent"] if not (accent or danger) else bg
        btn = tk.Button(parent, text=text, command=self._safe(command),
                        bg=bg, fg=fg, activebackground=hover,
                        activeforeground="#ffffff" if hover == p["accent"] else fg,
                        relief="flat", borderwidth=0, highlightthickness=1,
                        highlightbackground=p["bg"], highlightcolor=p["accent"],
                        padx=14, pady=7, cursor="hand2", takefocus=True,
                        font=(self.font_family, 10, "bold"))
        btn.bind("<Enter>", lambda _e: btn.configure(bg=hover,
                 fg="#ffffff" if hover == p["accent"] else fg))
        btn.bind("<Leave>", lambda _e: btn.configure(bg=bg, fg=fg))
        return btn

    def _card(self, parent):
        p = self.palette
        frame = tk.Frame(parent, bg=p["card"], padx=16, pady=14)
        frame.pack(fill="x", pady=(0, 12))
        return frame

    # -- layout ----------------------------------------------------------------
    def _build(self) -> None:
        for child in self.root.winfo_children():
            child.destroy()
        p = self.palette
        self.root.configure(bg=p["bg"])

        # Full-access red banner (hidden unless an full-access grant is live)
        self.banner = tk.Frame(self.root, bg=p["warn_bg"])
        self.banner_label = tk.Label(self.banner, bg=p["warn_bg"], fg="#fff",
                                     font=(self.font_family, 11, "bold"))
        self.banner_label.pack(side="left", padx=16, pady=8)
        tk.Button(self.banner, text=self.t("revoke"), command=self._safe(self._revoke_full),
                  bg="#fff", fg=p["warn_bg"], relief="flat", padx=12,
                  font=(self.font_family, 10, "bold")).pack(side="right", padx=16)

        header = tk.Frame(self.root, bg=p["panel"], padx=20, pady=14)
        header.pack(fill="x")
        self._header = header
        self._logo(header).pack(side="left", padx=(0, 14))
        left = tk.Frame(header, bg=p["panel"])
        left.pack(side="left")
        self._label(left, "DonkeyLink", 22, bold=True).pack(anchor="w")
        self._label(left, self.t("tagline"), 10, muted=True).pack(anchor="w")
        right = tk.Frame(header, bg=p["panel"])
        right.pack(side="right")
        self.status_label = self._label(right, "", 11, bold=True)
        self.status_label.pack(side="left", padx=(0, 12))
        self.pause_button = self._button(right, self.t("pause"), self._toggle_pause)
        self.pause_button.pack(side="left")

        if self.feedback:
            bar = tk.Frame(self.root, bg=p["card"], padx=20, pady=6)
            bar.pack(fill="x")
            tk.Label(bar, text=self.feedback, bg=p["card"],
                     fg=p["good"], font=(self.font_family, 10, "bold"),
                     anchor="w").pack(fill="x")
        body = tk.Frame(self.root, bg=p["bg"])
        body.pack(fill="both", expand=True)
        nav = tk.Frame(body, bg=p["panel"], padx=12, pady=16, width=190)
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)
        for page in ("dashboard", "devices", "approvals", "services",
                     "audit", "settings", "about"):
            active = page == self.page
            btn = tk.Button(nav, text=self.t(page), anchor="w",
                            command=self._safe(lambda pg=page: self._goto(pg)),
                            bg=p["accent"] if active else p["panel"],
                            fg="#fff" if active else p["text"],
                            activebackground=p["accent"], activeforeground="#fff",
                            relief="flat", padx=14, pady=10, cursor="hand2",
                            font=(self.font_family, 11, "bold" if active else "normal"))
            btn.pack(fill="x", pady=2)
        # Scrollable content: settings grew past one screen; nothing may
        # be clipped unreachable. / 内容可滚动，设置不许被截断。
        wrap = tk.Frame(body, bg=p["bg"])
        wrap.pack(side="left", fill="both", expand=True)
        canvas = tk.Canvas(wrap, bg=p["bg"], highlightthickness=0)
        scrollbar = ttk.Scrollbar(wrap, orient="vertical",
                                  command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(canvas, bg=p["bg"], padx=20, pady=16)
        window_id = canvas.create_window((0, 0), window=self.content,
                                         anchor="nw")
        self.content.bind(
            "<Configure>",
            lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",
                    lambda e: canvas.itemconfigure(window_id, width=e.width))
        def _wheel(event):
            delta = -1 if event.delta > 0 else 1
            canvas.yview_scroll(delta * 3, "units")
        canvas.bind_all("<MouseWheel>", _wheel)
        canvas.bind_all("<Button-4>", lambda _e: canvas.yview_scroll(-3, "units"))
        canvas.bind_all("<Button-5>", lambda _e: canvas.yview_scroll(3, "units"))
        self._canvas = canvas
        getattr(self, f"_page_{self.page}")(self.content)
        self._refresh_status()

    def _logo(self, parent):
        """PixelDonkeyStudio logo (studio pixel donkey), top-left."""
        p = self.palette
        try:
            image = tk.PhotoImage(data=LOGO_PNG_B64).subsample(2, 2)
        except Exception:
            return tk.Frame(parent, width=64, height=64, bg=p["panel"])
        label = tk.Label(parent, image=image, bg=p["panel"], bd=0)
        label.image = image  # keep a reference or Tk garbage-collects it
        return label

    def _goto(self, page: str) -> None:
        self.page = page
        self._build()

    # -- pages -------------------------------------------------------------------
    def _page_dashboard(self, parent) -> None:
        if self.settings.default_preset == "owner" and not self.pairing:
            banner = self._card(parent)
            self._label(banner, self.t("startup_full_banner"), 11,
                        bold=True, bg=self.palette["card"],
                        wraplength=760, justify="left").pack(anchor="w")
            self._button(banner, self.t("startup_full_button"),
                         self._new_code_clicked,
                         accent=True).pack(anchor="w", pady=(8, 0))
        pair = self._card(parent)
        self._label(pair, self.t("pair_title"), 15, bold=True, bg=self.palette["card"]).pack(anchor="w")
        self._label(pair, self.t("pair_hint"), 10, muted=True, bg=self.palette["card"],
                    wraplength=640, justify="left").pack(anchor="w", pady=(4, 10))
        row = tk.Frame(pair, bg=self.palette["card"])
        row.pack(fill="x")
        code = self.pairing["code"] if self.pairing else "------"
        self.code_label = tk.Label(row, text=f"{code[:3]} {code[3:]}",
                                   bg=self.palette["card"], fg=self.palette["accent"],
                                   font=(self.mono_family, 34, "bold"))
        self.code_label.pack(side="left", padx=(0, 20))
        # Preset labels localized; picking one persists it as default AND
        # regenerates code+QR at once — the code on screen must always
        # carry the preset shown next to it. / 选预设立刻换码，防错配。
        labels = [self.t(name) for name in PRESET_NAMES]
        self.preset_var = tk.StringVar(
            value=labels[PRESET_NAMES.index(self.settings.default_preset)])
        combo = ttk.Combobox(row, textvariable=self.preset_var, state="readonly",
                             values=labels, width=18)
        combo.pack(side="left", padx=(0, 10))
        combo.bind("<<ComboboxSelected>>", self._safe(
            lambda _e: self._pick_preset(
                PRESET_NAMES[labels.index(self.preset_var.get())])))
        self._button(row, self.t("new_code"), self._new_code_clicked,
                     accent=True).pack(side="left")
        self._qr_canvas(row).pack(side="right", padx=(16, 0))
        # One-click copy of the full pairing link (scan stays primary).
        # The link is a credential: never log or display it.
        copy_row = tk.Frame(pair, bg=self.palette["card"])
        copy_row.pack(fill="x", pady=(10, 0))
        self.copy_link_button = self._button(
            copy_row, self.t("copy_link"), self._copy_pairing_link,
            accent=True)
        self.copy_link_button.pack(side="left", padx=(0, 10))
        self._label(copy_row, self.t("copy_link_hint"), 9, muted=True,
                    bg=self.palette["card"], wraplength=460,
                    justify="left").pack(side="left")

        info = self._card(parent)
        snap = self.controller.snapshot()
        for key, value in ((self.t("machine"), snap["machine_name"]),
                           (self.t("workspace"), snap["workspace"]),
                           (self.t("status"),
                            self.t("frozen_status") if snap["frozen"]
                            else f"{self.t('running')} :{snap['port']}"
                            if snap["running"]
                            else self.t("server_error")
                            if snap["server_error"]
                            else self.t("stopped")),
                           (self.t("relay"),
                            (self.t("relay_on") if snap["relay"]["connected"]
                             else self.t("relay_off"))
                            + (f" · {snap['relay']['url']}"
                               if snap["relay"]["url"] else ""))):
            line = tk.Frame(info, bg=self.palette["card"])
            line.pack(fill="x", pady=2)
            self._label(line, key, 10, bold=True, bg=self.palette["card"]).pack(side="left")
            self._label(line, f"  {value}", 10, muted=True, bg=self.palette["card"]).pack(side="left")

        actions = tk.Frame(parent, bg=self.palette["bg"])
        actions.pack(fill="x")
        frozen = self.controller.agent.frozen
        self._button(actions, self.t("unfreeze") if frozen else self.t("kill"),
                     self._toggle_kill, danger=not frozen).pack(side="left", padx=(0, 10))
        self._button(actions, self.t("revoke_all"), self._revoke_all).pack(side="left", padx=(0, 10))
        self._button(actions, self.t("scan_now"), self._scan_now).pack(side="left")

    def _qr_canvas(self, parent):
        """Real QR code (scan with phone camera). / 真二维码，手机扫。"""
        frame = tk.Frame(parent, bg=self.palette["card"])
        modules = (self.pairing or {}).get("qr_modules")
        if modules:
            scale = 4
            quiet = 2
            size = (len(modules) + quiet * 2) * scale
            canvas = tk.Canvas(frame, width=size, height=size, bg="#ffffff",
                               highlightthickness=0)
            for y, row in enumerate(modules):
                for x, dark in enumerate(row):
                    if dark:
                        canvas.create_rectangle(
                            (x + quiet) * scale, (y + quiet) * scale,
                            (x + quiet + 1) * scale, (y + quiet + 1) * scale,
                            fill="#000000", outline="")
            canvas.pack()
            self._label(frame, self.t("scan_qr"), 9, muted=True,
                        bg=self.palette["card"]).pack(pady=(4, 0))
        else:
            text = (self.t("startup_full_banner")
                    if self.settings.default_preset == "owner"
                    and not self.pairing else self.t("relay_off"))
            self._label(frame, text, 10, muted=True,
                        bg=self.palette["card"], wraplength=240,
                        justify="left").pack()
        return frame

    def _page_devices(self, parent) -> None:
        devices = self.controller.devices()
        if not devices:
            self._label(parent, self.t("no_devices"), 12, muted=True,
                        bg=self.palette["bg"]).pack(anchor="w")
        for device in devices:
            card = self._card(parent)
            left = tk.Frame(card, bg=self.palette["card"])
            left.pack(side="left")
            self._label(left, f"● {device['name']}", 12, bold=True,
                        bg=self.palette["card"]).pack(anchor="w")
            detail = self.t(device["preset"])
            detail += " · " + self.t("online" if device.get("online")
                                      else "offline")
            if device.get("paused"):
                detail += f" · {self.t('paused')}"
            if device.get("folder_scope"):
                detail += f" · {device['folder_scope']}"
            if device["seconds_left"] is not None:
                detail += f" · {self._fmt_left(device['seconds_left'])} {self.t('left')}"
            self._label(left, detail, 10, muted=True, bg=self.palette["card"]).pack(anchor="w")
            self._button(card, self.t("revoke"),
                         lambda did=device["device_id"]: self._revoke_device(did),
                         danger=True).pack(side="right")
            paused = bool(device.get("paused"))
            self._button(
                card, self.t("resume_device" if paused else "pause_device"),
                lambda did=device["device_id"], p=paused:
                    self._toggle_device(did, not p)).pack(side="right", padx=(0, 8))
        row = tk.Frame(parent, bg=self.palette["bg"])
        row.pack(anchor="w")
        if devices:
            self._button(row, self.t("revoke_all"),
                         self._revoke_all).pack(side="left", padx=(0, 10))
        self._button(row, self.t("refresh"), self._build).pack(side="left")

    def _page_approvals(self, parent) -> None:
        approvals = self.controller.pending_approvals()
        if not approvals:
            self._label(parent, self.t("no_approvals"), 12, muted=True,
                        bg=self.palette["bg"]).pack(anchor="w")
        for item in approvals:
            card = self._card(parent)
            self._label(card, item["action"], 12, bold=True,
                        bg=self.palette["card"]).pack(anchor="w")
            self._label(card, f"{item['source']} · "
                              f"{self.t('risk_' + item.get('risk', 'high'))}",
                        10, muted=True,
                        bg=self.palette["card"]).pack(anchor="w", pady=(2, 10))
            row = tk.Frame(card, bg=self.palette["card"])
            row.pack(anchor="w")
            self._button(row, self.t("approve"),
                         lambda rid=item["request_id"]: self._decide(rid, True),
                         accent=True).pack(side="left", padx=(0, 10))
            self._button(row, self.t("deny"),
                         lambda rid=item["request_id"]: self._decide(rid, False)).pack(side="left")
        self._button(parent, self.t("refresh"), self._build).pack(anchor="w")

    def _page_services(self, parent) -> None:
        # Scan on entry only if stale; rebuilds (feedback etc.) must not
        # rescan and contradict the feedback timestamp.
        scanner = self.controller.scanner
        if scanner.last_result is None or scanner.last_scan_at is None \
                or time.time() - scanner.last_scan_at > 30:
            result = scanner.scan_once()
        else:
            result = scanner.last_result
        for name, up in result["services"].items():
            card = self._card(parent)
            self._label(card, f"{'●' if up else '○'} {name}", 12, bold=True,
                        bg=self.palette["card"]).pack(side="left")
            self._label(card, self.t("running") if up else self.t("stopped"),
                        10, muted=True, bg=self.palette["card"]).pack(side="right")
        last = self.controller.scanner.last_scan_at
        text = (time.strftime("%H:%M:%S", time.localtime(last))
                if last else self.t("never"))
        self._label(parent, f"{self.t('last_scan')}: {text}", 10, muted=True,
                    bg=self.palette["bg"]).pack(anchor="w", pady=(4, 10))
        self._button(parent, self.t("scan_now"), self._scan_now).pack(anchor="w")

    def _page_audit(self, parent) -> None:
        valid = self.controller.agent.audit.verify()
        self._label(parent, self.t("audit_ok") if valid else self.t("audit_bad"),
                    13, bold=True, bg=self.palette["bg"]).pack(anchor="w", pady=(0, 10))
        text = tk.Text(parent, height=22, bg=self.palette["card"],
                       fg=self.palette["text"], relief="flat",
                       font=(self.mono_family, 9))
        text.pack(fill="both", expand=True)
        for entry in self.controller.agent.audit.entries[-80:]:
            stamp = time.strftime("%H:%M:%S", time.localtime(entry["ts"]))
            text.insert("end", f"{stamp}  {entry['event']}  {entry['actor']}  "
                               f"{json.dumps(entry['detail'], ensure_ascii=False)}\n")
        text.configure(state="disabled")
        text.see("end")
        self._button(parent, self.t("refresh"),
                     self._build).pack(anchor="w", pady=(10, 0))

    def _page_settings(self, parent) -> None:
        card = self._card(parent)
        self._label(card, self.t("general"), 15, bold=True,
                    bg=self.palette["card"]).pack(anchor="w", pady=(0, 8))
        s = self.settings
        self._combo_row(card, self.t("appearance"),
                        [self.t(theme) for theme in THEMES],
                        THEMES.index(s.theme),
                        lambda i: self._apply(theme=THEMES[i]))
        self._combo_row(card, self.t("language"),
                        [LANGUAGE_LABELS[lang] for lang in LANGUAGES],
                        LANGUAGES.index(s.language),
                        lambda i: self._apply(language=LANGUAGES[i]))
        self._toggle_row(card, self.t("autostart"), self.t("autostart_hint"),
                         s.autostart, lambda v: self._apply(autostart=v))
        self._toggle_row(card, self.t("tray"), self.t("tray_hint"),
                         s.minimize_to_tray, lambda v: self._apply(minimize_to_tray=v))
        self._toggle_row(card, self.t("notify"), self.t("notify_hint"),
                         s.notifications, lambda v: self._apply(notifications=v))
        self._preset_combo_row(card)
        full_index = (len(FULL_ACCESS_HOURS) if s.full_access_custom
                      else FULL_ACCESS_HOURS.index(s.full_access_hours))
        self._combo_row(card, self.t("full_hours"),
                        [self._duration_label(h, self.t)
                         for h in FULL_ACCESS_HOURS]
                        + [self.t("custom")],
                        full_index, self._pick_full_hours,
                        hint=self.t("full_hours_hint"))
        if s.full_access_custom:
            self._entry_row(card, self.t("custom_hours"),
                            self.t("custom_hours_hint"),
                            self._format_hours(s.full_access_hours),
                            self._save_custom_hours, width=12)
        self._combo_row(card, self.t("scan_mode"),
                        [self.t(mode) for mode in SCAN_MODES],
                        SCAN_MODES.index(s.scan_mode),
                        lambda i: self._apply(scan_mode=SCAN_MODES[i]))
        # Interval only means anything in scheduled mode; disable it
        # otherwise instead of letting it look live. / 间隔仅定时模式可用。
        self._combo_row(card, self.t("scan_interval"),
                        [f"{m} {self.t('minutes')}" if m < 60 else f"{m // 60} {self.t('hour')}"
                         for m in SCAN_INTERVALS_MIN],
                        SCAN_INTERVALS_MIN.index(s.scan_interval_minutes),
                        lambda i: self._apply(scan_interval_minutes=SCAN_INTERVALS_MIN[i]),
                        enabled=s.scan_mode == "scheduled")
        sandbox = self.controller.agent.tasks.sandbox_status()
        sandbox_text = (
            self.t("sandbox_on").format(backend=sandbox.get("backend", ""))
            if sandbox.get("available") else self.t("sandbox_off"))
        self._label(card, self.t("sandbox"), 11, bold=True,
                    bg=self.palette["card"]).pack(anchor="w", pady=(6, 0))
        self._label(card, sandbox_text, 9, muted=True,
                    bg=self.palette["card"], wraplength=640,
                    justify="left").pack(anchor="w", pady=(0, 6))
        self._label(card, self.t("scope_note"), 9, muted=True,
                    bg=self.palette["card"], wraplength=640,
                    justify="left").pack(anchor="w", pady=(0, 6))
        self._entry_row(card, self.t("machine"), self.t("machine_hint"),
                        s.machine_name, self._save_machine)
        self._entry_row(card, self.t("workspace"), self.t("workspace_hint"),
                        str(s.workspace_path), self._save_workspace,
                        browse=True)
        self._entry_row(card, self.t("port"), self.t("port_hint"),
                        str(s.port), self._save_port, width=12)
        self._entry_row(card, self.t("relay"), self.t("relay_hint"),
                        s.relay_url, self._save_relay, width=34)
        self._entry_row(
            card, self.t("approval_pin"),
            self.t("approval_pin_hint") + " "
            + self.t("pin_on" if self.controller.approval_pin_set
                     else "pin_off"),
            "", self._save_pin, width=12, show="•")
        if self.controller.approval_pin_set:
            self._button(card, self.t("clear_pin"),
                         self._clear_pin).pack(anchor="w", pady=(2, 6))
        self.saved_label = self._label(parent, "", 10, muted=True, bg=self.palette["bg"])
        self.saved_label.pack(anchor="w")

    def _combo_row(self, parent, label, values, index, on_pick,
                   hint=None, enabled=True) -> None:
        row = tk.Frame(parent, bg=self.palette["card"])
        row.pack(fill="x", pady=6)
        left = tk.Frame(row, bg=self.palette["card"])
        left.pack(side="left")
        self._label(left, label, 11, bold=True, bg=self.palette["card"]).pack(anchor="w")
        if hint:
            self._label(left, hint, 9, muted=True,
                        bg=self.palette["card"]).pack(anchor="w")
        var = tk.StringVar(value=values[index])
        combo = ttk.Combobox(row, textvariable=var, values=values,
                             state="readonly" if enabled else "disabled",
                             width=26)
        combo.pack(side="right")
        combo.bind("<<ComboboxSelected>>", self._safe(
            lambda _e: on_pick(values.index(var.get()))))

    def _preset_combo_row(self, parent) -> None:
        """Default preset picker with dynamic scope/risk text on the left."""
        row = tk.Frame(parent, bg=self.palette["card"])
        row.pack(fill="x", pady=6)
        left = tk.Frame(row, bg=self.palette["card"])
        left.pack(side="left", fill="x", expand=True, padx=(0, 16))
        self._label(left, self.t("default_preset"), 11, bold=True,
                    bg=self.palette["card"]).pack(anchor="w")
        self._preset_desc_label = self._label(
            left, self.t(f"preset_desc_{self.settings.default_preset}"),
            9, muted=True, bg=self.palette["card"], wraplength=560,
            justify="left")
        self._preset_desc_label.pack(anchor="w", pady=(2, 0))
        labels = [self.t(name) for name in PRESET_NAMES]
        self._settings_preset_var = tk.StringVar(
            value=labels[PRESET_NAMES.index(self.settings.default_preset)])
        combo = ttk.Combobox(row, textvariable=self._settings_preset_var,
                             values=labels, state="readonly", width=26)
        combo.pack(side="right", anchor="n")
        self._settings_preset_combo = combo

        def picked(_event=None):
            preset = PRESET_NAMES[labels.index(
                self._settings_preset_var.get())]
            # Update the left description immediately, before applying
            # or opening the full-access warning modal.
            self._preset_desc_label.configure(
                text=self.t(f"preset_desc_{preset}"))
            self._pick_default_preset(preset)

        combo.bind("<<ComboboxSelected>>", self._safe(picked))

    def _toggle_row(self, parent, label, hint, value, on_toggle) -> None:
        row = tk.Frame(parent, bg=self.palette["card"])
        row.pack(fill="x", pady=6)
        left = tk.Frame(row, bg=self.palette["card"])
        left.pack(side="left")
        self._label(left, label, 11, bold=True, bg=self.palette["card"]).pack(anchor="w")
        self._label(left, hint, 9, muted=True, bg=self.palette["card"]).pack(anchor="w")
        var = tk.BooleanVar(value=value)
        tk.Checkbutton(row, variable=var, bg=self.palette["card"],
                       activebackground=self.palette["card"],
                       command=self._safe(
                           lambda: on_toggle(bool(var.get())))).pack(side="right")

    def _entry_row(self, parent, label, hint, value, on_save,
                   width=30, browse=False, show=None) -> None:
        row = tk.Frame(parent, bg=self.palette["card"])
        row.pack(fill="x", pady=6)
        left = tk.Frame(row, bg=self.palette["card"])
        left.pack(side="left")
        self._label(left, label, 11, bold=True,
                    bg=self.palette["card"]).pack(anchor="w")
        self._label(left, hint, 9, muted=True,
                    bg=self.palette["card"]).pack(anchor="w")
        var = tk.StringVar(value=value)
        entry = tk.Entry(row, textvariable=var, width=width, show=show)
        entry.pack(side="left", padx=(12, 8))
        entry.bind("<Return>", self._safe(lambda _e: on_save(var.get())))
        if browse:
            def _browse():
                chosen = filedialog.askdirectory(parent=self.root,
                                                 initialdir=value or None)
                if chosen:
                    var.set(chosen)
                    on_save(chosen)
            self._button(row, self.t("browse"), _browse).pack(side="left", padx=(0, 8))
        self._button(row, self.t("save"),
                     lambda: on_save(var.get())).pack(side="left")

    # Settings savers validate first: never silently swallow a bad
    # value and claim "saved". / 先校验，非法不假装保存。
    @staticmethod
    def _format_hours(hours: float) -> str:
        return f"{float(hours):.4f}".rstrip("0").rstrip(".")

    @staticmethod
    def parse_custom_hours(value: str) -> float | None:
        """Parse custom hours; None unless 1 minute..24 hours."""
        try:
            hours = float(value.strip().replace(",", "."))
        except (AttributeError, ValueError):
            return None
        if not math.isfinite(hours) or not (1 / 60 <= hours <= 24):
            return None
        return round(hours * 60) / 60

    def _pick_full_hours(self, index: int) -> None:
        if index < len(FULL_ACCESS_HOURS):
            self._apply(full_access_hours=float(FULL_ACCESS_HOURS[index]),
                        full_access_custom=False)
        else:
            # Selecting Custom preserves the current duration until a
            # valid custom value is saved; it never extends access.
            self._apply(full_access_custom=True)

    def _save_custom_hours(self, value: str) -> None:
        hours = self.parse_custom_hours(value)
        if hours is None:
            self.feedback = self.t("invalid_full_hours")
            self._build()
            return
        self._apply(full_access_hours=hours, full_access_custom=True)

    def _save_machine(self, value: str) -> None:
        value = value.strip()
        if not value:
            self.feedback = self.t("invalid_machine")
            self._build()
            return
        self._apply(machine_name=value[:64])

    def _save_workspace(self, value: str) -> None:
        self._apply(workspace=value.strip())

    def _save_port(self, value: str) -> None:
        try:
            port = int(value.strip())
        except ValueError:
            port = 0
        if not (1024 <= port <= 65535):
            self.feedback = self.t("invalid_port")
            self._build()
            return
        self._apply(port=port)

    def _save_relay(self, value: str) -> None:
        value = value.strip().rstrip("/")
        if value and not value.startswith(
                ("https://", "http://127.0.0.1", "http://localhost")):
            self.feedback = self.t("invalid_relay")
            self._build()
            return
        self._apply(relay_url=value)

    def _save_pin(self, value: str) -> None:
        value = value.strip()
        if not value.isdigit() or not (4 <= len(value) <= 8):
            self.feedback = self.t("invalid_pin")
            self._build()
            return
        self.controller.set_approval_pin(value)
        self.feedback = self.t("fb_pin_set")
        self._build()

    def _clear_pin(self) -> None:
        self.controller.clear_approval_pin()
        self.feedback = self.t("fb_pin_cleared")
        self._build()

    def _page_about(self, parent) -> None:
        card = self._card(parent)
        self._label(card, "DonkeyLink", 18, bold=True, bg=self.palette["card"]).pack(anchor="w")
        self._label(card, self.t("tagline"), 11, muted=True,
                    bg=self.palette["card"], wraplength=640,
                    justify="left").pack(anchor="w", pady=(4, 6))
        self._label(card, self.t("scope_note"), 10, muted=True,
                    bg=self.palette["card"], wraplength=640,
                    justify="left").pack(anchor="w", pady=(0, 10))
        self._label(card, f"{self.t('version')}: {__version__}", 11,
                    bg=self.palette["card"]).pack(anchor="w")
        link = tk.Label(card, text=f"{self.t('website')}: pixeldonkeystudio.com",
                        bg=self.palette["card"], fg=self.palette["accent"],
                        cursor="hand2", font=(self.font_family, 11, "bold"))
        link.pack(anchor="w", pady=(6, 0))
        link.bind("<Button-1>", self._safe(
            lambda _e: webbrowser.open(WEBSITE)))
        self._label(card, "© 2026 PixelDonkeyStudio. All rights reserved.",
                    9, muted=True, bg=self.palette["card"]).pack(anchor="w", pady=(10, 0))

        recovery = self._card(parent)
        self._label(recovery, self.t("recovery"), 13, bold=True,
                    bg=self.palette["card"]).pack(anchor="w")
        self._label(recovery, self.t("recovery_hint"), 10, muted=True,
                    bg=self.palette["card"], wraplength=640,
                    justify="left").pack(anchor="w", pady=(4, 10))
        self._button(recovery, self.t("generate"), self._recovery_codes).pack(anchor="w")
        self._button(parent, self.t("diagnostic"), self._diagnostic).pack(anchor="w")

    # -- actions -------------------------------------------------------------------
    def new_pairing_code(self, preset: str | None = None,
                         announce: bool = False) -> None:
        self.pairing = self.controller.new_pairing_code(preset)
        if announce:
            code = self.pairing["code"]
            self.feedback = self.t("fb_code").format(
                code=f"{code[:3]} {code[3:]}")
        if hasattr(self, "content") and self.page == "dashboard":
            self._build()

    def _copy_pairing_link(self) -> None:
        payload = (self.pairing or {}).get("qr_payload")
        if not payload:
            self.feedback = self.t("fb_link_unavailable")
        else:
            self.root.clipboard_clear()
            self.root.clipboard_append(payload)
            self.root.update_idletasks()
            self.feedback = self.t("fb_link_copied")
        self._build()

    def _apply(self, **changes) -> None:
        try:
            self.controller.apply_settings(**changes)
        except ValueError as exc:
            # e.g. workspace conflict: say exactly why, nothing saved.
            self.feedback = str(exc)
            self._build()
            return
        tray_ok = self._sync_tray()
        # Truthful feedback: autostart/tray/server failures are
        # reported, not hidden behind "saved".
        if "minimize_to_tray" in changes \
                and self.settings.minimize_to_tray and not tray_ok:
            self.feedback = self.t("tray_unavailable")
        elif "autostart" in changes and self.controller.autostart_ok is False:
            self.feedback = self.t("autostart_failed")
        elif self.controller.server_error:
            self.feedback = (f"{self.t('server_error')} "
                             f"{self.controller.server_error}")
        else:
            self.feedback = self.t("saved")
        self._build()

    def _toggle_pause(self) -> None:
        self.controller.set_paused(not self.controller.paused)
        self.feedback = self.t("fb_paused" if self.controller.paused
                               else "fb_resumed")
        self._build()

    def _toggle_kill(self) -> None:
        self.controller.set_paused(not self.controller.agent.frozen)
        self.feedback = self.t("fb_frozen" if self.controller.agent.frozen
                               else "fb_unfrozen")
        self._build()

    def _revoke_full(self) -> None:
        count = self.controller.revoke_full_access()
        self.feedback = self.t("fb_revoked").format(n=count)
        self._build()

    def _revoke_all(self) -> None:
        count = self.controller.revoke_all()
        self.feedback = self.t("fb_revoked").format(n=count)
        self._build()

    def _revoke_device(self, device_id: str) -> None:
        done = self.controller.revoke_device(device_id)
        self.feedback = self.t("fb_revoked").format(n=1 if done else 0)
        self._build()

    def _toggle_device(self, device_id: str, paused: bool) -> None:
        done = self.controller.set_device_paused(device_id, paused)
        self.feedback = self.t(
            "fb_device_paused" if paused else "fb_device_resumed") \
            if done else self.t("fb_error")
        self._build()

    def _decide(self, request_id: str, approve: bool) -> None:
        done = self.controller.decide_approval(request_id, approve)
        self.feedback = self.t("fb_approved" if approve else "fb_denied") \
            if done else self.t("fb_error")
        self._build()

    def _pick_preset(self, preset: str) -> None:
        if preset == "owner":
            self._confirm_owner(
                lambda hours, custom: self._owner_confirmed(hours, custom),
                self._owner_cancelled)
            return
        self.controller.apply_settings(default_preset=preset)
        self.pairing = self.controller.new_pairing_code(preset)
        self.feedback = self.t("fb_preset").format(preset=self.t(preset))
        self._build()

    def _pick_default_preset(self, preset: str) -> None:
        if preset != "owner":
            self._apply(default_preset=preset)
            return
        def confirmed(hours, custom):
            self.controller.apply_settings(
                default_preset="owner", full_access_hours=hours,
                full_access_custom=custom)
            self.feedback = self.t("saved")
            self._build()
        self._confirm_owner(confirmed, self._owner_cancelled)

    def _new_code_clicked(self) -> None:
        if self.settings.default_preset != "owner":
            self.new_pairing_code(self.settings.default_preset, announce=True)
            return
        self._confirm_owner(
            lambda hours, custom: self._owner_confirmed(hours, custom),
            self._owner_cancelled)

    def _owner_confirmed(self, hours, custom, announce=True) -> None:
        self.controller.apply_settings(
            default_preset="owner", full_access_hours=hours,
            full_access_custom=custom)
        self.pairing = self.controller.new_pairing_code("owner")
        if announce:
            code = self.pairing["code"]
            self.feedback = self.t("fb_code").format(
                code=f"{code[:3]} {code[3:]}")
        self._build()

    def _owner_cancelled(self, downgrade=False) -> None:
        if downgrade:
            self.controller.apply_settings(default_preset="readonly")
            self.pairing = self.controller.new_pairing_code("readonly")
        self.feedback = self.t("fb_owner_cancelled")
        self._build()

    @staticmethod
    def _duration_label(hours: float, t) -> str:
        minutes = int(round(hours * 60))
        if minutes <= 60:
            return f"{minutes} {t('minutes')}"
        return f"{DonkeyLinkApp._format_hours(hours)} {t('hour')}"

    def _confirm_owner(self, on_confirm, on_cancel) -> None:
        """Owner warning/disclaimer modal.

        Adapted pattern: explicit risks, duration choice, checkbox,
        4-second countdown, and typing the exact hour count when the
        grant is over 4 hours. Nothing changes until Confirm.
        """
        p = self.palette
        dialog = tk.Toplevel(self.root)
        self._owner_dialog = dialog
        dialog.title(self.t("owner_warn_title"))
        dialog.configure(bg=p["bg"])
        dialog.transient(self.root)
        dialog.resizable(False, False)
        try:
            dialog.grab_set()
        except Exception:
            pass
        frame = tk.Frame(dialog, bg=p["bg"], padx=22, pady=18)
        frame.pack(fill="both", expand=True)
        self._label(frame, self.t("owner_warn_title"), 17, bold=True,
                    bg=p["bg"]).pack(anchor="w")
        self._owner_sub = self._label(frame, "", 10, muted=True, bg=p["bg"],
                                      wraplength=720, justify="left")
        self._owner_sub.pack(anchor="w", pady=(4, 10))
        self._label(frame, self.t("owner_warn_intro"), 10, bg=p["bg"],
                    wraplength=720, justify="left").pack(anchor="w")
        sandbox = self.controller.agent.tasks.sandbox_status()
        mode = (self.t("owner_mode_sandbox").format(
                    backend=sandbox.get("backend", ""))
                if sandbox.get("available")
                else self.t("owner_mode_failclosed"))
        self._label(frame, self.t("owner_warn_mode").format(mode=mode), 10,
                    bold=True, bg=p["bg"], wraplength=720,
                    justify="left").pack(anchor="w", pady=(8, 12))

        self._label(frame, self.t("owner_duration"), 11, bold=True,
                    bg=p["bg"]).pack(anchor="w")
        chips = tk.Frame(frame, bg=p["bg"])
        chips.pack(anchor="w", pady=(4, 8))
        # Safer modal default: always preselect 30 minutes. This does
        # not rewrite a saved explicit choice (e.g. 24h) unless the
        # owner confirms in this modal.
        self._owner_hours = 0.5
        self._owner_custom = False
        self._owner_chip_buttons = {}
        for label, hours, custom in (
                (f"15 {self.t('minutes')}", 0.25, False),
                (f"30 {self.t('minutes')}", 0.5, False),
                (f"60 {self.t('minutes')}", 1.0, False),
                (f"6 {self.t('hour')}", 6.0, False),
                (f"12 {self.t('hour')}", 12.0, False),
                (f"24 {self.t('hour')}", 24.0, False)):
            btn = self._button(
                chips, label,
                lambda h=hours, c=custom: self._owner_pick_duration(h, c))
            btn.pack(side="left", padx=(0, 6))
            self._owner_chip_buttons[hours] = btn
        custom_row = tk.Frame(frame, bg=p["bg"])
        custom_row.pack(anchor="w", pady=(0, 12))
        self._label(custom_row, self.t("custom_hours"), 10, bold=True,
                    bg=p["bg"]).pack(side="left", padx=(0, 8))
        self._owner_custom_var = tk.StringVar(value="")
        custom_entry = tk.Entry(custom_row, textvariable=self._owner_custom_var,
                                width=12)
        custom_entry.pack(side="left", padx=(0, 8))
        self._label(custom_row, self.t("custom_hours_hint"), 9, muted=True,
                    bg=p["bg"], wraplength=520,
                    justify="left").pack(side="left")
        self._owner_custom_var.trace_add(
            "write", lambda *_: self._owner_custom_edited())

        risks = tk.Frame(frame, bg=p["bg"])
        risks.pack(fill="x", pady=(0, 12))
        for i in (1, 2, 3):
            card = tk.Frame(risks, bg=p["card"], padx=12, pady=10)
            card.pack(side="left", fill="both", expand=True,
                      padx=(0, 8) if i < 3 else 0)
            self._label(card, self.t(f"owner_risk{i}_title"), 10, bold=True,
                        bg=p["card"], wraplength=220,
                        justify="left").pack(anchor="w")
            self._label(card, self.t(f"owner_risk{i}"), 9, muted=True,
                        bg=p["card"], wraplength=220,
                        justify="left").pack(anchor="w", pady=(4, 0))
        self._label(frame, self.t("owner_disclaimer"), 9, muted=True,
                    bg=p["bg"], wraplength=720,
                    justify="left").pack(anchor="w", pady=(0, 10))
        self._owner_understand_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            frame, text=self.t("owner_understand"),
            variable=self._owner_understand_var, bg=p["bg"], fg=p["text"],
            activebackground=p["bg"], activeforeground=p["text"],
            wraplength=720, justify="left",
            command=self._owner_refresh).pack(anchor="w")
        self._owner_type_label = self._label(frame, "", 10, bold=True,
                                             bg=p["bg"])
        self._owner_type_label.pack(anchor="w", pady=(10, 4))
        self._owner_type_var = tk.StringVar(value="")
        self._owner_type_entry = tk.Entry(
            frame, textvariable=self._owner_type_var, width=16)
        self._owner_type_entry.pack(anchor="w")
        self._owner_type_var.trace_add(
            "write", lambda *_: self._owner_refresh())

        buttons = tk.Frame(frame, bg=p["bg"])
        buttons.pack(anchor="e", pady=(16, 0))
        self._owner_cancel_btn = self._button(
            buttons, self.t("owner_cancel"),
            lambda: self._owner_finish(on_cancel))
        self._owner_cancel_btn.pack(side="left", padx=(0, 8))
        self._owner_confirm_btn = self._button(
            buttons, self.t("owner_confirm_wait").format(seconds=4),
            lambda: self._owner_finish(
                lambda: on_confirm(self._owner_hours, self._owner_custom)),
            danger=True)
        self._owner_confirm_btn.pack(side="left")
        dialog.protocol("WM_DELETE_WINDOW",
                        lambda: self._owner_finish(on_cancel))
        self._owner_countdown = 4
        self._owner_refresh()
        dialog.after(1000, self._owner_tick)
        dialog.update_idletasks()
        x = self.root.winfo_rootx() + 80
        y = self.root.winfo_rooty() + 40
        dialog.geometry(f"+{x}+{y}")

    def _owner_pick_duration(self, hours, custom) -> None:
        self._owner_hours = float(hours)
        self._owner_custom = bool(custom)
        if not custom:
            self._owner_custom_var.set("")
        elif hours >= 1:
            self._owner_custom_var.set(self._format_hours(hours))
        self._owner_type_var.set("")
        self._owner_refresh()

    def _owner_custom_edited(self) -> None:
        value = self._owner_custom_var.get().strip()
        if not value:
            self._owner_refresh()
            return
        hours = self.parse_custom_hours(value)
        self._owner_custom = True
        self._owner_hours = hours if hours is not None else -1.0
        self._owner_refresh()

    def _owner_typed_ok(self) -> bool:
        if self._owner_hours <= 4:
            return True
        try:
            typed = float(self._owner_type_var.get().strip().replace(",", "."))
        except ValueError:
            return False
        return typed == self._owner_hours

    def _owner_refresh(self) -> None:
        if not hasattr(self, "_owner_dialog"):
            return
        try:
            if not self._owner_dialog.winfo_exists():
                return
        except Exception:
            return
        valid = 1 / 60 <= self._owner_hours <= 24
        duration = (self._duration_label(self._owner_hours, self.t)
                    if valid else self.t("invalid_full_hours"))
        self._owner_sub.configure(text=self.t("owner_warn_sub").format(
            machine=self.settings.machine_name, duration=duration,
            workspace=str(self.settings.workspace_path)))
        if valid and self._owner_hours > 4:
            self._owner_type_label.configure(
                text=self.t("owner_type_hours").format(
                    hours=self._format_hours(self._owner_hours)))
            self._owner_type_entry.configure(state="normal")
        else:
            self._owner_type_label.configure(text="")
            self._owner_type_entry.configure(state="disabled")
        for hours, btn in self._owner_chip_buttons.items():
            selected = (valid and hours == self._owner_hours
                        and not self._owner_custom)
            btn.configure(bg=self.palette["accent"] if selected
                          else self.palette["card"],
                          fg="#ffffff" if selected else self.palette["text"])
        ready = (valid and self._owner_countdown <= 0
                 and self._owner_understand_var.get()
                 and self._owner_typed_ok())
        self._owner_confirm_btn.configure(
            state="normal" if ready else "disabled",
            text=(self.t("owner_confirm") if self._owner_countdown <= 0
                  else self.t("owner_confirm_wait").format(
                      seconds=self._owner_countdown)))

    def _owner_tick(self) -> None:
        if not hasattr(self, "_owner_dialog"):
            return
        try:
            if not self._owner_dialog.winfo_exists():
                return
        except Exception:
            return
        self._owner_countdown = max(0, self._owner_countdown - 1)
        self._owner_refresh()
        if self._owner_countdown > 0:
            self._owner_dialog.after(1000, self._owner_tick)

    def _owner_finish(self, callback) -> None:
        dialog = getattr(self, "_owner_dialog", None)
        self._owner_dialog = None
        if dialog is not None:
            try:
                dialog.grab_release()
            except Exception:
                pass
            try:
                dialog.destroy()
            except Exception:
                pass
        callback()


    def _scan_now(self) -> None:
        result = self.controller.scanner.scan_once()
        services = result.get("services", {})
        self.feedback = self.t("fb_scan").format(
            time=time.strftime("%H:%M:%S", time.localtime(result["at"])),
            up=sum(1 for v in services.values() if v), total=len(services))
        self._build()

    def _recovery_codes(self) -> None:
        if self.controller.agent.recovery.remaining > 0 and not \
                messagebox.askyesno(self.t("recovery"),
                                    self.t("recovery_confirm"),
                                    parent=self.root):
            return
        codes = self.controller.generate_recovery_codes()
        self.feedback = self.t("fb_recovery")
        self._build()
        messagebox.showinfo(self.t("recovery"),
                            self.t("recovery_hint") + "\n\n" + "\n".join(codes),
                            parent=self.root)

    def _diagnostic(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=".json",
            initialfile="donkeylink-diagnostic.json")
        if path:
            Path(path).write_text(json.dumps(
                self.controller.diagnostic_bundle(), ensure_ascii=False, indent=2),
                encoding="utf-8")
            self.feedback = self.t("fb_diagnostic").format(path=path)
            self._build()

    # -- status / countdown / tray --------------------------------------------------
    @staticmethod
    def _fmt_left(seconds: float) -> str:
        seconds = int(max(0, seconds))
        return f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"

    def _refresh_status(self) -> None:
        if not hasattr(self, "status_label"):
            return
        # Header status must tell the truth: paused/frozen, server down,
        # relay connected/offline, or local-only — never a bare
        # "Connected" when nothing is connected. / 状态说实话。
        snap = self.controller.snapshot()
        if snap["server_error"]:
            text, color = self.t("server_error"), self.palette["bad"]
        elif snap["frozen"]:
            text, color = self.t("paused"), self.palette["bad"]
        elif snap["relay"]["url"]:
            if snap["relay"]["connected"]:
                text, color = self.t("connected"), self.palette["good"]
            else:
                text, color = self.t("relay_off"), self.palette["bad"]
        else:
            text, color = self.t("local_only"), self.palette["good"]
        self.status_label.configure(text=f"● {text}", fg=color)
        paused = self.controller.paused
        self.pause_button.configure(
            text=self.t("resume") if paused else self.t("pause"))
        self.tray.update(
            labels={
                "open": self.t("open"),
                "pause": self.t("resume") if paused else self.t("pause"),
                "quit": self.t("quit")},
            status=text)
        left = self.controller.full_access_seconds_left()
        if left is not None:
            names = ", ".join(d["name"] for d in self.controller.devices()
                              if d["preset"] == "owner")
            self.banner_label.configure(
                text=f"⚠ {self.t('full_on')}: {names} · {self._fmt_left(left)} {self.t('left')}")
            if not self.banner.winfo_ismapped():
                self.banner.pack(fill="x", before=self._header)
        elif self.banner.winfo_ismapped():
            self.banner.pack_forget()

    def _notify(self, key: str) -> None:
        """Desktop notification setting, actually wired: tray notify when
        available, else feedback bar + bell. / 通知设置真接线。"""
        if not self.settings.notifications:
            return
        message = self.t(key)
        self.feedback = message
        if not self.tray.notify("DonkeyLink", message):
            try:
                self.root.bell()
            except Exception:
                pass
        self._build()

    def _tick(self) -> None:
        try:
            if not self.root.winfo_exists():
                return
            self._refresh_status()
            # New approval requests + full-access expiry warning.
            pending = {a["request_id"]
                       for a in self.controller.pending_approvals()}
            if pending - self._seen_approvals:
                self._seen_approvals = pending
                self._notify("notify_approval")
            else:
                self._seen_approvals = pending
            left = self.controller.full_access_seconds_left()
            if left is not None and left <= 300:
                expiry = time.time() + left
                if self._expiry_notified_for is None or \
                        abs(expiry - self._expiry_notified_for) > 60:
                    self._expiry_notified_for = expiry
                    self._notify("notify_expiry")
            elif left is None:
                self._expiry_notified_for = None
            self.root.after(1000, self._tick)
        except tk.TclError:
            return

    def _sync_tray(self) -> bool:
        """Make the tray match the setting; report real availability."""
        self.tray.update(labels={
            "open": self.t("open"),
            "pause": self.t("resume") if self.controller.paused
                     else self.t("pause"),
            "quit": self.t("quit")})
        if self.settings.minimize_to_tray:
            return self.tray.start()
        self.tray.stop()
        return True

    def on_close(self) -> None:
        if self.settings.minimize_to_tray:
            if self.tray.start():
                self.root.withdraw()
                return
            # No tray backend: minimize, never hide unreachable.
            self.feedback = self.t("tray_minimized")
            self._build()
            self.root.iconify()
            return
        self.quit()

    def _tray_open(self) -> None:
        def _open() -> None:
            self.root.deiconify()
            self.root.lift()
            try:
                self.root.focus_force()
            except Exception:
                pass
        self.root.after(0, _open)

    def _tray_pause(self) -> None:
        self.root.after(0, self._toggle_pause)

    def _tray_quit(self) -> None:
        # Tray callbacks run on the tray thread; Tk is not thread-safe.
        self.root.after(0, self.quit)

    def quit(self) -> None:
        self.tray.stop()
        self.controller.stop_server()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    DonkeyLinkApp().run()


if __name__ == "__main__":
    main()
