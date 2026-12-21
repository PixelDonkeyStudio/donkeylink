"""DonkeyLink desktop window (Tk, stdlib). / DonkeyLink 桌面窗口。

Thin view over DesktopController: every control is wired to the real
backend — pairing codes, devices, approvals, kill switch, settings
(language/theme/autostart/tray/scan), recovery codes, diagnostics.
Default language English; switching re-renders the whole interface.
Appearance: System (default) / Light / Dark.
"""
from __future__ import annotations

import json
import platform
import subprocess
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .desktop import DesktopController
from .logo import LOGO_PNG_B64
from .i18n import tr
from .settings import (FULL_ACCESS_HOURS, LANGUAGE_LABELS, LANGUAGES,
                       SCAN_INTERVALS_MIN, SCAN_MODES, THEMES)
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


class DonkeyLinkApp:
    def __init__(self, controller: DesktopController | None = None):
        self.controller = controller or DesktopController()
        self.root = tk.Tk()
        self.root.title("DonkeyLink — All-in-One Local AI")
        try:
            self._icon_image = tk.PhotoImage(data=LOGO_PNG_B64)
            self.root.iconphoto(True, self._icon_image)
        except Exception:
            self._icon_image = None
        self.root.geometry("1060x720")
        self.root.minsize(860, 560)
        self.page = "dashboard"
        self.saved_label = None
        self.pairing: dict | None = None
        self.tray = Tray(on_open=self._tray_open,
                         on_pause_toggle=self._tray_pause,
                         on_quit=self._tray_quit,
                         labels={"open": self.t("open"), "pause": self.t("pause"),
                                 "quit": self.t("quit")})
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.server_error: str | None = None
        self._build()
        try:
            self.controller.start_server()
        except OSError as exc:
            # Port busy (e.g. headless DonkeyLink already running, or a
            # second window): open anyway and say so, never crash.
            self.server_error = str(exc)
        try:
            self.controller.sync_autostart()
        except Exception:
            pass
        self.new_pairing_code()
        self._build()
        if self.server_error:
            messagebox.showwarning(
                "DonkeyLink",
                f"{self.t('server_error')}\n{self.server_error}",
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

    def _label(self, parent, text, size=11, bold=False, muted=False, **kw):
        p = self.palette
        return tk.Label(parent, text=text, bg=kw.pop("bg", p["panel"]),
                        fg=p["muted"] if muted else p["text"],
                        font=("TkDefaultFont", size, "bold" if bold else "normal"),
                        **kw)

    def _button(self, parent, text, command, accent=False, danger=False):
        p = self.palette
        bg = p["bad"] if danger else p["accent"] if accent else p["card"]
        fg = "#ffffff" if (accent or danger) else p["text"]
        return tk.Button(parent, text=text, command=command, bg=bg, fg=fg,
                         activebackground=bg, activeforeground=fg,
                         relief="flat", padx=14, pady=7, cursor="hand2",
                         font=("TkDefaultFont", 10, "bold"))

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

        # Full-access red banner (hidden unless an owner grant is live)
        self.banner = tk.Frame(self.root, bg=p["warn_bg"])
        self.banner_label = tk.Label(self.banner, bg=p["warn_bg"], fg="#fff",
                                     font=("TkDefaultFont", 11, "bold"))
        self.banner_label.pack(side="left", padx=16, pady=8)
        tk.Button(self.banner, text=self.t("revoke"), command=self._revoke_full,
                  bg="#fff", fg=p["warn_bg"], relief="flat", padx=12,
                  font=("TkDefaultFont", 10, "bold")).pack(side="right", padx=16)

        header = tk.Frame(self.root, bg=p["panel"], padx=20, pady=14)
        header.pack(fill="x")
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

        body = tk.Frame(self.root, bg=p["bg"])
        body.pack(fill="both", expand=True)
        nav = tk.Frame(body, bg=p["panel"], padx=12, pady=16, width=190)
        nav.pack(side="left", fill="y")
        nav.pack_propagate(False)
        for page in ("dashboard", "devices", "approvals", "services",
                     "audit", "settings", "about"):
            active = page == self.page
            btn = tk.Button(nav, text=self.t(page), anchor="w",
                            command=lambda pg=page: self._goto(pg),
                            bg=p["accent"] if active else p["panel"],
                            fg="#fff" if active else p["text"],
                            activebackground=p["accent"], activeforeground="#fff",
                            relief="flat", padx=14, pady=10, cursor="hand2",
                            font=("TkDefaultFont", 11, "bold" if active else "normal"))
            btn.pack(fill="x", pady=2)
        self.content = tk.Frame(body, bg=p["bg"], padx=20, pady=16)
        self.content.pack(side="left", fill="both", expand=True)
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
        pair = self._card(parent)
        self._label(pair, self.t("pair_title"), 15, bold=True, bg=self.palette["card"]).pack(anchor="w")
        self._label(pair, self.t("pair_hint"), 10, muted=True, bg=self.palette["card"],
                    wraplength=640, justify="left").pack(anchor="w", pady=(4, 10))
        row = tk.Frame(pair, bg=self.palette["card"])
        row.pack(fill="x")
        code = self.pairing["code"] if self.pairing else "------"
        self.code_label = tk.Label(row, text=f"{code[:3]} {code[3:]}",
                                   bg=self.palette["card"], fg=self.palette["accent"],
                                   font=("TkFixedFont", 34, "bold"))
        self.code_label.pack(side="left", padx=(0, 20))
        self.preset_var = tk.StringVar(value=self.settings.default_preset)
        combo = ttk.Combobox(row, textvariable=self.preset_var, state="readonly",
                             values=["readonly", "code", "studio", "owner"], width=14)
        combo.pack(side="left", padx=(0, 10))
        self._button(row, self.t("new_code"),
                     lambda: self.new_pairing_code(self.preset_var.get()),
                     accent=True).pack(side="left")
        self._qr_canvas(row).pack(side="right", padx=(16, 0))

        info = self._card(parent)
        snap = self.controller.snapshot()
        for key, value in ((self.t("machine"), snap["machine_name"]),
                           (self.t("workspace"), snap["workspace"]),
                           (self.t("status"),
                            self.t("running") if snap["running"]
                            else self.t("server_error")
                            if getattr(self, "server_error", None)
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
            self._label(frame, self.t("relay_off"), 10, muted=True,
                        bg=self.palette["card"]).pack()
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
            detail = device["preset_label"]
            if device["seconds_left"] is not None:
                detail += f" · {self._fmt_left(device['seconds_left'])} {self.t('left')}"
            self._label(left, detail, 10, muted=True, bg=self.palette["card"]).pack(anchor="w")
            self._button(card, self.t("revoke"),
                         lambda did=device["device_id"]: self._revoke_device(did),
                         danger=True).pack(side="right")
        self._button(parent, self.t("revoke_all"), self._revoke_all).pack(anchor="w")

    def _page_approvals(self, parent) -> None:
        approvals = self.controller.pending_approvals()
        if not approvals:
            self._label(parent, self.t("no_approvals"), 12, muted=True,
                        bg=self.palette["bg"]).pack(anchor="w")
        for item in approvals:
            card = self._card(parent)
            self._label(card, item["action"], 12, bold=True,
                        bg=self.palette["card"]).pack(anchor="w")
            self._label(card, item["source"], 10, muted=True,
                        bg=self.palette["card"]).pack(anchor="w", pady=(2, 10))
            row = tk.Frame(card, bg=self.palette["card"])
            row.pack(anchor="w")
            self._button(row, self.t("approve"),
                         lambda rid=item["request_id"]: self._decide(rid, True),
                         accent=True).pack(side="left", padx=(0, 10))
            self._button(row, self.t("deny"),
                         lambda rid=item["request_id"]: self._decide(rid, False)).pack(side="left")

    def _page_services(self, parent) -> None:
        result = self.controller.scanner.scan_once()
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
                       font=("TkFixedFont", 9))
        text.pack(fill="both", expand=True)
        for entry in self.controller.agent.audit.entries[-80:]:
            stamp = time.strftime("%H:%M:%S", time.localtime(entry["ts"]))
            text.insert("end", f"{stamp}  {entry['event']}  {entry['actor']}  "
                               f"{json.dumps(entry['detail'], ensure_ascii=False)}\n")
        text.configure(state="disabled")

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
        self._combo_row(card, self.t("full_hours"),
                        [f"{h} {self.t('hour')}" for h in FULL_ACCESS_HOURS],
                        FULL_ACCESS_HOURS.index(s.full_access_hours),
                        lambda i: self._apply(full_access_hours=FULL_ACCESS_HOURS[i]))
        self._combo_row(card, self.t("scan_mode"),
                        [self.t(mode) for mode in SCAN_MODES],
                        SCAN_MODES.index(s.scan_mode),
                        lambda i: self._apply(scan_mode=SCAN_MODES[i]))
        self._combo_row(card, self.t("scan_interval"),
                        [f"{m} {self.t('minutes')}" if m < 60 else f"{m // 60} {self.t('hour')}"
                         for m in SCAN_INTERVALS_MIN],
                        SCAN_INTERVALS_MIN.index(s.scan_interval_minutes),
                        lambda i: self._apply(scan_interval_minutes=SCAN_INTERVALS_MIN[i]))
        relay_row = tk.Frame(card, bg=self.palette["card"])
        relay_row.pack(fill="x", pady=6)
        left = tk.Frame(relay_row, bg=self.palette["card"])
        left.pack(side="left")
        self._label(left, self.t("relay"), 11, bold=True,
                    bg=self.palette["card"]).pack(anchor="w")
        self._label(left, self.t("relay_hint"), 9, muted=True,
                    bg=self.palette["card"]).pack(anchor="w")
        self.relay_var = tk.StringVar(value=s.relay_url)
        tk.Entry(relay_row, textvariable=self.relay_var, width=34).pack(
            side="left", padx=(12, 8))
        self._button(relay_row, self.t("save"),
                     lambda: self._apply(
                         relay_url=self.relay_var.get().strip())).pack(side="left")
        self.saved_label = self._label(parent, "", 10, muted=True, bg=self.palette["bg"])
        self.saved_label.pack(anchor="w")

    def _combo_row(self, parent, label, values, index, on_pick) -> None:
        row = tk.Frame(parent, bg=self.palette["card"])
        row.pack(fill="x", pady=6)
        self._label(row, label, 11, bold=True, bg=self.palette["card"]).pack(side="left")
        var = tk.StringVar(value=values[index])
        combo = ttk.Combobox(row, textvariable=var, values=values,
                             state="readonly", width=26)
        combo.pack(side="right")
        combo.bind("<<ComboboxSelected>>",
                   lambda _e: on_pick(values.index(var.get())))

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
                       command=lambda: on_toggle(bool(var.get()))).pack(side="right")

    def _page_about(self, parent) -> None:
        card = self._card(parent)
        self._label(card, "DonkeyLink", 18, bold=True, bg=self.palette["card"]).pack(anchor="w")
        self._label(card, self.t("tagline"), 11, muted=True,
                    bg=self.palette["card"]).pack(anchor="w", pady=(4, 10))
        self._label(card, f"{self.t('version')}: {__version__}", 11,
                    bg=self.palette["card"]).pack(anchor="w")
        link = tk.Label(card, text=f"{self.t('website')}: pixeldonkeystudio.com",
                        bg=self.palette["card"], fg=self.palette["accent"],
                        cursor="hand2", font=("TkDefaultFont", 11, "bold"))
        link.pack(anchor="w", pady=(6, 0))
        link.bind("<Button-1>", lambda _e: webbrowser.open(WEBSITE))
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
    def new_pairing_code(self, preset: str | None = None) -> None:
        self.pairing = self.controller.new_pairing_code(preset)
        if hasattr(self, "content") and self.page == "dashboard":
            self._build()

    def _apply(self, **changes) -> None:
        self.controller.apply_settings(**changes)
        self.tray.labels = {"open": self.t("open"), "pause": self.t("pause"),
                            "quit": self.t("quit")}
        self._build()
        label = getattr(self, "saved_label", None)
        if label is not None and label.winfo_exists():
            label.configure(text=self.t("saved"))

    def _toggle_pause(self) -> None:
        self.controller.set_paused(not self.controller.paused)
        self._build()

    def _toggle_kill(self) -> None:
        self.controller.set_paused(not self.controller.agent.frozen)
        self._build()

    def _revoke_full(self) -> None:
        self.controller.revoke_full_access()
        self._build()

    def _revoke_all(self) -> None:
        self.controller.revoke_all()
        self._build()

    def _revoke_device(self, device_id: str) -> None:
        self.controller.revoke_device(device_id)
        self._build()

    def _decide(self, request_id: str, approve: bool) -> None:
        self.controller.decide_approval(request_id, approve)
        self._build()

    def _scan_now(self) -> None:
        self.controller.scanner.scan_once()
        self._build()

    def _recovery_codes(self) -> None:
        codes = self.controller.generate_recovery_codes()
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

    # -- status / countdown / tray --------------------------------------------------
    @staticmethod
    def _fmt_left(seconds: float) -> str:
        seconds = int(max(0, seconds))
        return f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"

    def _refresh_status(self) -> None:
        if not hasattr(self, "status_label"):
            return
        paused = self.controller.paused
        if getattr(self, "server_error", None):
            self.status_label.configure(text=f"● {self.t('server_error')}",
                                        fg=self.palette["bad"])
        else:
            self.status_label.configure(
                text=f"● {self.t('paused') if paused else self.t('connected')}",
                fg=self.palette["bad"] if paused else self.palette["good"])
        self.pause_button.configure(text=self.t("resume") if paused else self.t("pause"))
        left = self.controller.full_access_seconds_left()
        if left is not None:
            names = ", ".join(d["name"] for d in self.controller.devices()
                              if d["preset"] == "owner")
            self.banner_label.configure(
                text=f"⚠ {self.t('full_on')}: {names} · {self._fmt_left(left)} {self.t('left')}")
            if not self.banner.winfo_ismapped():
                self.banner.pack(fill="x", before=self.root.winfo_children()[1])
        elif self.banner.winfo_ismapped():
            self.banner.pack_forget()

    def _tick(self) -> None:
        try:
            if not self.root.winfo_exists():
                return
            self._refresh_status()
            self.root.after(1000, self._tick)
        except tk.TclError:
            return

    def on_close(self) -> None:
        if self.settings.minimize_to_tray:
            if self.tray.start():
                self.root.withdraw()
                return
            # No tray backend: minimize, never hide unreachable.
            self.root.iconify()
            if self.settings.notifications:
                self.status_label.configure(text=self.t("tray_unavailable"))
            return
        self.quit()

    def _tray_open(self) -> None:
        self.root.after(0, lambda: (self.root.deiconify(), self.root.lift()))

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
