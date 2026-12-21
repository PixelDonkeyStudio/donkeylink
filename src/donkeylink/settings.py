"""Persistent desktop settings. / 桌面设置持久化。

Zero dependencies. Settings live in one JSON file, written atomically
(temp file + os.replace) so a crash cannot leave a half-written file.
Unknown keys are ignored, invalid values fall back to defaults field by
field — a corrupt settings file must never lock the owner out.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

LANGUAGES = ("en", "zh-CN", "ja", "ko", "fr", "es", "pt-BR")
LANGUAGE_LABELS = {
    "en": "English", "zh-CN": "简体中文", "ja": "日本語", "ko": "한국어",
    "fr": "Français", "es": "Español", "pt-BR": "Português (Brasil)",
}
THEMES = ("system", "light", "dark")
SCAN_MODES = ("resident", "scheduled", "off")
SCAN_INTERVALS_MIN = (15, 60, 360, 1440)
FULL_ACCESS_HOURS = (1, 8, 24)
PRESET_NAMES = ("readonly", "code", "studio", "owner")


def default_config_dir() -> Path:
    """Per-user config dir. / 每用户配置目录。"""
    system = platform.system()
    if system == "Windows":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "DonkeyLink"
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / "DonkeyLink"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "donkeylink"


@dataclass
class Settings:
    language: str = "en"               # default English / 默认英语
    theme: str = "system"              # system | light | dark
    autostart: bool = True             # start at login / 开机自启
    minimize_to_tray: bool = True      # close hides to tray / 关闭最小化到托盘
    notifications: bool = True         # update + approval alerts / 通知
    full_access_hours: int = 24        # owner grant cap, max 24 / 完全放行时长
    scan_mode: str = "scheduled"       # resident | scheduled | off
    scan_interval_minutes: int = 60
    default_preset: str = "readonly"   # preset bound to new pairing codes
    machine_name: str = field(default_factory=lambda: socket.gethostname() or "donkey-pc")
    workspace: str = ""                # empty = ~/DonkeyLink workspace
    port: int = 8765
    # Blind relay for remote access (ciphertext only). Empty = local only.
    # 盲中继地址（只转密文）；空 = 仅本机。
    relay_url: str = "https://relay.pixeldonkeystudio.com"

    def validate(self) -> "Settings":
        """Clamp/repair every field in place; never raise on bad input."""
        if self.language not in LANGUAGES:
            self.language = "en"
        if self.theme not in THEMES:
            self.theme = "system"
        if self.scan_mode not in SCAN_MODES:
            self.scan_mode = "scheduled"
        if self.scan_interval_minutes not in SCAN_INTERVALS_MIN:
            self.scan_interval_minutes = 60
        if self.full_access_hours not in FULL_ACCESS_HOURS:
            self.full_access_hours = 24
        if self.default_preset not in PRESET_NAMES:
            self.default_preset = "readonly"
        for name in ("autostart", "minimize_to_tray", "notifications"):
            value = getattr(self, name)
            # Only real booleans count; "false"/1 from a hand-edited file
            # must not silently turn a safety toggle on.
            setattr(self, name, value if isinstance(value, bool) else True)
        if not isinstance(self.machine_name, str) or not self.machine_name.strip():
            self.machine_name = socket.gethostname() or "donkey-pc"
        self.machine_name = self.machine_name.strip()[:64]
        if not isinstance(self.workspace, str):
            self.workspace = ""
        try:
            self.port = int(self.port)
        except (TypeError, ValueError):
            self.port = 8765
        if not (1024 <= self.port <= 65535):
            self.port = 8765
        if not isinstance(self.relay_url, str):
            self.relay_url = ""
        self.relay_url = self.relay_url.strip().rstrip("/")[:300]
        if self.relay_url and not self.relay_url.startswith(
                ("https://", "http://127.0.0.1", "http://localhost")):
            # Plain HTTP relays would leak metadata + pairing fragments
            # over the network; HTTPS only except loopback testing.
            self.relay_url = ""
        return self

    @property
    def workspace_path(self) -> Path:
        if self.workspace:
            path = Path(self.workspace).expanduser()
            # Relative paths would resolve against an unknown cwd at
            # login-autostart time; anchor them to home instead.
            return path if path.is_absolute() else Path.home() / path
        return Path.home() / "DonkeyLink" / "workspace"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data) -> "Settings":
        if not isinstance(data, dict):
            return cls().validate()
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known}).validate()


class SettingsStore:
    """Load/save Settings as JSON, atomically. / 原子读写设置。"""

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else default_config_dir() / "settings.json"
        self.settings = self.load()

    def load(self) -> Settings:
        try:
            raw = self.path.read_text(encoding="utf-8")
            self.settings = Settings.from_dict(json.loads(raw))
        except (OSError, ValueError):
            self.settings = Settings().validate()
        return self.settings

    def save(self, settings: Settings | None = None) -> Settings:
        if settings is not None:
            self.settings = settings
        self.settings.validate()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent),
                                   prefix=".settings-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.settings.to_dict(), fh, ensure_ascii=False, indent=2)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        if os.name == "posix":
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        return self.settings

    def update(self, **changes) -> Settings:
        data = self.settings.to_dict()
        data.update(changes)
        return self.save(Settings.from_dict(data))
