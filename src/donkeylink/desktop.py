"""Desktop controller: settings + Agent + localhost server + relay + scans.

Headless-testable: the Tk window (app.py) is a thin view over this class,
and tests drive the controller directly. / 桌面控制器：设置、Agent、本地
服务、扫描调度全接线；窗口只是薄视图，测试直接测控制器。

Remote access: outbound blind-relay connector (relay.py) with E2E
envelopes and QR pairing; no inbound ports. The localhost HTTP server
remains for local clients only. Do not expose its port.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

from .autostart import Autostart
from .core import PRESET_LABELS, Agent
from .qr import encode_qr
from .relay import AgentConnector
from .server import make_server
from .settings import Settings, SettingsStore, default_config_dir

RESIDENT_SCAN_SECONDS = 30.0  # resident mode cadence / 常驻扫描节奏


class ScanScheduler:
    """Resident (in-memory, frequent) or scheduled (interval) security scan.

    A scan = audit-chain verify + local service health + expired-grant
    sweep. Cheap, read-only, capped. / 扫描=审计链校验+服务探活+过期授权清扫。
    """

    def __init__(self, controller: "DesktopController"):
        self.controller = controller
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_scan_at: float | None = None
        self.last_result: dict | None = None

    def interval_seconds(self) -> float | None:
        mode = self.controller.settings.scan_mode
        if mode == "off":
            return None
        if mode == "resident":
            return RESIDENT_SCAN_SECONDS
        return float(self.controller.settings.scan_interval_minutes * 60)

    def scan_once(self) -> dict:
        agent = self.controller.agent
        services = {}
        # Service health without a device token: local screen is trusted.
        import socket as _socket
        for name, port in agent.services.items():
            sock = _socket.socket()
            sock.settimeout(0.25)
            try:
                services[name] = sock.connect_ex(("127.0.0.1", port)) == 0
            finally:
                sock.close()
        result = {
            "at": time.time(),
            "audit_valid": agent.audit.verify(),
            "services": services,
            "devices_active": len(self.controller.devices()),
            "frozen": agent.frozen,
        }
        self.last_scan_at = result["at"]
        self.last_result = result
        agent.watchdog.beat()
        return result

    def _loop(self) -> None:
        while not self._stop.is_set():
            interval = self.interval_seconds()
            if interval is None:
                return
            try:
                self.scan_once()
            except Exception:
                # A scan failure must never kill the scheduler thread.
                pass
            self._stop.wait(interval)

    def start(self) -> None:
        self.stop()
        if self.interval_seconds() is None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="donkeylink-scan")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=2)


class DesktopController:
    def __init__(self, store: SettingsStore | None = None,
                 autostart: Autostart | None = None,
                 config_dir: Path | None = None):
        self.store = store or SettingsStore(
            (Path(config_dir) / "settings.json") if config_dir else None)
        self.autostart = autostart or Autostart()
        self._server = None
        self._server_thread: threading.Thread | None = None
        self.paused = False
        self.connector: AgentConnector | None = None
        self._build_agent()
        self.scanner = ScanScheduler(self)

    # -- settings ------------------------------------------------------------
    @property
    def settings(self) -> Settings:
        return self.store.settings

    def _build_agent(self) -> None:
        s = self.settings
        workspace = s.workspace_path
        workspace.mkdir(parents=True, exist_ok=True)
        audit_path = self.store.path.parent / "audit.jsonl"
        self.agent = Agent(workspace, machine_name=s.machine_name,
                           audit_path=audit_path)
        # Remote connector (identity/devices persist next to settings).
        if self.connector is not None:
            self.connector.stop()
            self.connector = None
        if s.relay_url:
            self.connector = AgentConnector(
                self.agent, s.relay_url,
                self.store.path.parent / "remote_state.json")
        # Built-in MCP demo tool so the bridge is visibly wired.
        self.agent.mcp.register(
            "ping", "Health ping / 健康检查",
            {"type": "object", "properties": {}},
            lambda args: {"pong": True, "machine": s.machine_name})

    def apply_settings(self, **changes) -> Settings:
        """Persist + apply live: autostart, scan mode, machine/workspace."""
        old = self.settings.to_dict()
        new = self.store.update(**changes)
        if "autostart" in changes or new.autostart != old["autostart"]:
            self.autostart.apply(new.autostart)
        if (new.scan_mode, new.scan_interval_minutes) != (
                old["scan_mode"], old["scan_interval_minutes"]):
            # Only scan while the server is up; start_server() starts it.
            if self.is_running:
                self.scanner.start()
            else:
                self.scanner.stop()
        if new.relay_url != old.get("relay_url", ""):
            was_running = self.is_running
            self.stop_server()
            self._build_agent()
            if was_running:
                self.start_server()
        if (new.machine_name, new.workspace) != (old["machine_name"], old["workspace"]):
            was_running = self.is_running
            self.stop_server()
            self._build_agent()
            if was_running:
                self.start_server()
        return new

    def sync_autostart(self) -> bool:
        """Make OS autostart match the setting (first-run install)."""
        return self.autostart.apply(self.settings.autostart)

    # -- server lifecycle ------------------------------------------------------
    @property
    def is_running(self) -> bool:
        return self._server is not None

    @property
    def port(self) -> int:
        if self._server is not None:
            return self._server.server_address[1]
        return self.settings.port

    def start_server(self) -> int:
        if self._server is not None:
            return self.port
        # Relay first: remote must work even if the local port is busy.
        if self.connector is not None:
            self.connector.start()
        self._server = make_server(self.agent, self.settings.port)
        self._server_thread = threading.Thread(
            target=self._server.serve_forever, daemon=True,
            name="donkeylink-http")
        self._server_thread.start()
        self.paused = False
        self.scanner.start()
        if self.connector is not None:
            self.connector.start()
        return self.port

    def stop_server(self) -> None:
        self.scanner.stop()
        if self.connector is not None:
            self.connector.stop()
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()
        thread, self._server_thread = self._server_thread, None
        if thread and thread.is_alive():
            thread.join(timeout=2)

    def set_paused(self, paused: bool) -> None:
        """Pause = kill-switch freeze (status/revoke still work)."""
        self.paused = bool(paused)
        self.agent.kill_switch(self.paused)

    # -- pairing / devices -------------------------------------------------------
    def new_pairing_code(self, preset: str | None = None) -> dict:
        preset = preset or self.settings.default_preset
        grant = (self.settings.full_access_hours * 3600
                 if preset == "owner" else None)
        pairing = self.agent.pairing.create_code(preset=preset,
                                                  grant_seconds=grant)
        if self.connector is not None:
            # QR carries relay + channel + agent key + one-time secret;
            # scanning it is the pairing. / 扫码即配对。
            pairing["qr_payload"] = self.connector.pairing_payload(pairing)
            qr = encode_qr(pairing["qr_payload"])
            pairing["qr_modules"] = qr.modules
            pairing["qr_version"] = qr.version
        return pairing

    def devices(self) -> list[dict]:
        now = time.time()
        out = []
        for device in self.agent.pairing.devices.values():
            if device.revoked:
                continue
            if device.expires_at is not None and now > device.expires_at:
                continue
            out.append({
                "device_id": device.device_id, "name": device.name,
                "preset": device.preset,
                "preset_label": PRESET_LABELS[device.preset],
                "expires_at": device.expires_at,
                "seconds_left": (max(0.0, device.expires_at - now)
                                 if device.expires_at else None),
            })
        return out

    def full_access_seconds_left(self) -> float | None:
        """Countdown for the red banner: soonest owner-grant expiry."""
        left = [d["seconds_left"] for d in self.devices()
                if d["preset"] == "owner" and d["seconds_left"] is not None]
        return min(left) if left else None

    def revoke_device(self, device_id: str) -> bool:
        return self.agent.pairing.revoke(device_id, "local")

    def revoke_all(self) -> int:
        return self.agent.pairing.revoke_all("local")

    def revoke_full_access(self) -> int:
        count = 0
        for device in list(self.agent.pairing.devices.values()):
            if device.preset == "owner" and not device.revoked:
                if self.agent.pairing.revoke(device.device_id, "local"):
                    count += 1
        return count

    # -- approvals / safeguards --------------------------------------------------
    def pending_approvals(self) -> list[dict]:
        gate = self.agent.approvals
        now = gate.clock()
        return [{"request_id": rid, "action": item["action"],
                 "source": item["source"]}
                for rid, item in gate._requests.items()
                if now <= item["expires"] and not item["approved"]]

    def decide_approval(self, request_id: str, approve: bool) -> bool:
        if approve:
            return self.agent.approvals.approve(request_id,
                                                approver_is_owner=True)
        gate = self.agent.approvals
        return gate._requests.pop(request_id, None) is not None

    def generate_recovery_codes(self) -> list[str]:
        codes = self.agent.recovery.generate(8)
        self.agent.audit.append("recovery.codes_created", "local",
                                {"count": len(codes)})
        return codes

    def diagnostic_bundle(self) -> dict:
        from .safeguards import diagnostic_bundle
        return diagnostic_bundle(
            {"machine_name": self.agent.machine_name,
             "frozen": self.agent.frozen,
             "update": self.agent.updates.state(),
             "queue_pending": self.agent.offline_queue.pending_count()},
            self.agent.audit.entries)

    def snapshot(self) -> dict:
        """Everything the window renders, one dict. / 窗口渲染快照。"""
        return {
            "machine_name": self.settings.machine_name,
            "workspace": str(self.settings.workspace_path),
            "running": self.is_running, "port": self.port,
            "paused": self.paused, "frozen": self.agent.frozen,
            "devices": self.devices(),
            "full_access_seconds_left": self.full_access_seconds_left(),
            "approvals": self.pending_approvals(),
            "services": (self.scanner.last_result or {}).get("services", {}),
            "audit_valid": self.agent.audit.verify(),
            "audit_entries": len(self.agent.audit.entries),
            "last_scan_at": self.scanner.last_scan_at,
            "recovery_remaining": self.agent.recovery.remaining,
            "settings": self.settings.to_dict(),
            "relay": {
                "url": self.settings.relay_url,
                "connected": bool(self.connector and self.connector.connected),
                "error": self.connector.last_error if self.connector else "",
                "channel_id": self.connector.channel_id
                if self.connector else "",
            },
        }
