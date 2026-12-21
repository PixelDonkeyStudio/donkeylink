"""DonkeyLink MVP core: pairing, permissions, files, tasks, MCP bridge, audit.

Prototype only. Localhost / in-process. No relay, no mesh, no E2E yet.
Zero dependencies, Python >= 3.10, standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------- permissions
SCOPES = {
    "status.read", "file.list", "file.read", "file.search", "file.write",
    "task.run", "task.cancel", "service.health", "mcp.list", "mcp.call",
    "audit.read", "device.revoke",
}
PRESETS: dict[str, frozenset[str]] = {
    "readonly": frozenset({"status.read", "file.list", "file.read",
                           "file.search", "service.health", "mcp.list"}),
    "code": frozenset({"status.read", "file.list", "file.read", "file.search",
                       "file.write", "task.run", "task.cancel",
                       "service.health", "mcp.list", "mcp.call"}),
    "studio": frozenset({"status.read", "file.list", "file.read", "file.search",
                         "file.write", "task.run", "task.cancel",
                         "service.health", "mcp.list", "mcp.call", "audit.read"}),
    "owner": frozenset(SCOPES),
}
PRESET_LABELS = {  # bilingual labels / 双语标签
    "readonly": "Read-only / 只看",
    "code": "Code / 写代码",
    "studio": "Studio / 工作室",
    "owner": "Owner / 主人全权",
}


class DonkeyLinkError(Exception):
    pass


class PermissionDenied(DonkeyLinkError):
    pass


class RugPullAlert(DonkeyLinkError):
    """MCP tool definition changed after pinning. / 工具定义变脸。"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


_SECRET_RE = re.compile(r"(token|password|secret|api[_-]?key|authorization)", re.I)


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[redacted]" if _SECRET_RE.search(str(k)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


# ---------------------------------------------------------------- audit
class AuditLog:
    """Append-only hash-chained audit log. / 哈希链审计日志。"""

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self.entries.append(json.loads(line))

    def append(self, event: str, actor: str, detail=None) -> dict:
        with self._lock:
            prev = self.entries[-1]["hash"] if self.entries else "0" * 64
            entry = {"ts": time.time(), "event": event, "actor": actor,
                     "detail": redact(detail or {}), "prev": prev}
            entry["hash"] = _sha256_text(prev + _canonical(entry))
            self.entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry

    def verify(self) -> bool:
        prev = "0" * 64
        for entry in self.entries:
            body = {k: entry[k] for k in ("ts", "event", "actor", "detail", "prev")}
            if entry.get("prev") != prev:
                return False
            if entry.get("hash") != _sha256_text(prev + _canonical(body)):
                return False
            prev = entry["hash"]
        return True


# ---------------------------------------------------------------- pairing
@dataclass
class Device:
    device_id: str
    name: str
    preset: str
    token_hash: str
    revoked: bool = False

    @property
    def scopes(self) -> frozenset[str]:
        return PRESETS[self.preset]


class PairingManager:
    """6-digit single-use short-lived pairing codes. / 6 位单次短时配对码。

    Only token hashes are stored; raw tokens are shown once at pairing.
    """

    def __init__(self, machine_name: str, audit: AuditLog, clock=time.time,
                 max_attempts: int = 5):
        self.machine_name = machine_name
        self.audit = audit
        self.clock = clock
        self.max_attempts = max_attempts
        self._pending: dict | None = None
        self.devices: dict[str, Device] = {}

    def create_code(self, ttl_seconds: float = 300) -> dict:
        code = f"{secrets.randbelow(1_000_000):06d}"
        self._pending = {"code_hash": _sha256_text(code),
                         "expires": self.clock() + ttl_seconds, "attempts": 0}
        self.audit.append("pairing.code_created", "local",
                          {"machine": self.machine_name, "ttl": ttl_seconds})
        # In production this code is shown as QR + digits on the local screen.
        return {"code": code, "machine_name": self.machine_name,
                "expires_in": ttl_seconds}

    def confirm(self, code: str, device_name: str, preset: str,
                confirm_machine_name: str) -> dict:
        if preset not in PRESETS:
            raise DonkeyLinkError(f"unknown preset: {preset}")
        if confirm_machine_name != self.machine_name:
            raise DonkeyLinkError("machine name mismatch / 机器名不一致")
        pending = self._pending
        if not pending:
            raise DonkeyLinkError("no pending pairing code / 无待配对码")
        if self.clock() > pending["expires"]:
            self._pending = None
            raise DonkeyLinkError("pairing code expired / 配对码已过期")
        pending["attempts"] += 1
        if pending["attempts"] > self.max_attempts:
            self._pending = None
            self.audit.append("pairing.locked", device_name, {})
            raise DonkeyLinkError("too many attempts / 尝试次数过多")
        if not secrets.compare_digest(_sha256_text(str(code)), pending["code_hash"]):
            self.audit.append("pairing.failed", device_name, {})
            raise DonkeyLinkError("wrong pairing code / 配对码错误")
        self._pending = None  # single use
        token = secrets.token_urlsafe(32)
        device = Device(device_id=uuid.uuid4().hex[:12], name=device_name,
                        preset=preset, token_hash=_sha256_text(token))
        self.devices[device.device_id] = device
        self.audit.append("pairing.confirmed", device_name,
                          {"device_id": device.device_id, "preset": preset})
        return {"device_id": device.device_id, "token": token,
                "preset": preset, "scopes": sorted(device.scopes)}

    def authenticate(self, token: str) -> Device | None:
        digest = _sha256_text(token or "")
        for device in self.devices.values():
            if not device.revoked and secrets.compare_digest(digest, device.token_hash):
                return device
        return None

    def revoke(self, device_id: str, actor: str) -> None:
        device = self.devices.get(device_id)
        if device:
            device.revoked = True
            self.audit.append("device.revoked", actor, {"device_id": device_id})


# ---------------------------------------------------------------- files
class FileGateway:
    """Allowlisted workspace only; canonicalize + anti-escape (incl. symlinks).
    只许白名单工作区；防 ../ 与符号链接逃逸。No delete operation in MVP.
    """

    def __init__(self, root: Path, max_read_bytes: int = 1_000_000):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_read_bytes = max_read_bytes

    def resolve(self, rel: str) -> Path:
        if not rel or "\x00" in rel:
            raise DonkeyLinkError("bad path / 路径无效")
        candidate = (self.root / rel).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise PermissionDenied("path escapes workspace / 路径逃逸工作区")
        return candidate

    def list(self, rel: str = ".") -> list[dict]:
        target = self.resolve(rel)
        if not target.is_dir():
            raise DonkeyLinkError("not a directory / 不是目录")
        out = []
        for child in sorted(target.iterdir(), key=lambda p: p.name):
            out.append({"name": child.name, "is_dir": child.is_dir(),
                        "size": child.stat().st_size if child.is_file() else None})
        return out

    def read(self, rel: str) -> str:
        target = self.resolve(rel)
        if not target.is_file():
            raise DonkeyLinkError("not a file / 不是文件")
        if target.stat().st_size > self.max_read_bytes:
            raise DonkeyLinkError("file too large / 文件过大")
        return target.read_text(encoding="utf-8", errors="replace")

    def write(self, rel: str, content: str, overwrite_approved: bool = False) -> dict:
        target = self.resolve(rel)
        existed = target.exists()
        if existed and not overwrite_approved:
            raise PermissionDenied(
                "overwrite needs approval / 覆盖已有文件须批准")
        target.parent.mkdir(parents=True, exist_ok=True)
        # re-check after mkdir in case a symlink appeared
        if self.resolve(rel) != target:
            raise PermissionDenied("path escapes workspace / 路径逃逸工作区")
        target.write_text(content, encoding="utf-8")
        return {"path": rel, "bytes": len(content.encode("utf-8")),
                "overwrote": existed}

    def search(self, query: str, limit: int = 50) -> list[dict]:
        hits = []
        for path in sorted(self.root.rglob("*")):
            if len(hits) >= limit:
                break
            if not path.is_file() or path.stat().st_size > self.max_read_bytes:
                continue
            try:
                resolved = path.resolve()
            except OSError:
                continue
            if self.root not in resolved.parents:
                continue  # symlink escape: skip silently
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if query in line:
                    hits.append({"path": str(path.relative_to(self.root)),
                                 "line": i, "text": line[:200]})
                    if len(hits) >= limit:
                        break
        return hits


# ---------------------------------------------------------------- tasks
@dataclass
class Task:
    task_id: str
    argv: list[str]
    status: str = "queued"  # queued|running|done|failed|timeout|cancelled
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    _proc: subprocess.Popen | None = field(default=None, repr=False)
    _cancel_requested: bool = field(default=False, repr=False)


class TaskRunner:
    """Allowlisted programs, argv array, never shell. / 白名单程序，绝不拼 shell。"""

    def __init__(self, workspace: Path, allowlist=("python3", "python", "echo"),
                 max_output: int = 64_000):
        self.workspace = Path(workspace).resolve()
        self.allowlist = {os.path.basename(a) for a in allowlist}
        self.max_output = max_output
        self.tasks: dict[str, Task] = {}
        self._idem: dict[str, str] = {}
        self._lock = threading.Lock()

    def submit(self, argv: list[str], timeout: float = 30,
               idempotency_key: str | None = None) -> Task:
        if not argv or not all(isinstance(a, str) for a in argv):
            raise DonkeyLinkError("argv must be a non-empty string list")
        program = os.path.basename(argv[0])
        if program not in self.allowlist:
            raise PermissionDenied(f"program not allowlisted / 程序不在白名单: {program}")
        with self._lock:
            if idempotency_key and idempotency_key in self._idem:
                return self.tasks[self._idem[idempotency_key]]
            task = Task(task_id=uuid.uuid4().hex[:12], argv=list(argv))
            self.tasks[task.task_id] = task
            if idempotency_key:
                self._idem[idempotency_key] = task.task_id
        thread = threading.Thread(target=self._run, args=(task, timeout), daemon=True)
        thread.start()
        return task

    def _run(self, task: Task, timeout: float) -> None:
        if task._cancel_requested:
            task.status = "cancelled"
            return
        task.status = "running"
        try:
            task._proc = subprocess.Popen(
                task.argv, cwd=str(self.workspace), shell=False,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if task._cancel_requested:
                task._proc.kill()
            try:
                out, err = task._proc.communicate(timeout=timeout)
                task.returncode = task._proc.returncode
                task.stdout = (out or "")[: self.max_output]
                task.stderr = (err or "")[: self.max_output]
                if task.status != "cancelled":
                    task.status = "done" if task.returncode == 0 else "failed"
            except subprocess.TimeoutExpired:
                task._proc.kill()
                out, err = task._proc.communicate()
                task.stdout = (out or "")[: self.max_output]
                task.stderr = (err or "")[: self.max_output]
                task.status = "cancelled" if task._cancel_requested else "timeout"
        except OSError as exc:
            task.status = "cancelled" if task._cancel_requested else "failed"
            task.stderr = str(exc)

    def get(self, task_id: str) -> Task:
        task = self.tasks.get(task_id)
        if not task:
            raise DonkeyLinkError("unknown task / 未知任务")
        return task

    def cancel(self, task_id: str) -> Task:
        task = self.get(task_id)
        if task.status in ("queued", "running"):
            task._cancel_requested = True
            task.status = "cancelled"
            if task._proc and task._proc.poll() is None:
                task._proc.kill()
        return task

    def wait(self, task_id: str, timeout: float = 35) -> Task:
        deadline = time.time() + timeout
        task = self.get(task_id)
        while task.status in ("queued", "running") and time.time() < deadline:
            time.sleep(0.02)
        return task


# ---------------------------------------------------------------- MCP bridge
class MCPBridge:
    """Allowlisted local MCP-style tools with definition hash pinning.
    白名单工具 + 定义哈希 pinning；变脸即隔离报警。
    """

    def __init__(self, audit: AuditLog):
        self.audit = audit
        self._tools: dict[str, dict] = {}

    @staticmethod
    def definition_hash(name: str, description: str, input_schema: dict) -> str:
        return _sha256_text(_canonical(
            {"name": name, "description": description, "inputSchema": input_schema}))

    def register(self, name: str, description: str, input_schema: dict, handler) -> dict:
        digest = self.definition_hash(name, description, input_schema)
        existing = self._tools.get(name)
        if existing and existing["hash"] != digest:
            existing["quarantined"] = True
            self.audit.append("mcp.rug_pull", "local",
                              {"tool": name, "old": existing["hash"][:12],
                               "new": digest[:12]})
            raise RugPullAlert(
                f"tool definition changed, quarantined / 工具变脸已隔离: {name}")
        self._tools[name] = {"name": name, "description": description,
                             "inputSchema": input_schema, "hash": digest,
                             "handler": handler, "quarantined": False}
        self.audit.append("mcp.registered", "local", {"tool": name, "hash": digest[:12]})
        return {"name": name, "hash": digest}

    def list_tools(self) -> list[dict]:
        return [{"name": t["name"], "description": t["description"],
                 "inputSchema": t["inputSchema"], "hash": t["hash"],
                 "quarantined": t["quarantined"]}
                for t in self._tools.values()]

    def call(self, name: str, arguments: dict | None = None):
        tool = self._tools.get(name)
        if not tool:
            raise DonkeyLinkError(f"unknown tool / 未知工具: {name}")
        if tool["quarantined"]:
            raise RugPullAlert(f"tool quarantined / 工具已隔离: {name}")
        return tool["handler"](arguments or {})


# ---------------------------------------------------------------- agent facade
DEFAULT_SERVICES = {  # localhost only / 只探本机
    "llama.cpp": 8080, "ollama": 11434, "comfyui": 8188, "unity": 8090,
}


class Agent:
    def __init__(self, workspace: Path, machine_name: str = "donkey-pc",
                 audit_path: Path | None = None, services: dict | None = None,
                 task_allowlist=("python3", "python", "echo")):
        self.machine_name = machine_name
        self.audit = AuditLog(audit_path)
        self.pairing = PairingManager(machine_name, self.audit)
        self.files = FileGateway(Path(workspace))
        self.tasks = TaskRunner(Path(workspace), allowlist=task_allowlist)
        self.mcp = MCPBridge(self.audit)
        self.services = services if services is not None else dict(DEFAULT_SERVICES)
        self.frozen = False  # kill switch / 紧急冻结

    # -- auth helpers
    def device(self, token: str) -> Device:
        device = self.pairing.authenticate(token)
        if not device:
            raise PermissionDenied("invalid or revoked token / 令牌无效或已撤销")
        return device

    def authorize(self, token: str, scope: str) -> Device:
        device = self.device(token)
        if self.frozen and scope != "status.read":
            raise PermissionDenied("agent frozen (kill switch) / 已冻结")
        if scope not in device.scopes:
            self.audit.append("permission.denied", device.name, {"scope": scope})
            raise PermissionDenied(f"missing scope / 缺权限: {scope}")
        return device

    def kill_switch(self, on: bool = True) -> None:
        self.frozen = on
        self.audit.append("kill_switch", "local", {"on": on})

    # -- operations (each checks scope + audits)
    def status(self, token: str) -> dict:
        device = self.authorize(token, "status.read")
        return {"machine_name": self.machine_name, "frozen": self.frozen,
                "device": device.name, "preset": device.preset,
                "preset_label": PRESET_LABELS[device.preset],
                "scopes": sorted(device.scopes)}

    def file_list(self, token: str, path: str = "."):
        self.authorize(token, "file.list")
        return self.files.list(path)

    def file_read(self, token: str, path: str) -> str:
        self.authorize(token, "file.read")
        return self.files.read(path)

    def file_search(self, token: str, query: str):
        self.authorize(token, "file.search")
        return self.files.search(query)

    def file_write(self, token: str, path: str, content: str,
                   overwrite_approved: bool = False) -> dict:
        device = self.authorize(token, "file.write")
        result = self.files.write(path, content, overwrite_approved)
        self.audit.append("file.write", device.name,
                          {"path": path, "bytes": result["bytes"]})
        return result

    def task_submit(self, token: str, argv: list[str], timeout: float = 30,
                    idempotency_key: str | None = None) -> dict:
        device = self.authorize(token, "task.run")
        task = self.tasks.submit(argv, timeout, idempotency_key)
        self.audit.append("task.submit", device.name,
                          {"task_id": task.task_id, "program": os.path.basename(argv[0])})
        return {"task_id": task.task_id, "status": task.status}

    def task_get(self, token: str, task_id: str) -> dict:
        self.authorize(token, "task.run")
        t = self.tasks.get(task_id)
        return {"task_id": t.task_id, "status": t.status,
                "returncode": t.returncode, "stdout": t.stdout, "stderr": t.stderr}

    def task_cancel(self, token: str, task_id: str) -> dict:
        device = self.authorize(token, "task.cancel")
        t = self.tasks.cancel(task_id)
        self.audit.append("task.cancel", device.name, {"task_id": task_id})
        return {"task_id": t.task_id, "status": t.status}

    def service_health(self, token: str) -> dict:
        self.authorize(token, "service.health")
        out = {}
        for name, port in self.services.items():
            sock = socket.socket()
            sock.settimeout(0.25)
            try:
                out[name] = sock.connect_ex(("127.0.0.1", int(port))) == 0
            finally:
                sock.close()
        return out

    def mcp_list(self, token: str):
        self.authorize(token, "mcp.list")
        return self.mcp.list_tools()

    def mcp_call(self, token: str, name: str, arguments: dict | None = None):
        device = self.authorize(token, "mcp.call")
        result = self.mcp.call(name, arguments)
        self.audit.append("mcp.call", device.name, {"tool": name})
        return result

    def audit_entries(self, token: str):
        self.authorize(token, "audit.read")
        return self.audit.entries

    def revoke_device(self, token: str, device_id: str) -> dict:
        device = self.authorize(token, "device.revoke")
        self.pairing.revoke(device_id, device.name)
        return {"revoked": device_id}
