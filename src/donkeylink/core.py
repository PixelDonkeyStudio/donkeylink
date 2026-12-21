"""DonkeyLink core: pairing, permissions, files, tasks, MCP bridge, audit.

Zero dependencies, Python >= 3.10, standard library only. Remote access
goes through the blind relay + E2E envelopes in relay.py; the localhost
HTTP server in server.py remains a local demo surface.

Security notes (cross-review 2026-12-21):
- The pairing preset is chosen locally when the code is created; the
  requesting device cannot escalate it at confirm time.
- ``task.run`` with an interpreter (python) is arbitrary code execution as
  the local user. It is NOT a sandbox; only grant it to trusted devices.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat as stat_mod
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .safeguards import (MAX_FULL_ACCESS_SECONDS, ApprovalGate, OfflineQueue,
                         RateLimiter, RecoveryCodes, ReconnectPolicy,
                         RelayQuota, ResourceCaps, SafeguardError,
                         UpdateManager, Watchdog, assess_installer_trust,
                         diagnostic_bundle)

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
# Scopes still allowed while the kill switch is on: check status, and revoke
# a compromised device. / 冻结时仍允许查状态和撤销设备。
FROZEN_ALLOWED = frozenset({"status.read", "device.revoke"})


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
_SECRET_VALUE_RE = re.compile(
    r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}"
    r"|((?:token|password|secret|api[_-]?key)\s*[:=]\s*)\S+")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[redacted]" if _SECRET_RE.search(str(k)) else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return _SECRET_VALUE_RE.sub(
            lambda m: (m.group(1) or m.group(2) or "") + "[redacted]", obj)
    return obj


# ---------------------------------------------------------------- audit
class AuditLog:
    """Append-only hash-chained audit log. / 哈希链审计日志。

    The chain is unkeyed: it detects edits by someone who cannot rewrite
    the whole file, it does not stop an attacker with write access from
    recomputing the chain. Anchor the head hash elsewhere for that.
    """

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self._lock = threading.Lock()
        if self.path and self.path.exists():
            try:
                for line in self.path.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        entry = json.loads(line)
                        if not isinstance(entry, dict) or not all(
                                k in entry for k in
                                ("ts", "event", "actor", "detail", "prev", "hash")):
                            raise ValueError("bad audit entry")
                        self.entries.append(entry)
            except (ValueError, OSError) as exc:
                raise DonkeyLinkError(f"audit log corrupt / 审计日志损坏: {exc}")
            if not self.verify():
                raise DonkeyLinkError(
                    "audit log chain invalid (tampered?) / 审计链校验失败")

    def append(self, event: str, actor: str, detail=None) -> dict:
        with self._lock:
            prev = self.entries[-1]["hash"] if self.entries else "0" * 64
            entry = {"ts": time.time(), "event": str(event)[:128],
                     "actor": str(actor)[:128],
                     "detail": redact(detail or {}), "prev": prev}
            entry["hash"] = _sha256_text(prev + _canonical(entry))
            self.entries.append(entry)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                existed = self.path.exists()
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                if not existed and os.name == "posix":
                    try:
                        os.chmod(self.path, 0o600)
                    except OSError:
                        pass
            return entry

    def verify(self) -> bool:
        with self._lock:
            entries = list(self.entries)
        prev = "0" * 64
        for entry in entries:
            try:
                body = {k: entry[k] for k in ("ts", "event", "actor", "detail", "prev")}
            except (KeyError, TypeError):
                return False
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
    # Grant expiry (epoch). Full access (owner) always expires <=24h so
    # the countdown is enforced server-side on every device at once,
    # not just shown in one UI. / 授权到期：完全放行必过期，全设备同时失效。
    expires_at: float | None = None
    # X25519 public key (base64url) for remote E2E devices; the bearer
    # token alone is not enough over the relay, it must come from this key.
    # 远程设备公钥：令牌必须来自这把钥匙，偷令牌没用。
    public_key: str | None = None

    @property
    def scopes(self) -> frozenset[str]:
        return PRESETS[self.preset]


class PairingManager:
    """6-digit single-use short-lived pairing codes. / 6 位单次短时配对码。

    The preset is bound locally at create_code() time (the person looking
    at the local screen decides the privilege level); confirm() cannot
    raise it. Only token hashes are stored; raw tokens shown once.
    """

    def __init__(self, machine_name: str, audit: AuditLog, clock=time.time,
                 max_attempts: int = 5):
        self.machine_name = machine_name
        self.audit = audit
        self.clock = clock
        self.max_attempts = max_attempts
        self._pending: dict | None = None
        self.devices: dict[str, Device] = {}
        self._lock = threading.Lock()
        # Persistence hook (remote identity/devices survive restarts).
        self.on_change = None

    def _changed(self) -> None:
        if self.on_change is not None:
            try:
                self.on_change()
            except Exception:
                pass  # persistence failure must not break pairing

    def create_code(self, ttl_seconds: float = 300,
                    preset: str = "readonly",
                    grant_seconds: float | None = None) -> dict:
        if preset not in PRESETS:
            raise DonkeyLinkError(f"unknown preset: {preset}")
        ttl = min(max(float(ttl_seconds), 1.0), 600.0)
        # Full access is time-boxed locally, max 24h, default 24h.
        # Other presets may set a grant up to 90 days, or none.
        if preset == "owner":
            grant = MAX_FULL_ACCESS_SECONDS if grant_seconds is None \
                else float(grant_seconds)
            if not (0 < grant <= MAX_FULL_ACCESS_SECONDS):
                raise DonkeyLinkError(
                    "full-access grant must be <=24h / 完全放行最长 24 小时")
        elif grant_seconds is None:
            grant = None
        else:
            grant = float(grant_seconds)
            if not (0 < grant <= 90 * 86400):
                raise DonkeyLinkError("grant must be <=90 days / 授权最长 90 天")
        code = f"{secrets.randbelow(1_000_000):06d}"
        salt = secrets.token_bytes(16)
        with self._lock:
            self._pending = {
                "code_hmac": hmac.new(salt, code.encode(), hashlib.sha256).hexdigest(),
                "salt": salt, "preset": preset, "grant_seconds": grant,
                "expires": self.clock() + ttl, "attempts": 0}
        self.audit.append("pairing.code_created", "local",
                          {"machine": self.machine_name, "ttl": ttl,
                           "preset": preset, "grant_seconds": grant})
        # In production this code is shown as QR + digits on the local screen.
        return {"code": code, "machine_name": self.machine_name,
                "expires_in": ttl, "preset": preset, "grant_seconds": grant}

    def confirm(self, code: str, device_name: str, preset: str | None = None,
                confirm_machine_name: str = "",
                public_key: str | None = None) -> dict:
        if not isinstance(device_name, str) or not device_name.strip() \
                or len(device_name) > 128:
            raise DonkeyLinkError("bad device name / 设备名无效")
        with self._lock:
            pending = self._pending
            if not pending:
                raise DonkeyLinkError("no pending pairing code / 无待配对码")
            if self.clock() > pending["expires"]:
                self._pending = None
                raise DonkeyLinkError("pairing code expired / 配对码已过期")
            # Count every confirm attempt against a live code, whatever
            # fails first, so probing machine name / preset is not free.
            pending["attempts"] += 1
            if pending["attempts"] > self.max_attempts:
                self._pending = None
                self.audit.append("pairing.locked", device_name, {})
                raise DonkeyLinkError("too many attempts / 尝试次数过多")
            if preset is not None and preset != pending["preset"]:
                self.audit.append("pairing.preset_escalation_blocked",
                                  device_name,
                                  {"requested": str(preset)[:32],
                                   "bound": pending["preset"]})
                raise PermissionDenied(
                    "preset is set locally and cannot be raised / "
                    "权限由本地设定，不能在配对时提升")
            if confirm_machine_name != self.machine_name:
                raise DonkeyLinkError("machine name mismatch / 机器名不一致")
            digest = hmac.new(pending["salt"], str(code).encode(),
                              hashlib.sha256).hexdigest()
            if not secrets.compare_digest(digest, pending["code_hmac"]):
                self.audit.append("pairing.failed", device_name, {})
                raise DonkeyLinkError("wrong pairing code / 配对码错误")
            bound_preset = pending["preset"]
            grant = pending.get("grant_seconds")
            self._pending = None  # single use
            token = secrets.token_urlsafe(32)
            device = Device(
                device_id=uuid.uuid4().hex, name=device_name,
                preset=bound_preset, token_hash=_sha256_text(token),
                expires_at=(self.clock() + grant) if grant else None,
                public_key=public_key)
            self.devices[device.device_id] = device
        self._changed()
        self.audit.append("pairing.confirmed", device_name,
                          {"device_id": device.device_id, "preset": bound_preset,
                           "expires_at": device.expires_at})
        return {"device_id": device.device_id, "token": token,
                "preset": bound_preset, "scopes": sorted(device.scopes),
                "expires_at": device.expires_at}

    def authenticate(self, token: str) -> Device | None:
        if not isinstance(token, str) or not token:
            return None
        digest = _sha256_text(token)
        with self._lock:
            devices = list(self.devices.values())
        for device in devices:
            if not device.revoked and secrets.compare_digest(digest, device.token_hash):
                if device.expires_at is not None \
                        and self.clock() > device.expires_at:
                    # Expired grant: token is dead everywhere at once.
                    with self._lock:
                        device.revoked = True
                    self.audit.append("device.grant_expired", device.name,
                                      {"device_id": device.device_id})
                    self._changed()
                    return None
                return device
        return None

    def revoke(self, device_id: str, actor: str) -> bool:
        with self._lock:
            device = self.devices.get(device_id)
            if not device:
                return False
            device.revoked = True
        self._changed()
        self.audit.append("device.revoked", actor, {"device_id": device_id})
        return True

    def revoke_all(self, actor: str) -> int:
        """Lost phone / stolen PC: kill every token + pending code.
        设备丢了：一键撤销全部，旧令牌立刻作废。"""
        with self._lock:
            count = 0
            for device in self.devices.values():
                if not device.revoked:
                    device.revoked = True
                    count += 1
            self._pending = None
        self._changed()
        self.audit.append("device.revoke_all", actor, {"revoked": count})
        return count


# ---------------------------------------------------------------- files
class FileGateway:
    """Allowlisted workspace only; canonicalize + anti-escape (incl. symlinks).
    只许白名单工作区；防 ../ 与符号链接逃逸。No delete operation in MVP.
    """

    def __init__(self, root: Path, max_read_bytes: int = 1_000_000,
                 max_write_bytes: int = 1_000_000):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_read_bytes = max_read_bytes
        self.max_write_bytes = max_write_bytes

    def resolve(self, rel: str) -> Path:
        if not isinstance(rel, str) or not rel or "\x00" in rel or len(rel) > 1024:
            raise DonkeyLinkError("bad path / 路径无效")
        # Reject Windows drive/ADS syntax on every platform so a path that
        # is harmless on POSIX cannot become an escape on Windows.
        if ":" in rel or rel.startswith(("\\\\", "//")):
            raise PermissionDenied("bad path / 路径无效")
        for part in re.split(r"[/\\]", rel):
            if part.endswith((" ", ".")) and part not in (".", ".."):
                raise PermissionDenied("bad path / 路径无效")
        candidate = (self.root / rel).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise PermissionDenied("path escapes workspace / 路径逃逸工作区")
        return candidate

    def list(self, rel: str = ".") -> list[dict]:
        target = self.resolve(rel)
        if not target.is_dir():
            raise DonkeyLinkError("not a directory / 不是目录")
        out = []
        for child in sorted(target.iterdir(), key=lambda p: p.name)[:5000]:
            try:
                st = child.lstat()  # never follow: no outside metadata leak
            except OSError:
                continue
            is_link = stat_mod.S_ISLNK(st.st_mode)
            out.append({"name": child.name,
                        "is_dir": stat_mod.S_ISDIR(st.st_mode),
                        "is_symlink": is_link,
                        "size": st.st_size if stat_mod.S_ISREG(st.st_mode) else None})
        return out

    def read(self, rel: str) -> str:
        target = self.resolve(rel)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError:
            raise DonkeyLinkError("not a file / 不是文件")
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat_mod.S_ISREG(st.st_mode):
                raise DonkeyLinkError("not a file / 不是文件")
            if st.st_size > self.max_read_bytes:
                raise DonkeyLinkError("file too large / 文件过大")
            data = fh.read(self.max_read_bytes + 1)
        if len(data) > self.max_read_bytes:
            raise DonkeyLinkError("file too large / 文件过大")
        return data.decode("utf-8", errors="replace")

    def write(self, rel: str, content: str, overwrite_approved: bool = False,
              expected_sha256: str | None = None) -> dict:
        if not isinstance(content, str):
            raise DonkeyLinkError("content must be text / 内容须为文本")
        data = content.encode("utf-8")
        if len(data) > self.max_write_bytes:
            raise DonkeyLinkError("content too large / 内容过大")
        target = self.resolve(rel)
        if target == self.root or target.is_dir():
            raise DonkeyLinkError("not a file / 不是文件")
        existed = target.exists() or target.is_symlink()
        if expected_sha256 is not None:
            # Optimistic concurrency: both sides edited -> conflict,
            # never a silent overwrite. / 双边改同一文件报冲突，不悄悄覆盖。
            if not existed:
                raise DonkeyLinkError(
                    "file conflict: expected existing file / 文件冲突")
            current = hashlib.sha256(
                self.read(rel).encode("utf-8")).hexdigest()
            if not secrets.compare_digest(current,
                                          str(expected_sha256).lower()):
                raise DonkeyLinkError(
                    "file conflict: changed since you read it / "
                    "文件已被改动，请重新读取")
        if existed and not overwrite_approved:
            raise PermissionDenied(
                "overwrite needs approval / 覆盖已有文件须批准")
        target.parent.mkdir(parents=True, exist_ok=True)
        # Re-check after mkdir in case a symlink appeared meanwhile.
        if self.resolve(rel) != target:
            raise PermissionDenied("path escapes workspace / 路径逃逸工作区")
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        flags |= os.O_TRUNC if overwrite_approved else os.O_EXCL
        try:
            fd = os.open(target, flags, 0o600)
        except FileExistsError:
            raise PermissionDenied(
                "overwrite needs approval / 覆盖已有文件须批准")
        except OSError as exc:
            raise DonkeyLinkError(f"write failed / 写入失败: {exc.strerror or exc}")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return {"path": rel, "bytes": len(data), "overwrote": existed}

    def search(self, query: str, limit: int = 50) -> list[dict]:
        if not isinstance(query, str) or not query or len(query) > 256:
            raise DonkeyLinkError("bad query / 查询无效")
        limit = min(max(int(limit), 1), 200)
        hits, scanned = [], 0
        for path in sorted(self.root.rglob("*")):
            if len(hits) >= limit or scanned >= 5000:
                break
            try:
                st = path.lstat()
            except OSError:
                continue
            if not stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode):
                continue  # symlinks skipped entirely: no escape, no dupes
            if st.st_size > self.max_read_bytes:
                continue
            scanned += 1
            try:
                text = self.read(str(path.relative_to(self.root)))
            except DonkeyLinkError:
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
    owner_device_id: str = ""
    status: str = "queued"  # queued|running|done|failed|timeout|cancelled
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    _proc: subprocess.Popen | None = field(default=None, repr=False)
    _cancel_requested: bool = field(default=False, repr=False)


def _program_key(name: str) -> str:
    key = os.path.basename(name).lower()
    return key[:-4] if key.endswith(".exe") else key


class TaskRunner:
    """Allowlisted programs, argv array, never shell. / 白名单程序，绝不拼 shell。

    Programs are resolved to trusted absolute paths at startup; a
    same-named executable inside the workspace (``./python``) is rejected.
    NOTE: allowlisting an interpreter = arbitrary code as the local user.
    """

    MAX_TIMEOUT = 300.0
    MAX_CONCURRENT = 4
    MAX_RETAINED = 200

    def __init__(self, workspace: Path, allowlist=("python3", "python", "echo"),
                 max_output: int = 64_000):
        self.workspace = Path(workspace).resolve()
        self.max_output = max_output
        self.tasks: dict[str, Task] = {}
        self._idem: dict[tuple[str, str], str] = {}
        self._lock = threading.Lock()
        self._trusted: dict[str, set[str]] = {}
        for name in allowlist:
            key = _program_key(name)
            paths = set()
            found = shutil.which(name)
            if found:
                paths.add(str(Path(found).resolve()))
            if key in ("python", "python3") and sys.executable:
                paths.add(str(Path(sys.executable).resolve()))
            if paths:
                self._trusted[key] = paths
        self.allowlist = set(self._trusted)

    def _resolve_program(self, argv0: str) -> str:
        key = _program_key(argv0)
        trusted = self._trusted.get(key)
        if not trusted:
            raise PermissionDenied(
                f"program not allowlisted / 程序不在白名单: {key}")
        if "/" in argv0 or "\\" in argv0:
            candidate = Path(argv0)
            if not candidate.is_absolute():
                candidate = self.workspace / candidate
            if str(candidate.resolve()) not in trusted:
                raise PermissionDenied(
                    "program path not trusted / 程序路径不可信: "
                    "same-named workspace executable rejected")
            return str(candidate.resolve())
        return sorted(trusted)[0]

    def submit(self, argv: list[str], timeout: float = 30,
               idempotency_key: str | None = None,
               owner_device_id: str = "") -> Task:
        if not isinstance(argv, list) or not argv or len(argv) > 64 \
                or not all(isinstance(a, str) and len(a) <= 4096 for a in argv):
            raise DonkeyLinkError("argv must be a non-empty string list")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
                or not (0 < float(timeout) <= self.MAX_TIMEOUT):
            raise DonkeyLinkError(
                f"timeout must be 0-{self.MAX_TIMEOUT:.0f}s / 超时范围无效")
        program = self._resolve_program(argv[0])
        with self._lock:
            idem_key = (owner_device_id, idempotency_key) if idempotency_key else None
            if idem_key and idem_key in self._idem:
                return self.tasks[self._idem[idem_key]]
            active = sum(1 for t in self.tasks.values()
                          if t.status in ("queued", "running"))
            if active >= self.MAX_CONCURRENT:
                raise DonkeyLinkError("too many concurrent tasks / 并发任务过多")
            task = Task(task_id=uuid.uuid4().hex, argv=[program, *argv[1:]],
                        owner_device_id=owner_device_id)
            self.tasks[task.task_id] = task
            if idem_key:
                self._idem[idem_key] = task.task_id
            self._prune_locked()
        thread = threading.Thread(target=self._run, args=(task, float(timeout)),
                                  daemon=True)
        thread.start()
        return task

    def _prune_locked(self) -> None:
        finished = [t for t in self.tasks.values()
                    if t.status not in ("queued", "running")]
        excess = len(self.tasks) - self.MAX_RETAINED
        for task in finished[:max(excess, 0)]:
            self.tasks.pop(task.task_id, None)
            self._idem = {k: v for k, v in self._idem.items()
                          if v != task.task_id}

    @staticmethod
    def _kill_tree(proc: subprocess.Popen) -> None:
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except OSError:
                pass

    def _drain(self, pipe, task: Task, attr: str) -> None:
        chunks, total = [], 0
        try:
            while True:
                chunk = pipe.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                if total <= self.max_output:
                    chunks.append(chunk)
                elif task._proc and task._proc.poll() is None \
                        and total > self.max_output * 4:
                    self._kill_tree(task._proc)  # output flood: stop it
        except (OSError, ValueError):
            pass
        setattr(task, attr, "".join(chunks)[: self.max_output])

    def _run(self, task: Task, timeout: float) -> None:
        if task._cancel_requested:
            task.status = "cancelled"
            return
        task.status = "running"
        # Minimal environment: never hand the task our secrets.
        env = {k: os.environ[k] for k in
               ("PATH", "LANG", "LC_ALL", "SystemRoot", "TEMP", "TMP")
               if k in os.environ}
        env["PYTHONNOUSERSITE"] = "1"
        try:
            task._proc = subprocess.Popen(
                task.argv, cwd=str(self.workspace), shell=False, env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                start_new_session=(os.name == "posix"))
        except OSError as exc:
            task.status = "cancelled" if task._cancel_requested else "failed"
            task.stderr = str(exc)[: self.max_output]
            return
        drains = [threading.Thread(target=self._drain,
                                    args=(task._proc.stdout, task, "stdout"),
                                    daemon=True),
                  threading.Thread(target=self._drain,
                                    args=(task._proc.stderr, task, "stderr"),
                                    daemon=True)]
        for drain in drains:
            drain.start()
        if task._cancel_requested:
            self._kill_tree(task._proc)
        timed_out = False
        try:
            task.returncode = task._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_tree(task._proc)
            task.returncode = task._proc.wait()
        for drain in drains:
            drain.join(timeout=2)
        for pipe in (task._proc.stdout, task._proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass
        if task._cancel_requested:
            task.status = "cancelled"
        elif timed_out:
            task.status = "timeout"
        else:
            task.status = "done" if task.returncode == 0 else "failed"

    def get(self, task_id: str) -> Task:
        task = self.tasks.get(task_id)
        if not task:
            raise DonkeyLinkError("unknown task / 未知任务")
        return task

    def cancel(self, task_id: str) -> Task:
        task = self.get(task_id)
        if task.status in ("queued", "running"):
            task._cancel_requested = True
            if task._proc and task._proc.poll() is None:
                self._kill_tree(task._proc)
            else:
                task.status = "cancelled"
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
    Handler identity is pinned too: swapping the handler under the same
    definition is a rug pull.
    """

    def __init__(self, audit: AuditLog):
        self.audit = audit
        self._tools: dict[str, dict] = {}
        self._lock = threading.Lock()

    @staticmethod
    def definition_hash(name: str, description: str, input_schema: dict) -> str:
        return _sha256_text(_canonical(
            {"name": name, "description": description, "inputSchema": input_schema}))

    def register(self, name: str, description: str, input_schema: dict, handler) -> dict:
        if not isinstance(name, str) or not name or len(name) > 128 \
                or not isinstance(description, str) \
                or not isinstance(input_schema, dict) or not callable(handler):
            raise DonkeyLinkError("bad tool registration / 工具注册无效")
        schema = copy.deepcopy(input_schema)
        digest = self.definition_hash(name, description, schema)
        with self._lock:
            existing = self._tools.get(name)
            if existing and (existing["hash"] != digest
                             or existing["handler"] is not handler):
                existing["quarantined"] = True
                self.audit.append("mcp.rug_pull", "local",
                                  {"tool": name, "old": existing["hash"][:12],
                                   "new": digest[:12]})
                raise RugPullAlert(
                    f"tool definition/handler changed, quarantined / "
                    f"工具变脸已隔离: {name}")
            if existing:
                return {"name": name, "hash": digest}
            self._tools[name] = {"name": name, "description": description,
                                 "inputSchema": schema, "hash": digest,
                                 "handler": handler, "quarantined": False}
        self.audit.append("mcp.registered", "local",
                          {"tool": name, "hash": digest[:12]})
        return {"name": name, "hash": digest}

    def list_tools(self) -> list[dict]:
        with self._lock:
            tools = list(self._tools.values())
        return [{"name": t["name"], "description": t["description"],
                 "inputSchema": copy.deepcopy(t["inputSchema"]),
                 "hash": t["hash"], "quarantined": t["quarantined"]}
                for t in tools]

    def call(self, name: str, arguments: dict | None = None):
        if arguments is not None and not isinstance(arguments, dict):
            raise DonkeyLinkError("arguments must be an object / 参数须为对象")
        with self._lock:
            tool = self._tools.get(name)
            if not tool:
                raise DonkeyLinkError(f"unknown tool / 未知工具: {name}")
            if tool["quarantined"]:
                raise RugPullAlert(f"tool quarantined / 工具已隔离: {name}")
            handler = tool["handler"]
        try:
            return handler(copy.deepcopy(arguments or {}))
        except DonkeyLinkError:
            raise
        except Exception:
            # Do not leak handler internals (paths, secrets) to the caller.
            raise DonkeyLinkError(f"tool failed / 工具执行失败: {name}")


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
        raw_services = services if services is not None else dict(DEFAULT_SERVICES)
        self.services = {}
        for name, port in raw_services.items():
            if not isinstance(name, str) or isinstance(port, bool) \
                    or not isinstance(port, int) or not (1 <= port <= 65535):
                raise DonkeyLinkError(f"bad service port / 服务端口无效: {name}")
            self.services[name] = port
        self.frozen = False  # kill switch / 紧急冻结
        # Five safeguards / 五道保险
        self.recovery = RecoveryCodes()
        self.rate_limiter = RateLimiter(capacity=600, refill_per_second=10.0)
        self.relay_quota = RelayQuota()
        self.approvals = ApprovalGate()
        self.offline_queue = OfflineQueue()
        self.reconnect = ReconnectPolicy()
        self.watchdog = Watchdog()
        self.updates = UpdateManager(current_version="0.1.0")
        self.resource_caps = ResourceCaps().validate()

    # -- auth helpers
    def device(self, token: str) -> Device:
        device = self.pairing.authenticate(token)
        if not device:
            raise PermissionDenied("invalid or revoked token / 令牌无效或已撤销")
        return device

    def authorize(self, token: str, scope: str) -> Device:
        device = self.device(token)
        if not self.rate_limiter.allow(device.device_id):
            raise PermissionDenied("rate limited / 请求过快，已限速")
        if self.frozen and scope not in FROZEN_ALLOWED:
            raise PermissionDenied("agent frozen (kill switch) / 已冻结")
        if scope not in device.scopes:
            self.audit.append("permission.denied", device.name, {"scope": scope})
            raise PermissionDenied(f"missing scope / 缺权限: {scope}")
        return device

    def kill_switch(self, on: bool = True) -> None:
        self.frozen = bool(on)
        self.audit.append("kill_switch", "local", {"on": self.frozen})

    def _own_task(self, device: Device, task_id: str) -> Task:
        task = self.tasks.get(task_id)
        if task.owner_device_id != device.device_id \
                and "device.revoke" not in device.scopes:
            raise PermissionDenied("task belongs to another device / 任务不属于此设备")
        return task

    # -- operations (each checks scope + audits)
    def status(self, token: str) -> dict:
        device = self.authorize(token, "status.read")
        return {"machine_name": self.machine_name, "frozen": self.frozen,
                "device": device.name, "preset": device.preset,
                "preset_label": PRESET_LABELS[device.preset],
                "scopes": sorted(device.scopes),
                "grant_expires_at": device.expires_at,
                "recovery_codes_remaining": self.recovery.remaining,
                "offline_queue_pending": self.offline_queue.pending_count(),
                "update": self.updates.state()}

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
                   overwrite_approved: bool = False,
                   expected_sha256: str | None = None) -> dict:
        device = self.authorize(token, "file.write")
        result = self.files.write(path, content, overwrite_approved,
                                  expected_sha256=expected_sha256)
        self.audit.append("file.write", device.name,
                          {"path": path, "bytes": result["bytes"]})
        return result

    def task_submit(self, token: str, argv: list[str], timeout: float = 30,
                    idempotency_key: str | None = None) -> dict:
        device = self.authorize(token, "task.run")
        task = self.tasks.submit(argv, timeout, idempotency_key,
                                 owner_device_id=device.device_id)
        self.audit.append("task.submit", device.name,
                          {"task_id": task.task_id,
                           "program": _program_key(argv[0])})
        return {"task_id": task.task_id, "status": task.status}

    def task_get(self, token: str, task_id: str) -> dict:
        device = self.authorize(token, "task.run")
        t = self._own_task(device, task_id)
        return {"task_id": t.task_id, "status": t.status,
                "returncode": t.returncode, "stdout": t.stdout, "stderr": t.stderr}

    def task_cancel(self, token: str, task_id: str) -> dict:
        device = self.authorize(token, "task.cancel")
        t = self._own_task(device, task_id)
        t = self.tasks.cancel(t.task_id)
        self.audit.append("task.cancel", device.name, {"task_id": task_id})
        return {"task_id": t.task_id, "status": t.status}

    def service_health(self, token: str) -> dict:
        self.authorize(token, "service.health")
        out = {}
        for name, port in self.services.items():
            sock = socket.socket()
            sock.settimeout(0.25)
            try:
                out[name] = sock.connect_ex(("127.0.0.1", port)) == 0
            finally:
                sock.close()
        return out

    def mcp_list(self, token: str):
        self.authorize(token, "mcp.list")
        return self.mcp.list_tools()

    def mcp_call(self, token: str, name: str, arguments: dict | None = None):
        device = self.authorize(token, "mcp.call")
        self.audit.append("mcp.call", device.name, {"tool": str(name)[:128]})
        return self.mcp.call(name, arguments)

    def audit_entries(self, token: str):
        self.authorize(token, "audit.read")
        return copy.deepcopy(self.audit.entries)

    def revoke_device(self, token: str, device_id: str) -> dict:
        device = self.authorize(token, "device.revoke")
        if not self.pairing.revoke(device_id, device.name):
            raise DonkeyLinkError("unknown device / 未知设备")
        return {"revoked": device_id}

    # -- safeguards: recovery / revoke-all / diagnostics / 五道保险
    def create_recovery_codes(self, token: str, count: int = 8) -> dict:
        device = self.authorize(token, "device.revoke")
        codes = self.recovery.generate(count)
        # Codes themselves are never audited. / 恢复码本身绝不进审计。
        self.audit.append("recovery.codes_created", device.name,
                          {"count": len(codes)})
        return {"codes": codes,
                "warning": "Shown once. Store offline. No support reset "
                           "exists. / 只显示一次，离线保存；没有客服重置。"}

    def use_recovery_code(self, code: str) -> dict:
        """Lost-device path: one code revokes everything and freezes."""
        if not self.recovery.verify_and_consume(code):
            self.audit.append("recovery.failed", "recovery",
                              {"locked": self.recovery.locked})
            raise PermissionDenied("bad recovery code / 恢复码无效")
        revoked = self.pairing.revoke_all("recovery")
        self.kill_switch(True)
        self.audit.append("recovery.used", "recovery", {"revoked": revoked})
        return {"revoked": revoked, "frozen": True,
                "next": "Re-pair from the local screen. / 在本地屏幕重新配对。"}

    def revoke_all_devices(self, token: str) -> dict:
        device = self.authorize(token, "device.revoke")
        return {"revoked": self.pairing.revoke_all(device.name)}

    def make_diagnostic_bundle(self, token: str) -> dict:
        self.authorize(token, "audit.read")
        return diagnostic_bundle(
            {"machine_name": self.machine_name, "frozen": self.frozen,
             "update": self.updates.state(),
             "queue_pending": self.offline_queue.pending_count()},
            self.audit.entries)
