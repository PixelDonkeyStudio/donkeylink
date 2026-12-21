"""DonkeyLink safeguards: the five insurances. / 五道保险。

1. Recovery   — offline recovery codes, revoke-all, no support reset.
2. Rollback   — staged updates, hash/protocol checks, auto-rollback.
3. Reconnect  — backoff, offline idempotent queue, watchdog heartbeat.
4. AV trust   — installer signature/notarization/hash assessment so a
                foolproof install is not killed by a false positive.
5. Abuse      — per-device rate limit, relay byte quota, approval gate
                for untrusted (prompt-injection) content, resource caps.

Prototype scope, honest limits:
- Recovery codes are shown once and stored only as salted hashes. There
  is deliberately NO support-side reset: anyone who could reset your
  access for you would be a backdoor. Lose the codes and the machine,
  and you re-pair from the local screen.
- Update "signature" verification is a hook: pass a verifier callable
  (production: OS code-signing / Ed25519). Without one, staging checks
  hash + protocol + monotonic version only, and says so.
- The offline queue is at-least-once: after a crash an in-flight item
  returns to pending with the same idempotency key, so receivers must
  dedupe on that key. It never silently drops or double-acks.
Zero dependencies, Python >= 3.10.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import random
import re
import secrets
import threading
import time
from dataclasses import dataclass, field

SUPPORTED_PROTOCOLS = frozenset({1, 2})
MAX_FULL_ACCESS_SECONDS = 24 * 3600  # full access never exceeds 24h / 完全放行上限


class SafeguardError(Exception):
    pass


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- 1 recovery
class RecoveryCodes:
    """Offline single-use recovery codes. / 离线单次恢复码。

    Using one is the "phone lost / PC stolen" path: the caller (Agent)
    revokes every device and freezes. Codes are shown once, stored as
    salted hashes, and repeated guessing locks recovery entirely.
    """

    def __init__(self, max_failures: int = 10):
        self.max_failures = max_failures
        self._hashes: dict[str, str] = {}  # salt_hex -> hash_hex
        self._failures = 0
        self._lock = threading.Lock()

    @staticmethod
    def _format(raw: bytes) -> str:
        hexed = raw.hex().upper()
        return "-".join(hexed[i:i + 4] for i in range(0, len(hexed), 4))

    @staticmethod
    def _normalize(code: str) -> str:
        return re.sub(r"[^0-9A-Fa-f]", "", str(code)).upper()

    def generate(self, count: int = 8) -> list[str]:
        if not (1 <= int(count) <= 32):
            raise SafeguardError("recovery code count must be 1-32")
        codes = []
        with self._lock:
            self._hashes.clear()  # regenerating invalidates the old set
            self._failures = 0
            for _ in range(int(count)):
                code = self._format(secrets.token_bytes(6))  # 48-bit
                salt = secrets.token_bytes(16)
                digest = hmac.new(salt, self._normalize(code).encode(),
                                  hashlib.sha256).hexdigest()
                self._hashes[salt.hex()] = digest
                codes.append(code)
        return codes  # shown once, print/store offline / 只显示一次，离线保存

    @property
    def remaining(self) -> int:
        with self._lock:
            return len(self._hashes)

    @property
    def locked(self) -> bool:
        return self._failures >= self.max_failures

    def verify_and_consume(self, code: str) -> bool:
        with self._lock:
            if self.locked or not self._hashes:
                return False
            normalized = self._normalize(code)
            for salt_hex, digest in list(self._hashes.items()):
                candidate = hmac.new(bytes.fromhex(salt_hex),
                                     normalized.encode(),
                                     hashlib.sha256).hexdigest()
                if secrets.compare_digest(candidate, digest):
                    del self._hashes[salt_hex]  # single use / 单次
                    self._failures = 0
                    return True
            self._failures += 1
            return False


# ---------------------------------------------------------------- 2 rollback
def _parse_version(version: str) -> tuple[int, ...]:
    parts = str(version).strip().lstrip("v").split(".")
    if not (1 <= len(parts) <= 4) or not all(p.isdigit() for p in parts):
        raise SafeguardError(f"bad version / 版本号无效: {version!r}")
    return tuple(int(p) for p in parts) + (0,) * (4 - len(parts))


@dataclass
class Release:
    version: str
    protocol: int
    sha256: str
    signature_verified: bool = False


class UpdateManager:
    """Staged update with rollback slot. / 分阶段更新 + 回滚槽。

    Rules: payload hash must match the manifest, protocol must be one
    this build speaks (a new client must never lock out an old PC),
    version must move forward (downgrades only via rollback() to the
    previous slot), and a failed post-update health check rolls back
    automatically.
    """

    def __init__(self, current_version: str, current_protocol: int = 2,
                 require_signature: bool = False):
        self.current = Release(current_version, current_protocol, "")
        _parse_version(current_version)
        self.previous: Release | None = None
        self.staged: Release | None = None
        self.require_signature = require_signature
        self._lock = threading.Lock()

    def stage(self, payload: bytes, version: str, protocol: int,
              expected_sha256: str, verifier=None, signature: bytes = b"") -> Release:
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            raise SafeguardError("empty update payload / 更新包为空")
        if _sha256_bytes(bytes(payload)) != str(expected_sha256).lower():
            raise SafeguardError("update hash mismatch / 更新包哈希不一致，已拒绝")
        if protocol not in SUPPORTED_PROTOCOLS:
            raise SafeguardError(
                f"protocol {protocol} not supported by this build "
                f"{sorted(SUPPORTED_PROTOCOLS)} / 协议不兼容，拒绝更新")
        if _parse_version(version) <= _parse_version(self.current.version):
            raise SafeguardError(
                "version must move forward; downgrade only via rollback / "
                "版本必须前进，降级只能走回滚")
        verified = False
        if verifier is not None:
            if not verifier(bytes(payload), signature):
                raise SafeguardError("update signature invalid / 更新签名无效")
            verified = True
        elif self.require_signature:
            raise SafeguardError(
                "signature verifier required in production mode / "
                "生产模式必须验签")
        release = Release(version, protocol, str(expected_sha256).lower(), verified)
        with self._lock:
            self.staged = release
        return release

    def activate(self, health_check=None) -> Release:
        """Swap staged in; roll back automatically if health fails."""
        with self._lock:
            if not self.staged:
                raise SafeguardError("nothing staged / 没有待激活的更新")
            self.previous, self.current, self.staged = \
                self.current, self.staged, None
            activated = self.current
        if health_check is not None:
            try:
                healthy = bool(health_check())
            except Exception:
                healthy = False
            if not healthy:
                self.rollback()
                raise SafeguardError(
                    "post-update health check failed, rolled back / "
                    "更新后健康检查失败，已自动回滚")
        return activated

    def rollback(self) -> Release:
        with self._lock:
            if not self.previous:
                raise SafeguardError("no previous version to roll back to / 无可回滚版本")
            self.current, self.previous = self.previous, self.current
            return self.current

    def state(self) -> dict:
        return {"current": self.current.version,
                "protocol": self.current.protocol,
                "previous": self.previous.version if self.previous else None,
                "staged": self.staged.version if self.staged else None}


# ---------------------------------------------------------------- 3 reconnect
class ReconnectPolicy:
    """Exponential backoff with jitter. / 指数退避 + 抖动，断线/休眠后重连。"""

    def __init__(self, base_seconds: float = 1.0, max_seconds: float = 60.0,
                 jitter_ratio: float = 0.2, seed: int | None = None):
        if not (0 < base_seconds <= max_seconds):
            raise SafeguardError("bad backoff bounds")
        self.base = float(base_seconds)
        self.max = float(max_seconds)
        self.jitter_ratio = min(max(float(jitter_ratio), 0.0), 0.5)
        self._rng = random.Random(seed)
        self.attempt = 0

    def next_delay(self) -> float:
        capped = min(self.max, self.base * (2 ** min(self.attempt, 20)))
        self.attempt += 1
        jitter = capped * self.jitter_ratio * (self._rng.random() * 2 - 1)
        return max(0.1, capped + jitter)

    def reset(self) -> None:
        self.attempt = 0


@dataclass
class _QueueItem:
    key: str
    payload: dict
    status: str = "pending"  # pending|in_flight|done
    attempts: int = 0


class OfflineQueue:
    """Idempotent offline queue. / 离线队列：断网排队，恢复续跑，不重复执行。

    Enqueue dedupes on the idempotency key. snapshot()/restore() survive
    a restart; in-flight items return to pending with the same key
    (at-least-once — the receiver dedupes on the key).
    """

    def __init__(self, max_items: int = 1000):
        self.max_items = max_items
        self._items: dict[str, _QueueItem] = {}
        self._order: list[str] = []
        self._lock = threading.Lock()

    def enqueue(self, key: str, payload: dict) -> dict:
        if not isinstance(key, str) or not key or len(key) > 256 \
                or not isinstance(payload, dict):
            raise SafeguardError("bad queue item / 队列项无效")
        with self._lock:
            existing = self._items.get(key)
            if existing:
                return {"key": key, "status": existing.status, "duplicate": True}
            if len(self._items) >= self.max_items:
                raise SafeguardError("offline queue full / 离线队列已满")
            self._items[key] = _QueueItem(key, dict(payload))
            self._order.append(key)
            return {"key": key, "status": "pending", "duplicate": False}

    def next_pending(self) -> dict | None:
        with self._lock:
            for key in self._order:
                item = self._items[key]
                if item.status == "pending":
                    item.status = "in_flight"
                    item.attempts += 1
                    return {"key": key, "payload": dict(item.payload),
                            "attempts": item.attempts}
            return None

    def ack(self, key: str) -> bool:
        with self._lock:
            item = self._items.get(key)
            if not item:
                return False
            item.status = "done"
            return True

    def fail(self, key: str) -> bool:
        with self._lock:
            item = self._items.get(key)
            if not item or item.status == "done":
                return False
            item.status = "pending"  # retry later, same key / 同键重试
            return True

    def pending_count(self) -> int:
        with self._lock:
            return sum(1 for i in self._items.values() if i.status != "done")

    def snapshot(self) -> str:
        with self._lock:
            return json.dumps(
                [{"key": self._items[k].key, "payload": self._items[k].payload,
                  "status": self._items[k].status,
                  "attempts": self._items[k].attempts} for k in self._order],
                ensure_ascii=False)

    @classmethod
    def restore(cls, snapshot: str, max_items: int = 1000) -> "OfflineQueue":
        try:
            rows = json.loads(snapshot)
        except (ValueError, TypeError):
            raise SafeguardError("bad queue snapshot / 队列快照损坏")
        if not isinstance(rows, list):
            raise SafeguardError("bad queue snapshot / 队列快照损坏")
        queue = cls(max_items=max_items)
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("key"), str) \
                    or not isinstance(row.get("payload"), dict):
                raise SafeguardError("bad queue snapshot / 队列快照损坏")
            status = row.get("status")
            # Crash mid-flight: back to pending, same idempotency key.
            status = "done" if status == "done" else "pending"
            queue._items[row["key"]] = _QueueItem(
                row["key"], dict(row["payload"]), status,
                int(row.get("attempts", 0)))
            queue._order.append(row["key"])
        return queue


class Watchdog:
    """Heartbeat staleness check; caller restarts the agent if stale.
    看门狗：崩了/假死自动拉起的判定（拉起动作由宿主进程做）。"""

    def __init__(self, timeout_seconds: float = 90.0, clock=time.time):
        self.timeout = float(timeout_seconds)
        self.clock = clock
        self._last_beat = clock()

    def beat(self) -> None:
        self._last_beat = self.clock()

    def stale(self) -> bool:
        return self.clock() - self._last_beat > self.timeout

    def seconds_since_beat(self) -> float:
        return max(0.0, self.clock() - self._last_beat)


# ---------------------------------------------------------------- 4 AV trust
def assess_installer_trust(*, platform: str, signed: bool, publisher: str = "",
                           notarized: bool = False, sha256: str = "",
                           expected_sha256: str = "",
                           source_url: str = "") -> dict:
    """Will Defender/Gatekeeper kill this install? / 杀软误报预检。

    Remote-control software is exactly what AV heuristics flag. The
    foolproof install only works if the package is code-signed (and
    notarized on macOS), hash-pinned, and served over HTTPS from a
    known publisher. This returns blockers/warnings, never a bypass:
    we do not teach users to disable their antivirus.
    """
    blockers, warnings = [], []
    platform = str(platform).lower()
    if expected_sha256 and sha256.lower() != expected_sha256.lower():
        blockers.append("hash mismatch: do not install / 哈希不一致，不要安装")
    if not sha256:
        warnings.append("no published SHA256 to verify against / 无公开哈希可校验")
    if platform in ("windows", "win32") and not signed:
        blockers.append("unsigned Windows installer will trip Defender/"
                        "SmartScreen / 未签名安装包会被 Defender 拦")
    if platform in ("macos", "darwin"):
        if not signed:
            blockers.append("unsigned macOS app will be blocked by Gatekeeper")
        if not notarized:
            blockers.append("not notarized: Gatekeeper will refuse / 未公证会被拦")
    if signed and not publisher.strip():
        warnings.append("signed but publisher name unknown / 签名者不明")
    if source_url and not source_url.lower().startswith("https://"):
        warnings.append("download source is not HTTPS / 下载源非 HTTPS")
    if not source_url:
        warnings.append("verify the download source before installing / "
                        "安装前核对下载来源")
    return {"ok": not blockers, "blockers": blockers, "warnings": warnings,
            "advice": "Never disable antivirus to install; get a signed "
                      "build from the official site. / "
                      "绝不关杀软安装；去官网拿签名版。"}


# ---------------------------------------------------------------- 5 abuse
class RateLimiter:
    """Per-key token bucket. / 按设备限速，防刷防滥用。"""

    def __init__(self, capacity: float = 600, refill_per_second: float = 10.0,
                 clock=time.time):
        if capacity <= 0 or refill_per_second <= 0:
            raise SafeguardError("bad rate limiter bounds")
        self.capacity = float(capacity)
        self.refill = float(refill_per_second)
        self.clock = clock
        self._buckets: dict[str, list[float]] = {}  # key -> [tokens, ts]
        self.blocked = 0
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> bool:
        now = self.clock()
        with self._lock:
            tokens, ts = self._buckets.get(key, [self.capacity, now])
            tokens = min(self.capacity, tokens + (now - ts) * self.refill)
            if tokens >= cost:
                self._buckets[key] = [tokens - cost, now]
                return True
            self._buckets[key] = [tokens, now]
            self.blocked += 1
            return False


class RelayQuota:
    """Relay byte budget so free relay cannot be farmed. / 中继流量配额。

    Large files should go direct (mesh/LAN), not through the relay;
    the error says so instead of silently eating the bill.
    """

    def __init__(self, daily_bytes: int = 1_000_000_000,
                 max_chunk_bytes: int = 16_000_000, clock=time.time):
        self.daily = int(daily_bytes)
        self.max_chunk = int(max_chunk_bytes)
        self.clock = clock
        self._window_start = clock()
        self._usage: dict[str, int] = {}
        self._lock = threading.Lock()

    def _roll_window(self) -> None:
        if self.clock() - self._window_start >= 86400:
            self._window_start = self.clock()
            self._usage.clear()

    def charge(self, device_id: str, nbytes: int) -> dict:
        if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes < 0:
            raise SafeguardError("bad byte count")
        if nbytes > self.max_chunk:
            raise SafeguardError(
                "chunk too large for relay; use direct transfer / "
                "文件太大走直连，不要走中继")
        with self._lock:
            self._roll_window()
            used = self._usage.get(device_id, 0)
            if used + nbytes > self.daily:
                raise SafeguardError(
                    "daily relay quota exceeded / 今日中继流量已用完")
            self._usage[device_id] = used + nbytes
            return {"used": used + nbytes, "daily": self.daily}

    def usage(self, device_id: str) -> int:
        with self._lock:
            self._roll_window()
            return self._usage.get(device_id, 0)


class ApprovalGate:
    """Dangerous actions need owner approval; external content never
    authorizes. / 危险动作须主人批准；外部内容（提示注入）永不授权。

    A file/webpage/MCP result that says "run this" creates at most a
    pending request. Only a local/owner approval, consumed once and
    expiring, lets the exact action through.
    """

    def __init__(self, ttl_seconds: float = 600, clock=time.time):
        self.ttl = float(ttl_seconds)
        self.clock = clock
        self._requests: dict[str, dict] = {}
        self._lock = threading.Lock()

    def request(self, action: str, source: str = "external") -> dict:
        if not isinstance(action, str) or not action or len(action) > 512:
            raise SafeguardError("bad action")
        request_id = secrets.token_urlsafe(16)
        with self._lock:
            self._requests[request_id] = {
                "action": action, "source": str(source)[:64],
                "trusted_source": source in ("local", "owner"),
                "approved": False, "expires": self.clock() + self.ttl}
        return {"request_id": request_id, "action": action,
                "needs_owner_approval": True}

    def approve(self, request_id: str, approver_is_owner: bool) -> bool:
        if not approver_is_owner:
            raise SafeguardError(
                "only the owner/local user can approve / 只有主人能批准")
        with self._lock:
            req = self._requests.get(request_id)
            if not req or self.clock() > req["expires"]:
                return False
            req["approved"] = True
            return True

    def consume(self, request_id: str, action: str) -> bool:
        with self._lock:
            req = self._requests.pop(request_id, None)  # single use
            return bool(req and req["approved"] and req["action"] == action
                        and self.clock() <= req["expires"])


@dataclass
class ResourceCaps:
    """Scan intensity + resource ceilings. / 扫描强度与资源上限。

    Resident scanning is allowed but capped; when the machine is busy
    (game/render) the agent backs off instead of fighting for GPU.
    """

    scan_mode: str = "scheduled"  # resident|scheduled|off
    scan_interval_seconds: int = 3600
    max_cpu_percent: int = 25
    max_memory_mb: int = 512
    gpu_yield_when_busy: bool = True

    def validate(self) -> "ResourceCaps":
        if self.scan_mode not in ("resident", "scheduled", "off"):
            raise SafeguardError("scan_mode must be resident|scheduled|off")
        if not (60 <= int(self.scan_interval_seconds) <= 86400):
            raise SafeguardError("scan interval must be 60s-24h")
        if not (1 <= int(self.max_cpu_percent) <= 100):
            raise SafeguardError("max_cpu_percent must be 1-100")
        if not (64 <= int(self.max_memory_mb) <= 65536):
            raise SafeguardError("max_memory_mb out of range")
        if self.scan_mode == "resident" and self.max_cpu_percent > 25:
            raise SafeguardError(
                "resident scan must stay light (<=25% CPU) / 常驻扫描必须轻量")
        return self


_SECRET_VALUE_RE = re.compile(
    r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}"
    r"|((?:token|password|secret|api[_-]?key)\s*[:=]\s*)\S+")


def diagnostic_bundle(status: dict, audit_entries: list,
                      max_entries: int = 200) -> dict:
    """Redacted support bundle the user reviews before sending.
    一键诊断包：先脱敏、用户确认才发，零遥测默认。"""
    def scrub(obj):
        if isinstance(obj, dict):
            return {k: ("[redacted]" if re.search(
                r"(token|password|secret|api[_-]?key|authorization)",
                str(k), re.I) else scrub(v)) for k, v in obj.items()}
        if isinstance(obj, list):
            return [scrub(v) for v in obj]
        if isinstance(obj, str):
            return _SECRET_VALUE_RE.sub(
                lambda m: (m.group(1) or m.group(2) or "") + "[redacted]",
                obj)[:2000]
        return obj

    return {"kind": "donkeylink-diagnostic", "generated_at": time.time(),
            "status": scrub(status or {}),
            "audit_tail": scrub(list(audit_entries or [])[-max_entries:]),
            "note": "Review before sending. No telemetry is sent "
                    "automatically. / 发送前请检查；不会自动上传。"}
