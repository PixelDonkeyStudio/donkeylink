"""Blind relay + E2E remote access. / 盲中继 + 端到端远程通道。

How remote works (no inbound ports, ever):
  Agent (your PC) --outbound long-poll--> Relay <--HTTPS-- Phone/AI client
The relay is a dumb mailbox: it stores ciphertext envelopes per channel
for a few minutes and cannot read them (X25519 + ChaCha20-Poly1305, see
crypto.py). Pairing starts from a QR code on the local screen carrying
the relay URL, channel, agent public key and a one-time pairing secret;
the preset is still chosen locally and cannot be raised remotely.
After pairing, the bearer token is bound to the device's public key:
a stolen token without the private key is useless over the relay.

Run a relay anywhere:  donkeylink relay --port 8790
or deploy relay_cloudflare/ (Durable Object) and point Settings at it.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .core import Agent, Device, DonkeyLinkError, PermissionDenied
from .crypto import (CryptoError, b64d, b64e, generate_keypair,
                     open_envelope, public_from_private, seal)

PRESET_ORDER = ("readonly", "code", "studio", "owner")
MAX_ENVELOPE_CHARS = 1_600_000
MESSAGE_TTL = 300.0
MAX_QUEUE = 100


class RelayError(DonkeyLinkError):
    pass


# ------------------------------------------------------------- QR payload
def pack_pairing_payload(relay_url: str, channel_id: str, agent_pub: bytes,
                         pair_secret: bytes, code: str, preset: str,
                         machine_name: str, url_form: bool = True) -> str:
    """Compact binary payload so the QR stays scannable (version <=10-M).

    URL form opens the relay's phone page: https://relay/p#<payload>
    The fragment never reaches the relay server. / 片段不发给服务器。
    """
    relay = relay_url.rstrip("/").encode()
    machine = machine_name.encode()[:32]
    channel = b64d(channel_id)
    if len(channel) != 16 or len(agent_pub) != 32 or len(pair_secret) != 16:
        raise RelayError("bad pairing payload fields")
    body = bytearray(b"DL1")
    body.append(0 if url_form else 1)          # flag: relay embedded?
    if not url_form:
        body.append(len(relay))
        body += relay
    body += channel + agent_pub + pair_secret
    body += code.encode().ljust(6, b"0")[:6]
    body.append(PRESET_ORDER.index(preset))
    body.append(len(machine))
    body += machine
    encoded = b64e(bytes(body))
    return f"{relay_url.rstrip('/')}/p#{encoded}" if url_form else encoded


def unpack_pairing_payload(text: str) -> dict:
    text = (text or "").strip()
    relay_url = ""
    if "#" in text:
        base, _, fragment = text.partition("#")
        parsed = urllib.parse.urlparse(base)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise RelayError("bad pairing URL / 配对链接无效")
        relay_url = f"{parsed.scheme}://{parsed.netloc}"
        text = fragment
    raw = b64d(text)
    if len(raw) < 4 or raw[:3] != b"DL1":
        raise RelayError("not a DonkeyLink pairing payload / 不是驴连配对码")
    pos = 3
    embedded = raw[pos]
    pos += 1
    if embedded:
        length = raw[pos]
        pos += 1
        relay_url = raw[pos:pos + length].decode()
        pos += length
    channel, agent_pub, secret = raw[pos:pos + 16], raw[pos + 16:pos + 48], \
        raw[pos + 48:pos + 64]
    pos += 64
    code = raw[pos:pos + 6].decode()
    preset = PRESET_ORDER[raw[pos + 6]]
    machine_len = raw[pos + 7]
    machine = raw[pos + 8:pos + 8 + machine_len].decode(errors="replace")
    if not relay_url:
        raise RelayError("pairing payload has no relay / 配对码缺中继地址")
    return {"relay_url": relay_url.rstrip("/"), "channel_id": b64e(channel),
            "agent_pub": agent_pub, "pair_secret": secret, "code": code,
            "preset": preset, "machine_name": machine}


# ------------------------------------------------------------- relay server
class RelayStore:
    """In-memory blind mailbox. / 内存盲邮箱，只存密文，几分钟过期。"""

    def __init__(self, clock=time.time):
        self.clock = clock
        self._lock = threading.Condition()
        self._channels: dict[str, dict] = {}

    def _channel(self, channel_id: str) -> dict | None:
        channel = self._channels.get(channel_id)
        if channel and self.clock() - channel["touched"] > 7 * 86400:
            del self._channels[channel_id]
            return None
        return channel

    def register(self, channel_id: str, auth_hash: str) -> bool:
        with self._lock:
            channel = self._channel(channel_id)
            if channel is None:
                self._channels[channel_id] = {
                    "auth_hash": auth_hash, "touched": self.clock(),
                    "seq": 0, "agent": [], "client": []}
                return True
            if hmac.compare_digest(channel["auth_hash"], auth_hash):
                channel["touched"] = self.clock()
                return True
            return False

    def check_auth(self, channel_id: str, auth: str) -> bool:
        with self._lock:
            channel = self._channel(channel_id)
            if channel is None or not auth:
                return False
            digest = hashlib.sha256(auth.encode()).hexdigest()
            return hmac.compare_digest(channel["auth_hash"], digest)

    def exists(self, channel_id: str) -> bool:
        with self._lock:
            return self._channel(channel_id) is not None

    def post(self, channel_id: str, box: str, body: str) -> int | None:
        with self._lock:
            channel = self._channel(channel_id)
            if channel is None:
                return None
            self._prune(channel)
            if len(channel[box]) >= MAX_QUEUE:
                return -1
            channel["seq"] += 1
            channel[box].append({"seq": channel["seq"], "ts": self.clock(),
                                  "body": body})
            channel["touched"] = self.clock()
            self._lock.notify_all()
            return channel["seq"]

    def poll(self, channel_id: str, box: str, after: int,
             wait: float) -> list[dict] | None:
        deadline = self.clock() + max(0.0, min(wait, 30.0))
        with self._lock:
            while True:
                channel = self._channel(channel_id)
                if channel is None:
                    return None
                self._prune(channel)
                # Agent ack: messages it has seen are deleted for good.
                if box == "agent":
                    channel["agent"] = [m for m in channel["agent"]
                                        if m["seq"] > after]
                messages = [m for m in channel[box] if m["seq"] > after]
                if messages or self.clock() >= deadline:
                    channel["touched"] = self.clock()
                    return messages[:20]
                self._lock.wait(timeout=max(0.05, deadline - self.clock()))

    def _prune(self, channel: dict) -> None:
        cutoff = self.clock() - MESSAGE_TTL
        for box in ("agent", "client"):
            channel[box] = [m for m in channel[box] if m["ts"] >= cutoff]


def make_relay_server(host: str = "127.0.0.1", port: int = 8790,
                      store: RelayStore | None = None) -> ThreadingHTTPServer:
    store = store or RelayStore()
    post_hits: dict[str, list[float]] = {}
    post_lock = threading.Lock()

    def rate_limited(ip: str) -> bool:
        now = time.time()
        with post_lock:
            hits = [t for t in post_hits.get(ip, []) if now - t < 60]
            hits.append(now)
            post_hits[ip] = hits[-200:]
            return len(hits) > 120

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers",
                             "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self._send(200, {"ok": True})

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > MAX_ENVELOPE_CHARS + 4096:
                raise RelayError("body too large")
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode() or "{}")
            if not isinstance(data, dict):
                raise RelayError("body must be an object")
            return data

        def _auth(self) -> str:
            header = self.headers.get("Authorization", "")
            scheme, _, token = header.partition(" ")
            return token.strip() if scheme.lower() == "bearer" else ""

        @staticmethod
        def _channel_id(path: str) -> str | None:
            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[:2] == ["v1", "channels"] \
                    and parts[3] == "messages":
                cid = urllib.parse.unquote(parts[2])
                if 16 <= len(cid) <= 64 and all(
                        c.isalnum() or c in "-_" for c in cid):
                    return cid
            return None

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/p"):
                from .relay_web import PAGE
                self._send_html(PAGE)
                return
            if parsed.path == "/healthz":
                self._send(200, {"ok": True, "service": "donkeylink-relay"})
                return
            cid = self._channel_id(parsed.path)
            query = urllib.parse.parse_qs(parsed.query)
            box = (query.get("box") or [""])[0]
            if not cid or box not in ("agent", "client"):
                self._send(404, {"error": "not found"})
                return
            if box == "agent" and not store.check_auth(cid, self._auth()):
                self._send(403, {"error": "bad channel auth"})
                return
            try:
                after = int((query.get("after") or ["0"])[0])
                wait = float((query.get("wait") or ["0"])[0])
            except ValueError:
                self._send(400, {"error": "bad query"})
                return
            messages = store.poll(cid, box, after, wait)
            if messages is None:
                self._send(404, {"error": "unknown channel"})
                return
            self._send(200, {"messages": messages})

        def do_POST(self):
            parsed = urllib.parse.urlparse(self.path)
            try:
                body = self._body()
            except Exception as exc:
                self._send(400, {"error": str(exc)})
                return
            if parsed.path == "/v1/channels":
                cid = body.get("channel_id")
                auth_hash = body.get("auth_hash")
                if not isinstance(cid, str) or not (16 <= len(cid) <= 64) \
                        or not isinstance(auth_hash, str) \
                        or len(auth_hash) != 64:
                    self._send(400, {"error": "bad channel registration"})
                    return
                if store.register(cid, auth_hash):
                    self._send(200, {"ok": True})
                else:
                    self._send(409, {"error": "channel owned by another agent"})
                return
            cid = self._channel_id(parsed.path)
            box = body.get("box")
            envelope = body.get("body")
            if not cid or box not in ("agent", "client") \
                    or not isinstance(envelope, str) \
                    or len(envelope) > MAX_ENVELOPE_CHARS:
                self._send(400, {"error": "bad message"})
                return
            if rate_limited(self.client_address[0]):
                self._send(429, {"error": "rate limited"})
                return
            # Only the agent may post responses; clients post requests.
            if box == "client" and not store.check_auth(cid, self._auth()):
                self._send(403, {"error": "bad channel auth"})
                return
            seq = store.post(cid, box, envelope)
            if seq is None:
                self._send(404, {"error": "unknown channel"})
            elif seq < 0:
                self._send(429, {"error": "mailbox full"})
            else:
                self._send(200, {"ok": True, "seq": seq})

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = os.name != "nt"

    return Server((host, port), Handler)


# ------------------------------------------------------------- transport
class RelayTransport:
    def __init__(self, relay_url: str, channel_id: str):
        self.relay_url = relay_url.rstrip("/")
        self.channel_id = channel_id

    def _request(self, method: str, path: str, body: dict | None = None,
                 auth: str = "", timeout: float = 35.0) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.relay_url + path, data=data, method=method,
            headers={"Content-Type": "application/json",
                     # Cloudflare rejects Python-urllib's default UA
                     # (403 / error 1010); identify the client honestly.
                     "User-Agent": "DonkeyLink/0.4.0",
                     **({"Authorization": f"Bearer {auth}"} if auth else {})})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode(errors="replace")[:200]
            except (http.client.HTTPException, OSError):
                detail = ""
            raise RelayError(f"relay HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError,
                http.client.HTTPException) as exc:
            # Includes IncompleteRead / RemoteDisconnected when the relay
            # or a proxy drops mid-response: a transient transport
            # failure, not a programming error. / 中途断连是传输问题。
            raise RelayError(f"relay unreachable / 中继连不上: {exc}") from exc

    def register(self, auth: str) -> None:
        self._request("POST", "/v1/channels", {
            "channel_id": self.channel_id,
            "auth_hash": hashlib.sha256(auth.encode()).hexdigest()})

    def post(self, box: str, envelope: dict, auth: str = "") -> int:
        result = self._request(
            "POST", f"/v1/channels/{self.channel_id}/messages",
            {"box": box, "body": json.dumps(envelope)}, auth=auth)
        return int(result.get("seq", 0))

    def poll(self, box: str, after: int, wait: float = 0,
             auth: str = "") -> list[dict]:
        result = self._request(
            "GET",
            f"/v1/channels/{self.channel_id}/messages"
            f"?box={box}&after={after}&wait={wait}",
            auth=auth, timeout=wait + 15)
        return result.get("messages", [])


# ------------------------------------------------------------- RPC dispatch
def dispatch_rpc(agent: Agent, token: str, method: str, params: dict):
    """Map remote method names onto the Agent facade (scopes enforced)."""
    if not isinstance(params, dict):
        raise RelayError("params must be an object")
    routes = {
        "status": lambda: agent.status(token),
        "services": lambda: agent.service_health(token),
        "file.list": lambda: {"entries": agent.file_list(
            token, str(params.get("path", ".")))},
        "file.read": lambda: {"content": agent.file_read(
            token, str(params.get("path", "")))},
        "file.search": lambda: {"hits": agent.file_search(
            token, str(params.get("query", "")))},
        "file.write": lambda: agent.file_write(
            token, str(params.get("path", "")), str(params.get("content", "")),
            params.get("overwrite_approved") is True,
            params.get("expected_sha256")
            if isinstance(params.get("expected_sha256"), str) else None),
        "task.submit": lambda: agent.task_submit(
            token, params.get("argv"),
            params.get("timeout", 30)
            if isinstance(params.get("timeout", 30), (int, float))
            and not isinstance(params.get("timeout"), bool) else 30,
            params.get("idempotency_key")
            if isinstance(params.get("idempotency_key"), str) else None,
            unsandboxed=params.get("unsandboxed") is True,
            approval_request_id=params.get("approval_request_id")
            if isinstance(params.get("approval_request_id"), str) else None),
        "task.get": lambda: agent.task_get(token, str(params.get("task_id", ""))),
        "task.cancel": lambda: agent.task_cancel(
            token, str(params.get("task_id", ""))),
        "mcp.list": lambda: {"tools": agent.mcp_list(token)},
        "mcp.call": lambda: {"result": agent.mcp_call(
            token, str(params.get("name", "")), params.get("arguments"))},
        "file.mkdir": lambda: agent.file_mkdir(
            token, str(params.get("path", ""))),
        "file.read_chunk": lambda: agent.file_read_chunk(
            token, str(params.get("path", "")),
            params.get("offset", 0), params.get("length", 262144)),
        "file.write_chunk": lambda: agent.file_write_chunk(
            token, str(params.get("path", "")), params.get("offset"),
            params.get("data_b64", ""),
            params.get("overwrite_approved") is True),
        "audit.list": lambda: {"entries": agent.audit_entries(token)},
        "audit.search": lambda: {"entries": agent.audit_search(
            token, str(params.get("query", "")),
            str(params.get("event", "")), str(params.get("actor", "")),
            params.get("since"), params.get("until"),
            params.get("limit", 200))},
        "audit.export": lambda: agent.audit_export(
            token, str(params.get("format", "jsonl")),
            query=str(params.get("query", "")),
            event=str(params.get("event", "")),
            actor=str(params.get("actor", "")),
            since=params.get("since"), until=params.get("until"),
            limit=params.get("limit", 200)),
        "device.revoke": lambda: agent.revoke_device(
            token, str(params.get("device_id", ""))),
        "device.pause": lambda: agent.device_set_paused(
            token, str(params.get("device_id", "")), True),
        "device.resume": lambda: agent.device_set_paused(
            token, str(params.get("device_id", "")), False),
        "device.rename": lambda: agent.device_rename(
            token, str(params.get("device_id", "")),
            str(params.get("name", ""))),
        "device.rotate": lambda: agent.device_rotate_token(
            token, str(params.get("device_id", ""))),
        "device.revoke_all": lambda: agent.revoke_all_devices(token),
        "approval.request": lambda: agent.approval_request(
            token, str(params.get("action", "")),
            str(params.get("risk", "high"))),
        "approval.status": lambda: agent.approval_status(
            token, str(params.get("request_id", ""))),
        "approval.consume": lambda: agent.approval_consume(
            token, str(params.get("request_id", "")),
            str(params.get("action", ""))),
        "approval.list": lambda: agent.approval_list(token),
        "approval.decide": lambda: agent.approval_decide(
            token, str(params.get("request_id", "")),
            params.get("approve") is True, params.get("pin")),
        "approval.grant_timed": lambda: agent.approval_grant_timed(
            token, str(params.get("max_risk", "low")),
            params.get("minutes"), params.get("pin")),
        "approval.revoke_timed": lambda: agent.approval_revoke_timed(
            token, params.get("pin")),
    }
    route = routes.get(method)
    if route is None:
        raise RelayError(f"unknown method / 未知方法: {method}")
    return route()


# ------------------------------------------------------------- agent side
class AgentConnector:
    """Outbound-only relay connection for the desktop agent.

    Identity + channel + paired devices persist in one 0600 state file,
    so pairing survives restarts. / 身份与配对持久化，重启不丢。
    """

    def __init__(self, agent: Agent, relay_url: str, state_path: Path):
        self.agent = agent
        self.relay_url = relay_url.rstrip("/")
        self.state_path = Path(state_path)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._cursor = 0
        self._seen_ids: dict[str, float] = {}
        self._pending_secret: bytes | None = None
        self._pending_expires = 0.0
        self.connected = False
        self.last_error = ""
        self._load_or_create_state()
        self.transport = RelayTransport(self.relay_url, self.channel_id)
        agent.pairing.on_change = self.save_state

    # -- state
    def _load_or_create_state(self) -> None:
        state = {}
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}
        if state.get("private_key") and state.get("channel_id") \
                and state.get("relay_auth"):
            self.private_key = b64d(state["private_key"])
            self.channel_id = state["channel_id"]
            self.relay_auth = state["relay_auth"]
            for item in state.get("devices", []):
                try:
                    device = Device(
                        device_id=item["device_id"], name=item["name"],
                        preset=item["preset"], token_hash=item["token_hash"],
                        revoked=bool(item.get("revoked")),
                        expires_at=item.get("expires_at"),
                        public_key=item.get("public_key"),
                        paused=bool(item.get("paused")),
                        last_seen_at=item.get("last_seen_at"),
                        folder_scope=item.get("folder_scope"))
                except (KeyError, TypeError):
                    continue
                if device.preset in PRESET_ORDER:
                    self.agent.pairing.devices[device.device_id] = device
        else:
            self.private_key, _ = generate_keypair()
            self.channel_id = b64e(secrets.token_bytes(16))
            self.relay_auth = secrets.token_urlsafe(32)
            self.save_state()
        self.public_key = public_from_private(self.private_key)

    def save_state(self) -> None:
        state = {
            "private_key": b64e(self.private_key),
            "channel_id": self.channel_id,
            "relay_auth": self.relay_auth,
            "devices": [{
                "device_id": d.device_id, "name": d.name, "preset": d.preset,
                "token_hash": d.token_hash, "revoked": d.revoked,
                "expires_at": d.expires_at, "public_key": d.public_key,
                "paused": d.paused, "last_seen_at": d.last_seen_at,
                "folder_scope": d.folder_scope,
            } for d in self.agent.pairing.devices.values()],
        }
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state), encoding="utf-8")
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, self.state_path)

    # -- pairing QR
    def pairing_payload(self, pairing: dict) -> str:
        """Bind a one-time secret to the locally-created pairing code."""
        self._pending_secret = secrets.token_bytes(16)
        self._pending_expires = time.time() + float(pairing["expires_in"])
        return pack_pairing_payload(
            self.relay_url, self.channel_id, self.public_key,
            self._pending_secret, pairing["code"], pairing["preset"],
            self.agent.machine_name)

    # -- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="donkeylink-relay")
        self._thread.start()

    def wait_connected(self, timeout: float = 10.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.connected:
                return True
            time.sleep(0.05)
        return self.connected

    def stop(self) -> None:
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread and thread.is_alive() \
                and thread is not threading.current_thread():
            thread.join(timeout=3)
        self.connected = False

    def _loop(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            try:
                self.transport.register(self.relay_auth)
                self.connected = True
                self.last_error = ""
                backoff = 1.0
                while not self._stop.is_set():
                    messages = self.transport.poll(
                        "agent", self._cursor, wait=20, auth=self.relay_auth)
                    for message in messages:
                        self._cursor = max(self._cursor, int(message["seq"]))
                        self._handle(message.get("body", ""))
            except Exception as exc:  # relay down: back off, never crash UI
                self.connected = False
                self.last_error = str(exc)[:200]
                self._stop.wait(backoff)
                backoff = min(backoff * 2, 60.0)

    # -- message handling
    def _reply(self, kind: str, sender_pub: bytes, salt: bytes,
               payload: dict) -> None:
        envelope = seal(self.private_key, self.public_key, sender_pub,
                        salt, kind, json.dumps(payload).encode())
        self.transport.post("client", envelope, auth=self.relay_auth)

    def _handle(self, body: str) -> None:
        try:
            envelope = json.loads(body)
        except ValueError:
            return
        kind = envelope.get("kind") if isinstance(envelope, dict) else None
        if kind == "pair":
            self._handle_pair(envelope)
        elif kind == "rpc":
            self._handle_rpc(envelope)

    def _handle_pair(self, envelope: dict) -> None:
        if not self._pending_secret or time.time() > self._pending_expires:
            self.agent.audit.append("relay.pair_rejected", "relay",
                                    {"reason": "no pending QR"})
            return
        secret = self._pending_secret
        try:
            sender_pub, plaintext = open_envelope(
                self.private_key, self.public_key, secret, envelope, "pair")
            request = json.loads(plaintext.decode())
        except (CryptoError, ValueError):
            self.agent.audit.append("relay.pair_rejected", "relay",
                                    {"reason": "bad envelope"})
            return
        try:
            result = self.agent.pairing.confirm(
                str(request.get("code", "")),
                str(request.get("device_name", "")),
                confirm_machine_name=str(request.get("machine_name", "")),
                public_key=b64e(sender_pub))
            payload = {"ok": True, "id": request.get("id"), **result,
                       "machine_name": self.agent.machine_name}
            self._pending_secret = None  # QR secret is single-use
        except DonkeyLinkError as exc:
            payload = {"ok": False, "id": request.get("id"),
                       "error": str(exc)}
        self._reply("pair_result", sender_pub, secret, payload)

    def _handle_rpc(self, envelope: dict) -> None:
        salt = b64d(self.channel_id)
        try:
            sender_pub, plaintext = open_envelope(
                self.private_key, self.public_key, salt, envelope, "rpc")
            request = json.loads(plaintext.decode())
        except (CryptoError, ValueError):
            return  # unauthenticated garbage: drop silently
        request_id = str(request.get("id", ""))
        now = time.time()
        self._seen_ids = {k: v for k, v in self._seen_ids.items()
                          if now - v < 600}
        try:
            if not request_id or request_id in self._seen_ids:
                raise RelayError("replayed request / 重放请求已拦")
            if abs(now - float(request.get("ts", 0))) > 300:
                raise RelayError("request timestamp out of window / 时间偏差过大")
            self._seen_ids[request_id] = now
            token = str(request.get("token", ""))
            device = self.agent.device(token)
            if device.public_key != b64e(sender_pub):
                raise PermissionDenied(
                    "token not bound to this key / 令牌与设备钥匙不匹配")
            self.agent.relay_quota.charge(device.device_id, len(plaintext))
            result = dispatch_rpc(self.agent, token,
                                  str(request.get("method", "")),
                                  request.get("params") or {})
            payload = {"ok": True, "id": request_id, "result": result}
        except Exception as exc:
            payload = {"ok": False, "id": request_id, "error": str(exc)[:300]}
        try:
            self._reply("rpc_result", sender_pub, salt, payload)
        except Exception:
            pass


# ------------------------------------------------------------- client side
class RemoteClient:
    """Phone/AI-side client: pair once, then call methods over the relay."""

    def __init__(self, relay_url: str, channel_id: str, agent_pub: bytes,
                 private_key: bytes | None = None, token: str = "",
                 device_id: str = ""):
        self.transport = RelayTransport(relay_url, channel_id)
        self.channel_id = channel_id
        self.agent_pub = agent_pub
        self.private_key = private_key or generate_keypair()[0]
        self.public_key = public_from_private(self.private_key)
        self.token = token
        self.device_id = device_id
        self._cursor = 0
        self._sync_cursor()

    def _sync_cursor(self) -> None:
        # Best-effort: a dropped connection (IncompleteRead & friends)
        # must never crash pairing. Retry once, then start from 0 --
        # stale responses are filtered by request id anyway.
        # Programming errors (TypeError etc.) still propagate.
        for attempt in range(2):
            try:
                messages = self.transport.poll("client", 0, wait=0)
                self._cursor = max([int(m["seq"]) for m in messages],
                                   default=0)
                return
            except (RelayError, http.client.HTTPException,
                    ConnectionError, TimeoutError, OSError):
                if attempt == 0:
                    time.sleep(0.2)
        self._cursor = 0

    def _round_trip(self, kind: str, result_kind: str, salt: bytes,
                    payload: dict, timeout: float = 30.0) -> dict:
        request_id = uuid.uuid4().hex
        payload = {**payload, "id": request_id}
        envelope = seal(self.private_key, self.public_key, self.agent_pub,
                        salt, kind, json.dumps(payload).encode())
        # Agent may still be registering its channel; retry briefly.
        deadline = time.time() + min(timeout, 15.0)
        while True:
            try:
                self.transport.post("agent", envelope)
                break
            except RelayError as exc:
                if "404" not in str(exc) or time.time() >= deadline:
                    raise
                time.sleep(0.5)
        deadline = time.time() + timeout
        while time.time() < deadline:
            messages = self.transport.poll(
                "client", self._cursor,
                wait=min(10.0, max(0.0, deadline - time.time())))
            for message in messages:
                self._cursor = max(self._cursor, int(message["seq"]))
                try:
                    _, plaintext = open_envelope(
                        self.private_key, self.public_key, salt,
                        json.loads(message["body"]), result_kind)
                    result = json.loads(plaintext.decode())
                except (CryptoError, ValueError):
                    continue  # someone else's response / stale
                if result.get("id") == request_id:
                    return result
        raise RelayError(
            "timed out waiting for agent (is DonkeyLink running?) / "
            "等不到电脑响应，DonkeyLink 开着吗？")

    @classmethod
    def pair(cls, payload_text: str, device_name: str,
             timeout: float = 30.0) -> tuple["RemoteClient", dict]:
        info = unpack_pairing_payload(payload_text)
        client = cls(info["relay_url"], info["channel_id"], info["agent_pub"])
        result = client._round_trip("pair", "pair_result", info["pair_secret"], {
            "code": info["code"], "device_name": device_name,
            "machine_name": info["machine_name"]}, timeout=timeout)
        if not result.get("ok"):
            raise RelayError(result.get("error", "pairing failed / 配对失败"))
        client.token = result["token"]
        client.device_id = result["device_id"]
        return client, {**result, "relay_url": info["relay_url"],
                        "channel_id": info["channel_id"],
                        "machine_name": info["machine_name"]}

    def call(self, method: str, params: dict | None = None,
             timeout: float = 60.0):
        if not self.token:
            raise RelayError("not paired / 还没配对")
        result = self._round_trip("rpc", "rpc_result", b64d(self.channel_id), {
            "ts": time.time(), "token": self.token, "method": method,
            "params": params or {}}, timeout=timeout)
        if not result.get("ok"):
            raise RelayError(result.get("error", "remote call failed"))
        return result.get("result")

    # -- profile persistence (CLI)
    def profile(self) -> dict:
        return {"relay_url": self.transport.relay_url,
                "channel_id": self.channel_id,
                "agent_pub": b64e(self.agent_pub),
                "private_key": b64e(self.private_key),
                "token": self.token, "device_id": self.device_id}

    @classmethod
    def from_profile(cls, profile: dict) -> "RemoteClient":
        return cls(profile["relay_url"], profile["channel_id"],
                   b64d(profile["agent_pub"]), b64d(profile["private_key"]),
                   profile.get("token", ""), profile.get("device_id", ""))
