"""Localhost-only HTTP prototype server. / 只绑 127.0.0.1 的原型服务。

Production design uses an outbound relay (no inbound ports); this server is
for local demo/testing only and must never be exposed to LAN/WAN as-is.
生产版走出站 Relay 不开入站端口；此服务仅本地演示，禁止直接暴露。

Hardening (cross-review 2026-12-21): Host/Origin checks against DNS
rebinding & CSRF from a visited web page, JSON content-type required,
request body size cap, strict field types, generic 500s.
"""
from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .core import Agent, DonkeyLinkError, PermissionDenied

MAX_BODY_BYTES = 2_000_000
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}


def make_server(agent: Agent, port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _check_local(self) -> None:
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip().lower()
            if host not in _LOCAL_HOSTS:
                raise PermissionDenied("bad Host / Host 无效")
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                    raise PermissionDenied("cross-origin blocked / 跨源已拦")

        def _token(self) -> str:
            auth = self.headers.get("Authorization", "")
            scheme, _, token = auth.partition(" ")
            return token.strip() if scheme.lower() == "bearer" else ""

        def _body(self) -> dict:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype != "application/json":
                raise DonkeyLinkError("Content-Type must be application/json")
            raw_length = self.headers.get("Content-Length")
            try:
                length = int(raw_length) if raw_length is not None else 0
            except ValueError:
                raise DonkeyLinkError("bad Content-Length")
            if length < 0 or length > MAX_BODY_BYTES:
                raise DonkeyLinkError("request body too large / 请求体过大")
            self._body_consumed = True
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                raise DonkeyLinkError("body must be JSON / 请求体须为 JSON")
            if not isinstance(body, dict):
                raise DonkeyLinkError("body must be a JSON object / 请求体须为对象")
            return body

        @staticmethod
        def _str(body: dict, key: str, default=None) -> str:
            value = body.get(key, default)
            if not isinstance(value, str):
                raise DonkeyLinkError(f"field must be a string: {key}")
            return value

        def _drain_body(self) -> None:
            """Discard an unread request body before responding.

            Closing a socket with unread data sends RST on Windows and
            can eat the error response (cross-review, theking test)."""
            if getattr(self, "_body_consumed", False):
                return
            self._body_consumed = True
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return
            if 0 < length <= MAX_BODY_BYTES:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass

        def _dispatch(self, fn) -> None:
            try:
                self._check_local()
                self._send(200, fn())
            except PermissionDenied as exc:
                self._drain_body()
                self._send(403, {"error": str(exc)})
            except DonkeyLinkError as exc:
                self._drain_body()
                self._send(400, {"error": str(exc)})
            except Exception:
                self._drain_body()
                self._send(500, {"error": "internal error / 内部错误"})

        def do_GET(self):
            path = urlparse(self.path).path
            token = self._token()
            routes = {
                "/status": lambda: agent.status(token),
                "/services": lambda: agent.service_health(token),
                "/mcp/tools": lambda: {"tools": agent.mcp_list(token)},
            }
            handler = routes.get(path)
            if not handler:
                self._dispatch(lambda: (_ for _ in ()).throw(
                    DonkeyLinkError("not found")))
                return
            self._dispatch(handler)

        def do_POST(self):
            path = urlparse(self.path).path
            token = self._token()

            def handle():
                body = self._body()
                routes = {
                    "/pair": lambda: agent.pairing.confirm(
                        self._str(body, "code"),
                        self._str(body, "device_name"),
                        body.get("preset") if isinstance(
                            body.get("preset"), str) else None,
                        self._str(body, "confirm_machine_name")),
                    "/files/list": lambda: {"entries": agent.file_list(
                        token, self._str(body, "path", "."))},
                    "/files/read": lambda: {"content": agent.file_read(
                        token, self._str(body, "path"))},
                    "/files/write": lambda: agent.file_write(
                        token, self._str(body, "path"),
                        self._str(body, "content"),
                        body.get("overwrite_approved") is True,
                        body.get("expected_sha256")
                        if isinstance(body.get("expected_sha256"), str)
                        else None),
                    "/devices/revoke-all": lambda: agent.revoke_all_devices(token),
                    "/recovery/use": lambda: agent.use_recovery_code(
                        self._str(body, "code")),
                    "/files/search": lambda: {"hits": agent.file_search(
                        token, self._str(body, "query"))},
                    "/tasks": lambda: agent.task_submit(
                        token, body.get("argv"),
                        body.get("timeout", 30)
                        if isinstance(body.get("timeout", 30), (int, float))
                        and not isinstance(body.get("timeout"), bool)
                        else (_ for _ in ()).throw(
                            DonkeyLinkError("timeout must be a number")),
                        body.get("idempotency_key")
                        if isinstance(body.get("idempotency_key"), str) else None),
                    "/tasks/get": lambda: agent.task_get(
                        token, self._str(body, "task_id")),
                    "/tasks/cancel": lambda: agent.task_cancel(
                        token, self._str(body, "task_id")),
                    "/mcp/call": lambda: {"result": agent.mcp_call(
                        token, self._str(body, "name"), body.get("arguments"))},
                }
                route = routes.get(path)
                if not route:
                    raise DonkeyLinkError("not found")
                return route()

            self._dispatch(handle)

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        # Windows SO_REUSEADDR allows a second process to bind the same
        # port (two DonkeyLinks, split pairing codes) — exclusive there.
        # POSIX keeps reuse so a quick restart is not blocked by TIME_WAIT.
        allow_reuse_address = os.name != "nt"

    # Bind loopback only, always. / 永远只绑回环。
    return Server(("127.0.0.1", port), Handler)
