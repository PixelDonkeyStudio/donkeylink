"""Localhost-only HTTP prototype server. / 只绑 127.0.0.1 的原型服务。

Production design uses an outbound relay (no inbound ports); this server is
for local demo/testing only and must never be exposed to LAN/WAN as-is.
生产版走出站 Relay 不开入站端口；此服务仅本地演示，禁止直接暴露。
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .core import Agent, DonkeyLinkError, PermissionDenied


def make_server(agent: Agent, port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _send(self, code: int, obj) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _token(self) -> str:
            auth = self.headers.get("Authorization", "")
            return auth[7:] if auth.startswith("Bearer ") else ""

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self):
            try:
                if self.path == "/status":
                    self._send(200, agent.status(self._token()))
                elif self.path == "/services":
                    self._send(200, agent.service_health(self._token()))
                elif self.path == "/mcp/tools":
                    self._send(200, {"tools": agent.mcp_list(self._token())})
                else:
                    self._send(404, {"error": "not found"})
            except PermissionDenied as exc:
                self._send(403, {"error": str(exc)})
            except DonkeyLinkError as exc:
                self._send(400, {"error": str(exc)})

        def do_POST(self):
            try:
                body = self._body()
                token = self._token()
                routes = {
                    "/pair": lambda: agent.pairing.confirm(
                        body["code"], body["device_name"], body["preset"],
                        body["confirm_machine_name"]),
                    "/files/list": lambda: {"entries": agent.file_list(token, body.get("path", "."))},
                    "/files/read": lambda: {"content": agent.file_read(token, body["path"])},
                    "/files/write": lambda: agent.file_write(
                        token, body["path"], body["content"],
                        bool(body.get("overwrite_approved"))),
                    "/files/search": lambda: {"hits": agent.file_search(token, body["query"])},
                    "/tasks": lambda: agent.task_submit(
                        token, body["argv"], float(body.get("timeout", 30)),
                        body.get("idempotency_key")),
                    "/tasks/get": lambda: agent.task_get(token, body["task_id"]),
                    "/tasks/cancel": lambda: agent.task_cancel(token, body["task_id"]),
                    "/mcp/call": lambda: {"result": agent.mcp_call(
                        token, body["name"], body.get("arguments"))},
                }
                handler = routes.get(self.path)
                if not handler:
                    self._send(404, {"error": "not found"})
                    return
                self._send(200, handler())
            except PermissionDenied as exc:
                self._send(403, {"error": str(exc)})
            except (DonkeyLinkError, KeyError, ValueError) as exc:
                self._send(400, {"error": str(exc)})

    # Bind loopback only, always. / 永远只绑回环。
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
