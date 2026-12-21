---
name: donkeylink
description: Pair an AI agent to a local computer with scoped permissions — allowlisted files, tasks, and MCP tools, audit-logged and revocable. / 把 AI 以受限权限配对到本地电脑：白名单文件、任务、MCP 工具，全程审计、随时撤销。
---

# DonkeyLink MVP / 驴连原型

Agent gateway with blind-relay remote access + E2E encryption + QR
pairing. No inbound ports; relay sees ciphertext only. Mesh not included.
带盲中继远程通道、端到端加密与扫码配对的网关。不开入站端口，
中继只见密文。私有组网未包含。

## Use / 用法

1. Scan the QR code on the desktop, or create a pairing code locally:
   `agent.pairing.create_code()`（扫桌面二维码，或本地生成 6 位单次码）。
2. Confirm with machine name + preset (readonly/code/studio/owner).
   确认机器名并选权限预设，拿到只显示一次的令牌。
3. Call scoped operations with the token: file list/read/write/search,
   allowlisted tasks, MCP tools, service health.
   用令牌调用受 scope 限制的操作。
4. Revoke device or hit the kill switch anytime. 随时撤销或冻结。

Never widen scope silently; overwriting files needs explicit approval;
MCP tool definition changes quarantine the tool.
不许悄悄扩权；覆盖文件须批准；MCP 工具变脸即隔离。
