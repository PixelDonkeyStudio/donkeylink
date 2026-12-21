---
name: donkeylink
description: Pair an AI agent to a local computer with scoped permissions — allowlisted files, tasks, and MCP tools, audit-logged and revocable. / 把 AI 以受限权限配对到本地电脑：白名单文件、任务、MCP 工具，全程审计、随时撤销。
---

# DonkeyLink MVP / 驴连原型

Prototype agent gateway. Localhost/in-process only; no relay or mesh yet.
原型网关，仅本机；Relay 与组网未做，禁止把演示服务暴露到网络。

## Use / 用法

1. Local side creates a pairing code: `agent.pairing.create_code()`
   本地生成配对码（6 位、单次、5 分钟）。
2. Confirm with machine name + preset (readonly/code/studio/owner).
   确认机器名并选权限预设，拿到只显示一次的令牌。
3. Call scoped operations with the token: file list/read/write/search,
   allowlisted tasks, MCP tools, service health.
   用令牌调用受 scope 限制的操作。
4. Revoke device or hit the kill switch anytime. 随时撤销或冻结。

Never widen scope silently; overwriting files needs explicit approval;
MCP tool definition changes quarantine the tool.
不许悄悄扩权；覆盖文件须批准；MCP 工具变脸即隔离。
