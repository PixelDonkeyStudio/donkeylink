# DonkeyLink MVP — let AI safely command your local computer

[中文说明](README.zh-CN.md)

Scan to pair, no open ports, you set permissions, revoke anytime.
This is a **working prototype** of the agent gateway core: pairing,
permission presets, allowlisted files/tasks, MCP bridge with rug-pull
pinning, and a hash-chained audit log. Zero dependencies, Python ≥ 3.10.

> Honest scope: this prototype runs in-process / localhost only. The hosted
> relay, end-to-end encryption, signed installers, QR UI, and optional
> private mesh networking (NetBird/Headscale orchestration) are designed in
> the spec but **not built yet**. Do not expose the demo server to LAN/WAN.

## What works now

- **Pairing** — 6-digit single-use code, 5-minute expiry, machine-name
  confirmation, attempt lockout, token shown once (only its hash is stored),
  device revocation.
- **Permission presets** — Read-only / Code / Studio / Owner, enforced per
  scope (`file.write`, `task.run`, `mcp.call`, …). Read-only is the default
  mindset; shell is never available.
- **File gateway** — one allowlisted workspace: list/read/write/search,
  canonicalized paths, `../` and symlink escape blocked, overwriting an
  existing file needs explicit approval. No delete operation.
- **Task runner** — allowlisted programs only, argv array (never a shell
  string), queue, timeout, cancel, output cap, idempotency keys.
- **MCP bridge** — allowlisted local tools, definition SHA-256 pinning; if a
  tool's definition changes it is quarantined and an alert is audited
  (rug-pull protection).
- **Service health** — localhost-only checks for llama.cpp / Ollama /
  ComfyUI / Unity ports.
- **Safety** — kill switch freezes everything except status; append-only
  hash-chained audit log with secret redaction.

## Try it (1 minute)

```bash
python demo.py
python -m unittest discover -s tests -v
PYTHONPATH=src python -m donkeylink serve --workspace . --machine my-pc
# then POST /pair with the printed code, use the returned Bearer token
```

## Interface languages

UI mockup (`ui/donkeylink-ui-mockup.html`) defaults to **English**;
switch in Settings → General → Interface language: English, 简体中文,
日本語, 한국어, Français, Español, Português (Brasil).
Appearance (same Settings card): **System** (default, follows your OS),
Light, or Dark — the whole interface switches and your choice is remembered.

## Roadmap

1. Outbound relay (blind, ciphertext only) + E2E encryption + QR pairing UI
2. Signed foolproof installers (Windows first), tray app, auto-update
3. OpenCode bridge (dispatch tasks, worktrees, human merge)
4. Optional one-click private mesh; macOS/Linux parity

Independent design; not affiliated with MuseLink or Tailscale.
MIT licensed. By PixelDonkeyStudio — https://pixeldonkeystudio.com/
