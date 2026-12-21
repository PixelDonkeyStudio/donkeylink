# DonkeyLink — All-in-One Local AI

**Let AI safely command your local computer. Scan once, it sets itself up.**
[中文说明](README.zh-CN.md) · [Website](https://pixeldonkeystudio.com/)

![DonkeyLink demo: pairing, blocked path escape, MCP rug-pull alert, kill switch, audit OK](assets/demo.svg)

```bash
git clone https://github.com/PixelDonkeyStudio/donkeylink && cd donkeylink && python demo.py
```

Open-source core, free forever (MIT) · Zero dependencies, Python ≥ 3.10 ·
37 tests · Read-only by default · No open ports · Revoke anytime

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
  device revocation. The preset is chosen locally when the code is created
  (`serve --preset`, default read-only); the pairing device cannot raise it.
- **Permission presets** — Read-only / Code / Studio / Owner, enforced per
  scope (`file.write`, `task.run`, `mcp.call`, …). Read-only is the default
  mindset; shell is never available.
- **File gateway** — one allowlisted workspace: list/read/write/search,
  canonicalized paths, `../` and symlink escape blocked, overwriting an
  existing file needs explicit approval. No delete operation.
- **Task runner** — allowlisted programs resolved to trusted absolute paths
  (a same-named workspace executable is rejected), argv array (never a shell
  string), timeout/cancel/output caps, per-device ownership. Honest scope:
  allowlisting an interpreter (python) is arbitrary code execution as your
  user, not a sandbox — grant `task.run` only to trusted devices.
- **MCP bridge** — allowlisted local tools, definition SHA-256 pinning; if a
  tool's definition changes it is quarantined and an alert is audited
  (rug-pull protection).
- **Service health** — localhost-only checks for llama.cpp / Ollama /
  ComfyUI / Unity ports.
- **Safety** — kill switch freezes everything except status and device
  revocation; append-only hash-chained audit log (tamper-evident, unkeyed)
  with secret redaction. Cross-reviewed 2026-12-21.
- **Five safeguards** (`safeguards.py`, spec in [SPEC.md](SPEC.md)) —
  1) **Recovery**: 8 single-use offline recovery codes (shown once,
  salted-hash storage, guess lockout); using one revokes every device
  and freezes. No support reset — that would be a backdoor.
  2) **Rollback**: staged updates with hash/protocol/signature checks;
  failed health check auto-rolls back; downgrades only via rollback.
  3) **Reconnect**: backoff with jitter, idempotent offline queue that
  survives restarts without double execution, watchdog heartbeat.
  4) **Antivirus trust**: installer pre-check blocks unsigned/
  unnotarized/hash-mismatched packages; never disable your AV.
  5) **Abuse**: per-device rate limit, relay byte quota (big files go
  direct), untrusted content never authorizes dangerous actions
  (owner approval, single-use), full-access grants expire server-side
  within 24h on all devices at once, file-write conflict detection.
  37 tests.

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
