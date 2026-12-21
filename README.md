# DonkeyLink — All-in-One Local AI

**Let AI safely command your local computer. Scan once, it sets itself up.**
[中文说明](README.zh-CN.md) · [Website](https://pixeldonkeystudio.com/)

![DonkeyLink demo: pairing, blocked path escape, MCP rug-pull alert, kill switch, audit OK](assets/demo.svg)

```bash
git clone https://github.com/PixelDonkeyStudio/donkeylink && cd donkeylink && python demo.py
```

Open-source core, free forever (MIT) · Zero dependencies, Python ≥ 3.10 ·
69 tests · Desktop app · Read-only by default · No open ports · Revoke anytime

Scan to pair, no open ports, you set permissions, revoke anytime.
Working agent gateway: QR pairing, permission presets, allowlisted
files/tasks, MCP bridge with rug-pull pinning, hash-chained audit log,
and **remote access through a blind relay with end-to-end encryption**
(X25519 + ChaCha20-Poly1305). Zero dependencies, Python ≥ 3.10.

> Honest scope: remote works through a relay you deploy (one command,
> or Cloudflare — see [relay_cloudflare/](relay_cloudflare/README.md));
> the desktop defaults to `https://relay.pixeldonkeystudio.com`.
> Signed installers and optional private mesh networking are still
> roadmap. Never expose the localhost demo server to LAN/WAN.

## What works now

- **Pairing** — scan the QR code on the desktop (or enter the 6-digit
  single-use code, 5-minute expiry). Machine-name confirmation, attempt
  lockout, token shown once (only its hash is stored), device revocation.
  The preset is chosen locally when the code is created (default
  read-only); the pairing device cannot raise it.
- **Remote (blind relay + E2E)** — the PC only makes outbound long-poll
  connections; the phone/AI client talks to the relay. The relay stores
  ciphertext envelopes for minutes and cannot read pairings, tokens,
  files or tasks. Tokens are bound to the device's X25519 key (a stolen
  token alone is useless), requests are replay-protected, and pairing
  survives PC restarts. Phone client is a web page served by the relay
  (scan QR → pair → status/files); AI clients use the CLI/library.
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
  69 tests.

## Try it (1 minute)

```bash
python demo.py                 # local gateway demo
python demo_remote.py          # relay + QR pairing + remote file ops
python -m unittest discover -s tests -v
PYTHONPATH=src python -m donkeylink relay --port 8790        # blind relay
PYTHONPATH=src python -m donkeylink serve --workspace . --machine my-pc \
    --relay-url http://127.0.0.1:8790    # prints QR + pairing payload
PYTHONPATH=src python -m donkeylink remote pair --payload '<payload>' --name Lina
PYTHONPATH=src python -m donkeylink remote call --method status
```

## Desktop app (wired, not a mockup)

```bash
PYTHONPATH=src python -m donkeylink app        # desktop window
python installer/install.py                    # foolproof per-user install
pip install "donkeylink[desktop]"              # tray support (pystray+Pillow)
```

Real window over the real backend: pairing code + preset picker, devices
with revoke, approval inbox, service health, audit log, kill switch,
full-access red countdown banner with revoke, recovery codes, diagnostic
bundle. Settings are persisted and applied live — appearance
System/Light/Dark, interface language (English default; 简体中文, 日本語,
한국어, Français, Español, Português (Brasil) — whole UI switches),
start-at-login (Windows Run key / macOS LaunchAgent / Linux XDG),
minimize-to-tray on close, notifications, full-access duration
(1h/8h/24h), resident or scheduled security scan. About links
https://pixeldonkeystudio.com/ . Installer prototype + signed-build
scripts in [installer/](installer/README.md). Honest scope: unsigned
prototype builds trigger SmartScreen/Gatekeeper — never disable your
antivirus; tray falls back to minimize without pystray. Dashboard shows
the pairing QR code and relay connection status; Settings → Relay server
sets the blind-relay URL (empty = local only).

## Interface languages

UI mockup (`ui/donkeylink-ui-mockup.html`) defaults to **English**;
switch in Settings → General → Interface language: English, 简体中文,
日本語, 한국어, Français, Español, Português (Brasil).
Appearance (same Settings card): **System** (default, follows your OS),
Light, or Dark — the whole interface switches and your choice is remembered.

## Roadmap

1. Hosted relay operations (abuse limits, uptime) + mobile polish
2. Code-signing certificate + notarization for the installer, auto-update
3. OpenCode bridge (dispatch tasks, worktrees, human merge)
4. Optional one-click private mesh; macOS/Linux parity

Independent design; not affiliated with MuseLink or Tailscale.
MIT licensed. By PixelDonkeyStudio — https://pixeldonkeystudio.com/
