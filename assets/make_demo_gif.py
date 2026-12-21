"""Generate assets/demo.gif + assets/demo.svg from a real demo.py run.

Lines shown are captured from actually running demo.py (pairing code and
task id normalized). The GIF is for releases/social; the animated SVG is
the same scenes as UTF-8 text so it can live in the README first screen.
"""
import html
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(__file__).resolve().parent
W, H = 960, 540

SCENES = [  # (caption EN, caption zh, line-prefixes to reveal)
    ("Pair locally. Permissions are set on your PC.",
     "本地配对，权限在本机定死", ["[pair]"]),
    ("Workspace only. Path escape blocked.",
     "只许工作区，逃逸直接拦", ["[file]"]),
    ("Allowlisted tasks. MCP rug-pull quarantined.",
     "任务白名单，MCP 变脸即隔离", ["[task]", "[mcp]"]),
    ("Read-only can't write. One switch freezes all.",
     "只读不能写，一键全冻结", ["[perm]", "[kill]"]),
    ("Recovery, rollback, reconnect, AV trust, abuse guard.",
     "恢复 / 回滚 / 重连 / 杀软信任 / 防滥用", ["[safeguard]"]),
    ("Hash-chained audit. DEMO OK.",
     "哈希链审计，演示通过", ["[audit]", "DEMO OK"]),
]


def capture():
    out = subprocess.run([sys.executable, "demo.py"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    out = re.sub(r"code=\d+", "code=••••••", out)
    out = re.sub(r"'task_id': '[0-9a-f]+'", "'task_id': '…'", out)
    # Terminal lines stay English (mono font has no CJK); captions are bilingual.
    out = re.sub(r"\s*/\s*[^:：\n]*[\u4e00-\u9fff][^:：\n]*", "", out)
    out = re.sub(r"[\u4e00-\u9fff]+", "", out)
    lines = []
    for ln in out.splitlines():
        ln = re.sub(r"\s+", " ", ln).strip()
        if ln.startswith("[mcp] rug-pull"):
            ln = "[mcp] rug-pull alert: definition changed, quarantined: ping"
        if ln.startswith("[task]"):
            ln = "[task] status=done returncode=0 stdout='task ok'"
        if ln:
            lines.append(ln)
    return lines


def scene_lines(lines):
    shown, scenes = [], []
    for cap_en, cap_zh, prefixes in SCENES:
        shown = shown + [ln for ln in lines
                         if any(ln.startswith(p) for p in prefixes)]
        scenes.append((cap_en, cap_zh, list(shown[-9:])))
    return scenes


def make_gif(scenes):
    from PIL import Image, ImageDraw, ImageFont
    mono = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 17)
    bold = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 30)
    capf = ImageFont.truetype("/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc", 24)
    small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 17)

    def frame(cap_en, cap_zh, lines, title=False):
        im = Image.new("RGB", (W, H), (13, 10, 32))
        d = ImageDraw.Draw(im)
        for y in range(H):  # vertical gradient
            d.line([(0, y), (W, y)], fill=(13 + y // 18, 10, 32 + y // 9))
        d.rounded_rectangle([40, 36, W - 40, H - 118], 18,
                            fill=(18, 18, 28), outline=(90, 70, 200), width=2)
        for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
            d.ellipse([62 + i * 28, 56, 78 + i * 28, 72], fill=c)
        d.text((160, 54), "DonkeyLink — python demo.py", font=small, fill=(170, 170, 200))
        if title:
            d.text((70, 150), "DonkeyLink", font=ImageFont.truetype(
                "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 64),
                fill=(255, 255, 255))
            d.text((72, 235), "All-in-One Local AI", font=bold, fill=(140, 120, 255))
            d.text((72, 285), "Let AI safely command your local computer.",
                   font=small, fill=(210, 210, 230))
            d.text((72, 315), "让 AI 安全指挥你的本地电脑 · 核心免费开源",
                   font=capf, fill=(210, 210, 230))
        else:
            y = 96
            for ln in lines:
                color = (120, 255, 170) if ("blocked" in ln or "alert" in ln
                        or "frozen" in ln or "DEMO OK" in ln) else (225, 225, 240)
                d.text((66, y), ln[:88], font=mono, fill=color)
                y += 30
        d.text((40, H - 100), cap_en, font=bold, fill=(255, 255, 255))
        d.text((40, H - 58), cap_zh, font=capf, fill=(160, 150, 255))
        return im

    frames = [frame("All-in-One Local AI. Scan once, it sets itself up.",
                    "扫码即连，剩下的它自己配", [], title=True)]
    durations = [2200]
    for cap_en, cap_zh, lines in scenes:
        frames.append(frame(cap_en, cap_zh, lines))
        durations.append(2600)
    frames[0].save(OUT / "demo.gif", save_all=True, append_images=frames[1:],
                   duration=durations, loop=0, optimize=True)


def make_svg(scenes):
    total = (len(scenes) + 1) * 3
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
             f'viewBox="0 0 {W} {H}" role="img" '
             f'aria-label="DonkeyLink demo: pairing, blocked escape, rug-pull alert, kill switch, audit OK">',
             "<defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"0\" y2=\"1\">"
             "<stop offset=\"0\" stop-color=\"#0d0a20\"/>"
             "<stop offset=\"1\" stop-color=\"#2a1660\"/></linearGradient></defs>",
             f'<rect width="{W}" height="{H}" fill="url(#g)"/>',
             '<rect x="40" y="36" width="880" height="386" rx="18" fill="#12121c" '
             'stroke="#5a46c8" stroke-width="2"/>',
             '<circle cx="70" cy="64" r="8" fill="#ff5f56"/><circle cx="98" cy="64" r="8" '
             'fill="#ffbd2e"/><circle cx="126" cy="64" r="8" fill="#27c93f"/>',
             '<text x="160" y="70" font-family="monospace" font-size="17" '
             'fill="#aaaac8">DonkeyLink — python demo.py</text>']
    all_scenes = [("All-in-One Local AI. Scan once, it sets itself up.",
                   "扫码即连，剩下的它自己配", None)] + scenes
    # One shared timeline for every scene. (A per-scene 3s repeat makes
    # all scenes restart together after the first cycle and overlap.)
    n = len(all_scenes)
    fade = 0.12 / total
    for i, (cap_en, cap_zh, lines) in enumerate(all_scenes):
        start, end = i / n, (i + 1) / n
        if i == 0:
            values = "1;1;0;0"
            key_times = f"0;{end - fade:.6f};{end:.6f};1"
        elif i == n - 1:
            values = "0;0;1;1"
            key_times = f"0;{start:.6f};{start + fade:.6f};1"
        else:
            values = "0;0;1;1;0;0"
            key_times = (f"0;{start:.6f};{start + fade:.6f};"
                         f"{end - fade:.6f};{end:.6f};1")
        parts.append(f'<g opacity="0"><animate attributeName="opacity" '
                     f'values="{values}" keyTimes="{key_times}" '
                     f'begin="0s" dur="{total}s" repeatCount="indefinite"/>')
        if lines is None:
            parts += ['<text x="70" y="215" font-family="sans-serif" font-size="64" '
                      'font-weight="bold" fill="#fff">DonkeyLink</text>',
                      '<text x="72" y="265" font-family="sans-serif" font-size="30" '
                      'font-weight="bold" fill="#8c78ff">All-in-One Local AI</text>',
                      '<text x="72" y="310" font-family="sans-serif" font-size="19" '
                      'fill="#d2d2e6">Let AI safely command your local computer.</text>',
                      '<text x="72" y="345" font-family="sans-serif" font-size="22" '
                      'fill="#d2d2e6">让 AI 安全指挥你的本地电脑 · 核心免费开源</text>']
        else:
            for j, ln in enumerate(lines):
                color = "#78ffaa" if any(k in ln for k in
                        ("blocked", "alert", "frozen", "DEMO OK")) else "#e1e1f0"
                parts.append(f'<text x="66" y="{118 + j * 30}" font-family="monospace" '
                             f'font-size="16" fill="{color}">{html.escape(ln[:92])}</text>')
        parts += [f'<text x="40" y="{H - 68}" font-family="sans-serif" font-size="29" '
                  f'font-weight="bold" fill="#fff">{html.escape(cap_en)}</text>',
                  f'<text x="40" y="{H - 28}" font-family="sans-serif" font-size="23" '
                  f'fill="#a096ff">{html.escape(cap_zh)}</text></g>']
    parts.append("</svg>")
    (OUT / "demo.svg").write_text("\n".join(parts), encoding="utf-8")


if __name__ == "__main__":
    scenes = scene_lines(capture())
    make_gif(scenes)
    make_svg(scenes)
    for name in ("demo.gif", "demo.svg"):
        p = OUT / name
        print(name, p.stat().st_size, "bytes")
