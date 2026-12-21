"""Inject the phone page (relay_web.PAGE) into worker.js.

Usage: python relay_cloudflare/build_worker.py
Then:  cd relay_cloudflare && npx wrangler deploy
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from donkeylink.relay_web import PAGE  # noqa: E402

here = Path(__file__).resolve().parent
template = (here / "worker.template.js").read_text(encoding="utf-8")
assert "__PAGE_JSON__" in template
(here / "worker.js").write_text(
    template.replace("__PAGE_JSON__", json.dumps(PAGE)), encoding="utf-8")
print(f"worker.js written ({(here / 'worker.js').stat().st_size} bytes)")
