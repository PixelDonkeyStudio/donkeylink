import argparse
from pathlib import Path

from .core import PRESETS, Agent
from .server import make_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="donkeylink",
                                     description="DonkeyLink / 驴连")
    parser.add_argument("command", choices=["app", "serve", "autostart"],
                        nargs="?", default="app",
                        help="app = desktop window (default), serve = headless")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--machine", default="donkey-pc")
    parser.add_argument("--port", type=int, default=8765)
    # Privilege level is decided here, locally, never by the pairing device.
    parser.add_argument("--preset", choices=sorted(PRESETS), default="readonly",
                        help="preset granted to the next paired device "
                             "(default: readonly)")
    parser.add_argument("--enable", action="store_true",
                        help="autostart: enable start-at-login")
    parser.add_argument("--disable", action="store_true",
                        help="autostart: disable start-at-login")
    args = parser.parse_args()

    if args.command == "app":
        from .app import main as app_main
        app_main()
        return
    if args.command == "autostart":
        from .autostart import Autostart
        auto = Autostart()
        if args.enable:
            auto.enable()
        elif args.disable:
            auto.disable()
        print(f"autostart: {'on' if auto.is_enabled() else 'off'}")
        return

    agent = Agent(Path(args.workspace), machine_name=args.machine)
    info = agent.pairing.create_code(preset=args.preset)
    print(f"DonkeyLink demo on http://127.0.0.1:{args.port} (localhost only)")
    print(f"Machine / 机器: {info['machine_name']}  Code / 配对码: {info['code']}"
          f"  Preset / 权限: {args.preset}")
    server = make_server(agent, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
