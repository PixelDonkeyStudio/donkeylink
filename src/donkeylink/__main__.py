import argparse
from pathlib import Path

from .core import PRESETS, Agent
from .server import make_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="donkeylink",
                                     description="DonkeyLink MVP / 驴连原型")
    parser.add_argument("command", choices=["serve"])
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--machine", default="donkey-pc")
    parser.add_argument("--port", type=int, default=8765)
    # Privilege level is decided here, locally, never by the pairing device.
    # 权限在这里本地决定，配对设备不能提升。
    parser.add_argument("--preset", choices=sorted(PRESETS), default="readonly",
                        help="preset granted to the next paired device "
                             "(default: readonly)")
    args = parser.parse_args()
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
