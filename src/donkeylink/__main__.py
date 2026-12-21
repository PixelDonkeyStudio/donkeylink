import argparse
import tempfile
from pathlib import Path

from .core import Agent
from .server import make_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="donkeylink",
                                     description="DonkeyLink MVP / 驴连原型")
    parser.add_argument("command", choices=["serve", "pair-code"])
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--machine", default="donkey-pc")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    agent = Agent(Path(args.workspace), machine_name=args.machine)
    if args.command == "pair-code":
        info = agent.pairing.create_code()
        print(f"Machine / 机器: {info['machine_name']}")
        print(f"Pairing code / 配对码: {info['code']}  (5 min, single use / 单次)")
        return
    info = agent.pairing.create_code()
    print(f"DonkeyLink demo on http://127.0.0.1:{args.port} (localhost only)")
    print(f"Machine / 机器: {info['machine_name']}  Code / 配对码: {info['code']}")
    server = make_server(agent, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
