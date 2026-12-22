import argparse
import json
import os
from pathlib import Path

from .core import PRESET_LABELS, PRESETS, Agent
from .server import make_server
from .settings import default_config_dir


def _profile_path() -> Path:
    return default_config_dir() / "client_profile.json"


def _remote(args) -> int:
    from .relay import RemoteClient

    if args.remote_command == "pair":
        client, result = RemoteClient.pair(args.payload, args.name)
        path = Path(args.profile) if args.profile else _profile_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(client.profile()), encoding="utf-8")
        if os.name == "posix":
            os.chmod(path, 0o600)
        print(f"Paired with {result['machine_name']} "
              f"({PRESET_LABELS.get(result['preset'], 'Custom / 自定义')}) "
              f"via {result['relay_url']}")
        print(f"Profile saved: {path}")
        return 0
    path = Path(args.profile) if args.profile else _profile_path()
    profile = json.loads(path.read_text(encoding="utf-8"))
    client = RemoteClient.from_profile(profile)
    params = json.loads(args.params) if args.params else {}
    if args.path:
        params["path"] = args.path
    if args.query:
        params["query"] = args.query
    result = client.call(args.method, params)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(prog="donkeylink",
                                     description="DonkeyLink / 驴连")
    parser.add_argument("command",
                        choices=["app", "serve", "autostart", "relay",
                                 "remote"],
                        nargs="?", default="app",
                        help="app = desktop (default), relay = blind relay "
                             "server, remote = pair/call over relay")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--machine", default="donkey-pc")
    parser.add_argument("--host", default="127.0.0.1",
                        help="relay bind host (0.0.0.0 behind HTTPS proxy)")
    parser.add_argument("--port", type=int, default=8765)
    # Privilege level is decided here, locally, never by the pairing device.
    parser.add_argument("--preset", choices=sorted(PRESETS), default="readonly",
                        help="preset granted to the next paired device "
                             "(default: readonly)")
    parser.add_argument("--relay-url", default="",
                        help="serve: also connect outbound to this relay "
                             "and print a QR pairing payload")
    parser.add_argument("--enable", action="store_true",
                        help="autostart: enable start-at-login")
    parser.add_argument("--disable", action="store_true",
                        help="autostart: disable start-at-login")
    # remote sub-args (flat, to keep one-command simple)
    parser.add_argument("remote_command", nargs="?",
                        choices=["pair", "call"], default=None)
    parser.add_argument("--payload", default="",
                        help="remote pair: QR payload URL/text")
    parser.add_argument("--name", default="AI client",
                        help="remote pair: device name")
    parser.add_argument("--method", default="status",
                        help="remote call: status|file.list|file.read|"
                             "file.write|file.search|task.submit|...")
    parser.add_argument("--params", default="",
                        help='remote call: JSON params, e.g. {"path":"."}')
    parser.add_argument("--path", default="")
    parser.add_argument("--query", default="")
    parser.add_argument("--profile", default="",
                        help="remote: client profile path")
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
    if args.command == "relay":
        from .relay import make_relay_server
        port = args.port if args.port != 8765 else 8790
        server = make_relay_server(args.host, port)
        print(f"DonkeyLink blind relay on http://{args.host}:{port} "
              "(ciphertext only; put HTTPS in front for production)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return
    if args.command == "remote":
        if not args.remote_command:
            parser.error("remote needs: pair | call")
        raise SystemExit(_remote(args))

    agent = Agent(Path(args.workspace), machine_name=args.machine)
    info = agent.pairing.create_code(preset=args.preset)
    print(f"DonkeyLink on http://127.0.0.1:{args.port} (localhost only)")
    print(f"Machine / 机器: {info['machine_name']}  Code / 配对码: {info['code']}"
          f"  Preset / 权限: {PRESET_LABELS[args.preset]}", flush=True)
    connector = None
    if args.relay_url:
        from .qr import encode_qr
        from .relay import AgentConnector
        connector = AgentConnector(
            agent, args.relay_url,
            default_config_dir() / "remote_state.json")
        connector.start()
        connector.wait_connected(10)
        payload = connector.pairing_payload(info)
        print(f"Relay / 中继: {args.relay_url}")
        print(encode_qr(payload).to_text())
        print(f"Pairing payload / 配对链接: {payload}", flush=True)
    server = make_server(agent, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if connector is not None:
            connector.stop()


if __name__ == "__main__":
    main()
