"""Remote demo: relay + agent + client, no direct connection.

演示：中继 + 电脑 + 远程客户端，三者只通过盲中继说话。
Run: python demo_remote.py
"""
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from donkeylink.core import Agent  # noqa: E402
from donkeylink.qr import encode_qr  # noqa: E402
from donkeylink.relay import (AgentConnector, RemoteClient,  # noqa: E402
                              make_relay_server)


def main() -> None:
    relay = make_relay_server("127.0.0.1", 0)
    relay_url = f"http://127.0.0.1:{relay.server_address[1]}"
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    print(f"[relay] blind mailbox at {relay_url} (ciphertext only)")

    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        (workspace / "hello.txt").write_text(
            "Hello from the local PC / 来自本地电脑\n", encoding="utf-8")
        agent = Agent(workspace, machine_name="demo-pc")
        connector = AgentConnector(agent, relay_url,
                                   Path(tmp) / "remote_state.json")
        connector.start()
        pairing = agent.pairing.create_code(preset="code")
        payload = connector.pairing_payload(pairing)
        print(f"[agent] outbound-only, no inbound port. Scan this QR:")
        print(encode_qr(payload).to_text())
        print(f"[agent] pairing payload: {payload}")

        client, result = RemoteClient.pair(payload, "Demo Phone")
        print(f"[client] paired: preset={result['preset']} "
              f"machine={result['machine_name']}")
        print("[client] status:", client.call("status")["machine_name"],
              "frozen =", client.call("status")["frozen"])
        print("[client] files:", [e["name"] for e in
                                  client.call("file.list", {"path": "."})["entries"]])
        print("[client] read:", client.call(
            "file.read", {"path": "hello.txt"})["content"].strip())
        client.call("file.write", {"path": "from-phone.txt",
                                   "content": "written remotely / 远程写的\n"})
        print("[agent] workspace now:",
              sorted(p.name for p in workspace.iterdir()))
        try:
            client.call("file.read", {"path": "../secret.txt"})
        except Exception as exc:
            print("[client] path escape blocked:", exc)
        connector.stop()
    relay.shutdown()
    print("DEMO REMOTE OK")


if __name__ == "__main__":
    main()
