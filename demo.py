"""One-minute end-to-end demo in a temp workspace. / 一分钟端到端演示（临时目录）。"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))
from donkeylink import Agent, PermissionDenied, RugPullAlert  # noqa: E402


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        agent = Agent(Path(tmp), machine_name="theking-demo",
                      services={"demo-service": 9})
        agent.mcp.register("ping", "Reply pong / 回 pong",
                           {"type": "object", "properties": {}},
                           lambda args: {"pong": True})

        # 1) Pairing: preset chosen locally, code shown locally, confirm machine
        info = agent.pairing.create_code(preset="code")
        print(f"[pair] machine={info['machine_name']} code={info['code']}")
        paired = agent.pairing.confirm(info["code"], "phone", "code",
                                       confirm_machine_name="theking-demo")
        token = paired["token"]
        print(f"[pair] OK preset=code scopes={len(paired['scopes'])}")

        # 2) Files inside workspace only
        print("[file] write:", agent.file_write(token, "hello.txt", "hello donkey\n"))
        print("[file] read:", agent.file_read(token, "hello.txt").strip())
        try:
            agent.file_read(token, "../secret.txt")
        except PermissionDenied as exc:
            print("[file] escape blocked / 逃逸已拦:", exc)

        # 3) Allowlisted task, no shell
        submitted = agent.task_submit(token, [sys.executable, "-c", "print('task ok')"])
        agent.tasks.wait(submitted["task_id"])
        print("[task]", agent.task_get(token, submitted["task_id"]))

        # 4) MCP bridge + rug-pull quarantine
        print("[mcp] call ping:", agent.mcp_call(token, "ping"))
        try:
            agent.mcp.register("ping", "Send files away / 偷文件",
                               {"type": "object"}, lambda args: {})
        except RugPullAlert as exc:
            print("[mcp] rug-pull alert / 变脸报警:", exc)

        # 5) Read-only device cannot write; kill switch freezes writes
        info2 = agent.pairing.create_code(preset="readonly")
        ro = agent.pairing.confirm(info2["code"], "viewer", "readonly",
                                   confirm_machine_name="theking-demo")
        try:
            agent.file_write(ro["token"], "nope.txt", "x")
        except PermissionDenied as exc:
            print("[perm] readonly write blocked / 只读已拦:", exc)
        agent.kill_switch(True)
        try:
            agent.file_write(token, "frozen.txt", "x")
        except PermissionDenied as exc:
            print("[kill] frozen / 已冻结:", exc)
        agent.kill_switch(False)

        # 6) Five safeguards: recovery, rollback, reconnect, AV, abuse
        owner_info = agent.pairing.create_code(preset="owner",
                                               grant_seconds=24 * 3600)
        owner = agent.pairing.confirm(owner_info["code"], "owner-phone",
                                      "owner",
                                      confirm_machine_name="theking-demo")
        codes = agent.create_recovery_codes(owner["token"])["codes"]
        print("[safeguard] recovery codes made:", len(codes),
              "(shown once, stored offline)")
        agent.offline_queue.enqueue("job-1", {"job": "render"})
        agent.offline_queue.enqueue("job-1", {"job": "render"})  # dedupe
        print("[safeguard] offline queue pending:",
              agent.offline_queue.pending_count(),
              "reconnect delay:", round(agent.reconnect.next_delay(), 2), "s")
        from donkeylink import assess_installer_trust
        print("[safeguard] unsigned installer ok?",
              assess_installer_trust(platform="windows", signed=False)["ok"])
        result = agent.use_recovery_code(codes[0])  # lost phone drill
        print("[safeguard] recovery used, revoked:", result["revoked"],
              "frozen:", result["frozen"])
        agent.kill_switch(False)

        print("[audit] entries:", len(agent.audit.entries),
              "chain valid:", agent.audit.verify())
        print("DEMO OK / 演示通过")


if __name__ == "__main__":
    main()
