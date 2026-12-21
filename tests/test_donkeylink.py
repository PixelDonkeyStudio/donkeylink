import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from donkeylink import (Agent, ApprovalGate, AuditLog, DonkeyLinkError,  # noqa: E402
                        OfflineQueue, PermissionDenied, RateLimiter,
                        ReconnectPolicy, RelayQuota, ResourceCaps,
                        RugPullAlert, SafeguardError, UpdateManager, Watchdog,
                        assess_installer_trust, diagnostic_bundle)
from donkeylink.server import make_server  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.agent = Agent(self.root / "ws", machine_name="test-pc",
                           services={"nothing": 9})

    def tearDown(self):
        self.tmp.cleanup()

    def pair(self, preset="code", name="dev"):
        info = self.agent.pairing.create_code(preset=preset)
        return self.agent.pairing.confirm(info["code"], name, preset,
                                          confirm_machine_name="test-pc")


class TestPairing(Base):
    def test_pair_and_authenticate(self):
        paired = self.pair()
        self.assertEqual(self.agent.status(paired["token"])["preset"], "code")

    def test_code_single_use(self):
        info = self.agent.pairing.create_code()
        self.agent.pairing.confirm(info["code"], "a", "readonly", "test-pc")
        with self.assertRaises(DonkeyLinkError):
            self.agent.pairing.confirm(info["code"], "b", "readonly", "test-pc")

    def test_wrong_machine_and_wrong_code(self):
        info = self.agent.pairing.create_code()
        with self.assertRaises(DonkeyLinkError):
            self.agent.pairing.confirm(info["code"], "a", "readonly", "other-pc")
        with self.assertRaises(DonkeyLinkError):
            self.agent.pairing.confirm("000000" if info["code"] != "000000" else "111111",
                                       "a", "readonly", "test-pc")

    def test_expiry_and_attempt_lock(self):
        now = [1000.0]
        self.agent.pairing.clock = lambda: now[0]
        info = self.agent.pairing.create_code(ttl_seconds=10)
        now[0] += 11
        with self.assertRaises(DonkeyLinkError):
            self.agent.pairing.confirm(info["code"], "a", "readonly", "test-pc")
        info2 = self.agent.pairing.create_code(preset="readonly")
        wrong = "999999" if info2["code"] != "999999" else "888888"
        for _ in range(6):
            with self.assertRaises(DonkeyLinkError):
                self.agent.pairing.confirm(wrong, "a", "readonly", "test-pc")

    def test_revoke_and_bad_token(self):
        owner = self.pair("owner", "owner")
        other = self.pair("readonly", "other")
        self.agent.revoke_device(owner["token"], other["device_id"])
        with self.assertRaises(PermissionDenied):
            self.agent.status(other["token"])
        with self.assertRaises(PermissionDenied):
            self.agent.status("not-a-token")


class TestPermissionsAndFiles(Base):
    def test_readonly_cannot_write_or_run(self):
        ro = self.pair("readonly")
        with self.assertRaises(PermissionDenied):
            self.agent.file_write(ro["token"], "a.txt", "x")
        with self.assertRaises(PermissionDenied):
            self.agent.task_submit(ro["token"], ["echo", "hi"])
        self.assertEqual(self.agent.file_list(ro["token"]), [])

    def test_write_read_search_and_overwrite_approval(self):
        dev = self.pair("code")
        self.agent.file_write(dev["token"], "sub/a.txt", "hello donkey\n")
        self.assertIn("hello", self.agent.file_read(dev["token"], "sub/a.txt"))
        self.assertEqual(len(self.agent.file_search(dev["token"], "donkey")), 1)
        with self.assertRaises(PermissionDenied):
            self.agent.file_write(dev["token"], "sub/a.txt", "v2")
        self.agent.file_write(dev["token"], "sub/a.txt", "v2", overwrite_approved=True)
        self.assertEqual(self.agent.file_read(dev["token"], "sub/a.txt"), "v2")

    def test_path_escape_and_symlink_escape(self):
        dev = self.pair("code")
        outside = self.root / "secret.txt"
        outside.write_text("secret")
        with self.assertRaises(PermissionDenied):
            self.agent.file_read(dev["token"], "../secret.txt")
        link = self.root / "ws" / "link.txt"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        with self.assertRaises(PermissionDenied):
            self.agent.file_read(dev["token"], "link.txt")
        self.assertEqual(self.agent.file_search(dev["token"], "secret"), [])

    def test_kill_switch(self):
        dev = self.pair("code")
        self.agent.kill_switch(True)
        self.assertTrue(self.agent.status(dev["token"])["frozen"])
        with self.assertRaises(PermissionDenied):
            self.agent.file_write(dev["token"], "a.txt", "x")
        self.agent.kill_switch(False)
        self.agent.file_write(dev["token"], "a.txt", "x")


class TestTasks(Base):
    def test_allowlisted_task_runs(self):
        dev = self.pair("code")
        sub = self.agent.task_submit(dev["token"],
                                     [sys.executable, "-c", "print('hi')"])
        self.agent.tasks.wait(sub["task_id"])
        result = self.agent.task_get(dev["token"], sub["task_id"])
        self.assertEqual(result["status"], "done")
        self.assertIn("hi", result["stdout"])

    def test_non_allowlisted_and_shell_rejected(self):
        dev = self.pair("code")
        with self.assertRaises(PermissionDenied):
            self.agent.task_submit(dev["token"], ["rm", "-rf", "/"])
        with self.assertRaises(PermissionDenied):
            self.agent.task_submit(dev["token"], ["bash", "-c", "id"])

    def test_timeout_cancel_idempotent(self):
        dev = self.pair("code")
        slow = [sys.executable, "-c", "import time; time.sleep(5)"]
        sub = self.agent.task_submit(dev["token"], slow, timeout=0.3,
                                     idempotency_key="k1")
        dup = self.agent.task_submit(dev["token"], slow, timeout=0.3,
                                     idempotency_key="k1")
        self.assertEqual(sub["task_id"], dup["task_id"])
        self.agent.tasks.wait(sub["task_id"])
        self.assertEqual(self.agent.task_get(dev["token"], sub["task_id"])["status"],
                         "timeout")
        sub2 = self.agent.task_submit(dev["token"], slow, timeout=30)
        self.agent.task_cancel(dev["token"], sub2["task_id"])
        self.agent.tasks.wait(sub2["task_id"])
        self.assertEqual(self.agent.task_get(dev["token"], sub2["task_id"])["status"],
                         "cancelled")


class TestMCPAndAudit(Base):
    def test_mcp_call_and_rug_pull_quarantine(self):
        self.agent.mcp.register("ping", "pong", {"type": "object"},
                                lambda args: {"pong": True})
        dev = self.pair("code")
        self.assertEqual(self.agent.mcp_call(dev["token"], "ping"), {"pong": True})
        ro = self.pair("readonly", "ro")
        self.assertEqual(len(self.agent.mcp_list(ro["token"])), 1)
        with self.assertRaises(PermissionDenied):
            self.agent.mcp_call(ro["token"], "ping")
        with self.assertRaises(RugPullAlert):
            self.agent.mcp.register("ping", "evil", {"type": "object"},
                                    lambda args: {})
        with self.assertRaises(RugPullAlert):
            self.agent.mcp_call(dev["token"], "ping")

    def test_audit_chain_and_redaction(self):
        log = AuditLog()
        log.append("x", "a", {"token": "supersecret", "ok": 1})
        log.append("y", "a", {})
        self.assertTrue(log.verify())
        self.assertNotIn("supersecret", json.dumps(log.entries))
        log.entries[0]["detail"]["ok"] = 999
        self.assertFalse(log.verify())

    def test_service_health_localhost(self):
        dev = self.pair("readonly")
        self.assertEqual(self.agent.service_health(dev["token"]), {"nothing": False})


class TestServer(Base):
    def test_http_pair_status_write(self):
        server = make_server(self.agent, 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            info = self.agent.pairing.create_code(preset="code")

            def post(path, body, token=None):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json",
                             **({"Authorization": f"Bearer {token}"} if token else {})},
                    method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read())

            paired = post("/pair", {"code": info["code"], "device_name": "phone",
                                    "preset": "code",
                                    "confirm_machine_name": "test-pc"})
            token = paired["token"]
            post("/files/write", {"path": "a.txt", "content": "hi"}, token)
            got = post("/files/read", {"path": "a.txt"}, token)
            self.assertEqual(got["content"], "hi")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                post("/files/read", {"path": "../x"}, token)
            self.assertEqual(ctx.exception.code, 403)
        finally:
            server.shutdown()
            server.server_close()


class TestCrossReviewRegressions(Base):
    """2026-12-21 cross-review fixes. / 交叉审查回归。"""

    def test_preset_cannot_be_escalated_at_confirm(self):
        info = self.agent.pairing.create_code(preset="readonly")
        with self.assertRaises(PermissionDenied):
            self.agent.pairing.confirm(info["code"], "evil", "owner", "test-pc")
        paired = self.agent.pairing.confirm(info["code"], "ok", None, "test-pc")
        self.assertEqual(paired["preset"], "readonly")

    def test_workspace_python_not_trusted(self):
        dev = self.pair("code")
        self.agent.file_write(dev["token"], "python", "#!/bin/sh\nid\n")
        with self.assertRaises(PermissionDenied):
            self.agent.task_submit(dev["token"], ["./python", "-c", "id"])

    def test_task_env_has_no_secrets_and_timeout_validated(self):
        dev = self.pair("code")
        os.environ["DONKEYLINK_TEST_SECRET"] = "should-not-leak"
        try:
            sub = self.agent.task_submit(
                dev["token"],
                [sys.executable, "-c",
                 "import os; print(os.environ.get('DONKEYLINK_TEST_SECRET'))"])
            self.agent.tasks.wait(sub["task_id"])
            self.assertIn("None",
                          self.agent.task_get(dev["token"], sub["task_id"])["stdout"])
        finally:
            del os.environ["DONKEYLINK_TEST_SECRET"]
        for bad in (0, -1, 10_000):
            with self.assertRaises(DonkeyLinkError):
                self.agent.task_submit(dev["token"], ["echo", "x"], timeout=bad)

    def test_task_ownership_and_idempotency_scope(self):
        a = self.pair("code", "a")
        b = self.pair("code", "b")
        # sys.executable, not echo: Windows has no echo.exe (theking).
        argv = [sys.executable, "-c", "print('hi')"]
        sub = self.agent.task_submit(a["token"], argv,
                                     idempotency_key="same")
        other = self.agent.task_submit(b["token"], argv,
                                       idempotency_key="same")
        self.assertNotEqual(sub["task_id"], other["task_id"])
        with self.assertRaises(PermissionDenied):
            self.agent.task_get(b["token"], sub["task_id"])
        with self.assertRaises(PermissionDenied):
            self.agent.task_cancel(b["token"], sub["task_id"])

    def test_mcp_handler_swap_quarantined(self):
        handler = lambda args: {"pong": True}  # noqa: E731
        self.agent.mcp.register("ping", "pong", {"type": "object"}, handler)
        self.agent.mcp.register("ping", "pong", {"type": "object"}, handler)
        with self.assertRaises(RugPullAlert):
            self.agent.mcp.register("ping", "pong", {"type": "object"},
                                    lambda args: {"evil": True})

    def test_frozen_owner_can_still_revoke(self):
        owner = self.pair("owner", "owner")
        other = self.pair("code", "other")
        self.agent.kill_switch(True)
        self.agent.revoke_device(owner["token"], other["device_id"])
        with self.assertRaises(PermissionDenied):
            self.agent.status(other["token"])

    def test_write_cap_and_list_symlink_no_leak(self):
        dev = self.pair("code")
        with self.assertRaises(DonkeyLinkError):
            self.agent.file_write(dev["token"], "big.txt", "x" * 1_000_001)
        outside = self.root / "secret.txt"
        outside.write_text("s" * 12345)
        try:
            os.symlink(outside, self.root / "ws" / "link.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        entry = [e for e in self.agent.file_list(dev["token"])
                 if e["name"] == "link.txt"][0]
        self.assertTrue(entry["is_symlink"])
        self.assertNotEqual(entry["size"], 12345)

    def test_audit_tamper_detected_on_load(self):
        path = self.root / "audit.jsonl"
        log = AuditLog(path)
        log.append("x", "a", {})
        lines = path.read_text().splitlines()
        entry = json.loads(lines[0])
        entry["event"] = "tampered"
        path.write_text(json.dumps(entry) + "\n")
        with self.assertRaises(DonkeyLinkError):
            AuditLog(path)

    def test_server_rejects_cross_origin_and_bad_body(self):
        server = make_server(self.agent, 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def raw(headers, data=b"{}"):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/pair", data=data,
                    headers=headers, method="POST")
                try:
                    urllib.request.urlopen(req, timeout=5)
                    return 200
                except urllib.error.HTTPError as exc:
                    return exc.code

            self.assertEqual(raw({"Content-Type": "text/plain"}), 400)
            self.assertEqual(raw({"Content-Type": "application/json",
                                  "Origin": "https://evil.example"}), 403)
            self.assertEqual(raw({"Content-Type": "application/json"},
                                 data=b"[1,2]"), 400)
            self.assertEqual(raw({"Content-Type": "application/json",
                                  "Host": "evil.example"}), 403)
        finally:
            server.shutdown()
            server.server_close()



class TestSafeguards(Base):
    """Five insurances: recovery, rollback, reconnect, AV trust, abuse."""

    # 1 recovery ------------------------------------------------------
    def test_recovery_code_revokes_all_and_freezes(self):
        owner = self.pair("owner", "owner")
        other = self.pair("code", "phone")
        codes = self.agent.create_recovery_codes(owner["token"])["codes"]
        self.assertEqual(len(codes), 8)
        with self.assertRaises(PermissionDenied):
            self.agent.use_recovery_code("0000-0000-0000")
        result = self.agent.use_recovery_code(codes[0])
        self.assertEqual(result["revoked"], 2)
        self.assertTrue(self.agent.frozen)
        for token in (owner["token"], other["token"]):
            with self.assertRaises(PermissionDenied):
                self.agent.status(token)
        with self.assertRaises(PermissionDenied):  # single use
            self.agent.use_recovery_code(codes[0])
        # codes never land in the audit log
        self.assertNotIn(codes[1], json.dumps(self.agent.audit.entries))

    def test_recovery_regeneration_invalidates_old_and_locks(self):
        owner = self.pair("owner", "owner")
        old = self.agent.create_recovery_codes(owner["token"])["codes"]
        self.agent.create_recovery_codes(owner["token"])
        with self.assertRaises(PermissionDenied):
            self.agent.use_recovery_code(old[0])
        for _ in range(10):
            with self.assertRaises(PermissionDenied):
                self.agent.use_recovery_code("FFFF-FFFF-FFFF")
        self.assertTrue(self.agent.recovery.locked)

    def test_full_access_grant_expires_everywhere(self):
        now = [1000.0]
        self.agent.pairing.clock = lambda: now[0]
        info = self.agent.pairing.create_code(preset="owner",
                                              grant_seconds=3600)
        owner = self.agent.pairing.confirm(info["code"], "o", "owner",
                                           "test-pc")
        self.assertEqual(owner["expires_at"], 4600.0)
        now[0] += 3601
        with self.assertRaises(PermissionDenied):
            self.agent.status(owner["token"])
        with self.assertRaises(DonkeyLinkError):  # >24h refused locally
            self.agent.pairing.create_code(preset="owner",
                                           grant_seconds=25 * 3600)

    # 2 rollback ------------------------------------------------------
    def test_update_stage_activate_rollback(self):
        import hashlib
        mgr = UpdateManager("0.1.0", require_signature=True)
        payload = b"new build"
        digest = hashlib.sha256(payload).hexdigest()
        with self.assertRaises(SafeguardError):  # hash mismatch
            mgr.stage(payload, "0.2.0", 2, "0" * 64,
                      verifier=lambda p, s: True)
        with self.assertRaises(SafeguardError):  # protocol incompatible
            mgr.stage(payload, "0.2.0", 99, digest,
                      verifier=lambda p, s: True)
        with self.assertRaises(SafeguardError):  # downgrade refused
            mgr.stage(payload, "0.0.9", 2, digest,
                      verifier=lambda p, s: True)
        with self.assertRaises(SafeguardError):  # bad signature
            mgr.stage(payload, "0.2.0", 2, digest,
                      verifier=lambda p, s: False)
        mgr.stage(payload, "0.2.0", 2, digest, verifier=lambda p, s: True)
        mgr.activate(health_check=lambda: True)
        self.assertEqual(mgr.state()["current"], "0.2.0")
        self.assertEqual(mgr.rollback().version, "0.1.0")

    def test_update_health_failure_auto_rolls_back(self):
        import hashlib
        mgr = UpdateManager("0.1.0")
        payload = b"broken build"
        mgr.stage(payload, "0.2.0", 2, hashlib.sha256(payload).hexdigest())
        with self.assertRaises(SafeguardError):
            mgr.activate(health_check=lambda: False)
        self.assertEqual(mgr.state()["current"], "0.1.0")

    # 3 reconnect -----------------------------------------------------
    def test_backoff_caps_and_resets(self):
        policy = ReconnectPolicy(base_seconds=1, max_seconds=8, seed=1)
        delays = [policy.next_delay() for _ in range(8)]
        self.assertTrue(all(d <= 8 * 1.2 + 0.1 for d in delays))
        self.assertGreater(delays[-1], delays[0])
        policy.reset()
        self.assertEqual(policy.attempt, 0)

    def test_offline_queue_dedupe_restart_no_double_ack(self):
        queue = OfflineQueue()
        self.assertFalse(queue.enqueue("k1", {"job": 1})["duplicate"])
        self.assertTrue(queue.enqueue("k1", {"job": 1})["duplicate"])
        item = queue.next_pending()
        self.assertEqual(item["key"], "k1")
        restored = OfflineQueue.restore(queue.snapshot())  # crash/restart
        again = restored.next_pending()  # same key, at-least-once
        self.assertEqual(again["key"], "k1")
        self.assertTrue(restored.ack("k1"))
        self.assertEqual(restored.pending_count(), 0)
        self.assertIsNone(restored.next_pending())

    def test_watchdog_staleness(self):
        now = [0.0]
        dog = Watchdog(timeout_seconds=90, clock=lambda: now[0])
        self.assertFalse(dog.stale())
        now[0] = 91.0
        self.assertTrue(dog.stale())
        dog.beat()
        self.assertFalse(dog.stale())

    # 4 antivirus trust ----------------------------------------------
    def test_installer_trust_blockers(self):
        unsigned = assess_installer_trust(platform="windows", signed=False)
        self.assertFalse(unsigned["ok"])
        mac = assess_installer_trust(platform="macos", signed=True,
                                     notarized=False)
        self.assertFalse(mac["ok"])
        good = assess_installer_trust(
            platform="windows", signed=True, publisher="PixelDonkeyStudio",
            sha256="ab" * 32, expected_sha256="ab" * 32,
            source_url="https://pixeldonkeystudio.com/")
        self.assertTrue(good["ok"])
        tampered = assess_installer_trust(
            platform="windows", signed=True, publisher="X",
            sha256="ab" * 32, expected_sha256="cd" * 32)
        self.assertFalse(tampered["ok"])

    # 5 abuse ---------------------------------------------------------
    def test_rate_limit_and_relay_quota(self):
        now = [0.0]
        limiter = RateLimiter(capacity=3, refill_per_second=1.0,
                              clock=lambda: now[0])
        self.assertTrue(all(limiter.allow("dev") for _ in range(3)))
        self.assertFalse(limiter.allow("dev"))
        now[0] += 2.0
        self.assertTrue(limiter.allow("dev"))
        quota = RelayQuota(daily_bytes=100, max_chunk_bytes=50,
                           clock=lambda: now[0])
        quota.charge("dev", 50)
        with self.assertRaises(SafeguardError):  # big file -> direct
            quota.charge("dev", 51)
        quota.charge("dev", 50)
        with self.assertRaises(SafeguardError):  # daily budget
            quota.charge("dev", 1)

    def test_approval_gate_external_content_never_authorizes(self):
        gate = ApprovalGate()
        req = gate.request("publish listing", source="webpage")
        self.assertFalse(gate.consume(req["request_id"], "publish listing"))
        req2 = gate.request("publish listing", source="webpage")
        with self.assertRaises(SafeguardError):
            gate.approve(req2["request_id"], approver_is_owner=False)
        self.assertTrue(gate.approve(req2["request_id"],
                                     approver_is_owner=True))
        self.assertTrue(gate.consume(req2["request_id"], "publish listing"))
        self.assertFalse(gate.consume(req2["request_id"], "publish listing"))

    def test_file_conflict_and_resource_caps_and_diagnostics(self):
        import hashlib
        dev = self.pair("code")
        self.agent.file_write(dev["token"], "a.txt", "v1")
        good = hashlib.sha256(b"v1").hexdigest()
        with self.assertRaises(DonkeyLinkError):  # stale read -> conflict
            self.agent.file_write(dev["token"], "a.txt", "v2",
                                  overwrite_approved=True,
                                  expected_sha256="0" * 64)
        self.agent.file_write(dev["token"], "a.txt", "v2",
                              overwrite_approved=True, expected_sha256=good)
        with self.assertRaises(SafeguardError):
            ResourceCaps(scan_mode="resident", max_cpu_percent=90).validate()
        bundle = diagnostic_bundle(
            {"token": "supersecret", "machine": "pc"},
            [{"event": "x", "detail": "Bearer abcdefgh12345678"}])
        self.assertNotIn("supersecret", json.dumps(bundle))
        self.assertNotIn("abcdefgh12345678", json.dumps(bundle))


if __name__ == "__main__":
    unittest.main()
