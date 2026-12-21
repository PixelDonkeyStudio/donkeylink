"""Relay + QR + E2E tests. / 中继、二维码、端到端加密测试。"""
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from donkeylink.core import Agent
from donkeylink.crypto import (CryptoError, aead_decrypt, aead_encrypt, b64d,
                               b64e, generate_keypair, open_envelope, seal,
                               x25519)
from donkeylink.qr import QrError, encode_qr
from donkeylink.relay import (AgentConnector, RelayError, RemoteClient,
                              make_relay_server, pack_pairing_payload,
                              unpack_pairing_payload)
from donkeylink.settings import Settings


class CryptoTests(unittest.TestCase):
    def test_x25519_rfc7748_vector(self):
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        u = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        self.assertEqual(
            x25519(scalar, u).hex(),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    def test_x25519_dh_agreement_and_small_order(self):
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        self.assertEqual(x25519(priv_a, pub_b), x25519(priv_b, pub_a))
        with self.assertRaises(CryptoError):
            x25519(priv_a, b"\x00" * 32)

    def test_aead_rfc8439_vector_and_tamper(self):
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plaintext = (b"Ladies and Gentlemen of the class of '99: If I could "
                     b"offer you only one tip for the future, sunscreen "
                     b"would be it.")
        sealed = aead_encrypt(key, nonce, plaintext, aad)
        self.assertEqual(sealed[-16:].hex(),
                         "1ae10b594f09e26a7e902ecbd0600691")
        self.assertEqual(aead_decrypt(key, nonce, sealed, aad), plaintext)
        tampered = bytes([sealed[0] ^ 1]) + sealed[1:]
        with self.assertRaises(CryptoError):
            aead_decrypt(key, nonce, tampered, aad)

    def test_seal_open_round_trip_and_wrong_key(self):
        priv_a, pub_a = generate_keypair()
        priv_b, pub_b = generate_keypair()
        priv_c, _ = generate_keypair()
        envelope = seal(priv_a, pub_a, pub_b, b"salt", "rpc", b"secret-data")
        self.assertNotIn("secret", json.dumps(envelope))
        sender, plaintext = open_envelope(priv_b, pub_b, b"salt", envelope,
                                          "rpc")
        self.assertEqual((sender, plaintext), (pub_a, b"secret-data"))
        with self.assertRaises(CryptoError):
            open_envelope(priv_c, pub_b, b"salt", envelope, "rpc")


class QrTests(unittest.TestCase):
    def test_qr_structure_and_versions(self):
        qr = encode_qr("HELLO WORLD")
        self.assertEqual((qr.version, qr.size), (1, 21))
        # Finder pattern corners / 定位图案
        self.assertTrue(all(qr.modules[0][x] for x in range(7)))
        self.assertTrue(qr.modules[3][3])
        self.assertFalse(qr.modules[1][1])
        long_qr = encode_qr("https://relay.example.com/p#" + "A" * 120)
        self.assertLessEqual(long_qr.version, 10)
        with self.assertRaises(QrError):
            encode_qr("x" * 300)

    def test_pairing_payload_round_trip(self):
        _, pub = generate_keypair()
        payload = pack_pairing_payload(
            "https://relay.example.com", b64e(b"\x01" * 16), pub,
            b"\x02" * 16, "123456", "owner", "theking")
        self.assertTrue(payload.startswith("https://relay.example.com/p#"))
        info = unpack_pairing_payload(payload)
        self.assertEqual(info["relay_url"], "https://relay.example.com")
        self.assertEqual(info["agent_pub"], pub)
        self.assertEqual(info["code"], "123456")
        self.assertEqual(info["preset"], "owner")
        self.assertEqual(info["machine_name"], "theking")
        qr = encode_qr(payload)
        self.assertLessEqual(qr.version, 10)


class RelayEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.relay = make_relay_server("127.0.0.1", 0)
        self.relay_url = f"http://127.0.0.1:{self.relay.server_address[1]}"
        threading.Thread(target=self.relay.serve_forever,
                         daemon=True).start()
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        # write_bytes: write_text would translate \n to \r\n on Windows,
        # and file.read preserves bytes exactly.
        (self.workspace / "hello.txt").write_bytes(b"hi remote\n")
        self.state_path = Path(self.tmp.name) / "remote_state.json"
        self.agent = Agent(self.workspace, machine_name="test-pc")
        self.connector = AgentConnector(self.agent, self.relay_url,
                                        self.state_path)
        self.connector.start()

    def tearDown(self):
        self.connector.stop()
        self.relay.shutdown()
        self.relay.server_close()
        self.tmp.cleanup()

    def pair(self, preset="code", name="Phone"):
        pairing = self.agent.pairing.create_code(preset=preset)
        payload = self.connector.pairing_payload(pairing)
        return RemoteClient.pair(payload, name)

    def test_pair_and_remote_calls(self):
        client, result = self.pair()
        self.assertEqual(result["preset"], "code")
        self.assertEqual(client.call("status")["machine_name"], "test-pc")
        entries = client.call("file.list", {"path": "."})["entries"]
        self.assertEqual([e["name"] for e in entries], ["hello.txt"])
        self.assertEqual(client.call("file.read", {"path": "hello.txt"})
                         ["content"], "hi remote\n")
        client.call("file.write", {"path": "new.txt", "content": "from afar"})
        self.assertEqual((self.workspace / "new.txt").read_text(), "from afar")
        with self.assertRaises(RelayError):
            client.call("file.read", {"path": "../outside.txt"})

    def test_readonly_preset_cannot_write(self):
        client, _ = self.pair(preset="readonly")
        with self.assertRaises(RelayError):
            client.call("file.write", {"path": "x.txt", "content": "no"})

    def test_stolen_token_without_key_is_useless(self):
        client, _ = self.pair()
        attacker = RemoteClient(self.relay_url, client.channel_id,
                                client.agent_pub, token=client.token)
        with self.assertRaises(RelayError):
            attacker.call("status", timeout=10)

    def test_replayed_envelope_rejected(self):
        client, _ = self.pair()
        # Capture a valid envelope by sealing the same request twice with
        # the same id through the transport directly.
        payload = {"id": "fixed-id", "ts": time.time(),
                   "token": client.token, "method": "status", "params": {}}
        envelope = seal(client.private_key, client.public_key,
                        client.agent_pub, b64d(client.channel_id), "rpc",
                        json.dumps(payload).encode())
        client.transport.post("agent", envelope)
        client.transport.post("agent", envelope)  # replay
        time.sleep(1.0)
        messages = client.transport.poll("client", 0, wait=2)
        results = []
        for message in messages:
            try:
                _, plaintext = open_envelope(
                    client.private_key, client.public_key,
                    b64d(client.channel_id), json.loads(message["body"]),
                    "rpc_result")
                results.append(json.loads(plaintext))
            except CryptoError:
                continue
        fixed = [r for r in results if r.get("id") == "fixed-id"]
        self.assertEqual(len(fixed), 2)
        self.assertEqual(sum(1 for r in fixed if r["ok"]), 1)
        self.assertTrue(any("replay" in r.get("error", "") or
                            "重放" in r.get("error", "") for r in fixed))

    def test_relay_is_blind_and_channel_auth_enforced(self):
        client, _ = self.pair()
        client.call("file.read", {"path": "hello.txt"})
        # Everything the relay stored is ciphertext: no token, no content.
        store = self.relay.RequestHandlerClass  # noqa: F841 (existence)
        bodies = []
        for box in ("agent", "client"):
            for message in client.transport.poll(box, 0, wait=0,
                                                 auth=self.connector.relay_auth
                                                 if box == "agent" else ""):
                bodies.append(message["body"])
        joined = " ".join(bodies)
        self.assertNotIn(client.token, joined)
        self.assertNotIn("hi remote", joined)
        # Posting a fake response without agent auth is refused.
        request = urllib.request.Request(
            f"{self.relay_url}/v1/channels/{client.channel_id}/messages",
            data=json.dumps({"box": "client", "body": "{}"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(caught.exception.code, 403)

    def test_pairing_survives_agent_restart(self):
        client, _ = self.pair()
        profile = client.profile()
        self.connector.stop()
        agent2 = Agent(self.workspace, machine_name="test-pc")
        connector2 = AgentConnector(agent2, self.relay_url, self.state_path)
        connector2.start()
        try:
            client2 = RemoteClient.from_profile(profile)
            self.assertEqual(client2.call("status")["machine_name"],
                             "test-pc")
        finally:
            connector2.stop()
            self.connector = connector2  # tearDown stops it again safely

    def test_wrong_qr_secret_cannot_pair(self):
        pairing = self.agent.pairing.create_code(preset="readonly")
        payload = self.connector.pairing_payload(pairing)
        info = unpack_pairing_payload(payload)
        forged = pack_pairing_payload(
            info["relay_url"], info["channel_id"], info["agent_pub"],
            b"\x09" * 16, info["code"], "readonly", "test-pc")
        with self.assertRaises(RelayError):
            RemoteClient.pair(forged, "Attacker", timeout=4)


class SettingsRelayTests(unittest.TestCase):
    def test_relay_url_validation(self):
        self.assertEqual(Settings(relay_url="https://relay.example.com/")
                         .validate().relay_url,
                         "https://relay.example.com")
        self.assertEqual(Settings(relay_url="http://evil.example.com")
                         .validate().relay_url, "")
        self.assertEqual(Settings(relay_url="http://127.0.0.1:8790")
                         .validate().relay_url, "http://127.0.0.1:8790")


if __name__ == "__main__":
    unittest.main()
