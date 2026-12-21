"""End-to-end crypto, stdlib only. / 端到端加密，纯标准库。

X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) + ChaCha20-Poly1305 AEAD
(RFC 8439), implemented in pure Python so DonkeyLink stays zero-dependency
on Windows/macOS/Linux. Verified against the RFC test vectors in
tests/test_remote.py. The relay only ever sees ciphertext envelopes.

Honest limits: pure-Python crypto is not constant-time. That is acceptable
here because the attacker model is a blind relay / network observer, not a
co-resident process timing the agent; the local machine is already trusted.
Do not reuse this module for other purposes without review.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct

_P = 2 ** 255 - 19
_A24 = 121665  # (486662 - 2) / 4


class CryptoError(Exception):
    pass


# ------------------------------------------------------------------ X25519
def _decode_u(data: bytes) -> int:
    if len(data) != 32:
        raise CryptoError("bad X25519 public key length")
    return int.from_bytes(data, "little") & ((1 << 255) - 1)


def _decode_scalar(data: bytes) -> int:
    if len(data) != 32:
        raise CryptoError("bad X25519 private key length")
    k = bytearray(data)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519(private_key: bytes, public_key: bytes) -> bytes:
    """RFC 7748 X25519. Rejects all-zero (small-order) results."""
    k = _decode_scalar(private_key)
    x1 = _decode_u(public_key)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * (da - cb) ** 2 % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, _P - 2, _P) % _P
    out = result.to_bytes(32, "little")
    if out == b"\x00" * 32:
        raise CryptoError("small-order X25519 public key rejected")
    return out


def generate_keypair() -> tuple[bytes, bytes]:
    private = os.urandom(32)
    return private, x25519(private, (9).to_bytes(32, "little"))


def public_from_private(private_key: bytes) -> bytes:
    return x25519(private_key, (9).to_bytes(32, "little"))


# ------------------------------------------------------------------ HKDF
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


# ------------------------------------------------------- ChaCha20-Poly1305
def _rotl(v: int, n: int) -> int:
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def _quarter(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl(x[b] ^ x[c], 7)


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    consts = struct.unpack("<4I", b"expand 32-byte k")
    state = list(consts + struct.unpack("<8I", key) + (counter,)
                 + struct.unpack("<3I", nonce))
    work = list(state)
    for _ in range(10):
        _quarter(work, 0, 4, 8, 12)
        _quarter(work, 1, 5, 9, 13)
        _quarter(work, 2, 6, 10, 14)
        _quarter(work, 3, 7, 11, 15)
        _quarter(work, 0, 5, 10, 15)
        _quarter(work, 1, 6, 11, 12)
        _quarter(work, 2, 7, 8, 13)
        _quarter(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((w + s) & 0xFFFFFFFF)
                                 for w, s in zip(work, state)])


def _chacha20(key: bytes, nonce: bytes, counter: int, data: bytes) -> bytes:
    out = bytearray()
    for offset in range(0, len(data), 64):
        block = _chacha_block(key, counter, nonce)
        counter += 1
        chunk = data[offset:offset + 64]
        out.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(out)


def _poly1305_mac(msg: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(msg), 16):
        chunk = msg[offset:offset + 16]
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    return b"" if len(data) % 16 == 0 else b"\x00" * (16 - len(data) % 16)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                 aad: bytes = b"") -> bytes:
    """Returns ciphertext || 16-byte tag. / 返回密文+标签。"""
    if len(key) != 32 or len(nonce) != 12:
        raise CryptoError("bad AEAD key/nonce length")
    poly_key = _chacha_block(key, 0, nonce)[:32]
    ciphertext = _chacha20(key, nonce, 1, plaintext)
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + struct.pack("<QQ", len(aad), len(ciphertext)))
    return ciphertext + _poly1305_mac(mac_data, poly_key)


def aead_decrypt(key: bytes, nonce: bytes, data: bytes,
                 aad: bytes = b"") -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(data) < 16:
        raise CryptoError("bad AEAD input")
    ciphertext, tag = data[:-16], data[-16:]
    poly_key = _chacha_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
                + struct.pack("<QQ", len(aad), len(ciphertext)))
    if not hmac.compare_digest(_poly1305_mac(mac_data, poly_key), tag):
        raise CryptoError("AEAD authentication failed / 密文认证失败")
    return _chacha20(key, nonce, 1, ciphertext)


# ------------------------------------------------------------------ sealing
def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64d(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > 4_000_000:
        raise CryptoError("bad base64 field")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:
        raise CryptoError("bad base64 field") from exc


def _session_key(shared: bytes, salt: bytes, kind: str,
                 sender_pub: bytes, recipient_pub: bytes) -> bytes:
    info = (b"donkeylink/v1/" + kind.encode() + b"/"
            + sender_pub + b"/" + recipient_pub)
    return hkdf(shared, salt, info, 32)


def seal(private_key: bytes, sender_pub: bytes, recipient_pub: bytes,
         salt: bytes, kind: str, plaintext: bytes) -> dict:
    """Encrypt one envelope for the recipient. Relay sees only this dict."""
    shared = x25519(private_key, recipient_pub)
    key = _session_key(shared, salt, kind, sender_pub, recipient_pub)
    nonce = os.urandom(12)
    aad = kind.encode() + b"|" + sender_pub + b"|" + recipient_pub
    return {"v": 1, "kind": kind, "from": b64e(sender_pub),
            "nonce": b64e(nonce),
            "ct": b64e(aead_encrypt(key, nonce, plaintext, aad))}


def open_envelope(private_key: bytes, recipient_pub: bytes, salt: bytes,
                  envelope: dict, expect_kind: str | None = None) -> tuple[bytes, bytes]:
    """Decrypt; returns (sender_pub, plaintext). Raises CryptoError."""
    if not isinstance(envelope, dict) or envelope.get("v") != 1:
        raise CryptoError("bad envelope")
    kind = envelope.get("kind")
    if not isinstance(kind, str) or not kind or len(kind) > 32:
        raise CryptoError("bad envelope kind")
    if expect_kind is not None and kind != expect_kind:
        raise CryptoError("unexpected envelope kind")
    sender_pub = b64d(envelope.get("from", ""))
    nonce = b64d(envelope.get("nonce", ""))
    ciphertext = b64d(envelope.get("ct", ""))
    if len(sender_pub) != 32 or len(nonce) != 12:
        raise CryptoError("bad envelope fields")
    shared = x25519(private_key, sender_pub)
    key = _session_key(shared, salt, kind, sender_pub, recipient_pub)
    aad = kind.encode() + b"|" + sender_pub + b"|" + recipient_pub
    return sender_pub, aead_decrypt(key, nonce, ciphertext, aad)
