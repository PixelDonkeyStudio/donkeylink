"""QR Code encoder (byte mode, ECC level M, versions 1-10), stdlib only.

二维码编码器（字节模式、纠错 M、版本 1–10），纯标准库，桌面窗口直接画。
Implements ISO/IEC 18004 encoding: Reed-Solomon over GF(256), block
interleaving, mask evaluation by penalty score. Payloads up to 213 bytes
(version 10-M). Scanning is done by the phone camera / client app; this
module only renders the code.
"""
from __future__ import annotations

# (ec_codewords_per_block, ((num_blocks, data_cw_per_block), ...)) for M
_ECC_M = {
    1: (10, ((1, 16),)),
    2: (16, ((1, 28),)),
    3: (26, ((1, 44),)),
    4: (18, ((2, 32),)),
    5: (24, ((2, 43),)),
    6: (16, ((4, 27),)),
    7: (18, ((4, 31),)),
    8: (22, ((2, 38), (2, 39))),
    9: (22, ((3, 36), (2, 37))),
    10: (26, ((4, 43), (1, 44))),
}
_ALIGNMENT = {
    1: (), 2: (6, 18), 3: (6, 22), 4: (6, 26), 5: (6, 30),
    6: (6, 34), 7: (6, 22, 38), 8: (6, 24, 42), 9: (6, 26, 46),
    10: (6, 28, 50),
}
_REMAINDER_BITS = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}


class QrError(Exception):
    pass


# ------------------------------------------------------------- GF(256) / RS
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for i in range(len(result)):
            result[i] = _gf_mul(result[i], root)
            if i + 1 < len(result):
                result[i] ^= result[i + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: bytes, divisor: list[int]) -> bytes:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return bytes(result)


# ------------------------------------------------------------------ bitstream
class _BitBuffer:
    def __init__(self):
        self.bits: list[int] = []

    def append(self, value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def __len__(self) -> int:
        return len(self.bits)


def _data_capacity_bits(version: int) -> int:
    _, groups = _ECC_M[version]
    return sum(n * d for n, d in groups) * 8


def _encode_data_codewords(payload: bytes, version: int) -> bytes:
    capacity = _data_capacity_bits(version)
    buf = _BitBuffer()
    buf.append(0b0100, 4)                       # byte mode
    buf.append(len(payload), 8 if version <= 9 else 16)
    for byte in payload:
        buf.append(byte, 8)
    if len(buf) > capacity:
        raise QrError("payload too large for QR version")
    buf.append(0, min(4, capacity - len(buf)))  # terminator
    buf.append(0, (-len(buf)) % 8)              # byte align
    pad = 0xEC
    while len(buf) < capacity:
        buf.append(pad, 8)
        pad ^= 0xEC ^ 0x11
    out = bytearray()
    for i in range(0, len(buf), 8):
        byte = 0
        for bit in buf.bits[i:i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def _interleaved_codewords(payload: bytes, version: int) -> bytes:
    ec_len, groups = _ECC_M[version]
    data = _encode_data_codewords(payload, version)
    blocks, offset = [], 0
    divisor = _rs_divisor(ec_len)
    for count, size in groups:
        for _ in range(count):
            block = data[offset:offset + size]
            offset += size
            blocks.append((block, _rs_remainder(block, divisor)))
    out = bytearray()
    for i in range(max(len(b[0]) for b in blocks)):
        for block, _ in blocks:
            if i < len(block):
                out.append(block[i])
    for i in range(ec_len):
        for _, ecc in blocks:
            out.append(ecc[i])
    return bytes(out)


# ------------------------------------------------------------------ matrix
class QrCode:
    """modules[y][x] booleans, no quiet zone. / 模块矩阵，不含静区。"""

    def __init__(self, version: int, modules: list[list[bool]]):
        self.version = version
        self.modules = modules
        self.size = len(modules)

    def to_text(self, quiet: int = 2) -> str:
        rows = []
        blank = "  " * (self.size + quiet * 2)
        rows.extend([blank] * quiet)
        for row in self.modules:
            rows.append("  " * quiet
                        + "".join("██" if m else "  " for m in row)
                        + "  " * quiet)
        rows.extend([blank] * quiet)
        return "\n".join(rows)


def _format_bits(mask: int) -> int:
    data = (0b00 << 3) | mask          # ECC level M format bits = 00
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _version_bits(version: int) -> int:
    rem = version
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (version << 12) | rem


def _mask_bit(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return (x * y) % 2 + (x * y) % 3 == 0
    if mask == 6:
        return ((x * y) % 2 + (x * y) % 3) % 2 == 0
    return ((x + y) % 2 + (x * y) % 3) % 2 == 0


def _build_matrix(version: int, codewords: bytes, mask: int) -> list[list[bool]]:
    size = version * 4 + 17
    modules: list[list[bool | None]] = [[None] * size for _ in range(size)]
    function = [[False] * size for _ in range(size)]

    def set_fn(x: int, y: int, dark: bool) -> None:
        if 0 <= x < size and 0 <= y < size:
            modules[y][x] = dark
            function[y][x] = True

    # Timing patterns
    for i in range(size):
        set_fn(i, 6, i % 2 == 0)
        set_fn(6, i, i % 2 == 0)
    # Finder patterns with separators
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                dist = max(abs(dx), abs(dy))
                set_fn(cx + dx, cy + dy, dist != 2 and dist != 4)
    # Alignment patterns
    centers = _ALIGNMENT[version]
    for i, cy in enumerate(centers):
        for j, cx in enumerate(centers):
            if (i == 0 and j == 0) or (i == 0 and j == len(centers) - 1) \
                    or (i == len(centers) - 1 and j == 0):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_fn(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    # Reserve format info (filled after mask chosen) + dark module
    for i in range(6):
        set_fn(8, i, False)
    set_fn(8, 7, False)
    set_fn(8, 8, False)
    set_fn(7, 8, False)
    for i in range(9, 15):
        set_fn(14 - i, 8, False)
    for i in range(8):
        set_fn(size - 1 - i, 8, False)
    for i in range(8, 15):
        set_fn(8, size - 15 + i, False)
    set_fn(8, size - 8, True)
    # Version info
    if version >= 7:
        bits = _version_bits(version)
        for i in range(18):
            dark = ((bits >> i) & 1) != 0
            set_fn(size - 11 + i % 3, i // 3, dark)
            set_fn(i // 3, size - 11 + i % 3, dark)

    # Data placement (zigzag, skipping column 6)
    bits: list[int] = []
    for byte in codewords:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    bits.extend([0] * _REMAINDER_BITS[version])
    index = 0
    upward = True
    col = size - 1
    while col >= 1:
        if col == 6:
            col = 5
        rows = range(size - 1, -1, -1) if upward else range(size)
        for y in rows:
            for x in (col, col - 1):
                if not function[y][x]:
                    bit = bits[index] if index < len(bits) else 0
                    index += 1
                    if _mask_bit(mask, x, y):
                        bit ^= 1
                    modules[y][x] = bool(bit)
        upward = not upward
        col -= 2

    # Format information
    fmt = _format_bits(mask)
    for i in range(15):
        dark = ((fmt >> i) & 1) != 0
        if i < 6:
            modules[i][8] = dark
        elif i == 6:
            modules[7][8] = dark
        elif i == 7:
            modules[8][8] = dark
        elif i == 8:
            modules[8][7] = dark
        else:
            modules[8][14 - i] = dark
        if i < 8:
            modules[8][size - 1 - i] = dark
        else:
            modules[size - 15 + i][8] = dark
    modules[size - 8][8] = True
    return [[bool(cell) for cell in row] for row in modules]


def _penalty(modules: list[list[bool]]) -> int:
    size = len(modules)
    score = 0
    lines = list(modules) + [[modules[y][x] for y in range(size)]
                              for x in range(size)]
    for line in lines:  # runs of >=5
        run, color = 1, line[0]
        for cell in line[1:]:
            if cell == color:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run, color = 1, cell
        if run >= 5:
            score += run - 2
    for y in range(size - 1):  # 2x2 blocks
        for x in range(size - 1):
            if modules[y][x] == modules[y][x + 1] == \
                    modules[y + 1][x] == modules[y + 1][x + 1]:
                score += 3
    dark = sum(sum(row) for row in modules)
    percent = dark * 100 // (size * size)
    score += (abs(percent - 50) // 5) * 10
    return score


def encode_qr(payload: str | bytes) -> QrCode:
    """Encode text/bytes at ECC M, smallest fitting version 1-10."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    for version in range(1, 11):
        length_bits = 8 if version <= 9 else 16
        if 4 + length_bits + len(data) * 8 <= _data_capacity_bits(version):
            codewords = _interleaved_codewords(data, version)
            best = min((_build_matrix(version, codewords, mask)
                        for mask in range(8)), key=_penalty)
            return QrCode(version, best)
    raise QrError(
        f"payload {len(data)} bytes exceeds QR version 10-M (213 bytes) / "
        "载荷太长，超出二维码容量")
