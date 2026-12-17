"""Minimal pure-Python AES (128/192/256) with CBC mode.

No third-party dependencies: the analysis box has no PyPI access, so the
Type-4 container work must run on the standard library alone.
Validated against NIST SP 800-38A F.2.5 (CBC-AES256) and F.1.1 (ECB-AES128).
"""

SBOX = [0] * 256
INV_SBOX = [0] * 256


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a = (a ^ 0x11B) & 0xFF
    return a


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_tables():
    def rotl8(x, n):
        return ((x << n) | (x >> (8 - n))) & 0xFF

    for x in range(256):
        if x == 0:
            inv = 0
        else:
            inv = 1
            for _ in range(254):
                inv = _gmul(inv, x)
        s = inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^ rotl8(inv, 4) ^ 0x63
        SBOX[x] = s & 0xFF
        INV_SBOX[SBOX[x]] = x


_build_tables()

RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D]


def _expand_key(key):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16/24/32 bytes")
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [SBOX[b] for b in temp]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w, nr


def _add_round_key(s, w, rnd):
    for c in range(4):
        for r in range(4):
            s[4 * c + r] ^= w[4 * rnd + c][r]


def _sub_bytes(s):
    for i in range(16):
        s[i] = SBOX[s[i]]


def _inv_sub_bytes(s):
    for i in range(16):
        s[i] = INV_SBOX[s[i]]


def _shift_rows(s):
    out = list(s)
    for r in range(1, 4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c + r) % 4) + r]
    s[:] = out


def _inv_shift_rows(s):
    out = list(s)
    for r in range(1, 4):
        for c in range(4):
            out[4 * ((c + r) % 4) + r] = s[4 * c + r]
    s[:] = out


def _mix_columns(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
        s[4 * c + 1] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
        s[4 * c + 2] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
        s[4 * c + 3] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)


def _inv_mix_columns(s):
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        s[4 * c + 0] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
        s[4 * c + 1] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
        s[4 * c + 2] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
        s[4 * c + 3] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)


class AES:
    def __init__(self, key):
        self.w, self.nr = _expand_key(key)

    def encrypt_block(self, block):
        s = list(block)
        _add_round_key(s, self.w, 0)
        for rnd in range(1, self.nr):
            _sub_bytes(s)
            _shift_rows(s)
            _mix_columns(s)
            _add_round_key(s, self.w, rnd)
        _sub_bytes(s)
        _shift_rows(s)
        _add_round_key(s, self.w, self.nr)
        return bytes(s)

    def decrypt_block(self, block):
        s = list(block)
        _add_round_key(s, self.w, self.nr)
        for rnd in range(self.nr - 1, 0, -1):
            _inv_shift_rows(s)
            _inv_sub_bytes(s)
            _add_round_key(s, self.w, rnd)
            _inv_mix_columns(s)
        _inv_shift_rows(s)
        _inv_sub_bytes(s)
        _add_round_key(s, self.w, 0)
        return bytes(s)


def cbc_encrypt(key, iv, data):
    if len(data) % 16:
        raise ValueError("CBC payload must be a multiple of 16 bytes")
    aes = AES(key)
    prev = bytes(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        prev = aes.encrypt_block(block)
        out += prev
    return bytes(out)


def cbc_decrypt(key, iv, data):
    if len(data) % 16:
        raise ValueError("CBC payload must be a multiple of 16 bytes")
    aes = AES(key)
    prev = bytes(iv)
    out = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(aes.decrypt_block(block), prev))
        prev = block
    return bytes(out)


if __name__ == "__main__":
    k256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    ct = cbc_encrypt(k256, iv, pt)
    want = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
    print("CBC-AES256 encrypt:", "PASS" if ct == want else "FAIL " + ct.hex())
    print("CBC-AES256 decrypt:", "PASS" if cbc_decrypt(k256, iv, want) == pt else "FAIL")
    k128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    one = AES(k128).encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"))
    print("ECB-AES128:", "PASS" if one.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a" else "FAIL " + one.hex())
