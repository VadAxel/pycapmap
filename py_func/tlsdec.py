"""TLS back to plaintext, with the secrets of a key log (SSLKEYLOGFILE, or the ones a pcapng carries).

    keys = KeyLog.load("keys.log")                      # or KeyLog(secrets_of_pcapng(path)); keys.add(more)
    r = decrypt(c2s, s2c, keys, order)                  # the two reassembled byte streams of one connection
    r.ok, r.why, r.chunks, r.data, r.certs, r.prefix    # see Result
    h2_messages(*r.data)                                # the HTTP/2 exchanges in it, if that is what it carried

TLS 1.3 (AES-GCM, ChaCha20-Poly1305; 0-RTT data, key updates, a retried hello) and TLS 1.0 - 1.2 (AES-GCM,
ChaCha20-Poly1305, AES-CBC with the MAC inside or outside; resumed sessions).  Nothing but the standard
library: the ciphers are written here.  They work on a whole record at a time with byte tables and big
integers, so the time goes into C code and not into a loop over blocks.

What is checked: CBC records all carry a MAC and every one is verified.  GCM and ChaCha20 tags are
verified on the first record of each key (and on every record with ``full=True``): that tells wrong
keys from a damaged stream, and leaves the rest at the speed of the cipher.  Decryption stops at the
first record that fails; what came before it is kept.

Not done: SSL 3.0, DTLS and QUIC, renegotiation, compression, suites outside SUITES (Camellia, ARIA,
CCM, 3DES, RC4, PSK), TLS 1.2 without a CLIENT_RANDOM line unless the session it resumes was decrypted
with the same KeyLog before.
"""

from __future__ import annotations

import hashlib
import hmac
import mmap
import struct
import sys
from array import array

__all__ = ["KeyLog", "Result", "decrypt", "secrets_of_pcapng", "h2_messages", "SUITES"]

_fb = int.from_bytes
_LITTLE = sys.byteorder == "little"


# ---- AES ------------------------------------------------------------------------------------------------

def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)                                    # p * 3
        q ^= q << 1                                          # q / 3
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for n in (1, 2, 3, 4):
            x ^= ((q << n) | (q >> (8 - n))) & 0xFF
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


_SBOX = _sbox()
_INV = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV[_v] = _i
_S1 = bytes(_SBOX)                                            # the tables bytes.translate() works with
_S2 = bytes(_xtime(v) for v in _SBOX)
_I1 = bytes(_INV)
_I9 = bytes(_gmul(v, 9) for v in _INV)
_I11 = bytes(_gmul(v, 11) for v in _INV)
_I13 = bytes(_gmul(v, 13) for v in _INV)
_I14 = bytes(_gmul(v, 14) for v in _INV)


class _Aes:
    """AES on n blocks at once.

    The state is kept as four rows, each the 4n bytes of that row (column 0 of every block, then
    column 1, ...).  SubBytes is a translate(), ShiftRows a rotation of the row by n bytes per step,
    MixColumns and AddRoundKey are XORs of big integers.
    """

    def __init__(self, key):
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key of %d bytes" % len(key))
        nk = len(key) // 4
        self.rounds = nk + 6
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (self.rounds + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = [_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = [_SBOX[v] for v in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        self.rk = [bytes(sum(w[4 * r:4 * r + 4], [])) for r in range(self.rounds + 1)]
        dk = [self.rk[0]]
        for rk in self.rk[1:-1]:                              # the keys of the equivalent inverse cipher
            out = bytearray(16)
            for c in range(0, 16, 4):
                b = rk[c:c + 4]
                for r in range(4):
                    out[c + r] = _gmul(b[r], 14) ^ _gmul(b[(r + 1) & 3], 11) ^ _gmul(b[(r + 2) & 3], 13) ^ _gmul(b[(r + 3) & 3], 9)
            dk.append(bytes(out))
        dk.append(self.rk[-1])
        self.dk = dk
        self._ek = {}
        self._dk = {}

    @staticmethod
    def _spread(keys, n, cache):
        got = cache.get(n)
        if got is None:
            if len(cache) > 12:
                cache.clear()
            got = cache[n] = [[_fb(b"".join(bytes((k[4 * c + r],)) * n for c in range(4)), "big") for r in range(4)] for k in keys]
        return got

    def _enc(self, a0, a1, a2, a3, n):
        """Rows in (integers), rows out (bytes)."""
        ks = self._spread(self.rk, n, self._ek)
        w, n2, n3 = 4 * n, 2 * n, 3 * n
        S1, S2, fb = _S1, _S2, _fb
        k = ks[0]
        a0 ^= k[0]
        a1 ^= k[1]
        a2 ^= k[2]
        a3 ^= k[3]
        for k in ks[1:-1]:
            r0 = a0.to_bytes(w, "big")
            r1 = a1.to_bytes(w, "big")
            r1 = r1[n:] + r1[:n]
            r2 = a2.to_bytes(w, "big")
            r2 = r2[n2:] + r2[:n2]
            r3 = a3.to_bytes(w, "big")
            r3 = r3[n3:] + r3[:n3]
            s0 = fb(r0.translate(S1), "big")
            s1 = fb(r1.translate(S1), "big")
            s2 = fb(r2.translate(S1), "big")
            s3 = fb(r3.translate(S1), "big")
            d0 = fb(r0.translate(S2), "big")
            d1 = fb(r1.translate(S2), "big")
            d2 = fb(r2.translate(S2), "big")
            d3 = fb(r3.translate(S2), "big")
            t = s0 ^ s1 ^ s2 ^ s3
            a0 = t ^ s0 ^ d0 ^ d1 ^ k[0]
            a1 = t ^ s1 ^ d1 ^ d2 ^ k[1]
            a2 = t ^ s2 ^ d2 ^ d3 ^ k[2]
            a3 = t ^ s3 ^ d3 ^ d0 ^ k[3]
        k = ks[-1]
        r1 = a1.to_bytes(w, "big")
        r2 = a2.to_bytes(w, "big")
        r3 = a3.to_bytes(w, "big")
        return ((fb(a0.to_bytes(w, "big").translate(S1), "big") ^ k[0]).to_bytes(w, "big"),
                (fb((r1[n:] + r1[:n]).translate(S1), "big") ^ k[1]).to_bytes(w, "big"),
                (fb((r2[n2:] + r2[:n2]).translate(S1), "big") ^ k[2]).to_bytes(w, "big"),
                (fb((r3[n3:] + r3[:n3]).translate(S1), "big") ^ k[3]).to_bytes(w, "big"))

    def _dec(self, a0, a1, a2, a3, n):
        ks = self._spread(self.dk, n, self._dk)
        w, n2, n3 = 4 * n, 2 * n, 3 * n
        fb = _fb
        k = ks[-1]
        a0 ^= k[0]
        a1 ^= k[1]
        a2 ^= k[2]
        a3 ^= k[3]
        for k in ks[-2:0:-1]:
            r0 = a0.to_bytes(w, "big")
            r1 = a1.to_bytes(w, "big")
            r1 = r1[n3:] + r1[:n3]
            r2 = a2.to_bytes(w, "big")
            r2 = r2[n2:] + r2[:n2]
            r3 = a3.to_bytes(w, "big")
            r3 = r3[n:] + r3[:n]
            a0 = fb(r0.translate(_I14), "big") ^ fb(r1.translate(_I11), "big") ^ fb(r2.translate(_I13), "big") ^ fb(r3.translate(_I9), "big") ^ k[0]
            a1 = fb(r1.translate(_I14), "big") ^ fb(r2.translate(_I11), "big") ^ fb(r3.translate(_I13), "big") ^ fb(r0.translate(_I9), "big") ^ k[1]
            a2 = fb(r2.translate(_I14), "big") ^ fb(r3.translate(_I11), "big") ^ fb(r0.translate(_I13), "big") ^ fb(r1.translate(_I9), "big") ^ k[2]
            a3 = fb(r3.translate(_I14), "big") ^ fb(r0.translate(_I11), "big") ^ fb(r1.translate(_I13), "big") ^ fb(r2.translate(_I9), "big") ^ k[3]
        k = ks[0]
        r1 = a1.to_bytes(w, "big")
        r2 = a2.to_bytes(w, "big")
        r3 = a3.to_bytes(w, "big")
        return ((fb(a0.to_bytes(w, "big").translate(_I1), "big") ^ k[0]).to_bytes(w, "big"),
                (fb((r1[n3:] + r1[:n3]).translate(_I1), "big") ^ k[1]).to_bytes(w, "big"),
                (fb((r2[n2:] + r2[:n2]).translate(_I1), "big") ^ k[2]).to_bytes(w, "big"),
                (fb((r3[n:] + r3[:n]).translate(_I1), "big") ^ k[3]).to_bytes(w, "big"))

    @staticmethod
    def _rows(data):
        return [_fb(data[r::16] + data[r + 4::16] + data[r + 8::16] + data[r + 12::16], "big") for r in range(4)]

    @staticmethod
    def _blocks(rows, n):
        out = bytearray(16 * n)
        for r in range(4):
            row = rows[r]
            for c in range(4):
                out[4 * c + r::16] = row[c * n:(c + 1) * n]
        return out

    def encrypt(self, data):
        """ECB over whole blocks."""
        n = len(data) // 16
        return bytes(self._blocks(self._enc(*self._rows(data), n), n)) if n else b""

    def decrypt(self, data):
        n = len(data) // 16
        return bytes(self._blocks(self._dec(*self._rows(data), n), n)) if n else b""

    def cbc_decrypt(self, iv, data):
        n = len(data) // 16
        if not n:
            return b""
        plain = _fb(self._blocks(self._dec(*self._rows(data), n), n), "big") ^ _fb(iv + data[:16 * n - 16], "big")
        return plain.to_bytes(16 * n, "big")

    def ctr(self, iv, first, n):
        """n blocks of key stream for the counter blocks iv (12 bytes) + first, first + 1, ..."""
        out = bytearray()
        while n:                                             # the batch size the tables are worth
            m = min(n, 4096)
            cnt = array("I", range(first, first + m))
            if _LITTLE:
                cnt.byteswap()
            cnt = cnt.tobytes()
            rows = [_fb(bytes((iv[r],)) * m + bytes((iv[r + 4],)) * m + bytes((iv[r + 8],)) * m + cnt[r::4], "big") for r in range(4)]
            out += self._blocks(self._enc(*rows, m), m)
            first += m
            n -= m
        return out


def _xor(a, b):
    """a XOR the first len(a) bytes of b."""
    n = len(a)
    if not n:
        return b""
    return (_fb(a, "big") ^ _fb(b[:n] if len(b) != n else b, "big")).to_bytes(n, "big")


class _Ghash:
    """The GCM tag: one multiplication in GF(2^128) per block, a byte of the block at a time."""

    def __init__(self, h):
        h = _fb(h, "big")
        red = 0xE1 << 120
        t = [0] * 256
        v = h
        bit = 0x80
        while bit:
            t[bit] = v
            v = (v >> 1) ^ red if v & 1 else v >> 1
            bit >>= 1
        r = [0] * 256
        for j in range(8):
            v = 1 << j
            for _ in range(8):
                v = (v >> 1) ^ red if v & 1 else v >> 1
            r[1 << j] = v
        for b in range(1, 256):
            low = b & -b
            if b != low:
                t[b] = t[low] ^ t[b ^ low]
                r[b] = r[low] ^ r[b ^ low]
        self.t, self.r = t, r

    def tag(self, aad, data):
        t, r = self.t, self.r
        y = 0
        for part in (aad, data):
            n = len(part)
            for i in range(0, n, 16):
                blk = part[i:i + 16]
                if len(blk) < 16:
                    blk = bytes(blk) + bytes(16 - len(blk))
                x = (y ^ _fb(blk, "big")).to_bytes(16, "big")
                y = 0
                for b in reversed(x):
                    y = (y >> 8) ^ r[y & 255] ^ t[b]
        x = (y ^ (len(aad) << 67) ^ (len(data) << 3)).to_bytes(16, "big")
        y = 0
        for b in reversed(x):
            y = (y >> 8) ^ r[y & 255] ^ t[b]
        return y


class _Gcm:
    def __init__(self, key):
        self.aes = _Aes(key)
        self.gh = None

    def open(self, nonce, aad, body, check):
        """Plaintext of ciphertext + tag; None if the tag was checked and is wrong."""
        if len(body) < 16:
            return None
        n = len(body) - 16
        blocks = (n + 15) // 16
        if check:
            if self.gh is None:
                self.gh = _Ghash(self.aes.encrypt(bytes(16)))
            ks = self.aes.ctr(nonce, 1, blocks + 1)
            tag = self.gh.tag(aad, body[:n]) ^ _fb(ks[:16], "big")
            if not hmac.compare_digest(tag.to_bytes(16, "big"), bytes(body[n:])):
                return None
            return _xor(body[:n], ks[16:])
        return _xor(body[:n], self.aes.ctr(nonce, 2, blocks))

    def seal(self, nonce, aad, plain):
        """The other way round (the tests build records with it)."""
        if self.gh is None:
            self.gh = _Ghash(self.aes.encrypt(bytes(16)))
        ks = self.aes.ctr(nonce, 1, (len(plain) + 15) // 16 + 1)
        ct = _xor(plain, ks[16:])
        return ct + (self.gh.tag(aad, ct) ^ _fb(ks[:16], "big")).to_bytes(16, "big")


# ---- ChaCha20-Poly1305 ----------------------------------------------------------------------------------

def _chacha(key, nonce, first, n):
    """n blocks of ChaCha20 key stream, all of them at once: every word is a big integer, 64 bits a block."""
    out = bytearray()
    k = struct.unpack("<8I", key)
    v = struct.unpack("<3I", nonce)
    while n:
        m = min(n, 1024)
        ones = _fb(b"\x01\x00\x00\x00\x00\x00\x00\x00" * m, "little")
        M = ones * 0xFFFFFFFF
        cnt = array("Q", range(first, first + m))
        if not _LITTLE:
            cnt.byteswap()
        init = [c * ones for c in (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)] + [c * ones for c in k] \
            + [_fb(cnt.tobytes(), "little") & M] + [c * ones for c in v]
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15 = init
        for _ in range(10):
            x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 16) | (x12 >> 16)) & M
            x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 12) | (x4 >> 20)) & M
            x0 = (x0 + x4) & M; x12 ^= x0; x12 = ((x12 << 8) | (x12 >> 24)) & M
            x8 = (x8 + x12) & M; x4 ^= x8; x4 = ((x4 << 7) | (x4 >> 25)) & M
            x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 16) | (x13 >> 16)) & M
            x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 12) | (x5 >> 20)) & M
            x1 = (x1 + x5) & M; x13 ^= x1; x13 = ((x13 << 8) | (x13 >> 24)) & M
            x9 = (x9 + x13) & M; x5 ^= x9; x5 = ((x5 << 7) | (x5 >> 25)) & M
            x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 16) | (x14 >> 16)) & M
            x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 12) | (x6 >> 20)) & M
            x2 = (x2 + x6) & M; x14 ^= x2; x14 = ((x14 << 8) | (x14 >> 24)) & M
            x10 = (x10 + x14) & M; x6 ^= x10; x6 = ((x6 << 7) | (x6 >> 25)) & M
            x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 16) | (x15 >> 16)) & M
            x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 12) | (x7 >> 20)) & M
            x3 = (x3 + x7) & M; x15 ^= x3; x15 = ((x15 << 8) | (x15 >> 24)) & M
            x11 = (x11 + x15) & M; x7 ^= x11; x7 = ((x7 << 7) | (x7 >> 25)) & M
            x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 16) | (x15 >> 16)) & M
            x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 12) | (x5 >> 20)) & M
            x0 = (x0 + x5) & M; x15 ^= x0; x15 = ((x15 << 8) | (x15 >> 24)) & M
            x10 = (x10 + x15) & M; x5 ^= x10; x5 = ((x5 << 7) | (x5 >> 25)) & M
            x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 16) | (x12 >> 16)) & M
            x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 12) | (x6 >> 20)) & M
            x1 = (x1 + x6) & M; x12 ^= x1; x12 = ((x12 << 8) | (x12 >> 24)) & M
            x11 = (x11 + x12) & M; x6 ^= x11; x6 = ((x6 << 7) | (x6 >> 25)) & M
            x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 16) | (x13 >> 16)) & M
            x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 12) | (x7 >> 20)) & M
            x2 = (x2 + x7) & M; x13 ^= x2; x13 = ((x13 << 8) | (x13 >> 24)) & M
            x8 = (x8 + x13) & M; x7 ^= x8; x7 = ((x7 << 7) | (x7 >> 25)) & M
            x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 16) | (x14 >> 16)) & M
            x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 12) | (x4 >> 20)) & M
            x3 = (x3 + x4) & M; x14 ^= x3; x14 = ((x14 << 8) | (x14 >> 24)) & M
            x9 = (x9 + x14) & M; x4 ^= x9; x4 = ((x4 << 7) | (x4 >> 25)) & M
        part = bytearray(64 * m)
        w8 = 8 * m
        for i, (x, a) in enumerate(zip((x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15), init)):
            b = ((x + a) & M).to_bytes(w8, "little")
            part[4 * i::64] = b[0::8]
            part[4 * i + 1::64] = b[1::8]
            part[4 * i + 2::64] = b[2::8]
            part[4 * i + 3::64] = b[3::8]
        out += part
        first += m
        n -= m
    return out


def _poly1305(key, msg):
    r = _fb(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    p = (1 << 130) - 5
    acc = 0
    full = len(msg) & ~15
    hi = 1 << 128
    for i in range(0, full, 16):
        acc = (acc + _fb(msg[i:i + 16], "little") + hi) * r % p
    if full < len(msg):
        acc = (acc + _fb(msg[full:], "little") + (1 << (8 * (len(msg) - full)))) * r % p
    return ((acc + _fb(key[16:32], "little")) & (hi - 1)).to_bytes(16, "little")


def _poly_data(aad, ct):
    return bytes(aad) + bytes(-len(aad) & 15) + bytes(ct) + bytes(-len(ct) & 15) + struct.pack("<QQ", len(aad), len(ct))


class _ChaCha:
    def __init__(self, key):
        self.key = bytes(key)

    def open(self, nonce, aad, body, check):
        if len(body) < 16:
            return None
        n = len(body) - 16
        blocks = (n + 63) // 64
        if check:
            ks = _chacha(self.key, nonce, 0, blocks + 1)
            if not hmac.compare_digest(_poly1305(ks[:32], _poly_data(aad, body[:n])), bytes(body[n:])):
                return None
            return _xor(body[:n], ks[64:])
        return _xor(body[:n], _chacha(self.key, nonce, 1, blocks))

    def seal(self, nonce, aad, plain):
        ks = _chacha(self.key, nonce, 0, (len(plain) + 63) // 64 + 1)
        ct = _xor(plain, ks[64:])
        return ct + _poly1305(ks[:32], _poly_data(aad, ct))


# ---- key derivation -------------------------------------------------------------------------------------

def _hmac(name, key, msg):
    return hmac.new(key, msg, name).digest()


def _p_hash(name, secret, seed, n):
    out = b""
    a = seed
    while len(out) < n:
        a = _hmac(name, secret, a)
        out += _hmac(name, secret, a + seed)
    return out[:n]


def _prf(version, name, secret, label, seed, n):
    """The TLS PRF: of the suite's hash in TLS 1.2, MD5 and SHA-1 together before that."""
    if version >= 0x0303:
        return _p_hash(name, secret, label + seed, n)
    half = (len(secret) + 1) // 2
    return _xor(_p_hash("md5", secret[:half], label + seed, n), _p_hash("sha1", secret[len(secret) - half:], label + seed, n))


def _hkdf_expand(name, prk, info, n):
    out = t = b""
    i = 1
    while len(out) < n:
        t = _hmac(name, prk, t + info + bytes((i,)))
        out += t
        i += 1
    return out[:n]


def _expand_label(name, secret, label, n):
    label = b"tls13 " + label
    return _hkdf_expand(name, secret, struct.pack(">HB", n, len(label)) + label + b"\x00", n)


# ---- the key log ------------------------------------------------------------------------------------------

_LABELS = ("CLIENT_RANDOM", "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
           "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET",
           "EARLY_EXPORTER_SECRET")


class KeyLog:
    """The lines of an NSS key log (what SSLKEYLOGFILE collects): label, client random, secret."""

    def __init__(self, text=b""):
        self.secrets = {}                     # client random -> {label: secret}
        self.sessions = {}                    # session id or ticket -> master secret, learnt from sessions decrypted
        if text:
            self.add(text)

    def add(self, text):
        """Take the lines of ``text`` (str or bytes); what is not a key log line is passed over.  -> lines taken"""
        if isinstance(text, str):
            text = text.encode("ascii", "replace")
        taken = 0
        for line in bytes(text).splitlines():
            part = line.split()
            if len(part) != 3 or part[0][:1] == b"#":
                continue
            label = part[0].decode("ascii", "replace").upper()
            if label not in _LABELS or len(part[1]) != 64:
                continue
            try:
                rnd, secret = bytes.fromhex(part[1].decode("ascii")), bytes.fromhex(part[2].decode("ascii"))
            except (ValueError, UnicodeDecodeError):
                continue
            if not 16 <= len(secret) <= 64:
                continue
            self.secrets.setdefault(rnd, {})[label] = secret
            taken += 1
        return taken

    @classmethod
    def load(cls, path):
        with open(path, "rb") as fh:
            return cls(fh.read())

    def get(self, random, label):
        return self.secrets.get(bytes(random), {}).get(label)

    def __len__(self):
        return len(self.secrets)

    def __bool__(self):
        return True


def secrets_of_pcapng(path, limit=1 << 26):
    """Key log text a pcapng file carries in its Decryption Secrets Blocks; b"" if it has none.

    Never raises on what the file holds: a classic pcap, a damaged block or a file that cannot be
    read give what was found before that point.
    """
    out = []
    size = 0
    try:
        with open(path, "rb") as fh:
            if fh.read(4) != b"\x0a\x0d\x0d\x0a":
                return b""
            fh.seek(0, 2)
            n = fh.tell()
            if n < 28:
                return b""
            with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as m:
                end = "<"
                p = 0
                unpack = struct.unpack_from
                while p + 12 <= n:
                    if m[p:p + 4] == b"\x0a\x0d\x0d\x0a":                       # a section: its byte order
                        magic = m[p + 8:p + 12]
                        if magic == b"\x4d\x3c\x2b\x1a":
                            end = "<"
                        elif magic == b"\x1a\x2b\x3c\x4d":
                            end = ">"
                        else:
                            break
                        kind = 0x0A0D0D0A
                        (ln,) = unpack(end + "I", m, p + 4)
                    else:
                        kind, ln = unpack(end + "II", m, p)
                    if ln < 12 or ln & 3 or p + ln > n:
                        break
                    if kind == 0x0000000A and ln >= 20:
                        what, slen = unpack(end + "II", m, p + 8)
                        if what == 0x544C534B and slen <= ln - 20 and size + slen <= limit:
                            out.append(m[p + 16:p + 16 + slen])
                            size += slen
                    p += ln
    except (OSError, ValueError, struct.error):
        pass
    return b"\n".join(out)


# ---- suites -----------------------------------------------------------------------------------------------

# id -> (name, cipher, key bytes, MAC of a CBC suite, hash of the PRF / of HKDF)
SUITES = {
    0x1301: ("TLS_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x1302: ("TLS_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "gcm", 16, "", "sha256"),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "gcm", 32, "", "sha384"),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0xCCAA: ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "chacha", 32, "", "sha256"),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", "cbc", 32, "sha256", "sha256"),
    0x0033: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0x0039: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0x0067: ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0x006B: ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "cbc", 32, "sha256", "sha256"),
    0xC009: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0xC00A: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "cbc", 16, "sha1", "sha256"),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "cbc", 32, "sha1", "sha256"),
    0xC023: ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0xC024: ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "cbc", 32, "sha384", "sha384"),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "cbc", 16, "sha256", "sha256"),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "cbc", 32, "sha384", "sha384"),
}
_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAX_RECORD = 16384 + 2048
_MAX_HANDSHAKE = 1 << 20
_SKIP = 64                                    # records passed over while looking for the one a key fits
_SAME_HASH = {0x1301: (0x1303,), 0x1303: (0x1301,)}


class Result:
    """What decrypt() found.

    ok          the keys fit and records were decrypted
    why         why not, or why it ended early: "no keys for this session", "suite 0x.... not supported",
                "keys do not fit", "stream damaged at record N", ...
    version     0x0303, 0x0304, ...; suite, suite_name: the cipher suite; sni, alpn: as negotiated
    chunks      [(side, bytes), ...] application data in the order it was sent; 0 is the client
    data        (client bytes, server bytes): the same, per side
    records     records decrypted
    certs       certificates (DER) of the handshake, the server's chain first.  In TLS 1.3 these exist
                only here: the Certificate message is encrypted.
    prefix      (client bytes, server bytes) sent in the clear before TLS began (STARTTLS)
    cut         stopped at ``limit``;  resumed: an abbreviated handshake;  early: bytes of 0-RTT data
    """

    def __init__(self):
        self.ok = False
        self.why = ""
        self.version = 0
        self.suite = 0
        self.suite_name = ""
        self.sni = ""
        self.alpn = ""
        self.chunks = []
        self.data = (b"", b"")
        self.records = 0
        self.certs = []
        self.prefix = (b"", b"")
        self.cut = False
        self.resumed = False
        self.early = 0

    @property
    def version_name(self):
        return _VERSIONS.get(self.version, "0x%04x" % self.version if self.version else "")

    def __repr__(self):
        return "<tls %s %s: %s, %d records, %d + %d bytes>" % (
            self.version_name, self.suite_name or "?", "ok" if self.ok else self.why, self.records, len(self.data[0]), len(self.data[1]))


# ---- records and handshake messages -------------------------------------------------------------------------

def _start(data, first, p=0):
    """Where TLS begins in a stream, from ``p`` on: the record with a ClientHello (1) or a ServerHello (2); -1 if nowhere."""
    n = len(data)
    p = data.find(b"\x16\x03", p)
    while 0 <= p < 65536:
        if p + 11 <= n and data[p + 2] <= 4 and data[p + 5] == first and data[p + 9] == 3:
            ln = (data[p + 3] << 8) | data[p + 4]
            body = (data[p + 6] << 16) | (data[p + 7] << 8) | data[p + 8]
            if 4 < ln <= _MAX_RECORD and 34 <= body <= _MAX_HANDSHAKE:
                return p
        p = data.find(b"\x16\x03", p + 1)
    return -1


def _records(data, p):
    """-> [(type, version, start of the fragment, its end)], whether the stream ended on a record's edge."""
    out = []
    n = len(data)
    while p + 5 <= n:
        ln = (data[p + 3] << 8) | data[p + 4]
        if not 20 <= data[p] <= 24 or data[p + 1] != 3 or data[p + 2] > 4 or ln > _MAX_RECORD:
            return out, False
        if p + 5 + ln > n:
            break
        out.append((data[p], (data[p + 1] << 8) | data[p + 2], p + 5, p + 5 + ln))
        p += 5 + ln
    return out, True


def _messages(buf):
    """Take the complete handshake messages off the front of ``buf`` (a bytearray): [(type, body)]."""
    out = []
    p = 0
    n = len(buf)
    while p + 4 <= n:
        ln = (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]
        if ln > _MAX_HANDSHAKE:
            del buf[:]
            return out
        if p + 4 + ln > n:
            break
        out.append((buf[p], bytes(buf[p + 4:p + 4 + ln])))
        p += 4 + ln
    del buf[:p]
    return out


def _extensions(body, p):
    out = {}
    if p + 2 > len(body):
        return out
    end = min(len(body), p + 2 + ((body[p] << 8) | body[p + 1]))
    p += 2
    while p + 4 <= end:
        kind = (body[p] << 8) | body[p + 1]
        ln = (body[p + 2] << 8) | body[p + 3]
        if p + 4 + ln > end:
            break
        out.setdefault(kind, body[p + 4:p + 4 + ln])
        p += 4 + ln
    return out


def _hello(body, server):
    """-> (version, random, session id, suite, extensions) of a hello; None if it is not one."""
    if len(body) < 35 or body[34] > 32:
        return None
    version = (body[0] << 8) | body[1]
    p = 35 + body[34]
    sid = body[35:p]
    suite = 0
    if server:
        if p + 3 > len(body):
            return None
        suite = (body[p] << 8) | body[p + 1]
        p += 3
    else:
        if p + 2 > len(body):
            return None
        suites = (body[p] << 8) | body[p + 1]
        if not suites or suites & 1:
            return None
        p += 2 + suites
        if p + 1 > len(body) or not body[p]:
            return None
        p += 1 + body[p]
    if p > len(body):
        return None
    return version, body[2:34], sid, suite, _extensions(body, p)


def _sni(ext):
    if ext is None or len(ext) < 5 or ext[2] != 0:
        return ""
    return ext[5:5 + ((ext[3] << 8) | ext[4])].decode("ascii", "replace")


def _alpn(ext):
    if ext is None or len(ext) < 4:
        return ""
    return ext[3:3 + ext[2]].decode("ascii", "replace")


def _cert_list(body, tls13):
    out = []
    p = 0
    if tls13:
        if not body:
            return out
        p = 1 + body[0]
    if p + 3 > len(body):
        return out
    end = min(len(body), p + 3 + _fb(body[p:p + 3], "big"))
    p += 3
    while p + 3 <= end:
        ln = _fb(body[p:p + 3], "big")
        if p + 3 + ln > end:
            break
        if ln:
            out.append(body[p + 3:p + 3 + ln])
        p += 3 + ln
        if tls13:
            if p + 2 > end:
                break
            p += 2 + ((body[p] << 8) | body[p + 1])
    return out


# ---- keys at work -------------------------------------------------------------------------------------------

class _Key:
    """One key of one direction: decrypts its records in order."""

    def __init__(self, name):
        self.name = name
        self.seq = 0
        self.seen = 0                         # records it has decrypted

    def open(self, kind, version, frag, check):
        raise NotImplementedError


class _Key13(_Key):
    def __init__(self, name, suite, secret):
        _Key.__init__(self, name)
        _, cipher, klen, _, self.hash = SUITES[suite]
        self.suite = suite
        self.secret = secret
        key = _expand_label(self.hash, secret, b"key", klen)
        self.iv = _fb(_expand_label(self.hash, secret, b"iv", 12), "big")
        self.aead = _Gcm(key) if cipher == "gcm" else _ChaCha(key)

    def open(self, kind, version, frag, check):
        n = len(frag)
        return self.aead.open((self.iv ^ self.seq).to_bytes(12, "big"), bytes((23, 3, 3, n >> 8, n & 255)), frag, check)

    def next(self):
        return _Key13(self.name, self.suite, _expand_label(self.hash, self.secret, b"traffic upd", hashlib.new(self.hash).digest_size))


class _KeyGcm12(_Key):
    def __init__(self, key, iv):
        _Key.__init__(self, "app")
        self.aead = _Gcm(key)
        self.salt = iv

    def open(self, kind, version, frag, check):
        if len(frag) < 24:
            return None
        aad = struct.pack(">QBHH", self.seq, kind, version, len(frag) - 24)
        return self.aead.open(self.salt + frag[:8], aad, frag[8:], check)


class _KeyChaCha12(_Key):
    def __init__(self, key, iv):
        _Key.__init__(self, "app")
        self.aead = _ChaCha(key)
        self.iv = _fb(iv, "big")

    def open(self, kind, version, frag, check):
        if len(frag) < 16:
            return None
        aad = struct.pack(">QBHH", self.seq, kind, version, len(frag) - 16)
        return self.aead.open((self.iv ^ self.seq).to_bytes(12, "big"), aad, frag, check)


class _KeyCbc(_Key):
    def __init__(self, key, mac_key, mac, iv, etm):
        _Key.__init__(self, "app")
        self.aes = _Aes(key)
        self.mac_key, self.mac, self.iv, self.etm = mac_key, mac, iv, etm
        self.size = hashlib.new(mac).digest_size

    def open(self, kind, version, frag, check):
        size = self.size
        head = struct.pack(">QBH", self.seq, kind, version)
        if self.etm:
            if len(frag) < size + 16:
                return None
            tag, frag = frag[-size:], frag[:-size]
            if not hmac.compare_digest(_hmac(self.mac, self.mac_key, head + struct.pack(">H", len(frag)) + frag), tag):
                return None
        if version >= 0x0302:
            iv, frag = frag[:16], frag[16:]
        else:
            iv = self.iv
        if not frag or len(frag) & 15 or len(iv) != 16:
            return None
        plain = self.aes.cbc_decrypt(iv, frag)
        pad = plain[-1] + 1
        if pad > len(plain) or plain[-pad:] != bytes((pad - 1,)) * pad:
            return None
        plain = plain[:-pad]
        if not self.etm:
            if len(plain) < size:
                return None
            plain, tag = plain[:-size], plain[-size:]
            if not hmac.compare_digest(_hmac(self.mac, self.mac_key, head + struct.pack(">H", len(plain)) + plain), tag):
                return None
        if version < 0x0302:
            self.iv = frag[-16:]                # TLS 1.0: the next record goes on where this one ended
        return plain


class _Side:
    def __init__(self, who, data, start):
        self.who = who                        # 0 the client, 1 the server
        self.data = data
        self.recs, self.whole = _records(data, start)
        self.hs = bytearray()                 # handshake bytes of a message that is not complete yet
        self.out = []                         # (where its record ends in the stream, plaintext)
        self.done = 0                         # records decrypted
        self.fail = ""
        self.total = 0
        self.said = []                        # handshake messages in the clear, by type
        self.ticket = b""


def _plain_hellos(side, want):
    """The hello messages a side sent in the clear, in order (TLS 1.3 after a retry has two)."""
    out = []
    buf = bytearray()
    for kind, _, a, b in side.recs:
        if kind == 20:
            continue
        if kind != 22:
            break
        buf += side.data[a:b]
        for t, body in _messages(buf):
            if t != want:
                return out
            out.append(body)
        if len(out) >= 2:
            break
    return out


def _fail(side, index, keys_fit):
    side.fail = "stream damaged at record %d (%s)" % (index + 1, ("client", "server")[side.who]) if keys_fit else "keys do not fit"


def _run13(side, keys, res, full, limit, may_skip):
    """The records of one direction of TLS 1.3.  ``keys`` are its keys in the order they come into use."""
    i = 0
    skipped = 0
    buf = side.hs
    for index, (kind, version, a, b) in enumerate(side.recs):
        if kind == 20 or kind == 22:                         # compatibility ChangeCipherSpec, hellos in the clear
            continue
        if kind != 23:
            break                                            # an alert in the clear: the handshake failed
        if i >= len(keys):
            side.fail = "no keys for the rest of this session" if side.done else "no keys for what the %s sent" % ("client", "server")[side.who]
            break
        if side.total > limit:
            res.cut = True
            break
        frag = side.data[a:b]
        key = keys[i]
        # 0-RTT data may or may not end with a message; the key after it is tried when its own does not fit
        check = full or not key.seen or key.name == "early"
        plain = key.open(23, version, frag, check)
        if plain is None:
            for j in range(i + 1, len(keys)):
                if not keys[j].seen:
                    plain = keys[j].open(23, version, frag, True)
                    if plain is not None:
                        i = j
                        key = keys[j]
                        break
        if plain is None:
            if not key.seen and may_skip and skipped < _SKIP:
                skipped += 1                                 # 0-RTT data the server refused, or a key the log lacks
                continue
            _fail(side, index, side.done > 0)
            break
        end = len(plain)
        while end and not plain[end - 1]:
            end -= 1
        if not end:
            _fail(side, index, side.done > 0)
            break
        inner = plain[end - 1]
        if inner not in (21, 22, 23):
            _fail(side, index, side.done > 0)
            break
        key.seq += 1
        key.seen += 1
        side.done += 1
        if inner == 23:
            if end > 1:
                side.out.append((b, plain[:end - 1]))
                side.total += end - 1
                if key.name == "early":
                    res.early += end - 1
        elif inner == 22:
            buf += plain[:end - 1]
            for t, body in _messages(buf):
                if t == 8 and side.who:                      # EncryptedExtensions
                    res.alpn = res.alpn or _alpn(_extensions(body, 0).get(16))
                elif t == 11:
                    res.certs += _cert_list(body, True)
                elif t == 5 and key.name == "early":         # EndOfEarlyData
                    i += 1
                elif t == 20 and key.name == "hs":           # Finished: the application key is next
                    i += 1
                elif t == 24 and key.name == "app":          # KeyUpdate
                    keys.insert(i + 1, key.next())
                    i += 1


def _run12(side, key, res, full, limit):
    """The records of one direction of TLS 1.0 - 1.2: in the clear up to ChangeCipherSpec, then under ``key``."""
    secret = False
    buf = side.hs
    for index, (kind, version, a, b) in enumerate(side.recs):
        frag = side.data[a:b]
        if not secret:
            if kind == 20:
                secret = True
            elif kind == 22:
                buf += frag
                for t, body in _messages(buf):
                    side.said.append(t)
                    if t == 11:
                        res.certs += _cert_list(body, False)
                    elif t == 4 and len(body) >= 6:          # NewSessionTicket: what a later session resumes with
                        side.ticket = body[6:6 + ((body[4] << 8) | body[5])]
            elif kind == 21:
                break
            continue
        if kind == 20:
            side.fail = side.fail or "renegotiated: the rest is not read"
            break
        if side.total > limit:
            res.cut = True
            break
        plain = key.open(kind, version, frag, full or not key.seen)
        if plain is None:
            _fail(side, index, side.done > 0)
            break
        key.seq += 1
        key.seen += 1
        side.done += 1
        if kind == 23 and plain:
            side.out.append((b, plain))
            side.total += len(plain)


def _interleave(sides, order):
    """The plaintext of both directions as [(side, bytes)], in the order the records arrived."""
    chunks = []

    def add(who, plain):
        if chunks and chunks[-1][0] == who:
            chunks[-1][1] += plain
        else:
            chunks.append([who, bytearray(plain)])

    at = [0, 0]
    seen = [0, 0]
    for item in order or ():
        try:
            who, n = item[0], item[1]
            n = n if isinstance(n, int) else len(n)
        except (TypeError, IndexError):
            continue
        if who not in (0, 1):
            continue
        seen[who] += n
        out = sides[who].out
        k = at[who]
        while k < len(out) and out[k][0] <= seen[who]:
            add(who, out[k][1])
            k += 1
        at[who] = k
    for who in (0, 1):
        for _, plain in sides[who].out[at[who]:]:
            add(who, plain)
    return [(who, bytes(plain)) for who, plain in chunks]


def decrypt(c2s, s2c, keys, order=None, limit=8 << 20, full=False):
    """Decrypt one TLS connection.

    c2s, s2c    what the client and the server sent, as reassembled byte streams.  They may begin with
                bytes in the clear (STARTTLS); those come back as ``prefix``.
    keys        a KeyLog (or key log text)
    order       [(side, bytes), ...]: how the two streams interleave, as counts of raw bytes or as the
                chunks themselves; without it all of the client's data comes first
    limit       stop after this much plaintext per direction
    full        verify the tag of every record, not only of the first under each key

    -> Result.  Never raises on what the streams hold.
    """
    try:
        return _decrypt(bytes(c2s), bytes(s2c), keys if isinstance(keys, KeyLog) else KeyLog(keys or b""), order, limit, full)
    except Exception as exc:                                 # a stream no parser foresaw must not take the caller down
        res = Result()
        res.why = "stream damaged (%s)" % type(exc).__name__
        return res


def _decrypt(c2s, s2c, keys, order, limit, full):
    res = Result()

    def begin(who, data, kind):
        """The side and its hellos, from the first place in the stream where one really is."""
        p = _start(data, kind)
        while p >= 0:
            side = _Side(who, data, p)
            hellos = [h for h in (_hello(body, who == 1) for body in _plain_hellos(side, kind)) if h]
            if hellos:
                return side, hellos, p
            p = _start(data, kind, p + 1)
        return None, [], 0

    client, chs, pc = begin(0, c2s, 1)
    if client is None:
        res.why = "no TLS handshake in this stream"
        return res
    random, csid, cext = chs[0][1], chs[0][2], chs[-1][4]
    res.sni = _sni(cext.get(0))
    server, shs, ps = begin(1, s2c, 2)
    res.prefix = (c2s[:pc], s2c[:ps])
    if shs and shs[0][1] == _HRR:
        shs = shs[1:]
    if not shs:
        res.why = "no answer from the server"
        return res
    version, srandom, ssid, suite, sext = shs[0]
    if sext.get(43) and len(sext[43]) == 2:
        version = (sext[43][0] << 8) | sext[43][1]
    res.version, res.suite = version, suite
    known = SUITES.get(suite)
    res.suite_name = known[0] if known else ""
    if known is None or (version == 0x0304) != (suite >> 8 == 0x13):
        res.why = "suite 0x%04x not supported" % suite
        return res
    if not 0x0301 <= version <= 0x0304:
        res.why = "%s not supported" % _VERSIONS.get(version, "version 0x%04x" % version)
        return res
    name, cipher, klen, mac, prf = known
    sides = (client, server)

    if version == 0x0304:
        size = hashlib.new(prf).digest_size

        def chain(*labels):
            out = []
            for label, short in labels:
                secret = keys.get(random, label)
                if secret is None or len(secret) != size:
                    continue
                if short != "early":
                    out.append(_Key13(short, suite, secret))
                elif 42 in cext:
                    # 0-RTT data is under the suite of the session it resumes: this one, or one with the same hash
                    out += [_Key13(short, s, secret) for s in (suite,) + _SAME_HASH.get(suite, ())]
            return out

        chains = ((server, chain(("SERVER_HANDSHAKE_TRAFFIC_SECRET", "hs"), ("SERVER_TRAFFIC_SECRET_0", "app"))),
                  (client, chain(("CLIENT_EARLY_TRAFFIC_SECRET", "early"), ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "hs"), ("CLIENT_TRAFFIC_SECRET_0", "app"))))
        if not any(c for _, c in chains):
            res.why = "no keys for this session"
            return res
        for side, c in chains:
            # records may have to be passed over: 0-RTT data without its secret, a handshake without its own
            _run13(side, c, res, full, limit, not c or c[0].name == "app" or (side is client and 42 in cext))
        res.resumed = 41 in sext
    else:
        master = keys.get(random, "CLIENT_RANDOM")
        if master is None:
            master = keys.sessions.get(bytes(ssid)) if ssid and ssid == csid else None
            if master is None and cext.get(35):
                master = keys.sessions.get(bytes(cext[35]))
        if master is None or len(master) != 48:
            res.why = "no keys for this session"
            return res
        res.alpn = _alpn(sext.get(16))
        etm = cipher == "cbc" and 22 in sext
        mlen = hashlib.new(mac).digest_size if mac else 0
        ivlen = {"gcm": 4, "chacha": 12}.get(cipher, 16 if version == 0x0301 else 0)
        try:
            block = _prf(version, prf, master, b"key expansion", srandom + random, 2 * (mlen + klen + ivlen))
        except ValueError:                                   # no MD5 on this machine
            res.why = "%s not supported here" % _VERSIONS[version]
            return res
        for who in (0, 1):
            mk = block[who * mlen:(who + 1) * mlen]
            key = block[2 * mlen + who * klen:2 * mlen + (who + 1) * klen]
            iv = block[2 * (mlen + klen) + who * ivlen:2 * (mlen + klen) + (who + 1) * ivlen]
            if cipher == "gcm":
                k = _KeyGcm12(key, iv)
            elif cipher == "chacha":
                k = _KeyChaCha12(key, iv)
            else:
                k = _KeyCbc(key, mk, mac, iv, etm)
            _run12(sides[who], k, res, True if cipher == "cbc" else full, limit)
        res.resumed = 14 not in server.said and server.done > 0          # no ServerHelloDone: an abbreviated handshake
        if client.done or server.done:                       # what a later, resumed session will refer to
            if ssid:
                keys.sessions[bytes(ssid)] = master
            if server.ticket:
                keys.sessions[bytes(server.ticket)] = master

    res.records = client.done + server.done
    res.ok = res.records > 0
    res.chunks = _interleave(sides, order)
    res.data = (b"".join(p for _, p in client.out), b"".join(p for _, p in server.out))
    fails = [s.fail for s in sides if s.fail]
    if not res.ok:
        res.why = fails[0] if fails else "nothing encrypted in this stream"
    elif fails:
        res.why = fails[0]
    elif res.cut:
        res.why = "stopped at %d bytes" % limit
    elif not (client.whole and server.whole):
        res.why = "stream damaged after record %d" % res.records
    return res


# ---- HTTP/2 in the plaintext ----------------------------------------------------------------------------------

_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_STATIC = (
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"), (":scheme", "http"),
    (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
    ("accept-ranges", ""), ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""),
    ("cache-control", ""), ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""),
    ("expires", ""), ("from", ""), ("host", ""), ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""),
    ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""),
    ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""),
    ("strict-transport-security", ""), ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", ""))

# The Huffman code of HPACK is canonical: the symbols of each code length, in order, say all of it.
_HUFF_LENGTHS = (
    (5, (48, 49, 50, 97, 99, 101, 105, 111, 115, 116)),
    (6, (32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57, 61, 65, 95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117)),
    (7, (58,) + tuple(range(66, 88)) + (89, 106, 107, 113, 118, 119, 120, 121, 122)),
    (8, (38, 42, 44, 59, 88, 90)),
    (10, (33, 34, 40, 41, 63)),
    (11, (39, 43, 124)),
    (12, (35, 62)),
    (13, (0, 36, 64, 91, 93, 126)),
    (14, (94, 125)),
    (15, (60, 96, 123)),
    (19, (92, 195, 208)),
    (20, (128, 130, 131, 162, 184, 194, 224, 226)),
    (21, (153, 161, 167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230)),
    (22, (129, 132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233)),
    (23, (1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191,
          197, 231, 239)),
    (24, (9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237)),
    (25, (199, 207, 234, 235)),
    (26, (192, 193, 200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255)),
    (27, (203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254)),
    (28, (2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249)),
    (30, (10, 13, 22, 256)),
)


def _huffman():
    codes = {}                                # (bits, code) -> symbol
    code = last = 0
    for bits, symbols in _HUFF_LENGTHS:
        code <<= bits - last
        last = bits
        for sym in symbols:
            codes[(bits, code)] = sym
            code += 1
    return codes


_HUFF = _huffman()
_HUFF_BITS = tuple(bits for bits, _ in _HUFF_LENGTHS)


def _unhuff(data):
    n = len(data) * 8
    value = _fb(data, "big")
    out = bytearray()
    pos = 0
    huff = _HUFF
    while pos < n:
        for bits in _HUFF_BITS:
            if pos + bits > n:
                return bytes(out)                 # the padding at the end
            sym = huff.get((bits, (value >> (n - pos - bits)) & ((1 << bits) - 1)))
            if sym is not None:
                break
        else:
            raise ValueError("huffman")
        if sym == 256:
            raise ValueError("huffman")
        out.append(sym)
        pos += bits
    return bytes(out)


class _Hpack:
    """One direction's header decompression: the table both ends keep in step."""

    def __init__(self):
        self.table = []                       # newest first
        self.size = 0
        self.limit = 4096

    @staticmethod
    def _int(b, p, bits):
        mask = (1 << bits) - 1
        v = b[p] & mask
        p += 1
        if v == mask:
            shift = 0
            while True:
                c = b[p]
                p += 1
                v += (c & 127) << shift
                shift += 7
                if not c & 128:
                    break
                if shift > 56:
                    raise ValueError("integer")
        return v, p

    def _text(self, b, p):
        huff = b[p] & 0x80
        n, p = self._int(b, p, 7)
        if p + n > len(b):
            raise ValueError("string")
        raw = bytes(b[p:p + n])
        if huff:
            raw = _unhuff(raw)
        try:
            return raw.decode("utf-8"), p + n
        except UnicodeDecodeError:
            return raw.decode("latin-1"), p + n

    def _entry(self, i):
        if 1 <= i <= len(_STATIC):
            return _STATIC[i - 1]
        return self.table[i - len(_STATIC) - 1]                  # IndexError: the table is not what the sender had

    def _shrink(self):
        while self.size > self.limit and self.table:
            name, value = self.table.pop()
            self.size -= len(name) + len(value) + 32

    def decode(self, block):
        """A header block -> [(name, value)].  Raises ValueError / IndexError when it cannot be followed."""
        out = []
        p = 0
        n = len(block)
        while p < n:
            c = block[p]
            if c & 0x80:
                i, p = self._int(block, p, 7)
                out.append(self._entry(i))
                continue
            if c & 0xE0 == 0x20:                                 # the sender changes the size of its table
                self.limit, p = self._int(block, p, 5)
                if self.limit > 1 << 24:
                    raise ValueError("table size")
                self._shrink()
                continue
            keep = c & 0x40
            i, p = self._int(block, p, 6 if keep else 4)
            if i:
                name = self._entry(i)[0]
            else:
                name, p = self._text(block, p)
            value, p = self._text(block, p)
            out.append((name, value))
            if keep:
                self.table.insert(0, (name, value))
                self.size += len(name) + len(value) + 32
                self._shrink()
        return out


def _h2_frames(data, p):
    n = len(data)
    while p + 9 <= n:
        ln = _fb(data[p:p + 3], "big")
        if p + 9 + ln > n or ln > 1 << 24:
            return
        yield data[p + 3], data[p + 4], _fb(data[p + 5:p + 9], "big") & 0x7FFFFFFF, data[p + 9:p + 9 + ln]
        p += 9 + ln


def h2_messages(c2s, s2c, limit=64 << 20):
    """HTTP/2 exchanges in the plaintext of the two directions of a connection.

    -> [{"stream", "method", "scheme", "authority", "path", "status", "request_headers", "response_headers",
         "request_body", "response_body"}], by stream.  Headers are (name, value) pairs as sent; bodies are
    the DATA frames as sent (still compressed if a content-encoding says so).  [] if this is not HTTP/2.
    Never raises on what the streams hold; what could be read before a fault is returned.
    """
    c2s, s2c = bytes(c2s), bytes(s2c)
    if not c2s.startswith(_H2_PREFACE):
        return []
    streams = {}
    total = 0

    def stream(sid):
        s = streams.get(sid)
        if s is None:
            s = streams[sid] = {"stream": sid, "method": "", "scheme": "", "authority": "", "path": "", "status": 0,
                                "request_headers": [], "response_headers": [], "request_body": bytearray(), "response_body": bytearray()}
        return s

    def headers(sid, who, block, hpack):
        fields = hpack.decode(block)
        s = stream(sid)
        if who == 0:
            for name, value in fields:
                if name in (":method", ":scheme", ":authority", ":path"):
                    s[name[1:]] = value
            s["request_headers"] += fields
        else:
            for name, value in fields:
                if name == ":status" and value.isdigit():
                    status = int(value)
                    if status >= 200 or not s["status"]:
                        s["status"] = status
            if s["status"] >= 200 and s["response_headers"] and not any(k == ":status" for k, _ in fields):
                s["response_headers"] += fields                     # trailers
            else:
                s["response_headers"] = [f for f in s["response_headers"] if s["status"] < 200] + fields

    for who, data, start in ((0, c2s, len(_H2_PREFACE)), (1, s2c, 0)):
        hpack = _Hpack()
        pending = None                        # (stream, whose headers, side, block so far) while CONTINUATION frames are due
        try:
            for kind, flags, sid, body in _h2_frames(data, start):
                if pending is not None and kind != 9:
                    break
                if kind == 0:                                    # DATA
                    if flags & 0x08:
                        if not body or body[0] >= len(body):
                            break
                        body = body[1:len(body) - body[0]]
                    total += len(body)
                    if total > limit:
                        break
                    stream(sid)["response_body" if who else "request_body"] += body
                elif kind in (1, 5):                             # HEADERS, PUSH_PROMISE
                    if flags & 0x08:
                        if not body or body[0] >= len(body):
                            break
                        body = body[1:len(body) - body[0]]
                    if kind == 1 and flags & 0x20:
                        body = body[5:]
                    target, side = sid, who
                    if kind == 5:                                # the request the server answers unasked
                        if len(body) < 4:
                            break
                        target, body, side = _fb(body[:4], "big") & 0x7FFFFFFF, body[4:], 0
                    if flags & 0x04:
                        headers(target, side, body, hpack)
                    else:
                        pending = (sid, target, side, bytearray(body))
                elif kind == 9:                                  # CONTINUATION
                    if pending is None or pending[0] != sid:
                        break
                    pending[3].extend(body)
                    if len(pending[3]) > 1 << 20:
                        break
                    if flags & 0x04:
                        headers(pending[1], pending[2], bytes(pending[3]), hpack)
                        pending = None
        except (ValueError, IndexError):
            pass                              # the table is out of step from here on: keep what was read
    out = []
    for sid in sorted(streams):
        s = streams[sid]
        if sid and (s["request_headers"] or s["response_headers"]):
            s["request_body"], s["response_body"] = bytes(s["request_body"]), bytes(s["response_body"])
            out.append(s)
    return out
