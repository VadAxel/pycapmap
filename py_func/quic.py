"""QUIC Initial packets: anyone on the path can derive their keys, so their hellos can be read.

Versions 1 (RFC 9000/9001), 2 (RFC 9369) and draft-29.  Standard library only: AES-128 and GHASH are
written out here, on whole buffers at a time so that Python does it at a bearable speed.
core/src/quic.rs mirrors what the engine uses.

    keys(version, dcid)                  -> Keys for the connection a client opens with this destination id
    Keys.client / Keys.server            -> what protects Initials in each direction
    packets(datagram)                    -> long-header packets in it: (kind, version, dcid, scid, start, pn_at, end)
    open_initial(datagram, start, pn_at, end, side)
                                         -> (packet number, frames) or None when the tag does not fit
    seal_initial(...)                    -> a protected Initial (for tests and tools)
    crypto(frames)                       -> [(offset, bytes)] of the CRYPTO frames in an Initial's payload
    Hello                                -> one flow: feed it datagrams, it hands back the hellos as they complete
"""

from __future__ import annotations

import hashlib
import hmac

INITIAL, ZERO_RTT, HANDSHAKE, RETRY = range(4)
HELLO_CAP = 8192               # bytes of a hello that are put together
FAILS = 8                      # packets of a flow that may fail to open before it is left alone
# version -> (salt, label prefix, the two type bits of Initial, 0-RTT, Handshake, Retry)
VERSIONS = {
    0x00000001: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), b"quic ", (0, 1, 2, 3)),
    0x6B3343CF: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), b"quicv2 ", (1, 2, 3, 0)),
    0xFF00001D: (bytes.fromhex("afbfec289993d24c9e9786f19c6111e04390a899"), b"quic ", (0, 1, 2, 3)),
}


# ---- AES-128, many blocks at once -------------------------------------------------------------------

def _tables():
    """S-box and the doubling / tripling tables of AES, worked out rather than typed in."""
    exp, log = [0] * 510, [0] * 256
    v = 1
    for i in range(255):
        exp[i] = exp[i + 255] = v
        log[v] = i
        v ^= ((v << 1) ^ (0x1B if v & 0x80 else 0)) & 0xFF      # times 3, a generator
    sbox = bytearray(256)
    for x in range(256):
        inv = exp[255 - log[x]] if x else 0
        s = inv
        for k in range(1, 5):
            s ^= ((inv << k) | (inv >> (8 - k))) & 0xFF
        sbox[x] = s ^ 0x63
    mul2 = bytes(((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF for x in range(256))
    mul3 = bytes(mul2[x] ^ x for x in range(256))
    return bytes(sbox), mul2, mul3


SBOX, _MUL2, _MUL3 = _tables()
_masks = {}


def _mask(n):
    """Bit masks for n blocks: where a byte of each row comes from when rows and columns turn."""
    m = _masks.get(n)
    if m is None:
        def pick(test):
            return int.from_bytes(bytes(0xFF if test(j % 4, j // 4) else 0 for j in range(16)) * n, "big")
        rows = [(pick(lambda r, c, k=k: r == k and c + k < 4), pick(lambda r, c, k=k: r == k and c + k >= 4))
                for k in range(4)]
        turn = [(pick(lambda r, c, k=k: r + k < 4), pick(lambda r, c, k=k: r + k >= 4)) for k in range(4)]
        if len(_masks) > 64:
            _masks.clear()
        m = _masks[n] = (rows, turn)
    return m


def round_keys(key):
    """AES-128 key -> its 11 round keys."""
    w = [key[i:i + 4] for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = bytes((SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]))
            rcon = ((rcon << 1) ^ (0x1B if rcon & 0x80 else 0)) & 0xFF
        w.append(bytes(a ^ b for a, b in zip(w[i - 4], t)))
    return [b"".join(w[i:i + 4]) for i in range(0, 44, 4)]


def encrypt(rk, data):
    """AES-128 of every 16-byte block of ``data`` (as many as it holds)."""
    n = len(data) // 16
    size = 16 * n
    rows, turn = _mask(n)
    frm = int.from_bytes
    v = frm(data, "big") ^ frm(rk[0] * n, "big")
    for rnd in range(1, 11):
        v = frm(v.to_bytes(size, "big").translate(SBOX), "big")
        # rows turn left by 0, 1, 2 and 3 places
        v = (v & rows[0][0]) | ((v << 32) & rows[1][0]) | ((v >> 96) & rows[1][1]) | ((v << 64) & rows[2][0]) \
            | ((v >> 64) & rows[2][1]) | ((v << 96) & rows[3][0]) | ((v >> 32) & rows[3][1])
        if rnd < 10:                                         # columns: 2a + 3b + c + d, each byte from its place
            b = v.to_bytes(size, "big")
            x3 = frm(b.translate(_MUL3), "big")
            v = frm(b.translate(_MUL2), "big") ^ ((x3 << 8) & turn[1][0]) ^ ((x3 >> 24) & turn[1][1]) \
                ^ ((v << 16) & turn[2][0]) ^ ((v >> 16) & turn[2][1]) ^ ((v << 24) & turn[3][0]) ^ ((v >> 8) & turn[3][1])
        v ^= frm(rk[rnd] * n, "big")
    return v.to_bytes(size, "big")


# ---- GCM -----------------------------------------------------------------------------------------------
# A field element is kept with every bit in a byte of its own ("spread"), so that an ordinary
# multiplication of big numbers multiplies polynomials: no byte overflows, and the lowest bit of each is the sum.

_SPREAD = bytes.maketrans(b"01", b"\x00\x01")
_BITS = bytes.maketrans(b"\x00\x01", b"01")
_ONES = int.from_bytes(b"\x01" * 255, "big")
_LOW = int.from_bytes(b"\x01" * 127, "big")
_ONES128 = int.from_bytes(b"\x01" * 128, "big")


def _spread(block):
    return int.from_bytes(format(int.from_bytes(block, "big"), "0128b").encode().translate(_SPREAD), "big")


def ghash(h, aad, text):
    """GHASH of ``aad`` and ``text`` under the hash key ``h`` (16 bytes) -> 16 bytes."""
    hs = _spread(h)
    data = aad + bytes(-len(aad) % 16) + text + bytes(-len(text) % 16) \
        + (8 * len(aad)).to_bytes(8, "big") + (8 * len(text)).to_bytes(8, "big")
    lanes = format(int.from_bytes(data, "big"), "0%db" % (8 * len(data))).encode().translate(_SPREAD)
    frm = int.from_bytes
    y = 0
    for i in range(0, len(lanes), 128):
        t = (((y + frm(lanes[i:i + 128], "big")) & _ONES128) * hs) & _ONES
        for _ in range(2):                                   # x^128 = x^7 + x^2 + x + 1, twice to be done
            low = t & _LOW
            t = (t ^ low) + (low << 1024) + (low << 1016) + (low << 1008) + (low << 968)
        y = t >> 1016
    y &= _ONES128
    return int(y.to_bytes(128, "big").translate(_BITS), 2).to_bytes(16, "big")


class Side:
    """Key, IV and header key of one direction, ready for use."""

    __slots__ = ("rk", "iv", "hp", "h")

    def __init__(self, key, iv, hp):
        self.rk = round_keys(key)
        self.iv = int.from_bytes(iv, "big")
        self.hp = round_keys(hp)
        self.h = encrypt(self.rk, bytes(16))


def _gcm(side, nonce, aad, text):
    """-> (text under the key stream, tag over ``aad`` and the ciphertext given as ``cipher``)"""
    n = (len(text) + 15) // 16
    counters = b"".join(nonce + i.to_bytes(4, "big") for i in range(1, n + 2))
    stream = encrypt(side.rk, counters)
    out = (int.from_bytes(text, "big") ^ int.from_bytes(stream[16:16 + len(text)], "big")).to_bytes(len(text), "big")
    return out, stream[:16]


def seal(side, nonce, aad, plain):
    """AES-128-GCM: -> ciphertext + tag."""
    cipher, mask = _gcm(side, nonce, aad, plain)
    tag = int.from_bytes(ghash(side.h, aad, cipher), "big") ^ int.from_bytes(mask, "big")
    return cipher + tag.to_bytes(16, "big")


def unseal(side, nonce, aad, sealed):
    """AES-128-GCM: -> plaintext, or None if the tag is not right."""
    if len(sealed) < 16:
        return None
    cipher, tag = sealed[:-16], sealed[-16:]
    plain, mask = _gcm(side, nonce, aad, cipher)
    want = int.from_bytes(ghash(side.h, aad, cipher), "big") ^ int.from_bytes(mask, "big")
    return plain if hmac.compare_digest(want.to_bytes(16, "big"), tag) else None


# ---- keys ---------------------------------------------------------------------------------------------------

def _expand(secret, label, size):
    """HKDF-Expand-Label of TLS 1.3 with SHA-256, for at most one block of output."""
    label = b"tls13 " + label
    info = size.to_bytes(2, "big") + bytes((len(label),)) + label + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:size]


class Keys:
    """What protects the Initial packets of one connection attempt."""

    def __init__(self, version, dcid):
        salt, prefix, self.kinds = VERSIONS[version]
        self.version = version
        self.dcid = bytes(dcid)
        self._secret = hmac.new(salt, self.dcid, hashlib.sha256).digest()
        self._prefix = prefix
        self._sides = [None, None]

    def _side(self, who):
        got = self._sides[who]
        if got is None:
            secret = _expand(self._secret, b"server in" if who else b"client in", 32)
            p = self._prefix
            got = self._sides[who] = Side(_expand(secret, p + b"key", 16), _expand(secret, p + b"iv", 12),
                                          _expand(secret, p + b"hp", 16))
        return got

    client = property(lambda self: self._side(0))
    server = property(lambda self: self._side(1))


def keys(version, dcid):
    return Keys(version, dcid) if version in VERSIONS else None


# ---- packets ----------------------------------------------------------------------------------------------------

def varint(b, p, n):
    """Variable-length integer at p -> (value, position after it); (0, -1) if it does not fit before n."""
    if p >= n:
        return 0, -1
    size = 1 << (b[p] >> 6)
    if p + size > n:
        return 0, -1
    return int.from_bytes(b[p:p + size], "big") & ((1 << (8 * size - 2)) - 1), p + size


def put_varint(v):
    if v < 0x40:
        return bytes((v,))
    if v < 0x4000:
        return (v | 0x4000).to_bytes(2, "big")
    if v < 0x40000000:
        return (v | 0x80000000).to_bytes(4, "big")
    return (v | 0xC000000000000000).to_bytes(8, "big")


def packets(data):
    """Long-header packets of known versions at the start of a datagram, at most four.

    -> [(kind, version, dcid, scid, start, pn_at, end)]: the packet number starts at pn_at, the packet ends at end
    """
    out = []
    p, n = 0, len(data)
    while len(out) < 4 and n - p >= 7 and data[p] & 0x80:
        version = int.from_bytes(data[p + 1:p + 5], "big")
        info = VERSIONS.get(version)
        dl = data[p + 5]
        if info is None or dl > 20:
            break
        q = p + 6 + dl
        if q >= n:
            break
        sl = data[q]
        q += 1 + sl
        if sl > 20 or q > n:
            break
        kind = info[2].index((data[p] >> 4) & 3)
        if kind == RETRY:
            break
        if kind == INITIAL:
            size, q = varint(data, q, n)
            if q < 0:
                break
            q += size
        size, q = varint(data, q, n)
        if q < 0 or q + size > n or size < 20:
            break
        out.append((kind, version, bytes(data[p + 6:p + 6 + dl]), bytes(data[p + 7 + dl:p + 7 + dl + sl]), p, q, q + size))
        p = q + size
    return out


def open_initial(data, start, pn_at, end, side):
    """The packet at start..end unprotected -> (packet number, frames) or None when the tag does not fit."""
    mask = encrypt(side.hp, bytes(data[pn_at + 4:pn_at + 20]))
    first = data[start] ^ (mask[0] & 0x0F)
    size = (first & 3) + 1
    pn = bytes(a ^ b for a, b in zip(data[pn_at:pn_at + size], mask[1:1 + size]))
    aad = bytes((first,)) + bytes(data[start + 1:pn_at]) + pn
    nonce = (side.iv ^ int.from_bytes(pn, "big")).to_bytes(12, "big")
    plain = unseal(side, nonce, aad, bytes(data[pn_at + size:end]))
    return None if plain is None else (int.from_bytes(pn, "big"), plain)


def seal_initial(k, frames, dcid=None, scid=b"", server=False, pn=0, pn_size=4, token=b"", size=1200):
    """A protected Initial with ``frames``, padded with PADDING frames to ``size`` bytes (0: as it is)."""
    side = k.server if server else k.client
    dcid = k.dcid if dcid is None else dcid
    head = bytes((0xC0 | (k.kinds[INITIAL] << 4) | (pn_size - 1),)) + k.version.to_bytes(4, "big") \
        + bytes((len(dcid),)) + dcid + bytes((len(scid),)) + scid + put_varint(len(token)) + token
    frames = frames + bytes(max(0, size - len(head) - 2 - pn_size - len(frames) - 16, 4 - pn_size - len(frames)))
    number = pn.to_bytes(pn_size, "big")
    aad = head + ((len(frames) + pn_size + 16) | 0x4000).to_bytes(2, "big") + number
    packet = bytearray(aad + seal(side, (side.iv ^ pn).to_bytes(12, "big"), aad, frames))
    pn_at = len(aad) - pn_size
    mask = encrypt(side.hp, bytes(packet[pn_at + 4:pn_at + 20]))            # header protection comes last
    packet[0] ^= mask[0] & 0x0F
    for i in range(pn_size):
        packet[pn_at + i] ^= mask[1 + i]
    return bytes(packet)


def crypto(frames):
    """CRYPTO frames of an Initial's payload -> [(offset, bytes)]; reading stops at a frame it does not know."""
    out = []
    p, n = 0, len(frames)
    while p < n:
        kind = frames[p]
        if kind == 0:                                        # PADDING, usually a lot of it
            p = n - len(frames[p:].lstrip(b"\x00"))
        elif kind == 1:                                      # PING
            p += 1
        elif kind == 2 or kind == 3:                         # ACK: largest, delay, count, first range, ranges
            p += 1
            count = 0
            for i in range(4):
                v, p = varint(frames, p, n)
                if p < 0:
                    return out
                if i == 2:
                    count = v
            for _ in range(2 * count + (3 if kind == 3 else 0)):
                v, p = varint(frames, p, n)
                if p < 0:
                    return out
        elif kind == 6:
            off, p = varint(frames, p + 1, n)
            if p < 0:
                return out
            size, p = varint(frames, p, n)
            if p < 0 or p + size > n:
                return out
            out.append((off, frames[p:p + size]))
            p += size
        else:
            return out
    return out


class Hello:
    """The Initial packets of one flow, in the order they come: -> the hellos they carry.

    ``datagram(direction, data)`` returns [(who, body)]: who is 0 for the client's hello, 1 for the server's,
    body the handshake message without its four header bytes.  ``done`` is true when both were read, or
    when too many packets did not open.
    """

    def __init__(self):
        self.side = -1                 # the direction the client sends in, once one of its packets opened
        self.keys = None
        self.fails = 0
        self.buf = [None, None]
        self.have = [None, None]
        self.fill = [0, 0]
        self.read = [False, False]

    @property
    def done(self):
        return self.read[0] and self.read[1] or self.fails >= FAILS

    def datagram(self, d, data):
        out = []
        for kind, version, dcid, _, start, pn_at, end in packets(data):
            if kind != INITIAL:
                continue
            if self.fails >= FAILS:
                break
            k = self.keys
            if self.side < 0 or self.side == d:
                # The client's.  Its keys come from the destination id of its first Initial and stay, also when
                # it goes on with an id the server chose; a new attempt after a Retry has new ones.
                got = None
                if k is not None and k.version == version:
                    got = open_initial(data, start, pn_at, end, k.client)
                    if got is None:
                        self.fails += 1
                if got is None:
                    if k is not None and k.version == version and k.dcid == dcid:
                        continue
                    k = Keys(version, dcid)
                    got = open_initial(data, start, pn_at, end, k.client)
                    if got is None:
                        self.fails += 1
                        continue
                    self.side, self.keys = d, k              # the first, or a new attempt: start over
                    self.buf, self.have, self.fill, self.read = [None, None], [None, None], [0, 0], [False, False]
                who = 0
            else:
                if k is None or k.version != version:
                    continue
                got = open_initial(data, start, pn_at, end, k.server)
                if got is None:
                    self.fails += 1
                    continue
                who = 1
            if self.read[who]:
                continue
            if self.buf[who] is None:
                self.buf[who], self.have[who] = bytearray(), bytearray()
            buf, have = self.buf[who], self.have[who]
            for off, part in crypto(got[1]):
                if off < HELLO_CAP:
                    part = part[:HELLO_CAP - off]
                    if len(buf) < off + len(part):
                        grow = off + len(part) - len(buf)
                        buf += bytes(grow)
                        have += bytes(grow)
                    buf[off:off + len(part)] = part
                    have[off:off + len(part)] = b"\x01" * len(part)
            fill = have.find(0, self.fill[who])
            fill = self.fill[who] = len(have) if fill < 0 else fill
            if fill < 4:
                continue
            need = 4 + int.from_bytes(buf[1:4], "big")
            if buf[0] != 1 + who or need > HELLO_CAP:        # not a hello, or one too long to put together
                self.read[who] = True
            elif fill >= need:
                self.read[who] = True
                out.append((who, bytes(buf[4:need])))
            if self.read[who]:
                self.buf[who] = self.have[who] = None        # nothing more is kept of it
        return out
