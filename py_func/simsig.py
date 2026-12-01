"""A similarity signature for how a stream begins: alike beginnings give alike signatures.

The first WINDOW bytes each side sent are cut into overlapping 4-byte pieces.  Every piece is hashed once; the top
five bits of the hash pick one of 32 bins and each bin keeps its smallest hash (one-permutation min-hash).  The
signature is one byte per bin.  Two streams whose beginnings share most of their pieces agree in most bins, so the
number of equal bytes estimates how alike they are; identical beginnings agree in all 32.

    signature(client, server) -> 32 bytes (all zero: too little to go by)
    alike(a, b)               -> equal bins, 0..32
    near(sigs_a, sigs_b)      -> pairs that agree in at least NEAR bins, without comparing everything with everything

This file is the reference for the digest pass of both engines (they write d_sim.u8, 32 bytes a flow).
"""

from __future__ import annotations

WINDOW = 128                   # bytes of each direction that count
BINS = 32
NEAR = 27                      # equal bins from which two beginnings are called alike (about five sixths shared)
LEAST = 32                     # pieces below which there is no signature
NONE = bytes(BINS)
_M = (1 << 64) - 1
_LOW = (1 << 59) - 1
_BANDS = ((0, 5), (5, 10), (10, 15), (15, 20), (20, 26), (26, 32))     # six: with five bins different, one still agrees


def _filler(data):
    return data.count(data[:1]) == len(data)


def signature(client, server):
    mins = [_M] * BINS
    pieces = 0
    for tag, data in ((0, bytes(client[:WINDOW])), (1 << 32, bytes(server[:WINDOW]))):
        if len(data) < 4 or _filler(data):
            continue
        for i in range(len(data) - 3):
            h = ((int.from_bytes(data[i:i + 4], "little") | tag) * 0x9E3779B97F4A7C15) & _M
            h = ((h ^ (h >> 32)) * 0xD6E8FEB86659FD93) & _M
            h ^= h >> 32
            b = h >> 59
            v = h & _LOW
            if v < mins[b]:
                mins[b] = v
        pieces += len(data) - 3
    if pieces < LEAST:
        return NONE
    out = bytearray(BINS)
    for b in range(BINS):
        j = b
        while mins[j] == _M:                                  # an empty bin borrows from the next one that is not
            j = (j + 1) & (BINS - 1)
        out[b] = mins[j] % 255 + 1
    return bytes(out)


def alike(a, b):
    return sum(1 for x, y in zip(a, b) if x == y)


def near(sigs_a, sigs_b, least=NEAR, most=4096):
    """{signature of a: [signatures of b that agree in at least ``least`` bins]}; NONE matches nothing.
    At most ``most`` candidates are looked at per signature, so a huge cluster costs a bounded amount."""
    bands = {}
    for s in sigs_b:
        if s != NONE:
            for n, (lo, hi) in enumerate(_BANDS):
                bands.setdefault((n, s[lo:hi]), []).append(s)
    out = {}
    for s in sigs_a:
        if s == NONE:
            continue
        seen = set()
        got = []
        for n, (lo, hi) in enumerate(_BANDS):
            for t in bands.get((n, s[lo:hi]), ()):
                if t not in seen and len(seen) < most:
                    seen.add(t)
                    if alike(s, t) >= least:
                        got.append(t)
        if got:
            out[s] = got
    return out
