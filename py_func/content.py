"""Second passes over a scanned capture: pattern search, and the digest two captures are compared by.

Both read every packet in file order through the index the scan wrote (pkt_off.u64, pkt_flow.u32).
core/src/content.rs mirrors this file; tests/test_engines.py checks that both write the same bytes.

search   patterns are (bytes, mask) pairs: byte i matches when ``data[i] & mask[i] == pat[i]``.
         A match lies inside one packet, or runs over the payloads of packets that follow each other
         in one direction of a TCP flow.  Output: u32 triples (frame, offset, index << 16 | length),
         sorted.  For a match that began in earlier packets the triple names the packet it ends in:
         offset is where that payload starts, length what it holds of the match, with 0x8000 set.

digest   for every packet with a TCP or UDP payload, 64-bit keys (first 8 bytes of MD5) of
           payload  the payload (its length and first 4096 bytes), 24 bytes or longer
           prefix   its first 16 bytes
           head     the first 32 bytes each direction of a flow sends
           string   every run of 8 or more printable characters (first 64 of them)
           shape    the sizes and directions of the first 8 payloads of a flow, e.g. "+517 -1380 -1380 +126"
         Bytes that are one value repeated (padding, zero fill) say nothing and are left out of the first four.
         Output per kind: d_<kind>.u64, four values per key, sorted by key: key, count, example frame
         (shape: flow), offset << 32 | length.  d_flow.u64 has the shape key of every flow (0: none),
         d_shape.txt the shapes as text, d_meta.json which kinds ran into the limit.
         d_sim.u8 has the similarity signature of every flow (simsig.py), 32 bytes each, zeros for none: made
         of the first 128 payload bytes its client and its server sent, in the order the packets lie in the
         capture.  A flow without addresses (the one over the flow limit) has no client: all of it is the other's.
"""

from __future__ import annotations

import bisect
import hashlib
import itertools
import json
import os
import re
import struct
import sys
from array import array

from . import engine_py, simsig
from .engine_py import Cancelled

CHUNK = 1 << 22
MAX_FRAME = 1 << 18
MAX_HITS = 2_000_000
MAX_PATTERN = 256
SEAMS = 1 << 18                # flow directions whose last payload is remembered; then start over
DISTINCT = 1 << 20             # keys per kind
SIMS = 1 << 17                 # flows whose beginnings are being gathered; then the older half is closed as it is
KINDS = ("payload", "prefix", "head", "string", "shape")
DIGEST_VERSION = 2
_STRINGS = re.compile(rb"[\x20-\x7e]{8,}")


def _array(path, code):
    arr = array(code)
    with open(path, "rb") as fh:
        arr.frombytes(fh.read())
    if sys.byteorder == "big":
        arr.byteswap()
    return arr


def _dump(path, arr):
    if sys.byteorder == "big":
        arr = array(arr.typecode, arr)
        arr.byteswap()
    with open(path, "wb") as fh:
        arr.tofile(fh)


def frames(path, folder, meta):
    """Every indexed packet in file order -> (frame, linktype, data, wire length)."""
    offs = _array(os.path.join(folder, "pkt_off.u64"), "Q")
    pcapng = meta["format"] == "pcapng"
    if pcapng:
        sec_off = [s[0] for s in meta["sections"]]
        sec_end = [s[1] for s in meta["sections"]]
        sec_if = [[] for _ in meta["sections"]]
        for sec, lt, _, _ in meta["ifaces"]:
            sec_if[sec].append(lt)
    else:
        unpack = struct.Struct(meta["endian"] + "IIII").unpack_from
        hdr = meta["hdr"]
        lt0 = meta["linktypes"][0]
    with open(path, "rb") as f:
        base = 0
        buf = b""

        def at(off, n):
            """Position in buf of file offset ``off`` with n bytes behind it (fewer at the end of the file)."""
            nonlocal base, buf
            p = off - base
            if p < 0 or p + n > len(buf):
                f.seek(off)
                buf = f.read(max(CHUNK, n))
                base = off
                p = 0
            return p

        for n, off in enumerate(offs):
            if not pcapng:
                p = at(off, 16)
                if len(buf) - p < 16:
                    yield n, lt0, b"", 0
                    continue
                _, _, incl, wlen = unpack(buf, p)
                take = min(incl, MAX_FRAME)
                p = at(off, hdr + take)
                yield n, lt0, buf[p + hdr:p + hdr + take], max(wlen, incl)
                continue
            p = at(off, 28)
            if len(buf) - p < 28:
                yield n, 0, b"", 0
                continue
            sec = max(0, bisect.bisect_right(sec_off, off) - 1)
            e = sec_end[sec]
            ifs = sec_if[sec]
            btype, blen, a, _, _, cap, wl = struct.unpack_from(e + "IIIIIII", buf, p)
            if btype == 3:
                take = max(0, min(a, blen - 16, MAX_FRAME))
                p = at(off, 12 + take)
                yield n, ifs[0] if ifs else 0, buf[p + 12:p + 12 + take], a
                continue
            if btype != 6:                                   # the old packet block
                a, _, _, _, cap, wl = struct.unpack_from(e + "HHIIII", buf, p + 8)
            take = max(0, min(cap, blen - 32, MAX_FRAME))
            p = at(off, 28 + take)
            yield n, ifs[a] if a < len(ifs) else 0, buf[p + 28:p + 28 + take], max(wl, cap)


def _regex(pat, mask):
    """The pattern as a regular expression, so that Python searches at C speed."""
    parts = []
    for b, m in zip(pat, mask):
        if m == 0xFF:
            parts.append(re.escape(bytes((b,))))
        elif m == 0:
            parts.append(b".")
        else:
            parts.append(b"[" + b"".join(b"\\x%02x" % v for v in range(256) if v & m == b) + b"]")
    return re.compile(b"".join(parts), re.DOTALL)


def search(path, folder, patterns, out, progress=None, cancel=None, limit=MAX_HITS, regexes=()):
    """Find ``patterns`` [(bytes, mask), ...] and write the hits to ``out``.  -> (hits, cut short)

    ``regexes`` are compiled expressions searched per packet (Python only); their index follows the patterns'.
    """
    with open(os.path.join(folder, "meta.json"), "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    flow_of = _array(os.path.join(folder, "pkt_flow.u32"), "I")
    total = len(flow_of)
    rx = [_regex(bytes(p), bytes(m)) for p, m in patterns]
    lens = [len(p) for p, _ in patterns]
    if not all(1 <= n <= MAX_PATTERN for n in lens):
        raise ValueError("pattern length")
    tail_n = max(lens) - 1 if lens else 0
    extra = [(len(rx) + i, r) for i, r in enumerate(regexes)]
    sc = engine_py.Scanner(16)
    seams = {}
    rec = array("I")
    cut = False
    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total, len(rec) // 3)
        for idx, r in enumerate(rx):
            for m in r.finditer(data):
                rec.extend((n, m.start(), (idx << 16) | lens[idx]))
        for idx, r in extra:
            for m in r.finditer(data):
                if m.end() > m.start():
                    rec.extend((n, m.start(), (idx << 16) | min(m.end() - m.start(), 0x7FFF)))
        if tail_n:
            hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
            sc.x = None
            if type(hit) is not str and hit[8]:
                l4, pend = hit[6], hit[7]
                pay = l4 + ((data[l4 + 12] >> 4) << 2)
                if l4 + 20 <= pay < pend:
                    key = (flow_of[n] << 1) | (0 if hit[2] + hit[4] <= hit[3] + hit[5] else 1)
                    last = bytes(data[max(pay, pend - tail_n):pend])
                    prev = seams.get(key)                    # the end of what this direction sent so far
                    if prev is None:
                        if len(seams) >= SEAMS:
                            seams.clear()
                        seams[key] = last
                    else:
                        for idx, r in enumerate(rx):
                            size = lens[idx]
                            t = min(len(prev), size - 1)
                            if not t:
                                continue
                            m = r.search(prev[len(prev) - t:] + data[pay:min(pend, pay + size - 1)])
                            if m is not None:                # it can only lie across the seam
                                rec.extend((n, pay, (idx << 16) | 0x8000 | (m.start() + size - t)))
                        seams[key] = (prev + last)[-tail_n:]
        if len(rec) >= 3 * limit:
            cut = True
            break
    keys = sorted({(rec[i] << 64) | (rec[i + 1] << 32) | rec[i + 2] for i in range(0, len(rec), 3)})
    flat = array("I")
    for k in keys:
        flat.extend((k >> 64, (k >> 32) & 0xFFFFFFFF, k & 0xFFFFFFFF))
    _dump(out, flat)
    if progress is not None:
        progress(total, total, len(keys))
    return len(keys), cut


def _h8(data):
    return int.from_bytes(hashlib.md5(data).digest()[:8], "little") or 1


def digest(path, folder, progress=None, cancel=None):
    """Write the d_* files of ``folder`` (see the module text)."""
    with open(os.path.join(folder, "meta.json"), "r", encoding="utf-8") as fh:
        meta = json.load(fh)
    flow_of = _array(os.path.join(folder, "pkt_flow.u32"), "I")
    total = len(flow_of)
    flows = meta["flows"]
    tables = {kind: {} for kind in KINDS}
    full = set()
    spoke = bytearray(2 * flows)                 # this direction of the flow: 1 it has sent a payload,
    #                                              2 nothing more of it goes into the flow's signature
    ends = [_array(os.path.join(folder, name), code) for name, code in (("a.u32", "I"), ("ap.u16", "H"), ("b.u32", "I"), ("bp.u16", "H"))]
    with open(os.path.join(folder, "ips.bin"), "rb") as fh:
        ips = fh.read()
    known = ends[0]                              # 0: a flow without addresses
    sims = bytearray(simsig.BINS * flows)
    gather = {}                                  # flow -> what its lower and its higher end sent first, so far
    window = simsig.WINDOW
    first = bytearray(flows)                     # who sent the first payload (1 or 2)
    count = bytearray(flows)
    sizes = array("H", bytes(16 * flows))
    sides = bytearray(8 * flows)
    sc = engine_py.Scanner(16)

    def add(kind, key, frame, off, ln):
        table = tables[kind]
        e = table.get(key)
        if e is not None:
            e[0] += 1
        elif len(table) < DISTINCT:
            table[key] = [1, frame, off, ln]
        else:
            full.add(kind)

    def close(f):
        """The signature of what was gathered of this flow; nothing more is."""
        low, high = gather.pop(f)
        spoke[2 * f] |= 2
        spoke[2 * f + 1] |= 2
        if known[f]:
            a, ap, b, bp = (col[f] for col in ends)      # the client is the lower end, or the higher one
            if ips[17 * a + 1:17 * a + 17] + ap.to_bytes(2, "big") > ips[17 * b + 1:17 * b + 17] + bp.to_bytes(2, "big"):
                low, high = high, low
        sims[simsig.BINS * f:simsig.BINS * (f + 1)] = simsig.signature(low, high)

    for n, lt, data, wlen in frames(path, folder, meta):
        if not n & 0x3FFF:
            if cancel is not None and cancel():
                raise Cancelled()
            if progress is not None:
                progress(n, total)
        hit = sc.dissect(data, 0, len(data), lt, len(data) < wlen)
        sc.x = None
        if type(hit) is str:
            continue
        proto, _, src, dst, sport, dport, l4, pend, tcp = hit
        if tcp:
            pay = l4 + ((data[l4 + 12] >> 4) << 2)
            if not l4 + 20 <= pay < pend:
                continue
        elif proto == 17 and sport is not engine_py._Z2 and pend - l4 > 8:
            pay = l4 + 8
        else:
            continue
        size = pend - pay
        f = flow_of[n]
        d = 0 if src + sport <= dst + dport else 1
        body = bytes(data[pay:pend])
        one = body[:1]                                       # filler: the same byte all the way
        if size >= 24:
            part = body[:4096]
            if part.count(one) != len(part):
                add("payload", _h8(struct.pack("<I", size) + part), n, pay, len(part))
        if size >= 16 and body.count(one, 0, 16) != 16:
            add("prefix", _h8(body[:16]), n, pay, 16)
        if not spoke[2 * f + d] & 1:
            spoke[2 * f + d] |= 1
            ln = min(size, 32)
            if size >= 8 and body.count(one, 0, ln) != ln:
                add("head", _h8(body[:ln]), n, pay, ln)
        k = 0
        for m in _STRINGS.finditer(body):                    # the first 32 runs count, filler or not
            ln = min(m.end() - m.start(), 64)
            run = body[m.start():m.start() + ln]
            if run.count(run[:1]) != ln:
                add("string", _h8(run), n, pay + m.start(), ln)
            k += 1
            if k == 32:
                break
        c = count[f]
        if c < 8:
            if not c:
                first[f] = d + 1
            sides[8 * f + c] = 0 if first[f] == d + 1 else 1
            sizes[8 * f + c] = min(size, 65535)
            count[f] = c + 1
        if not spoke[2 * f + d] & 2:
            g = gather.get(f)
            if g is None:
                if len(gather) >= SIMS:
                    for old in list(itertools.islice(gather, SIMS // 2)):
                        close(old)
                g = gather[f] = [bytearray(), bytearray()]
            if known[f]:
                side = g[d]
                side += body[:window - len(side)]
                if len(side) == window:
                    spoke[2 * f + d] |= 2
                    if len(g[1 - d]) == window:
                        close(f)
            else:
                side = g[1]
                side += body[:window - len(side)]
                if len(side) == window:
                    close(f)
    for f in list(gather):
        close(f)

    per_flow = array("Q", bytes(8 * flows))
    texts = {}
    for f in range(flows):
        c = count[f]
        if c < 3:
            continue
        text = " ".join(("-" if sides[8 * f + i] else "+") + str(sizes[8 * f + i]) for i in range(c))
        key = _h8(text.encode("ascii"))
        per_flow[f] = key
        texts[key] = text
        add("shape", key, f, 0, c)
    for kind in KINDS:
        table = tables[kind]
        flat = array("Q")
        for key in sorted(table):
            cnt, frame, off, ln = table[key]
            flat.extend((key, cnt, frame, (off << 32) | ln))
        _dump(os.path.join(folder, "d_%s.u64" % kind), flat)
    _dump(os.path.join(folder, "d_flow.u64"), per_flow)
    with open(os.path.join(folder, "d_sim.u8"), "wb") as fh:
        fh.write(sims)
    with open(os.path.join(folder, "d_shape.txt"), "wb") as fh:
        fh.write("".join("%016x %s\n" % (key, texts[key]) for key in sorted(texts) if key in tables["shape"]).encode("ascii"))
    with open(os.path.join(folder, "d_meta.json"), "w", encoding="utf-8") as fh:
        json.dump({"version": DIGEST_VERSION, "full": sorted(full)}, fh)
    if progress is not None:
        progress(total, total)
