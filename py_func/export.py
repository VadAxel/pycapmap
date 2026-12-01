"""What a filter matches, as files: its packets as a capture, a list as CSV or JSON.

Everything is produced piece by piece, so a large export never sits in memory.
"""

from __future__ import annotations

import json
import struct
import time
from array import array

from . import decode
from .session import FLAGS

BLOCK = 1 << 16
FLOW_FIELDS = ("stream", "start", "client", "client_port", "server", "server_port", "name", "transport", "protocol",
               "country", "bytes_up", "bytes_down", "packets", "duration", "tls", "ja4", "ja3", "ja4s", "ja3s", "ja4h",
               "ja4x", "ja4t", "ja4ts", "ja4ssh", "flags", "beacon_period", "app", "tunnel", "vlan", "tunnel_client_side",
               "tunnel_server_side", "client_country", "server_country", "hassh", "hasshs", "tunnel_id")
_FLOW_AT = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 30, 31, 32, 33, 34,
            35, 36, 37, 38, 39)
CONV_FIELDS = ("client", "server", "port", "protocol", "name", "streams", "bytes_up", "bytes_down", "packets", "first",
               "last", "client_country", "server_country", "filter")
GROUP_FIELDS = ("value", "streams", "bytes", "packets", "clients", "first", "last", "note", "country")
HIT_FIELDS = ("frame", "time", "client", "server", "offset", "length", "continues", "before", "match", "after", "stream")
SHARED_FIELDS = ("kind", "value", "count_a", "count_b", "filter")
_TLS = {0x0300: "ssl3", 0x0301: "1.0", 0x0302: "1.1", 0x0303: "1.2", 0x0304: "1.3"}


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + (".%06dZ" % (int(ts * 1e6) % 1000000))


def flow_row(row):
    """A row of the flow table with the values as they are read, not as they are stored."""
    out = [row[i] for i in _FLOW_AT]
    out[1] = iso(row[1])
    out[13] = round(row[13], 6)
    out[14] = _TLS.get(row[14], "0x%04x" % row[14]) if row[14] else ""
    out[24] = " ".join(name for name, bit in FLAGS.items() if row[24] & bit)
    out[35] = row[39] - 1 if row[39] else ""
    return out


def frames_of(session, ids):
    """Frame numbers of some flows, in capture order."""
    store = session.store
    out = array("I")
    for i in ids:
        out.extend(store.frames(i))
    return array("I", sorted(out)) if len(ids) > 1 else out


def pcap(session, reader, ids, cancel=None):
    """The packets of some flows as a capture file, yielded in pieces.

    One link type: classic pcap with microsecond stamps.  Several: pcapng with an interface for each."""
    store = session.store
    frames = frames_of(session, ids)
    types = sorted({lt for lt in session.meta["linktypes"]})
    snap = max(262144, decode.MAX_FRAME)
    buf = bytearray()
    last = 0.0
    if len(types) <= 1:
        buf += struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, types[0] if types else 1)
    else:
        buf += struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
        for lt in types:
            buf += struct.pack("<IIHHII", 1, 20, lt, 0, snap, 20)
        iface = {lt: n for n, lt in enumerate(types)}
    for at in range(0, len(frames), 4096):
        if cancel is not None and cancel():
            return
        part = frames[at:at + 4096]
        for off in store.offsets(part):
            ts, wlen, lt, data = reader.read(off)
            if ts is None:                                   # a block without a time: the one before it
                ts = last
            last = ts
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec >= 1000000:
                sec, usec = sec + 1, 0
            n = len(data)
            if len(types) <= 1:
                buf += struct.pack("<IIII", sec & 0xFFFFFFFF, usec, n, max(wlen, n))
                buf += data
            else:
                stamp = sec * 1000000 + usec
                pad = -n & 3
                total = 32 + n + pad
                buf += struct.pack("<IIIIIII", 6, total, iface.get(lt, 0), stamp >> 32, stamp & 0xFFFFFFFF, n, max(wlen, n))
                buf += data
                buf += bytes(pad) + struct.pack("<I", total)
            if len(buf) >= BLOCK:
                yield bytes(buf)
                del buf[:]
    if buf:
        yield bytes(buf)


def _cell(v):
    """One CSV cell.  Text from the network must not turn into a formula in a spreadsheet."""
    if v is None or v == "":
        return ""
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    v = str(v)
    if v[0] in "=+-@\t\r":
        v = "'" + v
    if any(c in v for c in ',"\r\n'):
        v = '"%s"' % v.replace('"', '""')
    return v


def csv(fields, rows):
    buf = [",".join(fields)]
    size = 0
    for row in rows:
        line = ",".join(_cell(v) for v in row)
        buf.append(line)
        size += len(line)
        if size >= BLOCK:
            yield ("\r\n".join(buf) + "\r\n").encode("utf-8")
            buf, size = [], 0
    if buf:
        yield ("\r\n".join(buf) + "\r\n").encode("utf-8")


def as_json(fields, rows):
    """A list of objects; empty values are left out, except the first field."""
    first = True
    buf = ["["]
    size = 0
    for row in rows:
        text = json.dumps({k: v for n, (k, v) in enumerate(zip(fields, row)) if not n or v not in ("", None)},
                          separators=(",", ":"), ensure_ascii=False)
        buf.append(("\n" if first else ",\n") + text)
        first = False
        size += len(text)
        if size >= BLOCK:
            yield "".join(buf).encode("utf-8")
            buf, size = [], 0
    buf.append("\n]\n")
    yield "".join(buf).encode("utf-8")


def table(session, reader, view, q, sort, desc, by=""):
    """-> (field names, rows) of a list as the page shows it, all of it."""
    def paged(call, fix=None, step=5000):
        offset = 0
        while True:
            got = call(offset, step)["rows"]
            for r in got:
                yield fix(r) if fix else r
            if len(got) < step:
                return
            offset += step

    if view == "conv":
        def fix(r):
            return r[:9] + [iso(r[9]), iso(r[10])] + r[11:]
        return CONV_FIELDS, paged(lambda o, n: session.conversations(q, sort, desc, o, n), fix)
    if view == "group":
        def fix(r):
            return r[:5] + [iso(r[5]), iso(r[6])] + r[7:]
        return GROUP_FIELDS, paged(lambda o, n: session.groups(q, by, sort, desc, o, n), fix)
    if view == "hits":
        def rows(step=2000):
            offset = 0
            while True:
                part = session.hits(q, offset, step)["rows"]
                for r in decode.hit_rows(session, reader, part):
                    r[1] = iso(r[1])
                    yield r
                if len(part) < step:
                    return
                offset += step
        return HIT_FIELDS, rows()
    ids = session.match(q, sort, desc)
    return FLOW_FIELDS, (flow_row(session.row(i)) for i in ids)
