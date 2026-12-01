"""What a session carried: files, certificates, keys, logins, mail, calls, names.

``read`` puts one flow back together (TCP in order, both directions); ``items`` runs the reader
for its protocol over it.  An item is a dict: kind, text, info, fields [[label, value], ...] and
optionally data (bytes to save) with a name, or ref (another flow that holds the data).  An item
with ``rtp`` is a call's audio: ``payload`` makes the file when it is asked for.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import email
import email.header
import hashlib
import io
import json
import re
import socket
import struct
import time
import wave
import zlib
from array import array
from urllib.parse import parse_qsl

import copy

from . import detect, engine_py, tlsdec, x509
from . import fingerprint as fp
from .proto import APPS

CAP = 64 << 20                 # bytes of one session that are put back together
WIDE_CAP = 1 << 20             # ... when many sessions are looked through
HOLD = 4 << 20                 # out-of-order bytes kept waiting per direction
FILL = 16 << 20                # a hole in a stream is held open up to this size (see Side)
MAX_ITEMS = 4000
_SC = engine_py.Scanner(16)

_MAGIC = ((b"MZ", "exe"), (b"\x7fELF", "elf"), (b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"),
          (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"\x1f\x8b", "gzip"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"),
          (b"\xd0\xcf\x11\xe0", "ole"), (b"#!", "script"), (b"\xcf\xfa\xed\xfe", "mach-o"), (b"\xca\xfe\xba\xbe", "class"),
          (b"BZh", "bzip2"), (b"\xfd7zXZ", "xz"), (b"SQLite format 3", "sqlite"), (b"-----BEGIN", "pem"))
_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE_ECDSA_AES128_GCM_SHA256", 0xC02F: "ECDHE_RSA_AES128_GCM_SHA256",
    0xC02C: "ECDHE_ECDSA_AES256_GCM_SHA384", 0xC030: "ECDHE_RSA_AES256_GCM_SHA384",
    0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305", 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305",
    0xC013: "ECDHE_RSA_AES128_CBC_SHA", 0xC014: "ECDHE_RSA_AES256_CBC_SHA", 0xC009: "ECDHE_ECDSA_AES128_CBC_SHA",
    0xC00A: "ECDHE_ECDSA_AES256_CBC_SHA", 0xC027: "ECDHE_RSA_AES128_CBC_SHA256", 0xC028: "ECDHE_RSA_AES256_CBC_SHA384",
    0x009C: "RSA_AES128_GCM_SHA256", 0x009D: "RSA_AES256_GCM_SHA384", 0x002F: "RSA_AES128_CBC_SHA",
    0x0035: "RSA_AES256_CBC_SHA", 0x003C: "RSA_AES128_CBC_SHA256", 0x003D: "RSA_AES256_CBC_SHA256",
    0x000A: "RSA_3DES_EDE_CBC_SHA", 0x0005: "RSA_RC4_128_SHA", 0x0004: "RSA_RC4_128_MD5",
    0x009E: "DHE_RSA_AES128_GCM_SHA256", 0x009F: "DHE_RSA_AES256_GCM_SHA384", 0x0033: "DHE_RSA_AES128_CBC_SHA",
    0x0039: "DHE_RSA_AES256_CBC_SHA",
}
_TLS_VER = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
              65: "HTTPS"}
_DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
_SMB_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1", 0x02FF: "2.?"}


# ---- small helpers ---------------------------------------------------------------------------------

def txt(raw, limit=400, multi=False):
    """Bytes as text that is safe to show: nothing unprintable, one line unless ``multi``."""
    s = bytes(raw[:limit * 4]).decode("utf-8", "replace") if not isinstance(raw, str) else raw
    if multi:
        s = s.replace("\r\n", "\n")
    s = "".join(c if c.isprintable() or (multi and c == "\n") else " " for c in s).strip()
    return s if len(s) <= limit else s[:limit - 1] + "…"


def size(n):
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1000.0


def sniff(data):
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    return ""


def clean_name(name, fallback="file"):
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name.replace("\\", "/").rsplit("/", 1)[-1]).strip("._")
    return name[:80] or fallback


def item(kind, text, info="", fields=(), data=None, name="", ref=None):
    out = {"kind": kind, "text": txt(text), "info": txt(info, 200),
           "fields": [[txt(k, 60), txt(v, 4000, True)] for k, v in fields if v not in ("", None)]}
    if data is not None:
        out["data"] = bytes(data)
        out["name"] = clean_name(name or text)
    if ref is not None:
        out["ref"] = ref
        out["name"] = clean_name(name or text)
    return out


def file_item(name, data, kind="", fields=()):
    data = bytes(data)
    what = sniff(data)
    return item("file", name, " ".join(x for x in (kind, what if what and what not in kind else "", size(len(data))) if x),
                list(fields) + [["sha256", hashlib.sha256(data).hexdigest()], ["md5", hashlib.md5(data).hexdigest()],
                                ["looks like", what]], data=data, name=name)


def login(user, password, where):
    return item("login", "%s / %s" % (user if user not in (None, "") else "?", password), where,
                [["user", user], ["password", password]])


def b64(raw):
    try:
        return base64.b64decode(bytes(raw).strip() + b"=" * (-len(bytes(raw).strip()) % 4))
    except (binascii.Error, ValueError):
        return b""


def lines(data, limit=20000):
    for line in bytes(data).split(b"\n", limit)[:limit]:
        line = line.rstrip(b"\r")
        if line:
            yield line


# ---- one flow, put back together ------------------------------------------------------------------------

class Talk:
    def __init__(self):
        self.tcp = False
        self.chunks = []            # [side, bytearray] in the order the bytes were delivered; 0 = client
        self.bytes = 0
        self.lost = 0               # bytes missing from the capture
        self.cut = False
        self.gaps = [[], []]        # per side: [position in its bytes, bytes missing right before it]
        self.at = [(array("Q"), array("d")), (array("Q"), array("d"))]     # per side: position, when it arrived
        self.opened = False         # TLS was taken off: what follows a STARTTLS is readable
        self._data = None

    def time(self, side, pos):
        """When the byte at ``pos`` of a side arrived; None if that is not known."""
        where, when = self.at[side]
        k = bisect.bisect_right(where, pos) - 1
        return when[k] if k >= 0 else None

    @property
    def data(self):
        if self._data is None:
            self._data = [b"".join(bytes(c) for s, c in self.chunks if s == side) for side in (0, 1)]
        return self._data


def _fragment(data, l4, key):
    """(offset in bytes, more follow) of the IP fragment whose payload starts at ``l4``; None if its header is not
    where it is expected.  ``key`` is the engine's name for the datagram: it ends in the datagram's id."""
    if key[0] == 4:
        for p in range(l4 - 20, max(-1, l4 - 64), -4):
            if data[p] >> 4 == 4 and (data[p] & 15) << 2 == l4 - p and bytes(data[p + 4:p + 6]) == key[-2:]:
                return (((data[p + 6] & 0x1F) << 8) | data[p + 7]) << 3, bool(data[p + 6] & 0x20)
        return None
    p = l4 - 8                                               # IPv6: the fragment header right before the payload
    if p < 0 or bytes(data[p + 4:p + 8]) != key[-4:]:
        return None
    field = (data[p + 2] << 8) | data[p + 3]
    return field & 0xFFF8, bool(field & 1)


class _Pieces:
    """IP datagrams that came in fragments, put together again."""

    def __init__(self):
        self.open = {}                        # datagram -> [{offset: bytes}, total length or None]

    def add(self, key, offset, more, body):
        """-> the whole datagram's payload once its last piece is in, else None."""
        got = self.open.get(key)
        if got is None:
            if len(self.open) >= 64:                         # pieces whose rest never came
                self.open.pop(next(iter(self.open)))
            got = self.open[key] = [{}, None]
        got[0][offset] = bytes(body)
        if not more:
            got[1] = offset + len(body)
        if got[1] is None:
            return None
        out = bytearray()
        for off in sorted(got[0]):
            if off > len(out):
                return None                                  # a piece is still missing
            out += got[0][off][len(out) - off:]
        if len(out) < got[1]:
            return None
        del self.open[key]
        return bytes(out[:got[1]])


def read(session, reader, flow, cap=CAP, max_packets=400000):
    s = session.store
    t = Talk()
    pieces = _Pieces()
    frames = s.frames(flow, 0, max_packets)
    t.cut = len(frames) < s.flow_ix[flow + 1] - s.flow_ix[flow]
    ip = s.ips[s.a[flow]]
    client = ip + bytes(12) if len(ip) == 4 else ip
    cport = s.ap[flow]
    nxt = [None, None]
    wait = [{}, {}]
    held = [0, 0]
    fresh = [False, False]          # a SYN was seen and no data yet
    sent = [0, 0]
    now = s.t0[flow]

    def deliver(side, body):
        if t.tcp and t.chunks and t.chunks[-1][0] == side:
            t.chunks[-1][1] += body
        else:
            t.chunks.append([side, bytearray(body)])
        where, when = t.at[side]
        where.append(sent[side])
        when.append(now)
        sent[side] += len(body)
        t.bytes += len(body)

    def drain(side, force):
        """Hand over what is waiting and now fits; with ``force`` jump the holes."""
        w = wait[side]
        while w:
            n = nxt[side]
            seq = min(w, key=lambda q: (q - n + 0x80000000) & 0xFFFFFFFF)   # what overlaps the past goes first
            gap = (seq - n) & 0xFFFFFFFF
            if gap and gap < 0x80000000 and not force:
                return
            body = w.pop(seq)
            held[side] -= len(body)
            if gap >= 0x80000000:
                skip = (n - seq) & 0xFFFFFFFF
                if skip >= len(body):
                    continue
                body = body[skip:]
                seq = n
            elif gap:
                t.lost += gap
                t.gaps[side].append([sent[side], gap])
            deliver(side, body)
            nxt[side] = (seq + len(body)) & 0xFFFFFFFF

    for off in s.offsets(frames):
        try:
            ts, wlen, lt, data = reader.read(off)
            hit = _SC.dissect(data, 0, len(data), lt, len(data) < wlen)
        except (IndexError, struct.error, OSError):
            continue
        if ts is not None:
            now = ts
        x = _SC.x
        _SC.x = None
        if type(hit) is str:
            continue
        proto, _, src, _, sport, _, l4, pend, tcp = hit
        if x is not None and len(x) > 6 and x[6] is not None:       # a fragment: nothing until its datagram is whole
            where = _fragment(data, l4, x[6])
            whole = pieces.add(x[6], where[0], where[1], data[l4:pend]) if where else None
            if whole is None or len(whole) < 4:
                continue
            data, l4, pend = whole, 0, len(whole)
            sport = data[0:2]
            tcp = proto == 6 and pend >= 20
        side = 0 if bytes(src) == client and ((sport[0] << 8) | sport[1]) == cport else 1
        if proto == 6:
            if not tcp:
                continue
            t.tcp = True
            seq = (data[l4 + 4] << 24) | (data[l4 + 5] << 16) | (data[l4 + 6] << 8) | data[l4 + 7]
            pay = l4 + ((data[l4 + 12] >> 4) << 2)
            if pay < l4 + 20:
                continue
            if data[l4 + 13] & 0x02:
                drain(side, True)
                nxt[side] = seq = (seq + 1) & 0xFFFFFFFF
                fresh[side] = True
            if pay >= pend:
                continue
            body = data[pay:pend]
            if nxt[side] is None or (fresh[side] and seq == (nxt[side] - 1) & 0xFFFFFFFF):
                nxt[side] = seq                              # some stacks do not count the SYN
            fresh[side] = False
            gap = (seq - nxt[side]) & 0xFFFFFFFF
            if gap == 0:
                deliver(side, body)
                nxt[side] = (seq + len(body)) & 0xFFFFFFFF
                if wait[side]:
                    drain(side, False)
            elif gap >= 0x80000000:                          # starts in what was already seen
                skip = (nxt[side] - seq) & 0xFFFFFFFF
                if skip < len(body):
                    deliver(side, body[skip:])
                    nxt[side] = (seq + len(body)) & 0xFFFFFFFF
                    if wait[side]:
                        drain(side, False)
            else:                                            # ahead: wait for the bytes before it
                if seq not in wait[side] or len(body) > len(wait[side][seq]):
                    held[side] += len(body) - len(wait[side].get(seq, b""))
                    wait[side][seq] = body
                if held[side] > HOLD or len(wait[side]) > 4096:
                    drain(side, True)
        elif proto == 17:
            if pend - l4 > 8:
                deliver(side, data[l4 + 8:pend])
        else:
            continue
        if t.bytes >= cap:
            t.cut = True
            break
    drain(0, True)
    drain(1, True)
    return t


class Side:
    """One direction of a talk with the lost bytes held open as zeros, so that the lengths a
    protocol states stay true.  ``holes`` says where they are; nothing in them is data."""

    def __init__(self, t, side):
        data = bytearray()
        holes = []
        self.ends = []              # where each chunk of this side ends ...
        self.rank = []              # ... and which chunk of the talk it is
        gaps = t.gaps[side]
        gi = pos = filled = 0
        for n, (who, body) in enumerate(t.chunks):
            if who != side:
                continue
            start = 0
            while gi < len(gaps) and gaps[gi][0] < pos + len(body):
                cut = max(start, gaps[gi][0] - pos)
                data += body[start:cut]
                fill = min(gaps[gi][1], FILL, max(0, CAP - filled))
                if fill:
                    holes.append((len(data), len(data) + fill))
                    data += bytes(fill)
                    filled += fill
                start = cut
                gi += 1
            data += body[start:]
            pos += len(body)
            self.ends.append(len(data))
            self.rank.append(n)
        self.t, self.side, self.data, self.holes = t, side, data, holes
        self._starts = [h[0] for h in holes]

    def real(self, a, b):
        """The parts of [a, b) that were captured -> [(start, end), ...]"""
        if not self.holes:
            return [(a, b)] if b > a else []
        out = []
        k = max(0, bisect.bisect_right(self._starts, a) - 1)
        while a < b:
            while k < len(self.holes) and self.holes[k][1] <= a:
                k += 1
            if k == len(self.holes) or self.holes[k][0] >= b:
                out.append((a, b))
                break
            lo, hi = self.holes[k]
            if lo > a:
                out.append((a, lo))
            a = hi
        return out

    def whole(self, a, b):
        return self.real(a, b) == [(a, b)] if b > a else True

    def order(self, pos):
        """A number that grows with the moment the byte before ``pos`` was delivered."""
        k = min(bisect.bisect_left(self.ends, pos), len(self.rank) - 1)
        return self.rank[k] if k >= 0 else 0

    def time(self, pos):
        k = bisect.bisect_right(self._starts, pos)
        return self.t.time(self.side, pos - sum(h[1] - h[0] for h in self.holes[:k]))


def assemble(pieces, limit=CAP):
    """[(offset, bytes), ...] in the order they were seen -> (data, holes [(start, end)], cut).
    Later pieces win where they overlap; what was never seen stays zero and is listed."""
    end = max((off + len(body) for off, body in pieces), default=0)
    cut = end > limit
    end = min(end, limit)
    data = bytearray(end)
    for off, body in pieces:
        if off < end:
            data[off:off + len(body)] = body[:end - off]
    holes = []
    at = 0
    for off, stop in sorted((off, min(end, off + len(body))) for off, body in pieces if off < end):
        if off > at:
            holes.append((at, off))
        at = max(at, stop)
    return bytes(data), holes, cut


def holes_text(holes):
    return "%s: %s%s" % (size(sum(b - a for a, b in holes)), ", ".join("%d-%d" % (a, b - 1) for a, b in holes[:8]),
                        " …" if len(holes) > 8 else "") if holes else ""


def stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + ".%03d UTC" % (int(ts * 1000) % 1000) if ts else ""


class Ctx:
    """What a reader may want to know about the flow besides its bytes."""

    def __init__(self, session, flow, cap=CAP, reader=None):
        s = session.store
        self.session = session
        self.reader = reader
        self.flow = flow
        self.cap = cap
        self.client = session.ip_text[s.a[flow]]
        self.server = session.ip_text[s.b[flow]]
        self.cport, self.port = s.ap[flow], s.bp[flow]
        self.t0 = s.t0[flow]
        self.app = APPS[s.app[flow]] if s.app[flow] < len(APPS) else ""
        self.name = session.labels[session.label[flow]]

    def find(self, ip, port, proto="tcp"):
        """The flow to ``ip:port`` that starts closest after this one (an FTP data connection)."""
        try:
            ids = self.session.match("ip:%s port:%d proto:%s" % (ip, port, proto))
        except ValueError:
            return None
        t0 = self.session.store.t0
        best = None
        for i in ids:
            if i != self.flow and t0[i] >= self.t0 - 1 and (best is None or t0[i] < t0[best]):
                best = i
        return best


# ---- HTTP ---------------------------------------------------------------------------------------------

def _dechunk(data, p):
    out = bytearray()
    n = len(data)
    while p < n:
        e = data.find(b"\r\n", p)
        if e < 0:
            return bytes(out), n, False
        try:
            ln = int(bytes(data[p:e]).split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(out), n, False
        p = e + 2
        if ln == 0:
            e = data.find(b"\r\n\r\n", p - 2)
            return bytes(out), (e + 4 if e >= 0 else n), True
        out += data[p:p + ln]
        p += ln + 2
    return bytes(out), n, False


def _unpack(body, encoding):
    enc = encoding.lower()
    try:
        if "gzip" in enc:
            return zlib.decompressobj(31).decompress(body, CAP)
        if "deflate" in enc:
            try:
                return zlib.decompressobj(15).decompress(body, CAP)
            except zlib.error:
                return zlib.decompressobj(-15).decompress(body, CAP)
    except zlib.error:
        pass
    return body


def http_messages(data, request, methods=()):
    """One direction -> [(first line parts, [(name, value)], body, whole)]"""
    out = []
    p, n = 0, len(data)
    while p < n and len(out) < 2000:
        e = data.find(b"\r\n\r\n", p)
        if e < 0 or e - p > 65536:
            break
        rows = bytes(data[p:e]).split(b"\r\n")
        first = rows[0].split(b" ", 2)
        if request:
            if len(first) != 3 or not first[2][:5] in (b"HTTP/", b"RTSP/", b"SIP/2") or not first[0].isalpha():
                break
        elif not first[0][:5] in (b"HTTP/", b"RTSP/", b"SIP/2") or len(first) < 2:
            break
        heads = []
        for row in rows[1:]:
            k, sep, v = row.partition(b":")
            if sep:
                heads.append((k.strip().decode("latin-1"), v.strip().decode("latin-1")))
        low = {k.lower(): v for k, v in heads}
        p = e + 4
        body, whole = b"", True
        nobody = False
        if not request:
            code = first[1][:3]
            method = methods[len(out)] if len(out) < len(methods) else ""
            nobody = code[:1] == b"1" or code in (b"204", b"304") or method == "HEAD"
        if nobody:
            pass
        elif "chunked" in low.get("transfer-encoding", "").lower():
            body, p, whole = _dechunk(data, p)
        elif low.get("content-length", "").isdigit():
            ln = int(low["content-length"])
            body = bytes(data[p:p + ln])
            whole = len(body) == ln
            p += ln
        elif not request:
            body = bytes(data[p:])
            p = n
        if body:
            body = _unpack(body, low.get("content-encoding", ""))
        out.append(([x.decode("latin-1") for x in first], heads, body, whole))
    return out


def http(t, ctx):
    out = []
    reqs = http_messages(t.data[0], True)
    resps = http_messages(t.data[1], False, [r[0][0] for r in reqs])
    for i, (first, heads, body, _) in enumerate(reqs):
        low = {k.lower(): v for k, v in heads}
        host = low.get("host", "") or ctx.name or ctx.server
        url = first[1] if not first[1].startswith("/") else "http://%s%s" % (host, first[1])
        resp = resps[i] if i < len(resps) else None
        rlow = {k.lower(): v for k, v in resp[1]} if resp else {}
        info = "no answer"
        if resp:
            kind = rlow.get("content-type", "").split(";")[0]
            info = " ".join(x for x in (resp[0][1], kind, size(len(resp[2])) if resp[2] else "") if x)
        fields = [["> " + k, v] for k, v in heads] + ([["< " + k, v] for k, v in resp[1]] if resp else [])
        out.append(item("http", "%s %s" % (first[0], url), info, fields))
        for key in ("authorization", "proxy-authorization"):
            scheme, _, cred = low.get(key, "").partition(" ")
            if scheme.lower() == "basic":
                user, _, pw = b64(cred.encode("latin-1")).decode("latin-1").partition(":")
                out.append(login(user, pw, "HTTP Basic %s" % host))
        if body:
            if "x-www-form-urlencoded" in low.get("content-type", "") and len(body) < 65536:
                pairs = parse_qsl(body.decode("latin-1"), keep_blank_values=True)
                out.append(item("form", url, "%d fields" % len(pairs), pairs))
                pw = [v for k, v in pairs if re.search(r"pass|pwd", k, re.I)]
                if pw:
                    user = [v for k, v in pairs if re.search(r"user|login|mail|name|^log$", k, re.I)]
                    out.append(login(user[0] if user else "", pw[0], "HTTP form %s" % host))
            else:
                out.append(file_item("upload-" + clean_name(first[1].split("?")[0], "body"), body,
                                     low.get("content-type", "").split(";")[0], [["url", url]]))
        if resp and resp[2]:
            m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', rlow.get("content-disposition", ""))
            name = m.group(1) if m else first[1].split("?")[0].rstrip("/").rsplit("/", 1)[-1] or host
            out.append(file_item(name, resp[2], rlow.get("content-type", "").split(";")[0],
                                 [["url", url], ["complete", "" if resp[3] else "no"]]))
        if len(out) > MAX_ITEMS:
            break
    for raw in re.findall(rb"(?:NTLM|Negotiate) ([A-Za-z0-9+/=]{40,})", t.data[0][:1 << 20] + t.data[1][:1 << 20]):
        out += ntlm_blob(b64(raw))
    return out


# ---- TLS ----------------------------------------------------------------------------------------------

def tls_handshakes(data):
    """Handshake messages of one direction, up to where encryption starts -> [(type, body)]"""
    m = re.search(rb"\x16\x03[\x00-\x04]..[\x01\x02\x0b]", data[:65536], re.S)
    if not m:
        return []
    p, n = m.start(), len(data)
    hs = bytearray()
    while p + 5 <= n and data[p + 1] == 3:
        ln = (data[p + 3] << 8) | data[p + 4]
        if data[p] == 22:
            hs += data[p + 5:p + 5 + ln]
        elif data[p] != 21:
            break
        p += 5 + ln
    out = []
    q = 0
    while q + 4 <= len(hs):
        ln = int.from_bytes(hs[q + 1:q + 4], "big")
        if q + 4 + ln > len(hs):
            break
        out.append((hs[q], bytes(hs[q + 4:q + 4 + ln])))
        q += 4 + ln
    return out


def _hello_extras(b, client):
    """ALPN names, offered versions and cipher list of a hello body."""
    alpn, vers, ciphers = [], [], []
    try:
        p = 35 + b[34]
        if client:
            cl = (b[p] << 8) | b[p + 1]
            ciphers = [(b[i] << 8) | b[i + 1] for i in range(p + 2, p + 2 + cl, 2)]
            p += 2 + cl
            p += 1 + b[p]
        else:
            ciphers = [(b[p] << 8) | b[p + 1]]
            p += 3
        end = min(len(b), p + 2 + ((b[p] << 8) | b[p + 1]))
        p += 2
        while p + 4 <= end:
            kind, ln = (b[p] << 8) | b[p + 1], (b[p + 2] << 8) | b[p + 3]
            d = b[p + 4:p + 4 + ln]
            p += 4 + ln
            if kind == 16 and ln >= 3:
                q = 2
                while q < len(d):
                    alpn.append(d[q + 1:q + 1 + d[q]].decode("latin-1"))
                    q += 1 + d[q]
            elif kind == 43:
                start = 1 if client else 0
                vers = [(d[i] << 8) | d[i + 1] for i in range(start, len(d) - 1, 2)]
    except IndexError:
        pass
    return alpn, [v for v in vers if not fp.grease(v)], [c for c in ciphers if not fp.grease(c)]


def cert_item(der, when):
    c = x509.parse(der)
    if c is None:
        return None
    notes = []
    if c["self_signed"]:
        notes.append("self-signed")
    if c["t1"] is not None and when > c["t1"]:
        notes.append("expired")
    if c["t0"] is not None and when < c["t0"]:
        notes.append("not yet valid")
    if c["signature"] in x509.WEAK:
        notes.append("weak signature")
    issuer = [p[3:] for p in c["issuer"].split(", ") if p.startswith("CN=")]
    return item("cert", c["cn"], " · ".join(x for x in (
        (issuer[0] if issuer else c["issuer"]) if not c["self_signed"] else "", "%s – %s" % (c["not_before"][:10], c["not_after"][:10]),
        c["key"], ", ".join(notes)) if x), [
        ["subject", c["subject"]], ["issuer", c["issuer"]], ["names", ", ".join(c["san"])],
        ["valid from", c["not_before"]], ["valid to", c["not_after"]], ["key", c["key"]],
        ["signature", c["signature"]], ["serial", c["serial"]], ["ca", "yes" if c["ca"] else ""],
        ["sha256", c["sha256"]], ["sha1", c["sha1"]], ["note", ", ".join(notes)]],
        data=x509.pem(c["der"]), name=clean_name(c["cn"], "cert") + ".pem")


def tls(t, ctx):
    out = []
    for side in (0, 1):
        for kind, body in tls_handshakes(t.data[side]):
            if kind == 1:
                h = fp.client_hello(body)
                if h:
                    alpn, vers, ciphers = _hello_extras(body, True)
                    out.append(item("tls", "client hello " + (h["sni"] or ""), h["ja4"], [
                        ["sni", h["sni"]], ["alpn", ", ".join(alpn)],
                        ["versions", ", ".join(_TLS_VER.get(v, "%04x" % v) for v in vers)],
                        ["ciphers", " ".join(_CIPHERS.get(c, "%04x" % c) for c in ciphers)],
                        ["ja4", h["ja4"]], ["ja4 string", h["ja4_raw"]], ["ja3", h["ja3"]], ["ja3 string", h["ja3_raw"]]]))
            elif kind == 2:
                h = fp.server_hello(body)
                if h:
                    alpn, _, ciphers = _hello_extras(body, False)
                    name = _CIPHERS.get(ciphers[0], "%04x" % ciphers[0]) if ciphers else ""
                    out.append(item("tls", "server hello " + _TLS_VER.get(h["version"], "%04x" % h["version"]), name, [
                        ["version", _TLS_VER.get(h["version"], "%04x" % h["version"])], ["cipher", name],
                        ["alpn", ", ".join(alpn)], ["ja4s", h["ja4s"]], ["ja4s string", h["ja4s_raw"]],
                        ["ja3s", h["ja3s"]], ["ja3s string", h["ja3s_raw"]]]))
            elif kind == 11 and len(body) >= 3:
                p, end = 3, min(len(body), 3 + int.from_bytes(body[0:3], "big"))
                while p + 3 <= end and len(out) < 40:
                    ln = int.from_bytes(body[p:p + 3], "big")
                    got = cert_item(body[p + 3:p + 3 + ln], ctx.t0)
                    if got:
                        out.append(got)
                    p += 3 + ln
    return out


# ---- SSH ----------------------------------------------------------------------------------------------

def _ssh_side(data):
    """-> (banner, {message number: payload}) for what is sent before encryption starts."""
    e = data.find(b"\n")
    if e < 0 or not data.startswith(b"SSH-"):
        return "", {}
    banner = txt(data[:e])
    p, n = e + 1, len(data)
    msgs = {}
    for _ in range(16):
        if p + 6 > n:
            break
        ln = int.from_bytes(data[p:p + 4], "big")
        pad = data[p + 4]
        if not 2 <= ln <= 65536 or pad + 1 > ln or p + 4 + ln > n:
            break
        payload = bytes(data[p + 5:p + 4 + ln - pad])
        msgs.setdefault(payload[0], payload)
        p += 4 + ln
        if payload[0] == 21:
            break
    return banner, msgs


def _name_lists(payload):
    out = []
    p = 17
    for _ in range(10):
        if p + 4 > len(payload):
            break
        ln = int.from_bytes(payload[p:p + 4], "big")
        out.append(payload[p + 4:p + 4 + ln].decode("latin-1"))
        p += 4 + ln
    return out


def host_key(blob):
    """SSH public key blob -> item."""
    p = 0
    parts = []
    while p + 4 <= len(blob):
        ln = int.from_bytes(blob[p:p + 4], "big")
        parts.append(blob[p + 4:p + 4 + ln])
        p += 4 + ln
    if not parts:
        return None
    kind = parts[0].decode("latin-1")
    bits = ""
    if kind == "ssh-rsa" and len(parts) >= 3:
        bits = " %d" % (len(parts[2].lstrip(b"\x00")) * 8)
    sha = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    md5 = hashlib.md5(blob).hexdigest()
    line = "%s %s\n" % (kind, base64.b64encode(blob).decode("ascii"))
    return item("key", "%s%s %s" % (kind, bits, sha), "host key", [
        ["type", kind + bits], ["sha256", sha], ["md5", ":".join(md5[i:i + 2] for i in range(0, 32, 2))],
        ["public key", line.strip()]], data=line.encode("ascii"), name="host_key.pub")


def ssh(t, ctx):
    out = []
    sides = [_ssh_side(t.data[0]), _ssh_side(t.data[1])]
    lists = [_name_lists(m[20]) if 20 in m else [] for _, m in sides]
    for side, who in ((0, "client"), (1, "server")):
        banner, msgs = sides[side]
        if not banner:
            continue
        fields = []
        ls = lists[side]
        if len(ls) >= 8:
            pick = (0, 2, 4, 6) if side == 0 else (0, 3, 5, 7)
            fields.append(["hassh" if side == 0 else "hassh server",
                           hashlib.md5(";".join(ls[i] for i in pick).encode("latin-1")).hexdigest()])
            for label, i in (("kex", 0), ("host key types", 1), ("ciphers", 2 + side), ("macs", 4 + side),
                             ("compression", 6 + side)):
                fields.append([label, ls[i]])
        out.append(item("ssh", "%s %s" % (who, banner), fields[0][1] if fields else "", fields))
    if len(lists[0]) >= 8 and len(lists[1]) >= 8:
        chosen = []
        for label, i, j in (("kex", 0, 0), ("host key", 1, 1), ("cipher", 2, 2), ("mac", 4, 4)):
            theirs = lists[1][j].split(",")
            got = [a for a in lists[0][i].split(",") if a in theirs]
            chosen.append([label, got[0] if got else ""])
        out.append(item("ssh", "agreed " + chosen[2][1], chosen[0][1], chosen))
    for number in (31, 33):
        payload = sides[1][1].get(number)
        if payload and len(payload) > 5:
            ln = int.from_bytes(payload[1:5], "big")
            key = host_key(payload[5:5 + ln]) if 0 < ln <= len(payload) - 5 else None
            if key:
                out.append(key)
                break
    return out


# ---- FTP, mail, Telnet ----------------------------------------------------------------------------------

def _hostport(text):
    m = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", text)
    if not m:
        return None
    v = [int(x) for x in m.groups()]
    return "%d.%d.%d.%d" % tuple(v[:4]), v[4] * 256 + v[5]


def ftp(t, ctx):
    out = []
    user = None
    where = None
    moves = []
    notes = []
    for side, chunk in t.chunks:
        for raw in lines(chunk):
            line = raw.decode("latin-1")
            if side == 0:
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd == "USER":
                    user = arg
                elif cmd == "PASS":
                    out.append(login(user, arg, "FTP %s" % ctx.server))
                elif cmd == "PORT":
                    where = _hostport(arg)
                elif cmd == "EPRT":
                    part = arg.split(arg[:1]) if arg else []
                    if len(part) >= 4 and part[3].isdigit():
                        where = (part[2], int(part[3]))
                elif cmd in ("RETR", "STOR", "APPE", "STOU", "LIST", "NLST", "MLSD"):
                    moves.append((cmd, arg, where))
                    where = None
                elif cmd in ("CWD", "MKD", "RMD", "DELE", "RNFR", "RNTO", "SITE", "TYPE"):
                    notes.append(line)
            elif line[:3] == "227":
                where = _hostport(line)
            elif line[:3] == "229":
                m = re.search(r"\|\|\|(\d+)\|", line)
                where = (ctx.server, int(m.group(1))) if m else None
            elif line[:3] in ("220", "215") and len(notes) < 40:
                notes.append(line)
    if notes:
        out.append(item("ftp", notes[0], "", [["", n] for n in notes[1:200]]))
    for cmd, arg, where in moves[:MAX_ITEMS]:
        flow = ctx.find(*where) if where else None
        kind = "file" if cmd in ("RETR", "STOR", "APPE", "STOU") else "ftp"
        text = arg if kind == "file" else ("%s %s" % (cmd, arg)).strip()
        info = {"RETR": "download", "STOR": "upload", "APPE": "upload", "STOU": "upload"}.get(cmd, "listing")
        out.append(item(kind, text or cmd, info + ("" if flow is not None else ", data not captured"),
                        [["command", "%s %s" % (cmd, arg)], ["data at", "%s:%d" % where if where else ""],
                         ["data flow", str(flow) if flow is not None else ""]],
                        name=arg or cmd.lower(), ref=flow))
    return out


def mail_items(raw, where, stuffed=True):
    raw = bytes(raw).replace(b"\r\n..", b"\r\n.") if stuffed else bytes(raw)
    out = []
    try:
        m = email.message_from_bytes(raw)

        def head(key):
            try:
                return str(email.header.make_header(email.header.decode_header(m.get(key, ""))))
            except Exception:                                # broken encodings in the wild
                return str(m.get(key, ""))

        text = ""
        files = []
        for part in m.walk():
            if part.is_multipart():
                continue
            body = part.get_payload(decode=True) or b""
            name = part.get_filename()
            if name or "attachment" in str(part.get("Content-Disposition", "")):
                files.append(file_item(name or "attachment", body, part.get_content_type(),
                                       [["mail", head("Subject")]]))
            elif not text and part.get_content_type() == "text/plain":
                text = body.decode(part.get_content_charset() or "utf-8", "replace")
        subject = head("Subject")
        out.append(item("mail", subject or "(no subject)", "%s → %s" % (head("From"), head("To")), [
            ["from", head("From")], ["to", head("To")], ["cc", head("Cc")], ["subject", subject],
            ["date", head("Date")], ["message id", head("Message-ID")],
            ["agent", head("User-Agent") or head("X-Mailer")], ["size", size(len(raw))], ["text", text[:2000]]],
            data=raw, name=clean_name(subject, "mail") + ".eml"))
        out += files
    except Exception:                                        # the email package on hostile input
        out.append(item("mail", "message", where, [["size", size(len(raw))]], data=raw, name="mail.eml"))
    return out


def smtp(t, ctx):
    out = []
    c = t.data[0]
    p, n = 0, len(c)
    frm, to = "", []
    expect = None
    user = None
    while p < n and len(out) < MAX_ITEMS:
        e = c.find(b"\r\n", p)
        if e < 0:
            break
        line = bytes(c[p:e])
        p = e + 2
        up = line.upper()
        if expect == "user":
            user, expect = b64(line).decode("latin-1"), "pass"
        elif expect == "pass":
            out.append(login(user, b64(line).decode("latin-1"), "SMTP %s" % ctx.server))
            expect = None
        elif expect == "plain":
            part = b64(line).split(b"\x00")
            out.append(login(part[-2].decode("latin-1") if len(part) >= 2 else "", part[-1].decode("latin-1"),
                             "SMTP %s" % ctx.server))
            expect = None
        elif up.startswith(b"AUTH PLAIN"):
            if len(line) > 11:
                part = b64(line[11:]).split(b"\x00")
                out.append(login(part[-2].decode("latin-1") if len(part) >= 2 else "", part[-1].decode("latin-1"),
                                 "SMTP %s" % ctx.server))
            else:
                expect = "plain"
        elif up.startswith(b"AUTH LOGIN"):
            if len(line) > 11:
                user, expect = b64(line[11:]).decode("latin-1"), "pass"
            else:
                expect = "user"
        elif up.startswith(b"MAIL FROM:"):
            frm, to = txt(line[10:]), []
        elif up.startswith(b"RCPT TO:"):
            to.append(txt(line[8:]))
        elif up == b"DATA":
            e = c.find(b"\r\n.\r\n", p)
            body = c[p:e + 2 if e >= 0 else n]
            p = e + 5 if e >= 0 else n
            got = mail_items(body, "SMTP")
            if got:
                got[0]["fields"] = [["envelope from", frm], ["envelope to", ", ".join(to)]] + got[0]["fields"]
            out += got
        elif up.startswith(b"STARTTLS") and not t.opened:
            break
    return out + tls(t, ctx)


def pop3(t, ctx):
    out = []
    user = None
    srv = t.data[1]
    sp = srv.find(b"\r\n") + 2                                # past the greeting
    for raw in lines(t.data[0]):
        cmd, _, arg = raw.decode("latin-1").partition(" ")
        cmd = cmd.upper()
        if cmd == "USER":
            user = arg
        elif cmd == "PASS":
            out.append(login(user, arg, "POP3 %s" % ctx.server))
        elif cmd == "STLS" and not t.opened:
            break
        e = srv.find(b"\r\n", sp)
        if e < 0:
            break
        ok = srv[sp:sp + 3] == b"+OK"
        sp = e + 2
        if ok and (cmd in ("RETR", "TOP", "CAPA") or (cmd in ("LIST", "UIDL") and not arg)):
            e = srv.find(b"\r\n.\r\n", sp - 2)
            body = srv[sp:e + 2 if e >= 0 else len(srv)]
            sp = e + 5 if e >= 0 else len(srv)
            if cmd == "RETR":
                out += mail_items(body, "POP3")
        if len(out) > MAX_ITEMS:
            break
    return out + tls(t, ctx)


_IMAP_LITERAL = re.compile(rb"\{(\d{1,12})\+?\}$")
_IMAP_SECTION = re.compile(rb"(?:BODY(?:\.PEEK)?\[([^\]]*)\](?:<(\d+)(?:\.\d+)?>)?|(RFC822(?:\.HEADER|\.TEXT)?))\s*$", re.I)
_IMAP_WORD = re.compile(rb'"((?:[^"\\]|\\.)*)"|([^\s"]+)')


def imap_units(side, limit=50000):
    """One direction as commands or responses.  Each is [text, (start, end, stated length), text, ...]:
    what is on the line, then a literal as a place in ``side.data``, then the line going on."""
    d = side.data
    p, n = 0, len(d)
    out = []
    while p < n and len(out) < limit:
        unit = []
        while True:
            e = d.find(b"\r\n", p, p + (1 << 20))
            if e < 0:
                unit.append(bytes(d[p:p + 4096]))
                p = n
                break
            line = bytes(d[p:e])
            p = e + 2
            m = _IMAP_LITERAL.search(line)
            if not m:
                unit.append(line)
                break
            ln = int(m.group(1))
            unit.append(line[:m.start()])
            unit.append((p, min(n, p + ln), ln))
            p += ln
            if p >= n:
                unit.append(b"")
                break
        out.append(unit)
    return out


def _imap_words(unit, d):
    """The words of a command; a quoted string or a literal is one word."""
    out = []
    for part in unit:
        if isinstance(part, tuple):
            out.append(bytes(d[part[0]:part[1]]))
        else:
            out += [re.sub(rb"\\(.)", rb"\1", q) if q or not w else w for q, w in _IMAP_WORD.findall(part)]
    return out


def imap(t, ctx):
    """Logins, and the messages that were fetched or uploaded."""
    out = []
    c, s = Side(t, 0), Side(t, 1)
    where = "IMAP %s" % ctx.server
    expect = user = secure = None
    for unit in imap_units(c):
        if expect:                                           # the lines of a SASL exchange
            raw = b64(unit[0])
            if expect == "plain":
                part = raw.split(b"\x00")
                if len(part) >= 2:
                    out.append(login(part[-2].decode("latin-1"), part[-1].decode("latin-1"), where))
                expect = None
            elif expect == "user":
                user, expect = raw.decode("latin-1"), "pass"
            else:
                out.append(login(user, raw.decode("latin-1"), where))
                expect = None
            continue
        words = _imap_words(unit, c.data)
        if len(words) < 2:
            continue
        cmd = words[1].upper()
        if cmd == b"LOGIN" and len(words) >= 4:
            out.append(login(words[2].decode("latin-1"), words[3].decode("latin-1"), where))
        elif cmd == b"AUTHENTICATE" and len(words) >= 3:
            how = words[2].upper()
            if how == b"PLAIN" and len(words) >= 4:
                part = b64(words[3]).split(b"\x00")
                if len(part) >= 2:
                    out.append(login(part[-2].decode("latin-1"), part[-1].decode("latin-1"), where))
            elif how in (b"PLAIN", b"LOGIN"):
                expect = "plain" if how == b"PLAIN" else "user"
        elif cmd == b"APPEND":
            box = txt(words[2]) if len(words) > 2 else ""
            for part in unit:
                if isinstance(part, tuple) and len(out) < MAX_ITEMS:
                    got = mail_items(c.data[part[0]:part[1]], "IMAP", False)
                    whole = part[1] - part[0] == part[2] and c.whole(part[0], part[1])
                    got[0]["fields"] = [["imap", "uploaded to %s" % box], ["complete", "" if whole else "no"]] + got[0]["fields"]
                    got[0]["fields"] = [f for f in got[0]["fields"] if f[1]]
                    out += got
        elif cmd == b"STARTTLS" and not t.opened:
            secure = words[0]
            break

    order, found = [], {}                                    # message -> section -> the times it was fetched, in pieces
    epoch = 0
    for unit in imap_units(s):
        head = unit[0]
        if secure and head.startswith(secure + b" "):
            break
        if head[:2] != b"* ":
            continue
        if b"[UIDVALIDITY" in head[:60].upper() or head.upper().endswith(b" EXPUNGE"):
            epoch += 1                                       # another mailbox, or the numbers moved
        m = re.match(rb"\* (\d+) FETCH ", head, re.I)
        if not m:
            continue
        seq = int(m.group(1))
        uid = re.search(rb"\bUID (\d+)", b" ".join(x for x in unit if not isinstance(x, tuple)), re.I)
        key = (epoch, seq)
        for k in range(1, len(unit), 2):
            a, b, stated = unit[k]
            sec = _IMAP_SECTION.search(unit[k - 1])
            if not sec:
                continue
            name = (sec.group(1) or b"").upper() if sec.group(3) is None else sec.group(3).upper()[7:]
            name = "FIELDS" if name.startswith(b"HEADER.FIELDS") else name.decode("latin-1")
            if key not in found:
                order.append(key)
                found[key] = {"uid": None, "short": False}
            msg = found[key]
            msg["uid"] = int(uid.group(1)) if uid else msg["uid"]
            msg["short"] = msg["short"] or b - a < stated or not s.whole(a, b)
            runs = msg.setdefault(name, [])
            at = int(sec.group(2)) if sec.group(2) else 0
            if not runs or at == 0:
                runs.append([])
            runs[-1].append((at, bytes(s.data[a:b])))

    listed = 0
    for key in order:
        msg = found[key]
        tag = "message %d" % key[1] + (", uid %d" % msg["uid"] if msg["uid"] is not None else "")
        bodies, part = [], "no" if msg["short"] else ""
        seen = set()
        for run in msg.get("", ()):
            data, holes, _ = assemble(run)
            if hashlib.sha1(data).digest() not in seen:
                seen.add(hashlib.sha1(data).digest())
                bodies.append((data, "no" if holes else part, ""))
        if not bodies:
            head = assemble((msg.get("HEADER") or msg.get("FIELDS") or [[]])[-1])[0]
            text, holes, _ = assemble((msg.get("TEXT") or [[]])[-1])
            if head and text:
                bodies.append((head + text, "no" if holes else part, ""))
            elif head:
                listed += 1
                if listed <= 200:
                    bodies.append((head, part, "headers only"))
            elif text:
                out.append(item("mail", tag, "text only", [["imap", tag], ["size", size(len(text))], ["complete", part]],
                                data=text, name="message-%d.txt" % key[1]))
        for data, short, how in bodies:
            if len(out) >= MAX_ITEMS:
                break
            got = mail_items(data, "IMAP", False)
            got[0]["fields"] = [f for f in [["imap", tag], ["fetched", how], ["complete", short]] if f[1]] + got[0]["fields"]
            out += got
        for name in msg:
            if name not in ("", "HEADER", "TEXT", "FIELDS", "uid", "short") and len(out) < MAX_ITEMS:
                data = assemble(msg[name][-1])[0]
                out.append(file_item("message-%d-part-%s" % (key[1], name.lower()), data, "mail part", [["imap", tag]]))
    if listed > 200:
        out.append(item("note", "%d more messages listed by their headers" % (listed - 200), ""))
    return out + tls(t, ctx)


def telnet(t, ctx):
    """What was typed after a login and a password prompt."""
    def plain(raw):
        return re.sub(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0|\xff.", b"", bytes(raw), flags=re.S)

    out = []
    want = None
    typed = bytearray()
    user = None
    shown = bytearray()
    for side, chunk in t.chunks:
        text = plain(chunk)
        if side == 1:
            shown += text
            tail = bytes(shown[-40:]).lower().rstrip()
            if tail.endswith((b"login:", b"username:", b"user:")):
                want, typed = "user", bytearray()
            elif tail.endswith(b"password:"):
                want, typed = "pass", bytearray()
        elif want:
            typed += text
            if b"\r" in typed or b"\n" in typed:
                value = re.split(rb"[\r\n]", bytes(typed))[0].decode("latin-1")
                if want == "user":
                    user = value
                else:
                    out.append(login(user, value, "Telnet %s" % ctx.server))
                want = None
    banner = txt(bytes(shown[:300]))
    if banner:
        out.insert(0, item("telnet", banner, "server text"))
    return out


# ---- names and addresses ---------------------------------------------------------------------------------

def _dns_name(b, p, depth=0):
    parts = []
    nxt = None
    while p < len(b) and depth < 20:
        ln = b[p]
        if ln == 0:
            p += 1
            break
        if ln & 0xC0 == 0xC0:
            if p + 1 >= len(b):
                break
            if nxt is None:
                nxt = p + 2
            p = ((ln & 0x3F) << 8) | b[p + 1]
            depth += 1
            continue
        parts.append(fp.printable(b[p + 1:p + 1 + ln]))
        p += 1 + ln
    return ".".join(parts) or ".", (nxt if nxt is not None else p)


def dns_answers(b):
    """One DNS message -> (query name, [(name, type, value)])"""
    if len(b) < 12:
        return "", []
    qd, counts = (b[4] << 8) | b[5], sum((b[i] << 8) | b[i + 1] for i in (6, 8, 10))
    p = 12
    first = ""
    for _ in range(min(qd, 8)):
        name, p = _dns_name(b, p)
        first = first or name
        p += 4
    out = []
    for _ in range(min(counts, 100)):
        if p + 10 > len(b):
            break
        name, p = _dns_name(b, p)
        if p + 10 > len(b):
            break
        kind, ln = (b[p] << 8) | b[p + 1], (b[p + 8] << 8) | b[p + 9]
        rd = p + 10
        raw = b[rd:rd + ln]
        if kind == 1 and ln == 4:
            val = socket.inet_ntoa(raw)
        elif kind == 28 and ln == 16:
            val = socket.inet_ntop(socket.AF_INET6, raw)
        elif kind in (2, 5, 12):
            val = _dns_name(b, rd)[0]
        elif kind == 15 and ln > 2:
            val = _dns_name(b, rd + 2)[0]
        elif kind == 33 and ln > 6:
            val = "%s:%d" % (_dns_name(b, rd + 6)[0], (raw[4] << 8) | raw[5])
        elif kind == 16:
            val = txt(raw[1:])
        elif kind == 41:
            p = rd + ln
            continue
        else:
            val = "%d bytes" % ln
        out.append((name, _DNS_TYPES.get(kind, str(kind)), val))
        p = rd + ln
    return first, out


def dns(t, ctx):
    out = []
    seen = set()
    for side, chunk in t.chunks:
        b = bytes(chunk)
        if t.tcp:
            b = b[2:]
        if len(b) < 12 or not b[2] & 0x80:
            continue
        name, answers = dns_answers(b)
        if not answers and b[3] & 15:
            answers = [(name, "", {3: "NXDOMAIN", 2: "SERVFAIL", 5: "REFUSED"}.get(b[3] & 15, "error %d" % (b[3] & 15)))]
        for owner, kind, val in answers:
            key = (owner, kind, val)
            if key not in seen and len(out) < 500:
                seen.add(key)
                out.append(item("dns", "%s %s %s" % (owner, kind, val), "", [["name", owner], ["type", kind], ["value", val]]))
    return out


def dhcp(t, ctx):
    out = []
    seen = set()
    for _, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
            continue
        opts = {}
        p = 240
        while p + 2 <= len(b) and b[p] != 255:
            if b[p] == 0:
                p += 1
                continue
            opts[b[p]] = b[p + 2:p + 2 + b[p + 1]]
            p += 2 + b[p + 1]

        def ip(raw):
            return ", ".join(socket.inet_ntoa(raw[i:i + 4]) for i in range(0, len(raw) - 3, 4))

        kind = _DHCP_TYPES.get(opts.get(53, b"\x00")[0], "BOOTP")
        mac = ":".join("%02x" % x for x in b[28:34])
        host = txt(opts.get(12, b""))
        addr = ip(opts[50]) if 50 in opts else socket.inet_ntoa(b[16:20]) if b[16:20] != bytes(4) else ""
        key = (kind, mac, host, addr)
        if key in seen or len(out) >= 500:
            continue
        seen.add(key)
        out.append(item("dhcp", " ".join(x for x in (kind, host, addr) if x), mac, [
            ["type", kind], ["client mac", mac], ["host name", host], ["requested", ip(opts.get(50, b""))],
            ["offered", socket.inet_ntoa(b[16:20]) if b[16:20] != bytes(4) else ""],
            ["server", ip(opts.get(54, b""))], ["router", ip(opts.get(3, b""))], ["dns", ip(opts.get(6, b""))],
            ["domain", txt(opts.get(15, b""))], ["vendor class", txt(opts.get(60, b""))],
            ["lease", "%d s" % int.from_bytes(opts[51], "big") if 51 in opts else ""],
            ["parameter list", " ".join(str(x) for x in opts.get(55, b""))]]))
    return out


# ---- Windows: NTLM, SMB, Kerberos, LDAP ----------------------------------------------------------------------

def ntlm_blob(b):
    out = []
    if not b.startswith(b"NTLMSSP\x00") or len(b) < 32:
        return out
    kind = int.from_bytes(b[8:12], "little")

    def field(at, wide):
        ln, off = int.from_bytes(b[at:at + 2], "little"), int.from_bytes(b[at + 4:at + 8], "little")
        raw = b[off:off + ln]
        return raw.decode("utf-16-le", "replace") if wide else raw.decode("latin-1")

    try:
        if kind == 3 and len(b) >= 64:
            wide = bool(int.from_bytes(b[60:64], "little") & 1)
            domain, user, host = field(28, wide), field(36, wide), field(44, wide)
            if user:
                out.append(item("ntlm", "%s\\%s" % (domain, user) if domain else user, "from %s" % host if host else "",
                                [["domain", domain], ["user", user], ["workstation", host]]))
        elif kind == 2 and len(b) >= 48:
            wide = bool(int.from_bytes(b[20:24], "little") & 1)
            ln, off = int.from_bytes(b[40:42], "little"), int.from_bytes(b[44:48], "little")
            av = {}
            p = off
            while p + 4 <= min(len(b), off + ln):
                k, n = int.from_bytes(b[p:p + 2], "little"), int.from_bytes(b[p + 2:p + 4], "little")
                if k == 0:
                    break
                av[k] = b[p + 4:p + 4 + n].decode("utf-16-le", "replace")
                p += 4 + n
            name = av.get(3) or av.get(1) or field(12, wide)
            if name:
                out.append(item("ntlm", "server %s" % name, av.get(4) or av.get(2, ""), [
                    ["computer", av.get(1, "")], ["domain", av.get(2, "")], ["dns computer", av.get(3, "")],
                    ["dns domain", av.get(4, "")], ["challenge", b[24:32].hex()]]))
    except (IndexError, ValueError):
        pass
    return out


def ntlm(t):
    out = []
    for side in (0, 1):
        d = t.data[side]
        p = d.find(b"NTLMSSP\x00")
        while p >= 0 and len(out) < 50:
            out += ntlm_blob(bytes(d[p:p + 4096]))
            p = d.find(b"NTLMSSP\x00", p + 8)
    seen = set()
    return [i for i in out if not (i["text"] in seen or seen.add(i["text"]))]


_SMB_START = re.compile(rb"\x00[\x00-\xff]{3}[\xfc-\xff]SMB", re.S)
_SMB1_ANDX = frozenset((0x24, 0x2D, 0x2E, 0x2F, 0x73, 0x74, 0x75, 0xA2))


def _le(d, p, n):
    return int.from_bytes(d[p:p + n], "little")


def smb_frames(side):
    """(start, end) of every SMB message of one direction.  After damage the next one is found again."""
    d = side.data
    p, n = 0, len(d)
    while p + 8 <= n:
        ln = int.from_bytes(d[p + 1:p + 4], "big")
        if d[p] == 0 and d[p + 5:p + 8] == b"SMB" and d[p + 4] >= 0xFC and side.whole(p, p + 8):
            yield p + 4, min(n, p + 4 + ln)
            p += 4 + ln
        elif 0x81 <= d[p] <= 0x85 and ln < 0x20000 and side.whole(p, p + 4):      # NetBIOS session set-up, port 139
            p += 4 + ln
        else:
            m = _SMB_START.search(d, p + 1)
            if not m:
                return
            p = m.start()


def _smb1_blocks(d, h, end):
    """The commands chained in one SMB1 message -> [(command, words, word count, bytes, end of bytes)]"""
    out = []
    cmd = d[h + 4]
    p = h + 32
    while p < end and len(out) < 8:
        wc = d[p]
        w = p + 1
        if w + 2 * wc + 2 > end:
            break
        out.append((cmd, w, wc, w + 2 * wc + 2, min(end, w + 2 * wc + 2 + _le(d, w + 2 * wc, 2))))
        if cmd not in _SMB1_ANDX or wc < 2:
            break
        nxt, off = d[w], _le(d, w + 2, 2)
        if nxt == 0xFF or h + off <= p or h + off >= end:
            break
        cmd, p = nxt, h + off
    return out


def _smb1_text(d, h, p, end, wide, n=None):
    """A name in an SMB1 message: UTF-16 on an even offset, or bytes; up to its zero or ``n`` bytes."""
    if wide:
        p += (p - h) & 1
        raw = bytes(d[p:end if n is None else min(end, p + n)])
        for k in range(0, len(raw) - 1, 2):
            if raw[k] == 0 and raw[k + 1] == 0:
                raw = raw[:k]
                break
        return raw[:len(raw) & ~1].decode("utf-16-le", "replace")
    raw = bytes(d[p:end if n is None else min(end, p + n)])
    return raw.split(b"\x00")[0].decode("latin-1")


def smb(t, ctx):
    """Names, logins (NTLM), and the files that were read or written, put together by offset."""
    out = ntlm(t)
    seen = set()
    sides = (Side(t, 0), Side(t, 1))
    sealed = packed = 0
    reqs, resps = {}, {}             # SMB2: message id -> what was asked, what came back
    old = []                         # SMB1 messages of both directions
    trees = {}                       # tree id -> (share, it is a pipe)
    files = []
    held = {}                        # file id -> the file it stands for right now

    def note(text, info):
        if text and (text, info) not in seen and len(seen) < MAX_ITEMS:
            seen.add((text, info))
            out.append(item("smb", text, info))

    def opened(key, name, tree, known, pipe=False):
        f = held[key] = {"name": name, "tree": tree, "size": known, "pipe": pipe, "read": [], "written": [], "key": key}
        files.append(f)
        return f

    def file_of(key, tree):
        return held.get(key) or opened(key, "", tree, None)          # opened before the capture began

    def take(f, way, at, side, a, b):
        for x, y in side.real(a, b):
            f[way].append((at + x - a, bytes(side.data[x:y])))

    for side in sides:
        d = side.data
        for a, b in smb_frames(side):
            if d[a] == 0xFD:
                sealed += 1
                continue
            if d[a] == 0xFC:
                packed += 1
                continue
            if d[a] == 0xFF:
                if b - a >= 35 and side.whole(a, a + 35):
                    old.append((side.order(b), a, b, side))
                continue
            h = a
            first = None                                              # the CREATE a compound's later requests refer to
            while h + 64 <= b and d[h:h + 4] == b"\xfeSMB" and side.whole(h, h + 64):
                cmd, flags, nxt, mid = _le(d, h + 12, 2), _le(d, h + 16, 4), _le(d, h + 20, 4), _le(d, h + 24, 8)
                end = h + nxt if 64 <= nxt <= b - h else b
                body = h + 64
                if flags & 1:
                    status = _le(d, h + 8, 4)
                    if not (status == 0x103 and flags & 2):           # "pending": the answer comes later
                        resps[mid] = (side, h, end, cmd, status)
                elif cmd != 12:                                       # a CANCEL carries the id of what it cancels
                    fid = info = None
                    if cmd == 0 and body + 36 <= end:
                        ds = [_le(d, body + 36 + 2 * i, 2) for i in range(min(_le(d, body + 2, 2), 16)) if body + 38 + 2 * i <= end]
                        note("dialects " + " ".join(_SMB_DIALECTS.get(x, "%04x" % x) for x in ds), "negotiate")
                    elif cmd == 3 and body + 8 <= end:
                        off, ln = _le(d, body + 4, 2), _le(d, body + 6, 2)
                        info = bytes(d[h + off:min(end, h + off + ln)]).decode("utf-16-le", "replace")
                        note(info, "share")
                    elif cmd == 5 and body + 48 <= end:
                        off, ln = _le(d, body + 44, 2), _le(d, body + 46, 2)
                        info = bytes(d[h + off:min(end, h + off + ln)]).decode("utf-16-le", "replace")
                        note(info, "open")
                        first = mid
                    elif cmd == 6 and body + 24 <= end:
                        fid = bytes(d[body + 8:body + 24])
                    elif cmd == 8 and body + 32 <= end:
                        fid, info = bytes(d[body + 16:body + 32]), _le(d, body + 8, 8)
                    elif cmd == 9 and body + 32 <= end:
                        at = h + _le(d, body + 2, 2)
                        fid, info = bytes(d[body + 16:body + 32]), (_le(d, body + 8, 8), at, min(end, at + _le(d, body + 4, 4)))
                    if fid == b"\xff" * 16:
                        fid = ("after", first)
                    reqs[mid] = (side, cmd, fid, info, _le(d, h + 36, 4))
                if not 64 <= nxt <= b - h:
                    break
                h += nxt

    made = {}
    for mid in sorted(reqs):
        side, cmd, fid, info, tree = reqs[mid]
        r = resps.get(mid)
        if r is not None and r[3] != cmd:
            r = None
        rs, rh, rend, status = (r[0], r[1], r[2], r[4]) if r else (None, 0, 0, None)
        rb = rh + 64
        if isinstance(fid, tuple):
            fid = made.get(fid[1])
        if cmd == 3 and status == 0:
            trees[_le(rs.data, rh + 36, 4)] = (info or "", rb + 3 <= rend and rs.data[rb + 2] == 2)
        elif cmd == 5 and status == 0 and rb + 80 <= rend and rs.whole(rb, rb + 80):
            fid = made[mid] = bytes(rs.data[rb + 64:rb + 80])
            opened(fid, info or "", tree if tree not in (0, 0xFFFFFFFF) else _le(rs.data, rh + 36, 4), _le(rs.data, rb + 48, 8))
        elif cmd == 8 and status in (0, 0x80000005) and rb + 16 <= rend and info is not None:
            at = rh + rs.data[rb + 2]
            take(file_of(fid, tree), "read", info, rs, at, min(rend, at + _le(rs.data, rb + 4, 4)))
        elif cmd == 9 and status in (0, None) and info is not None:
            take(file_of(fid, tree), "written", info[0], side, info[1], info[2])
        elif cmd == 6:
            f = held.pop(fid, None)
            if f is not None and status == 0 and rb + 60 <= rend and _le(rs.data, rb + 2, 2) & 1:
                f["final"] = _le(rs.data, rb + 48, 8)

    waiting = {}                                                      # SMB1: (process, multiplex id) -> the request
    for _, h, end, side in sorted(old, key=lambda m: m[:2]):
        d = side.data
        wide = bool(_le(d, h + 10, 2) & 0x8000)
        tid, key = _le(d, h + 24, 2), (_le(d, h + 26, 2), _le(d, h + 30, 2))
        blocks = _smb1_blocks(d, h, end)
        if not d[h + 9] & 0x80:
            asked = []
            for cmd, w, wc, bs, be in blocks:
                if cmd == 0x72:
                    names = [x[1:].decode("latin-1") for x in bytes(d[bs:be]).split(b"\x00") if x[:1] == b"\x02"]
                    note("dialects " + ", ".join(names[:16]), "negotiate")
                    asked.append(None)
                elif cmd == 0x75 and wc >= 4:
                    path = _smb1_text(d, h, bs + _le(d, w + 6, 2), be, wide)
                    note(path, "share")
                    asked.append(("tree", path))
                elif cmd == 0xA2 and wc >= 24:
                    name = _smb1_text(d, h, bs, be, wide, _le(d, w + 5, 2))
                    note(name, "open")
                    asked.append(("open", name))
                elif cmd == 0x2E and wc >= 10:
                    asked.append(("read", _le(d, w + 4, 2), _le(d, w + 6, 4) | (_le(d, w + 20, 4) << 32 if wc >= 12 else 0)))
                elif cmd == 0x2F and wc >= 12:
                    at = h + _le(d, w + 22, 2)
                    asked.append(("write", _le(d, w + 4, 2), _le(d, w + 6, 4) | (_le(d, w + 24, 4) << 32 if wc >= 14 else 0),
                                  at, min(end, at + (_le(d, w + 20, 2) | _le(d, w + 18, 2) << 16)), side))
                elif cmd == 0x04 and wc >= 3:
                    asked.append(("close", _le(d, w, 2)))
                else:
                    asked.append(None)
            waiting[key] = (tid, asked)
            continue
        req = waiting.pop(key, None)
        if req is None or _le(d, h + 5, 4) not in (0, 0x80000005):
            continue
        for (cmd, w, wc, bs, be), ask in zip(blocks, req[1]):
            if ask is None:
                continue
            if ask[0] == "tree":
                trees[("1", tid)] = (ask[1], bytes(d[bs:bs + 3]) == b"IPC")
            elif ask[0] == "open" and wc >= 34:
                opened(("1", _le(d, w + 5, 2)), ask[1], ("1", tid), _le(d, w + 55, 8), _le(d, w + 63, 2) != 0)
            elif ask[0] == "read" and wc >= 12:
                at = h + _le(d, w + 12, 2)
                take(file_of(("1", ask[1]), ("1", tid)), "read", ask[2], side, at, min(end, at + (_le(d, w + 10, 2) | _le(d, w + 14, 2) << 16)))
            elif ask[0] == "write":
                take(file_of(("1", ask[1]), ("1", tid)), "written", ask[2], ask[5], ask[3], ask[4])
            elif ask[0] == "close":
                held.pop(("1", ask[1]), None)
    for tid, asked in waiting.values():                               # writes nobody was seen answering
        for ask in asked:
            if ask and ask[0] == "write":
                take(file_of(("1", ask[1]), ("1", tid)), "written", ask[2], ask[5], ask[3], ask[4])

    merged = {}                                                       # one file, however often it was opened
    for f in files:
        share, pipe = trees.get(f["tree"], ("", False))
        if pipe or f["pipe"] or share.upper().endswith("IPC$") or not (f["read"] or f["written"]):
            continue
        g = merged.setdefault((f["tree"], f["name"].lower()) if f["name"] else f["key"], f)
        if g is not f:
            g["read"] += f["read"]
            g["written"] += f["written"]
            g["size"] = f["size"] if f["size"] is not None else g["size"]
            if "final" in f:
                g["final"] = f["final"]
    for f in merged.values():
        share = trees.get(f["tree"], ("", False))[0]
        key = f["key"]
        name = f["name"] or "handle-%s" % (key.hex()[16:] if isinstance(key, bytes) else "%04x" % key[1] if key else "unknown")
        for way, label, known in (("read", "download", f["size"]), ("written", "upload", f.get("final"))):
            if not f[way] or len(out) >= MAX_ITEMS:
                continue
            data, holes, cut = assemble(f[way])
            captured = len(data) - sum(b - a for a, b in holes)
            if known is not None and known > len(data):
                holes = holes + [(len(data), known)]                  # the end of it was never seen
            out.append(file_item(name, data, label, [
                ["share", share], ["path", f["name"]],
                ["direction", "read from the server" if way == "read" else "written to the server"],
                ["size on the server", str(known) if known else ""], ["bytes seen", str(captured)],
                ["complete", "no" if holes or cut else ""], ["missing", holes_text(holes)]]))
    if sealed:
        out.append(item("note", "encrypted SMB3 session", "%d messages that cannot be read" % sealed))
    if packed:
        out.append(item("note", "compressed SMB messages", "%d messages that are not unpacked" % packed))
    return out


def _tagged(b, e):
    """Context-tagged children of a SEQUENCE -> {number: inner element}"""
    seq = x509.tlv(b, e[1], e[2]) if e[0] != 0x30 else e
    out = {}
    for c in x509.children(b, seq[1], seq[2]) if seq else []:
        if c[0] & 0xE0 == 0xA0:
            inner = x509.tlv(b, c[1], c[2])
            if inner:
                out[c[0] & 0x1F] = inner
    return out


def _principal(b, e):
    parts = _tagged(b, e)
    names = x509.children(b, parts[1][1], parts[1][2]) if 1 in parts else []
    return "/".join(bytes(b[n[1]:n[2]]).decode("latin-1") for n in names)


def kerberos(t, ctx):
    out = []
    seen = set()
    for side, chunk in t.chunks:
        b = bytes(chunk)
        if t.tcp:
            b = b[4:]
        try:
            top = x509.tlv(b, 0, len(b))
            if top is None or top[0] not in (0x6A, 0x6B, 0x6C, 0x6D, 0x7E):
                continue
            f = _tagged(b, top)
            what = {0x6A: "AS-REQ", 0x6B: "AS-REP", 0x6C: "TGS-REQ", 0x6D: "TGS-REP", 0x7E: "error"}[top[0]]
            if top[0] in (0x6A, 0x6C) and 4 in f:
                body = _tagged(b, f[4])
                realm = bytes(b[body[2][1]:body[2][2]]).decode("latin-1") if 2 in body else ""
                user = _principal(b, body[1]) if 1 in body else ""
                service = _principal(b, body[3]) if 3 in body else ""
            elif top[0] in (0x6B, 0x6D):
                realm = bytes(b[f[3][1]:f[3][2]]).decode("latin-1") if 3 in f else ""
                user, service = (_principal(b, f[4]) if 4 in f else ""), ""
            else:
                realm = bytes(b[f[9][1]:f[9][2]]).decode("latin-1") if 9 in f else ""
                user, service = (_principal(b, f[8]) if 8 in f else ""), (_principal(b, f[10]) if 10 in f else "")
                code = int.from_bytes(b[f[6][1]:f[6][2]], "big") if 6 in f else 0
                what = "error %d" % code
            key = (what, user, realm, service)
            if key not in seen and (user or service) and len(out) < 200:
                seen.add(key)
                out.append(item("krb", "%s@%s" % (user, realm) if user else service, " ".join(x for x in (what, service) if x),
                                [["message", what], ["user", user], ["realm", realm], ["service", service]]))
        except (IndexError, KeyError, TypeError):
            continue
    return out


def ldap(t, ctx):
    out = ntlm(t)
    b = t.data[0]
    try:
        top = x509.tlv(b, 0, len(b))
        kids = x509.children(b, top[1], top[2]) if top else []
        if len(kids) >= 2 and kids[1][0] == 0x60:
            bind = x509.children(b, kids[1][1], kids[1][2])
            if len(bind) >= 3 and bind[2][0] == 0x80:
                dn = bytes(b[bind[1][1]:bind[1][2]]).decode("utf-8", "replace")
                pw = bytes(b[bind[2][1]:bind[2][2]]).decode("utf-8", "replace")
                if dn or pw:
                    out.append(login(dn, pw, "LDAP simple bind %s" % ctx.server))
    except (IndexError, TypeError):
        pass
    return out


# ---- the rest: one small reader each -----------------------------------------------------------------------

def snmp(t, ctx):
    out = []
    seen = set()
    for _, chunk in t.chunks:
        b = bytes(chunk)
        top = x509.tlv(b, 0, len(b))
        kids = x509.children(b, top[1], top[2]) if top and top[0] == 0x30 else []
        if len(kids) >= 2 and kids[0][0] == 2 and kids[1][0] == 4 and b[kids[0][1]] in (0, 1):
            name = bytes(b[kids[1][1]:kids[1][2]])
            if name not in seen:
                seen.add(name)
                out.append(item("snmp", "community %s" % txt(name), "v1" if b[kids[0][1]] == 0 else "v2c",
                                [["community", txt(name)]]))
    return out


def mqtt(t, ctx):
    b = t.data[0]
    try:
        q = 3 if b[1] & 0x80 else 2
        q += 2 + ((b[q] << 8) | b[q + 1])                      # protocol name
        flags = b[q + 1]
        q += 4

        def take():
            nonlocal q
            ln = (b[q] << 8) | b[q + 1]
            val = b[q + 2:q + 2 + ln]
            q += 2 + ln
            return val.decode("utf-8", "replace")

        client = take()
        if flags & 0x04:
            take(), take()
        user = take() if flags & 0x80 else ""
        pw = take() if flags & 0x40 else ""
        out = [item("mqtt", "client %s" % client, user, [["client id", client], ["user", user]])]
        if flags & 0x40:
            out.append(login(user, pw, "MQTT %s" % ctx.server))
        return out
    except IndexError:
        return []


def redis(t, ctx):
    m = re.search(rb"\*[23]\r\n\$4\r\nAUTH\r\n(?:\$\d+\r\n([^\r]*)\r\n)?\$\d+\r\n([^\r]*)\r\n", t.data[0][:65536], re.I)
    if not m:
        return []
    return [login((m.group(1) or b"").decode("latin-1"), m.group(2).decode("latin-1"), "Redis %s" % ctx.server)]


def mysql(t, ctx):
    s, c = t.data[1], t.data[0]
    version = txt(s[5:s.find(b"\x00", 5)]) if len(s) > 6 and s[4] == 10 else ""
    user = ""
    if len(c) > 37:
        e = c.find(b"\x00", 36)
        user = txt(c[36:e]) if e > 36 else ""
    return [item("sql", "mysql %s" % (user or "?"), version, [["server", version], ["user", user]])] if version or user else []


def postgres(t, ctx):
    c = t.data[0]
    if len(c) < 9 or c[4:8] != b"\x00\x03\x00\x00":
        return []
    part = bytes(c[8:int.from_bytes(c[:4], "big")]).split(b"\x00")
    pairs = [[txt(part[i]), txt(part[i + 1])] for i in range(0, len(part) - 1, 2) if part[i]]
    kv = dict((k, v) for k, v in pairs)
    return [item("sql", "postgres %s" % kv.get("user", "?"), kv.get("database", ""), pairs)]


def rdp(t, ctx):
    m = re.search(rb"Cookie: mstshash=([^\r\n]+)", t.data[0][:512])
    return [item("rdp", "user %s" % txt(m.group(1)), "connection cookie")] if m else []


def socks(t, ctx):
    c = t.data[0]
    try:
        if c[0] == 5:
            p = 2 + c[1]
            if c[p] != 5:
                return []
            kind = c[p + 3]
            if kind == 3:
                host, q = c[p + 5:p + 5 + c[p + 4]].decode("latin-1"), p + 5 + c[p + 4]
            elif kind == 1:
                host, q = socket.inet_ntoa(c[p + 4:p + 8]), p + 8
            else:
                host, q = socket.inet_ntop(socket.AF_INET6, c[p + 4:p + 20]), p + 20
            return [item("proxy", "%s:%d" % (host, (c[q] << 8) | c[q + 1]), "SOCKS5")]
        if c[0] == 4:
            host = socket.inet_ntoa(c[4:8])
            part = bytes(c[8:264]).split(b"\x00")
            if host.startswith("0.0.0.") and len(part) > 1:
                host = part[1].decode("latin-1")
            return [item("proxy", "%s:%d" % (host, (c[2] << 8) | c[3]), "SOCKS4", [["user", txt(part[0])]])]
    except (IndexError, OSError):
        pass
    return []


def irc(t, ctx):
    nick, user, chans, out = "", "", [], []
    for raw in lines(t.data[0], 2000):
        cmd, _, arg = raw.decode("latin-1").partition(" ")
        cmd = cmd.upper()
        if cmd == "NICK":
            nick = nick or arg
        elif cmd == "USER":
            user = user or arg
        elif cmd == "JOIN" and arg not in chans:
            chans.append(arg)
        elif cmd == "PASS":
            out.append(login(nick, arg.lstrip(":"), "IRC %s" % ctx.server))
    if nick or user:
        out.insert(0, item("irc", "nick %s" % nick, " ".join(chans[:8]), [["nick", nick], ["user", user], ["channels", " ".join(chans)]]))
    return out


# ---- SIP calls and their audio --------------------------------------------------------------------------------

_SIP_SHORT = {"i": "call-id", "f": "from", "t": "to", "v": "via", "m": "contact", "c": "content-type",
              "l": "content-length", "k": "supported", "s": "subject", "e": "content-encoding"}
_RTP_NAMES = {0: "PCMU", 3: "GSM", 4: "G723", 5: "DVI4", 7: "LPC", 8: "PCMA", 9: "G722", 10: "L16", 11: "L16", 12: "QCELP",
              13: "CN", 14: "MPA", 15: "G728", 18: "G729", 25: "CelB", 26: "JPEG", 31: "H261", 32: "MPV", 33: "MP2T", 34: "H263"}
_SIP_PARAM = re.compile(r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')
_SIP_START = re.compile(rb"\r\n(?:[A-Z]{3,12} \S+ SIP/2\.0|SIP/2\.0 \d{3} )")
CALLS_WITH_AUDIO = 40          # calls of one session whose RTP is looked for
AUDIO_SECONDS = 1800           # of a call's audio that is written out


def _g711(table):
    return [table(b) for b in range(256)]


def _ulaw(b):
    b = ~b & 0xFF
    v = ((((b & 0x0F) << 3) + 0x84) << ((b >> 4) & 7)) - 0x84
    return -v if b & 0x80 else v


def _alaw(b):
    b ^= 0x55
    e, m = (b >> 4) & 7, b & 0x0F
    v = (m << 4) + 8 if e == 0 else ((m << 4) + 0x108) << (e - 1)
    return v if b & 0x80 else -v


_G711 = {0: _g711(_ulaw), 8: _g711(_alaw)}


def sip_messages(t):
    """Every SIP message of a talk, in the order it was sent ->
    [(side, when, first line, {header: first value}, [(header, value), ...], body)]"""
    out = []

    def one(d, p, n, datagram):
        e = d.find(b"\r\n\r\n", p, p + 65536)
        if e < 0:
            if not datagram:
                return None
            e = n
        rows = bytes(d[p:e]).split(b"\r\n")
        first = rows[0].decode("latin-1").strip()
        if not (first.endswith(" SIP/2.0") or first.startswith("SIP/2.0 ")):
            return None
        heads = []
        for row in rows[1:200]:
            if row[:1] in (b" ", b"\t") and heads:                       # a header that goes on
                heads[-1] = (heads[-1][0], heads[-1][1] + " " + row.strip().decode("latin-1"))
                continue
            k, sep, v = row.partition(b":")
            if sep:
                heads.append((k.strip().decode("latin-1"), v.strip().decode("latin-1")))
        low = {}
        for k, v in heads:
            k = k.lower()
            low.setdefault(_SIP_SHORT.get(k, k), v)
        ln = low.get("content-length", "")
        stop = min(n, e + 4 + int(ln)) if ln.isdigit() and len(ln) < 9 else (n if datagram else min(n, e + 4))
        return first, low, heads, bytes(d[min(n, e + 4):stop]), stop

    if not t.tcp:
        sent = [0, 0]
        for side, chunk in t.chunks:
            got = one(chunk, 0, len(chunk), True)
            if got:
                out.append((side, t.time(side, sent[side])) + got[:4])
            sent[side] += len(chunk)
        return out
    found = []
    for side in (0, 1):
        v = Side(t, side)
        d = v.data
        p, n = 0, len(d)
        while p < n and len(found) < 20000:
            if d[p:p + 2] == b"\r\n":                                    # a keep-alive
                p += 2
                continue
            got = one(d, p, n, False)
            if not got:
                m = _SIP_START.search(d, p)
                if not m:
                    break
                p = m.start() + 2
                continue
            found.append((v.order(got[4]), p, side, v.time(p)) + got[:4])
            p = got[4]
    return [m[2:] for m in sorted(found, key=lambda m: m[:2])]


def sdp(body):
    """The media a session description offers -> [(kind, address, port, [codec, ...])]; encrypted media
    (SRTP) has "SRTP" in front of its codecs."""
    addr, media, cur = "", [], None
    for row in bytes(body[:16384]).split(b"\n"):
        line = row.strip().decode("latin-1")
        if line.startswith("c="):
            part = line[2:].split()
            if len(part) >= 3:
                if cur is None:
                    addr = part[2].split("/")[0]
                else:
                    cur[1] = part[2].split("/")[0]
        elif line.startswith("m="):
            part = line[2:].split()
            if len(part) >= 3 and part[1].split("/")[0].isdigit():
                cur = [part[0], addr, int(part[1].split("/")[0]), part[3:], {}, "SAVP" in part[2].upper()]
                media.append(cur)
        elif line.startswith("a=rtpmap:") and cur is not None:
            pt, _, name = line[9:].partition(" ")
            cur[4][pt.strip()] = name.split("/")[0]
    return [(kind, a, port, ["SRTP"] * sealed + [names.get(pt) or _RTP_NAMES.get(int(pt) if pt.isdigit() else -1, pt) for pt in pts])
            for kind, a, port, pts, names, sealed in media]


def rtp_streams(t, keep=False):
    """The RTP streams of a UDP talk -> {(side, ssrc): stream}.  A stream counts its packets and what its
    sequence numbers say is missing; with ``keep`` it also holds [(timestamp, payload type, payload)]."""
    out = {}
    sent = [0, 0]
    for side, b in t.chunks:
        at = sent[side]
        sent[side] += len(b)
        n = len(b)
        if n < 12 or b[0] >> 6 != 2 or 192 <= b[1] <= 223:               # not RTP, or RTCP on the same port
            continue
        p = 12 + 4 * (b[0] & 15)
        if b[0] & 0x10:
            if p + 4 > n:
                continue
            p += 4 + 4 * ((b[p + 2] << 8) | b[p + 3])
        end = n - b[n - 1] if b[0] & 0x20 else n
        if p > end:
            continue
        seq = (b[2] << 8) | b[3]
        key = (side, bytes(b[8:12]))
        r = out.get(key)
        when = t.time(side, at)
        if r is None:
            r = out[key] = {"side": side, "ssrc": key[1].hex(), "packets": 0, "types": {}, "base": seq, "top": seq, "seen": set(),
                            "t0": when, "t1": when, "bytes": 0, "parts": []}
        d = (seq - r["top"]) & 0xFFFF
        ext = r["top"] + d if d < 0x8000 else r["top"] - ((r["top"] - seq) & 0xFFFF)
        if ext > r["top"]:
            r["top"] = ext
        r["packets"] += 1
        r["seen"].add(ext)
        r["bytes"] += end - p
        pt = b[1] & 0x7F
        r["types"][pt] = r["types"].get(pt, 0) + 1
        if when is not None:
            r["t1"] = when
        if keep:
            r["parts"].append((int.from_bytes(b[4:8], "big"), pt, bytes(b[p:end]), when))
    for r in out.values():
        r["lost"] = max(0, r["top"] - r["base"] + 1 - len(r["seen"]))
        r["again"] = r["packets"] - len(r["seen"])
        r["type"] = max(r["types"], key=r["types"].get)
        del r["seen"]
    return out


def rtp_audio(session, reader, how):
    """A call's audio as a WAV file (G.711: one channel per direction), or the bare payload of its
    largest stream when the codec is something else."""
    streams = []
    for flow in how["flows"]:
        t = read(session, reader, flow)
        s = session.store
        for r in rtp_streams(t, True).values():
            r["from"] = (session.ip_text[s.a[flow] if r["side"] == 0 else s.b[flow]], s.ap[flow] if r["side"] == 0 else s.bp[flow])
            streams.append(r)
    if not streams:
        return b""
    voice = [r for r in streams if r["type"] in _G711]
    if not voice:
        r = max(streams, key=lambda r: r["bytes"])
        return b"".join(part[2] for part in r["parts"])
    caller = tuple(how.get("caller") or ())
    first = [r for r in voice if r["from"] == caller] or [r for r in voice if r["from"][0] == (caller or ("",))[0]]
    first = max(first or voice, key=lambda r: r["packets"])
    sides = [[r for r in voice if r["from"][0] == first["from"][0]], [r for r in voice if r["from"][0] != first["from"][0]]]
    known = [r["t0"] for r in voice if r["t0"] is not None]
    start = min(known) if known else 0
    limit = 8000 * AUDIO_SECONDS
    tracks = []
    for chan in sides:                                                   # the caller first; every stream at the moment it began
        if not chan:
            continue
        laid = []
        for r in chan:
            lead = int(round(((r["t0"] if r["t0"] is not None else start) - start) * 8000))
            base = r["parts"][0][0]
            rel = [((ts - base + 0x80000000) & 0xFFFFFFFF) - 0x80000000 for ts, _, _, _ in r["parts"]]
            lead -= min(0, min(rel[:64]))                                # the first to arrive need not be the first sent
            laid.append((lead, rel, r["parts"]))
        size_ = min(limit, max((lead + at + len(part[2]) for lead, rel, parts in laid for at, part in zip(rel, parts)
                               if 0 <= lead + at < limit), default=0))
        track = array("h", bytes(2 * size_))
        for lead, rel, parts in laid:
            for at, (_, pt, body, _) in zip(rel, parts):
                table = _G711.get(pt)
                at += lead
                if table is None or not 0 <= at < size_:
                    continue
                body = body[:size_ - at]
                track[at:at + len(body)] = array("h", [table[x] for x in body])
        tracks.append(track)
    n = max(len(x) for x in tracks)
    if len(tracks) == 2:
        both = array("h", bytes(4 * n))
        for k, track in enumerate(tracks):
            both[k:2 * len(track):2] = track
        frames = both
    else:
        frames = tracks[0]
    if array("h", [1]).tobytes() != b"\x01\x00":
        frames.byteswap()
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(len(tracks))
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(frames.tobytes())
    return out.getvalue()


def _sip_who(value):
    """'"Alice" <sip:alice@example.com>;tag=1' -> 'alice@example.com'"""
    m = re.search(r"(?:sips?|tel):([^>;\s]+)", value)
    return m.group(1).split(";")[0] if m else value.split(";")[0].strip()


def sip(t, ctx):
    """One item per call, with its audio; registrations and their credentials; what else was said."""
    out, logins = [], []
    calls, order = {}, []
    loose, said = [], set()
    for side, when, first, low, heads, body in sip_messages(t):
        reply = first.startswith("SIP/2.0 ")
        method = low.get("cseq", "").split(" ")[-1].upper() if reply else first.split(" ", 1)[0].upper()
        for key in ("authorization", "proxy-authorization"):
            scheme, _, rest = low.get(key, "").partition(" ")
            if scheme.lower() == "digest" and not reply:
                kv = {k.lower(): q or v for k, q, v in _SIP_PARAM.findall(rest)}
                mark = (kv.get("username"), kv.get("realm"), kv.get("nonce"), kv.get("response"))
                if mark not in said and kv.get("response"):
                    said.add(mark)
                    logins.append(item("login", "%s / digest %s" % (kv.get("username", "?"), kv["response"]),
                                       "SIP %s %s" % (method, kv.get("realm", "")),
                                       [["user", kv.get("username", "")], ["realm", kv.get("realm", "")], ["method", method],
                                        ["uri", kv.get("uri", "")], ["nonce", kv.get("nonce", "")], ["response", kv["response"]],
                                        ["algorithm", kv.get("algorithm", "")], ["qop", kv.get("qop", "")],
                                        ["cnonce", kv.get("cnonce", "")], ["nc", kv.get("nc", "")]]))
        cid = low.get("call-id")
        if not cid:
            if first not in said and len(loose) < 200:
                said.add(first)
                who = [low.get("from", ""), low.get("to", "")]
                loose.append(item("sip", first, " → ".join(who) if any(who) else "", heads))
            continue
        c = calls.get(cid)
        if c is None:
            if reply:
                continue                                                 # an answer to something before the capture
            c = calls[cid] = {"kind": method, "side": side, "t": when, "from": low.get("from", ""), "to": low.get("to", ""),
                              "first": first, "agent": ["", ""], "sdp": [[], []], "marks": {}, "status": "", "heads": heads,
                              "contact": low.get("contact", ""), "expires": low.get("expires", "")}
            order.append(cid)
        who = 0 if side == c["side"] else 1
        agent = low.get("user-agent") or low.get("server") or ""
        c["agent"][who] = c["agent"][who] or agent
        if body and ("sdp" in low.get("content-type", "").lower() or body[:2] == b"v="):
            for m in sdp(body):
                if m not in c["sdp"][who]:
                    c["sdp"][who].append(m)
        marks = c["marks"]
        if reply:
            code = first[8:11]
            if method == c["kind"]:
                if code in ("180", "183"):
                    marks.setdefault("ringing", when)
                elif code[:1] == "2":
                    marks.setdefault("answered", when)
                    c["expires"] = low.get("expires", "") or c["expires"]
                if code[:1] != "1":
                    c["status"] = first[8:]
                    if code[:1] != "2" and code not in ("401", "407"):
                        marks.setdefault("failed", when)
        elif method == "CANCEL":
            marks.setdefault("cancelled", when)
        elif method == "BYE":
            marks.setdefault("ended", when)
            c.setdefault("ended by", "caller" if who == 0 else "callee")

    def since(c, key):
        when = c["marks"].get(key)
        return "" if when is None or c["t"] is None else "+%.3f s" % (when - c["t"])

    for n, cid in enumerate(order):
        if len(out) >= MAX_ITEMS:
            break
        c = calls[cid]
        marks = c["marks"]
        pair = "%s → %s" % (_sip_who(c["from"]), _sip_who(c["to"]))
        if c["kind"] != "INVITE":
            what = "%s %s" % (c["kind"], _sip_who(c["to"])) if c["kind"] == "REGISTER" else c["first"]
            out.append(item("sip", what, " · ".join(x for x in (c["status"], c["agent"][0]) if x),
                            [["call id", cid], ["from", c["from"]], ["to", c["to"]], ["contact", c["contact"]],
                             ["expires", c["expires"]], ["agent", c["agent"][0]], ["server", c["agent"][1]],
                             ["status", c["status"]], ["when", stamp(c["t"])]]))
            continue
        talk = ""
        if "answered" in marks:
            how = "answered"
            if "ended" in marks and marks["ended"] is not None and marks["answered"] is not None:
                talk = "%.1f s" % (marks["ended"] - marks["answered"])
        elif "cancelled" in marks:
            how = "cancelled"
        elif "failed" in marks:
            how = c["status"]
        else:
            how = "ringing, no answer seen" if "ringing" in marks else "no answer seen"
        ends = [[(a, port) for kind, a, port, _ in side if port] for side in c["sdp"]]
        flows = _rtp_flows(ctx, ends, c["t"], marks.get("ended")) if n < CALLS_WITH_AUDIO else []
        media = [", ".join("%s %s:%d %s" % (kind, a, port, " ".join(names)) for kind, a, port, names in side) for side in c["sdp"]]
        fields = [["call id", cid], ["from", c["from"]], ["to", c["to"]], ["caller agent", c["agent"][0]],
                  ["callee agent", c["agent"][1]], ["invited", stamp(c["t"])], ["ringing", since(c, "ringing")],
                  ["answered", since(c, "answered")], ["cancelled", since(c, "cancelled")],
                  ["refused", since(c, "failed") and "%s %s" % (since(c, "failed"), c["status"])],
                  ["ended", since(c, "ended") and "%s by the %s" % (since(c, "ended"), c.get("ended by", "?"))],
                  ["talk time", talk], ["caller media", media[0]], ["callee media", media[1]]]
        codec, heard = "", []
        caller = next(((a, port) for kind, a, port, _ in c["sdp"][0] if kind == "audio" and port), None)
        for flow in flows:
            heard_t = read(ctx.session, ctx.reader, flow, ctx.cap)
            got = rtp_streams(heard_t)
            st = ctx.session.store
            for r in sorted(got.values(), key=lambda r: r["side"]):
                src = (ctx.session.ip_text[st.a[flow] if r["side"] == 0 else st.b[flow]], st.ap[flow] if r["side"] == 0 else st.bp[flow])
                name = _RTP_NAMES.get(r["type"]) or next((nm for sd in c["sdp"] for _, _, _, names in sd for nm in names
                                                         if nm and not nm.isdigit() and nm not in _RTP_NAMES.values()), str(r["type"]))
                span = r["t1"] - r["t0"] if r["t0"] is not None and r["t1"] is not None else 0
                fields.append(["rtp flow %d" % flow, "%s:%d %s %d packets, ssrc 0x%s, %d lost%s, %.1f s%s" % (
                    src[0], src[1], name, r["packets"], r["ssrc"], r["lost"],
                    ", %d repeated" % r["again"] if r["again"] else "", span,
                    ", of the first %s" % size(heard_t.bytes) if heard_t.cut else "")])
                codec = codec or name
                if r["type"] in _G711:
                    heard.append((flow, r["side"]))
        out.append(item("call", pair, " ".join(x for x in (how, talk, codec) if x), fields))
        if flows:
            sealed = any("SRTP" in names for side in c["sdp"] for _, _, _, names in side)
            wav = bool(heard) and not sealed
            it = item("audio", "audio %s" % pair,
                      ("WAV, %s" % ("caller left, callee right" if len(set(heard)) > 1 else "one side only")) if wav
                      else "%s payload as sent" % ("encrypted (SRTP)" if sealed else codec),
                      [["rtp flows", " ".join(str(f) for f in flows)], ["call id", cid]],
                      name="call-%s.%s" % (clean_name(_sip_who(c["from"]).split("@")[0], "call"), "wav" if wav else "rtp"),
                      ref=flows[0])
            it["rtp"] = {"flows": sorted(set(f for f, _ in heard)) if wav else flows[:1], "caller": caller}
            out.append(it)
    return out + logins + loose


def _rtp_flows(ctx, ends, start, end):
    """The UDP flows at the addresses a call's SDP names, near the call in time.  ``ends`` holds the
    (address, port) pairs of the caller and of the callee; behind a NAT only the ports are true."""
    st = ctx.session.store
    found = []

    def look(query):
        try:
            ids = ctx.session.match(query)
        except ValueError:
            return
        for i in ids:
            if i == ctx.flow or i in found or st.app[i] < len(APPS) and APPS[st.app[i]] == "sip":
                continue
            if start is not None and (st.t1[i] < start - 1 or st.t0[i] > (end if end is not None else start + 86400) + 5):
                continue
            found.append(i)

    for ip, port in ends[0] + ends[1]:
        if re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", ip):
            look("ip:%s port:%d proto:udp" % (ip, port))
    if not found:
        for _, here in ends[0][:2]:
            for _, there in ends[1][:2]:
                look("cport:%d dport:%d proto:udp or cport:%d dport:%d proto:udp" % (here, there, there, here))
    return sorted(found, key=lambda i: st.t0[i])[:4]


def stratum(t, ctx):
    out = []
    for raw in lines(t.data[0], 200):
        try:
            msg = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        method = str(msg.get("method", "")) if isinstance(msg, dict) else ""
        params = msg.get("params") if isinstance(msg, dict) else None
        if method == "login" and isinstance(params, dict):
            out.append(item("miner", str(params.get("login", "")), str(params.get("agent", "")),
                            [[str(k), str(v)] for k, v in params.items()]))
        elif method in ("mining.authorize", "mining.subscribe") and isinstance(params, list) and params:
            out.append(item("miner", str(params[0]), method, [["params", json.dumps(params)]]))
    return out[:20]


def bittorrent(t, ctx):
    c = t.data[0] if t.data[0].startswith(b"\x13BitTorrent protocol") else t.data[1]
    if not c.startswith(b"\x13BitTorrent protocol") or len(c) < 68:
        return []
    return [item("torrent", c[28:48].hex(), "info hash", [["info hash", c[28:48].hex()], ["peer id", txt(c[48:68])]])]


def tftp(t, ctx):
    b = t.data[0]
    part = bytes(b[2:]).split(b"\x00")
    if len(b) < 4 or b[1] not in (1, 2) or len(part) < 2:
        return []
    return [item("tftp", "%s %s" % ("read" if b[1] == 1 else "write", txt(part[0])), txt(part[1]))]


def nbns(t, ctx):
    out = []
    seen = set()
    for _, chunk in t.chunks:
        b = bytes(chunk)
        if len(b) < 50 or b[12] != 32:
            continue
        raw = bytes(((b[13 + 2 * i] - 0x41) << 4 | (b[14 + 2 * i] - 0x41)) & 0xFF for i in range(16))
        name = "%s <%02x>" % (txt(raw[:15]), raw[15])
        if name not in seen and len(out) < 200:
            seen.add(name)
            out.append(item("name", name, "NetBIOS"))
    return out


def quic(t, ctx):
    b = t.data[0]
    if len(b) < 7 or not b[0] & 0x80:
        return []
    ver = int.from_bytes(b[1:5], "big")
    return [item("quic", "version %s" % {1: "1", 0x6B3343CF: "2"}.get(ver, "%08x" % ver), "", [
        ["destination id", bytes(b[6:6 + b[5]]).hex()]])]


READERS = {"http": http, "tls": tls, "ssh": ssh, "ftp": ftp, "smtp": smtp, "pop3": pop3, "imap": imap,
           "telnet": telnet, "dns": dns, "mdns": dns, "llmnr": dns, "dhcp": dhcp, "smb": smb, "kerberos": kerberos,
           "ldap": ldap, "snmp": snmp, "mqtt": mqtt, "redis": redis, "mysql": mysql, "postgres": postgres,
           "rdp": rdp, "socks": socks, "irc": irc, "sip": sip, "stratum": stratum, "bittorrent": bittorrent,
           "tftp": tftp, "nbns": nbns, "quic": quic, "dcerpc": lambda t, ctx: ntlm(t), "netbios": smb}
WIDE = frozenset(READERS) - {"dns", "mdns", "llmnr", "nbns", "quic", "dhcp"}       # worth a capture-wide look


# ---- TLS with a key log ---------------------------------------------------------------------------------

STARTTLS = ("smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql")      # may turn to TLS on the way
_INSIDE = {993: "imap", 995: "pop3", 465: "smtp", 990: "ftp", 636: "ldap", 853: "dns", 6697: "irc", 8883: "mqtt",
           5061: "sip", 992: "telnet"}                       # what a TLS port carries when the bytes do not say


def clear(session, reader, flow, cap=CAP, t=None):
    """-> (talk, tls).  With keys that fit, the talk is what was said inside TLS, after whatever was said in the
    clear before it.  tls is the result of tlsdec.decrypt, or None when there was nothing to try."""
    if t is None:
        t = read(session, reader, flow, cap)
    keys = getattr(session, "keys", None)
    s = session.store
    app = APPS[s.app[flow]] if s.app[flow] < len(APPS) else ""
    if keys is None or not len(keys) or not t.tcp or (app != "tls" and app not in STARTTLS):
        return t, None
    r = tlsdec.decrypt(t.data[0], t.data[1], keys, t.chunks, limit=cap)
    if not r.ok:
        return t, (r if app == "tls" else None)
    p = Talk()
    p.tcp = p.opened = True
    left = [len(r.prefix[0]), len(r.prefix[1])]
    for side, body in t.chunks:                              # the cleartext start, in the order it was said
        if left[side] > 0:
            part = bytes(body[:left[side]])
            left[side] -= len(part)
            p.chunks.append([side, bytearray(part)])
    for side, body in r.chunks:
        if p.chunks and p.chunks[-1][0] == side:
            p.chunks[-1][1] += body
        else:
            p.chunks.append([side, bytearray(body)])
    p.bytes = sum(len(c) for _, c in p.chunks)
    p.lost, p.cut = t.lost, t.cut or bool(r.cut)
    return p, r


def h2(msgs, ctx):
    """HTTP/2 exchanges (tlsdec.h2_messages) as the same items HTTP/1 gives."""
    out = []
    for m in msgs:
        req, resp = dict(m["request_headers"]), dict(m["response_headers"])
        host = m["authority"] or ctx.name or ctx.server
        path = m["path"] or ""
        url = "%s://%s%s" % (m["scheme"] or "https", host, path)
        body = _unpack(m["response_body"], resp.get("content-encoding", "")) if m["response_body"] else b""
        kind = resp.get("content-type", "").split(";")[0]
        info = " ".join(x for x in (str(m["status"] or ""), kind, size(len(body)) if body else "") if x) or "no answer"
        out.append(item("http", "%s %s" % (m["method"] or "?", url), info,
                        [["> " + k, v] for k, v in m["request_headers"]] + [["< " + k, v] for k, v in m["response_headers"]]))
        scheme, _, cred = req.get("authorization", "").partition(" ")
        if scheme.lower() == "basic":
            user, _, pw = b64(cred.encode("latin-1")).decode("latin-1").partition(":")
            out.append(login(user, pw, "HTTP Basic %s" % host))
        if m["request_body"]:
            sent = m["request_body"]
            if "x-www-form-urlencoded" in req.get("content-type", "") and len(sent) < 65536:
                pairs = parse_qsl(sent.decode("latin-1"), keep_blank_values=True)
                out.append(item("form", url, "%d fields" % len(pairs), pairs))
                pw = [v for k, v in pairs if re.search(r"pass|pwd", k, re.I)]
                if pw:
                    user = [v for k, v in pairs if re.search(r"user|login|mail|name|^log$", k, re.I)]
                    out.append(login(user[0] if user else "", pw[0], "HTTP form %s" % host))
            else:
                out.append(file_item("upload-" + clean_name(path.split("?")[0], "body"), sent,
                                     req.get("content-type", "").split(";")[0], [["url", url]]))
        if body:
            named = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)', resp.get("content-disposition", ""))
            name = named.group(1) if named else path.split("?")[0].rstrip("/").rsplit("/", 1)[-1] or host
            out.append(file_item(name, body, kind, [["url", url]]))
        if len(out) > MAX_ITEMS:
            break
    return out


def _inside(plain, r, ctx):
    """Items of what a decrypted TLS session carried."""
    first = plain.data[0]
    if r.alpn == "h2" or first.startswith(b"PRI * HTTP/2.0"):
        return h2(tlsdec.h2_messages(plain.data[0], plain.data[1]), ctx)
    head = first[:detect.HEAD] or plain.data[1][:detect.HEAD]
    code = detect.tcp(head, len(head), ctx.cport, ctx.port) & 0xFF if first else 0
    name = APPS[code] if code < len(APPS) else ""
    if name in ("", "tls") or name not in READERS:
        name = _INSIDE.get(ctx.port, "")
    if name not in READERS or name == "tls":
        return []
    inner = copy.copy(ctx)
    inner.app = name
    out = READERS[name](plain, inner)
    if name == "http":                                       # the HTTP reader does not know it was inside TLS
        for it in out:
            it["text"] = it["text"].replace(" http://", " https://", 1) if it["kind"] == "http" else \
                it["text"].replace("http://", "https://", 1) if it["kind"] == "form" else it["text"]
            for f in it["fields"]:
                if f[0] == "url" and f[1].startswith("http://"):
                    f[1] = "https://" + f[1][7:]
    return out


def _decrypted(out, plain, r, ctx):
    """The items of a session whose TLS could be opened: what the handshake showed, then what was inside."""
    said = " · ".join(x for x in (r.version_name, r.suite_name, r.alpn) if x)
    note = item("tls", "decrypted", said + (" · " + r.why if r.why else ""), [
        ["version", r.version_name], ["cipher", r.suite_name], ["alpn", r.alpn], ["sni", r.sni],
        ["resumed", "yes" if r.resumed else ""], ["early data", size(r.early) if r.early else ""], ["stopped", r.why]])
    shown = [i for i in out if i["kind"] in ("tls", "cert")]      # what the handshake itself showed
    if ctx.app != "tls":                                     # a protocol that turned to TLS: read it again, all of it
        out = [i for i in READERS[ctx.app](plain, ctx) if i["kind"] not in ("tls", "cert")] + shown
    if not any(i["kind"] == "cert" for i in out):            # TLS 1.3 sends its certificates encrypted
        for der in r.certs[:20]:
            got = cert_item(der, ctx.t0)
            if got:
                out.append(got)
    return [note] + out + (_inside(plain, r, ctx) if ctx.app == "tls" else [])


def worth(session, ids):
    """The flows of ``ids`` that a capture-wide run reads: those of a protocol with something to show.
    TLS 1.3 shows nothing unless there are keys."""
    st = session.store
    keys = len(getattr(session, "keys", None) or ())
    return [i for i in ids if APPS[st.app[i]] in WIDE and (st.app[i] != 1 or keys or 0 < st.tlsv[i] < 0x0304)]


def items(session, reader, flow, cap=CAP):
    """-> (items, talk).  Never raises on what a capture holds."""
    ctx = Ctx(session, flow, cap, reader)
    t = read(session, reader, flow, cap)
    run = READERS.get(ctx.app)
    out = []
    if run is not None:
        try:
            out = run(t, ctx)
        except Exception as exc:                             # a reader met something it did not expect
            out = [item("note", "could not read this %s session" % ctx.app, "%s: %s" % (type(exc).__name__, exc))]
    try:
        plain, r = clear(session, reader, flow, cap, t)
        if r is not None and r.ok:
            out = _decrypted(out, plain, r, ctx)
        elif r is not None:
            out.append(item("note", "not decrypted", r.why))
    except Exception as exc:
        out.append(item("note", "could not read the decrypted session", "%s: %s" % (type(exc).__name__, exc)))
    if t.lost:
        out.append(item("note", "%s missing from the capture" % size(t.lost), "gaps in the stream"))
    if t.cut:
        out.append(item("note", "only the first %s were read" % size(t.bytes), ""))
    return out[:MAX_ITEMS], t


def payload(session, reader, it):
    """Bytes behind an item: its own, or the larger direction of the flow it points at."""
    if "data" in it:
        return it["data"]
    if it.get("rtp"):
        return rtp_audio(session, reader, it["rtp"])
    if it.get("ref") is not None:
        t = read(session, reader, it["ref"])
        return max(t.data, key=len)
    return b""
