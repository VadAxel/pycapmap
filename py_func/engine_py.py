"""Reference engine in pure Python (the fallback when the Rust core is not built).

One pass over the capture; writes a directory of flat little-endian arrays:

    proto.u8 a.u32 b.u32 ap.u16 bp.u16 pka.u64 pkb.u64 bya.u64 byb.u64 t0.f64 t1.f64
    fla.u8 flb.u8 syn.u8 app.u8 tlsv.u16 name.u32 ja3.u32 ja3s.u32 ja4.u32 ja4s.u32
    ja4h.u32 ja4x.u32 ja4t.u32 ja4ts.u32 ja4ssh.u32 l2.u32        one entry per flow, a = client
    ips.bin (17 bytes each: family + address)   strings.txt (one per line, id = line)
    pkt_off.u64 pkt_flow.u32 (per frame)   flow_pk.u32 flow_ix.u64 (frames grouped by flow)
    tl_k.i64 tl_pk.u64 tl_by.u64 (timeline)   dns.tsv   meta.json

core/src/main.rs must write byte-identical files; tests/test_engines.py checks that.
"""

from __future__ import annotations

import json
import math
import os
import struct
import sys
from array import array

from . import fingerprint as fp
from .proto import ETHERTYPES, PORT_PROTOCOLS, SERVER_PORTS

VERSION = 2
CHUNK = 1 << 24
MAX_PACKET = 1 << 18
MAX_BLOCK = 1 << 28
MAX_NAMED_IPS = 200_000
MAX_DNS_NAMES = 100_000
TIMELINE_MAX = 100_000
STREAM_CAP = 32768
HTTP_CAP = 8192
MAX_STREAMS = 65536
SSH_WINDOW = 200
DEFAULT_MAX_FLOWS = 1_000_000
IDLE = 120.0                   # seconds of silence after which the same addresses and ports are a new flow
_TL_LIMIT = 1 << 62

(PK0, PK1, BY0, BY1, T0, T1, FL0, FL1, SYN, FIRST, W0, W1, APP, NAME, TLSV, JA3, JA3S, JA4, JA4S,
 JA4H, JA4X, JA4T, JA4TS, ACK0, ACK1, FID) = range(26)

_Z12 = b"\x00" * 12
_Z2 = b"\x00\x00"
_VLAN = frozenset((0x8100, 0x88A8, 0x9100, 0x9200))
_RAW_IP = frozenset((12, 14, 101, 228, 229))
_HTTP = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
           b"\x34\xcd\xb2\xa1", b"\xa1\xb2\xcd\x34")


class CaptureError(Exception):
    pass


class Cancelled(Exception):
    pass


def _dns_name(buf, pos, base, end):
    labels = []
    nxt = -1
    jumps = total = 0
    while True:
        if pos >= end:
            return None, -1
        ln = buf[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0 == 0xC0:
            if pos + 1 >= end:
                return None, -1
            if nxt < 0:
                nxt = pos + 2
            pos = base + (((ln & 0x3F) << 8) | buf[pos + 1])
            jumps += 1
            if jumps > 16:
                return None, -1
            continue
        if ln & 0xC0:
            return None, -1
        pos += 1
        if pos + ln > end:
            return None, -1
        total += ln + 1
        if total > 255:
            return None, -1
        labels.append(buf[pos:pos + ln])
        pos += ln
    return b".".join(labels), (nxt if nxt >= 0 else pos)


class Scanner:
    def __init__(self, max_flows):
        self.max_flows = max_flows
        self.flows = {}
        self.recs = []
        self.keys = []
        self.ips = {}
        self.ip_list = [b"\x00" * 17]
        self.strings = {"": 0}
        self.string_list = [""]
        self.pkt_off = array("Q")
        self.pkt_flow = array("I")
        self.timeline = {}
        self.tl_scale = 1000.0
        self.streams = {}
        self.ssh = {}
        self.names = {}
        self.queries = {}
        self.nx = {}
        self.overflow = None
        self.overflow_packets = 0
        self.warnings = []
        self.truncated = False
        self.linktypes = []
        self.sections = []
        self.ifaces = []
        self.interfaces = []
        self.meta = {"format": "", "snaplen": 0, "app": None, "os": None, "hw": None}
        self.bytes = 0
        self.first_ts = None
        self.last_ts = None

    # -- small tables ---------------------------------------------------------------

    def sid(self, s):
        i = self.strings.get(s)
        if i is None:
            i = self.strings[s] = len(self.string_list)
            self.string_list.append(s)
        return i

    def ipid(self, key):
        i = self.ips.get(key)
        if i is None:
            i = self.ips[key] = len(self.ip_list)
            self.ip_list.append(key)
        return i

    def new(self, key, ts, d, a=0, b=0):
        r = [0, 0, 0, 0, ts, ts, 0, 0, 0, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len(self.recs), a, b]
        self.recs.append(r)
        self.keys.append(key)
        return r

    def l2(self, label, ts):
        key = b"L" + label.encode("ascii")
        r = self.flows.get(key)
        if r is None:
            r = self.flows[key] = self.new(key, ts, 0)
        return r

    def add_name(self, ip, name):
        d = self.names.get(ip)
        if d is None:
            if len(self.names) < MAX_NAMED_IPS:
                self.names[ip] = {name: 1}
        elif name in d:
            d[name] += 1
        elif len(d) < 8:
            d[name] = 1

    # -- one packet -------------------------------------------------------------------

    def packet(self, buf, off, end, wlen, ts, lt, file_off):
        k = math.floor(ts * self.tl_scale)
        if not -_TL_LIMIT <= k <= _TL_LIMIT:
            k = _TL_LIMIT if k > 0 else -_TL_LIMIT
        b = self.timeline.get(k)
        if b is None:
            self.timeline[k] = [1, wlen]
            if len(self.timeline) > TIMELINE_MAX:
                self.coarsen()
        else:
            b[0] += 1
            b[1] += wlen
        self.bytes += wlen
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
        hit = self.dissect(buf, off, end, lt)
        d = 0
        if type(hit) is str:
            r = self.l2(hit, ts)
            hit = None
        else:
            proto, fam, src, dst, sport, dport, l4, pend, tcp = hit
            a = src + sport
            c = dst + dport
            if a <= c:
                key = bytes((proto, fam)) + a + c
            else:
                key = bytes((proto, fam)) + c + a
                d = 1
            r = self.flows.get(key)
            if r is None:
                if len(self.recs) >= self.max_flows:
                    r = self.l2("flow limit", ts)
                    self.overflow_packets += 1
                    hit = None
                    d = 0
                else:
                    ia = self.ipid(bytes((fam,)) + src)
                    ic = self.ipid(bytes((fam,)) + dst)
                    r = self.flows[key] = self.new(key, ts, d, ic if d else ia, ia if d else ic)
            else:
                # The same addresses and ports again: still the same conversation?  TCP starts a
                # new one with a SYN once the old one was closed (FIN/RST) or went quiet;
                # everything else after IDLE seconds of silence.
                if tcp:
                    f = buf[l4 + 13]
                    again = f & 0x12 == 0x02 and ((r[FL0] | r[FL1]) & 0x05 != 0 or ts - r[T1] > IDLE)
                else:
                    again = ts - r[T1] > IDLE
                if again and len(self.recs) < self.max_flows:
                    r = self.flows[key] = self.new(key, ts, d, r[26], r[27])
        r[PK0 + d] += 1
        r[BY0 + d] += wlen
        if ts < r[T0]:
            r[T0] = ts
        if ts > r[T1]:
            r[T1] = ts
        self.pkt_off.append(file_off)
        self.pkt_flow.append(r[FID])
        if hit is None:
            return
        if tcp:
            flags = buf[l4 + 13]
            r[FL0 + d] |= flags
            if flags & 0x02:
                if not flags & 0x10:
                    r[SYN] |= 1 << d
                    if not r[JA4T]:
                        t = fp.ja4t(buf, l4, end)
                        if t:
                            r[JA4T] = self.sid(t)
                elif not r[JA4TS]:
                    t = fp.ja4t(buf, l4, end)
                    if t:
                        r[JA4TS] = self.sid(t)
            pay = l4 + ((buf[l4 + 12] >> 4) << 2)
            n = pend - pay if (pay >= l4 + 20 and pay <= pend) else 0
            if n > 0:
                if r[W0 + d] != 2:
                    seq = (buf[l4 + 4] << 24) | (buf[l4 + 5] << 16) | (buf[l4 + 6] << 8) | buf[l4 + 7]
                    self.payload(r, d, buf, pay, pend, seq)
            elif flags == 0x10 and r[APP] != 3 and r[W0] == 0 and r[W1] == 0:
                r[ACK0 + d] += 1
            if r[APP] == 3:
                s = self.ssh.get(r[FID])
                if s is not None and s[6] == 0:
                    if n > 0:
                        h = s[d]
                        h[n] = h.get(n, 0) + 1
                        s[2 + d] += 1
                        if s[2] + s[3] >= SSH_WINDOW:
                            s[6] = 1
                    elif flags == 0x10:
                        s[4 + d] += 1
        elif proto == 17 and end - l4 >= 8:
            sp = (sport[0] << 8) | sport[1]
            dp = (dport[0] << 8) | dport[1]
            if sp == 53 or dp == 53 or sp == 5353 or dp == 5353:
                self.dns(r, buf, l4 + 8, pend, sp == 5353 or dp == 5353)

    # -- link and network layers ---------------------------------------------------------

    def dissect(self, buf, off, end, lt):
        """-> label (str) for non-IP frames, else (proto, fam, src, dst, sport, dport, l4, pend, tcp)."""
        n = end - off
        if lt == 1:
            if n < 14:
                return "Truncated frame"
            et = (buf[off + 12] << 8) | buf[off + 13]
            p = off + 14
        elif lt == 113:
            if n < 16:
                return "Truncated frame"
            et = (buf[off + 14] << 8) | buf[off + 15]
            p = off + 16
        elif lt == 276:
            if n < 20:
                return "Truncated frame"
            et = (buf[off] << 8) | buf[off + 1]
            p = off + 20
        elif lt in _RAW_IP:
            if n < 1:
                return "Truncated frame"
            v = buf[off] >> 4
            et = 0x0800 if v == 4 else 0x86DD if v == 6 else 0
            p = off
        elif lt == 0 or lt == 108:
            if n < 5:
                return "Truncated frame"
            v = buf[off + 4] >> 4
            et = 0x0800 if v == 4 else 0x86DD if v == 6 else 0
            p = off + 4
        elif lt == 127 or lt == 105:
            w = off
            if lt == 127:
                if n < 4:
                    return "Truncated frame"
                w = off + (buf[off + 2] | (buf[off + 3] << 8))
            if end - w < 24:
                return "802.11 control"
            fc0 = buf[w]
            fc1 = buf[w + 1]
            if (fc0 >> 2) & 3 != 2:
                return "802.11 management"
            sub = fc0 >> 4
            if sub & 4:
                return "802.11 null data"
            if fc1 & 0x40:
                return "802.11 encrypted"
            hl = 24
            if fc1 & 3 == 3:
                hl += 6
            if sub & 8:
                hl += 2
                if fc1 & 0x80:
                    hl += 4
            q = w + hl
            if end - q < 8 or buf[q:q + 3] != b"\xaa\xaa\x03":
                return "802.11 data"
            et = (buf[q + 6] << 8) | buf[q + 7]
            p = q + 8
        else:
            return "Link type %d" % lt

        while et != 0x0800 and et != 0x86DD:
            if et in _VLAN:
                if end - p < 4:
                    return "Truncated frame"
                et = (buf[p + 2] << 8) | buf[p + 3]
                p += 4
            elif et == 0x8864:
                if end - p < 8:
                    return "Truncated frame"
                ppp = (buf[p + 6] << 8) | buf[p + 7]
                p += 8
                if ppp == 0x0021:
                    et = 0x0800
                elif ppp == 0x0057:
                    et = 0x86DD
                else:
                    return "PPP control"
            elif et == 0x8847 or et == 0x8848:
                while True:
                    if end - p < 4:
                        return "Truncated frame"
                    bottom = buf[p + 2] & 1
                    p += 4
                    if bottom:
                        break
                v = (buf[p] >> 4) if p < end else 0
                if v == 4:
                    et = 0x0800
                elif v == 6:
                    et = 0x86DD
                else:
                    return "MPLS"
            else:
                label = ETHERTYPES.get(et)
                if label is None:
                    label = "LLC" if et < 0x0600 else "EtherType 0x%04x" % et
                return label

        if et == 0x0800:
            if end - p < 20:
                return "IPv4 truncated"
            ihl = (buf[p] & 15) << 2
            if buf[p] >> 4 != 4 or ihl < 20:
                return "IPv4 malformed"
            proto = buf[p + 9]
            tot = (buf[p + 2] << 8) | buf[p + 3]
            pend = p + tot if (tot >= ihl and p + tot <= end) else end
            first = not (((buf[p + 6] & 0x1F) << 8) | buf[p + 7])
            l4 = p + ihl
            src = buf[p + 12:p + 16] + _Z12
            dst = buf[p + 16:p + 20] + _Z12
            fam = 4
        else:
            if end - p < 40:
                return "IPv6 truncated"
            if buf[p] >> 4 != 6:
                return "IPv6 malformed"
            proto = buf[p + 6]
            plen = (buf[p + 4] << 8) | buf[p + 5]
            pend = p + 40 + plen if (plen and p + 40 + plen <= end) else end
            src = buf[p + 8:p + 24]
            dst = buf[p + 24:p + 40]
            l4 = p + 40
            first = True
            for _ in range(12):
                if proto in (0, 43, 60, 135, 139, 140):
                    if end - l4 < 8:
                        break
                    proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 1) << 3)
                elif proto == 44:
                    if end - l4 < 8:
                        break
                    if ((buf[l4 + 2] << 8) | buf[l4 + 3]) >> 3:
                        first = False
                    proto, l4 = buf[l4], l4 + 8
                elif proto == 51:
                    if end - l4 < 8:
                        break
                    proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 2) << 2)
                else:
                    break
            fam = 6
        if l4 > pend:
            pend = end
        if first and proto in PORT_PROTOCOLS and end - l4 >= 4:
            sport = buf[l4:l4 + 2]
            dport = buf[l4 + 2:l4 + 4]
        else:
            sport = dport = _Z2
        return proto, fam, src, dst, sport, dport, l4, pend, proto == 6 and first and end - l4 >= 20

    # -- content ------------------------------------------------------------------------

    def payload(self, r, d, buf, pay, pend, seq):
        n = pend - pay
        sk = (r[FID] << 1) | d
        if r[W0 + d] == 0:
            c = buf[pay]
            if c == 0x16 and n >= 6 and buf[pay + 1] == 3 and (buf[pay + 5] == 1 or buf[pay + 5] == 2):
                kind = 1
            elif 65 <= c <= 90 and buf[pay:min(pend, pay + 8)].startswith(_HTTP):
                kind = 2
            else:
                if n >= 4 and buf[pay:pay + 4] == b"SSH-":
                    r[APP] = 3
                    if r[FID] not in self.ssh:
                        self.ssh[r[FID]] = [{}, {}, 0, 0, r[ACK0], r[ACK1], 0]
                r[W0 + d] = 2
                return
            if len(self.streams) >= MAX_STREAMS:
                r[W0 + d] = 2
                return
            st = self.streams[sk] = [(seq + n) & 0xFFFFFFFF, bytearray(buf[pay:pend]), kind]
            r[W0 + d] = 1
        else:
            st = self.streams.get(sk)
            if st is None:
                r[W0 + d] = 2
                return
            diff = (seq - st[0]) & 0xFFFFFFFF
            if diff == 0:
                st[1] += buf[pay:pend]
                st[0] = (seq + n) & 0xFFFFFFFF
            elif diff >= 0x80000000:
                return                                   # retransmission
            else:
                del self.streams[sk]                     # hole: give up
                r[W0 + d] = 2
                return
        done = self.tls(r, st[1]) if st[2] == 1 else self.http(r, st[1])
        if done or len(st[1]) > STREAM_CAP:
            del self.streams[sk]
            r[W0 + d] = 2

    def tls(self, r, data):
        """Feed the bytes seen so far; True when nothing more is wanted."""
        n = len(data)
        p = 0
        hs = bytearray()
        more = True
        while n - p >= 5:
            if data[p] != 22 or data[p + 1] != 3:
                more = False
                break
            rl = (data[p + 3] << 8) | data[p + 4]
            if rl > 16640:
                more = False
                break
            if n - p - 5 < rl:
                hs += data[p + 5:n]
                break
            hs += data[p + 5:p + 5 + rl]
            p += 5 + rl
        q = 0
        m = len(hs)
        while q + 4 <= m:
            t = hs[q]
            ln = (hs[q + 1] << 16) | (hs[q + 2] << 8) | hs[q + 3]
            if q + 4 + ln > m:
                break
            body = hs[q + 4:q + 4 + ln]
            q += 4 + ln
            if t == 1:
                h = fp.client_hello(body)
                if h is not None:
                    r[JA3] = self.sid(h["ja3"])
                    r[JA4] = self.sid(h["ja4"])
                    if h["sni"]:
                        r[NAME] = self.sid(h["sni"])
                    r[APP] = 1
                return True
            if t == 2:
                h = fp.server_hello(body)
                if h is None:
                    return True
                r[JA3S] = self.sid(h["ja3s"])
                r[JA4S] = self.sid(h["ja4s"])
                r[TLSV] = h["version"]
                r[APP] = 1
                if h["version"] == 0x0304:
                    return True
            elif t == 11:
                if ln >= 6:
                    cl = (body[3] << 16) | (body[4] << 8) | body[5]
                    if cl and 6 + cl <= ln:
                        x = fp.ja4x(body[6:6 + cl])
                        if x:
                            r[JA4X] = self.sid(x)
                return True
            elif t == 14:
                return True
        return not more

    def http(self, r, data):
        i = data.find(b"\r\n\r\n")
        if i < 0:
            return len(data) > HTTP_CAP
        h = fp.http_request(data[:i])
        if h is not None:
            r[JA4H] = self.sid(h["ja4h"])
            if h["host"] and not r[NAME]:
                r[NAME] = self.sid(h["host"])
            if r[APP] == 0:
                r[APP] = 2
        return True

    def dns(self, r, buf, p, end, mdns):
        if end - p < 12:
            return
        flags = (buf[p + 2] << 8) | buf[p + 3]
        qd = (buf[p + 4] << 8) | buf[p + 5]
        an = (buf[p + 6] << 8) | buf[p + 7]
        if flags & 0x7800 or qd > 16:
            return
        if mdns:
            an += ((buf[p + 8] << 8) | buf[p + 9]) + ((buf[p + 10] << 8) | buf[p + 11])
        pos = p + 12
        qname = None
        for i in range(qd):
            raw, pos = _dns_name(buf, pos, p, end)
            if pos < 0 or pos + 4 > end:
                return
            pos += 4
            if i == 0 and raw:
                qname = raw.lower()
        r[APP] = 4
        text = fp.printable(qname) if qname else ""
        if text and not r[NAME]:
            r[NAME] = self.sid(text)
        if not flags & 0x8000:
            if text and not mdns:
                if text in self.queries:
                    self.queries[text] += 1
                elif len(self.queries) < MAX_DNS_NAMES:
                    self.queries[text] = 1
            return
        if flags & 0x000F == 3 and text and not mdns:
            if text in self.nx:
                self.nx[text] += 1
            elif len(self.nx) < MAX_DNS_NAMES:
                self.nx[text] = 1
            return
        if an > 64:
            an = 64
        for _ in range(an):
            owner, pos = _dns_name(buf, pos, p, end)
            if pos < 0 or pos + 10 > end:
                return
            rtype = (buf[pos] << 8) | buf[pos + 1]
            rdlen = (buf[pos + 8] << 8) | buf[pos + 9]
            pos += 10
            if pos + rdlen > end:
                return
            if (rtype == 1 and rdlen == 4) or (rtype == 28 and rdlen == 16):
                label = owner if (mdns or not qname) else qname
                name = fp.hostname(label) if label else ""
                if name:
                    if rdlen == 4:
                        self.add_name(b"\x04" + buf[pos:pos + 4] + _Z12, name)
                    else:
                        self.add_name(b"\x06" + buf[pos:pos + 16], name)
            pos += rdlen

    def coarsen(self):
        old = self.timeline
        self.timeline = {}
        for k, v in old.items():
            k //= 10
            b = self.timeline.get(k)
            if b is None:
                self.timeline[k] = v
            else:
                b[0] += v[0]
                b[1] += v[1]
        self.tl_scale /= 10.0

    # -- files ------------------------------------------------------------------------------

    def read_pcap(self, f, head, tick):
        magic = head[:4]
        endian = "<" if magic in (_MAGICS[0], _MAGICS[2], _MAGICS[4]) else ">"
        nanos = magic in (_MAGICS[2], _MAGICS[3])
        hdr = 24 if magic in (_MAGICS[4], _MAGICS[5]) else 16
        snaplen, network = struct.unpack_from(endian + "II", head, 16)
        lt = network & 0x0FFFFFFF
        if lt > 0xFFFF:
            lt &= 0xFFFF
        self.meta.update(format="pcap", snaplen=snaplen, endian=endian, nanos=nanos, hdr=hdr)
        self.linktypes.append(lt)
        unpack = struct.Struct(endian + "IIII").unpack_from
        scale = 1e-9 if nanos else 1e-6
        max_incl = max(snaplen if snaplen < (1 << 28) else 0, MAX_PACKET)
        buf = head[24:] + f.read(CHUNK)
        base = 24
        pos = 0
        n = len(buf)
        bad = False
        while True:
            limit = n - hdr
            while pos <= limit:
                sec, frac, incl, wlen = unpack(buf, pos)
                start = pos + hdr
                end = start + incl
                if end > n:
                    bad = incl > max_incl
                    break
                self.packet(buf, start, end, wlen if wlen >= incl else incl, sec + frac * scale, lt, base + pos)
                pos = end
            if bad:
                self.truncated = True
                self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                break
            tick(base + pos)
            more = f.read(CHUNK)
            if not more:
                if n - pos > 0:
                    self.truncated = True
                    self.warnings.append("cut off mid-packet")
                break
            buf = buf[pos:] + more
            base += pos
            pos = 0
            n = len(buf)

    def read_pcapng(self, f, head, tick):
        self.meta["format"] = "pcapng"
        endian = "<"
        epb = struct.Struct("<IIIIIII").unpack_from
        cur = []                       # interfaces of the current section: (linktype, mult, offs)
        pad = b"\x00" * 32
        buf = head + f.read(CHUNK)
        base = 0
        pos = 0
        avail = len(buf)
        need = 28
        final = False
        ts = None
        problem = False
        while True:
            while avail - pos >= need:
                btype, blen, iface, t_hi, t_lo, cap, wlen = epb(buf, pos)
                if btype == 0x0A0D0D0A:
                    bom = buf[pos + 8:pos + 12]
                    if bom == b"\x4d\x3c\x2b\x1a":
                        endian = "<"
                    elif bom == b"\x1a\x2b\x3c\x4d":
                        endian = ">"
                    else:
                        problem = True
                        break
                    epb = struct.Struct(endian + "IIIIIII").unpack_from
                    blen = struct.unpack_from(endian + "I", buf, pos + 4)[0]
                    if blen < 28 or blen & 3 or blen > MAX_BLOCK:
                        problem = True
                        break
                    if pos + blen > avail:
                        break
                    cur = []
                    self.sections.append([base + pos, endian])
                    for code, val in self.options(buf, pos + 24, pos + blen - 4, endian):
                        text = fp.printable(val.rstrip(b"\x00")).replace("?", " ").strip() if code in (2, 3, 4) else ""
                        if code == 2:
                            self.meta["hw"] = text
                        elif code == 3:
                            self.meta["os"] = text
                        elif code == 4:
                            self.meta["app"] = text
                    pos += blen
                    continue
                if blen < 12 or blen & 3 or blen > MAX_BLOCK:
                    problem = True
                    break
                if pos + blen > avail:
                    break
                if btype == 6:
                    if blen >= 32 and iface < len(cur):
                        if cap > blen - 32:
                            cap = blen - 32
                        lt, mult, offs = cur[iface]
                        ts = ((t_hi << 32) | t_lo) * mult + offs
                        self.packet(buf, pos + 28, pos + 28 + cap, wlen if wlen >= cap else cap, ts, lt, base + pos)
                elif btype == 1:
                    lt, _, snaplen = struct.unpack_from(endian + "HHI", buf, pos + 8)
                    mult = 1e-6
                    offs = 0.0
                    for code, val in self.options(buf, pos + 16, pos + blen - 4, endian):
                        if code == 9 and val:
                            v = val[0]
                            if v & 0x80:
                                mult = 1.0 / float(1 << (v & 0x7F)) if (v & 0x7F) <= 62 else 1e-6
                            else:
                                mult = 1.0 / float(10 ** v) if v <= 18 else 1e-6
                        elif code == 14 and len(val) >= 8:
                            offs = float(struct.unpack_from(endian + "q", val, 0)[0])
                        elif code == 2 and len(self.interfaces) < 32:
                            name = fp.printable(val.rstrip(b"\x00"))
                            if name and name not in self.interfaces:
                                self.interfaces.append(name)
                    cur.append((lt, mult, offs))
                    self.ifaces.append([len(self.sections) - 1, lt, mult, offs])
                    if lt not in self.linktypes:
                        self.linktypes.append(lt)
                    if snaplen > self.meta["snaplen"]:
                        self.meta["snaplen"] = snaplen
                elif btype == 3:
                    if cur and blen >= 16:
                        wl = struct.unpack_from(endian + "I", buf, pos + 8)[0]
                        cap = min(wl, blen - 16)
                        if ts is None:
                            ts = 0.0
                        self.packet(buf, pos + 12, pos + 12 + cap, wl, ts, cur[0][0], base + pos)
                elif btype == 2:
                    if blen >= 32:
                        ifid, _, t_hi, t_lo, cap, wl = struct.unpack_from(endian + "HHIIII", buf, pos + 8)
                        if ifid < len(cur):
                            if cap > blen - 32:
                                cap = blen - 32
                            lt, mult, offs = cur[ifid]
                            ts = ((t_hi << 32) | t_lo) * mult + offs
                            self.packet(buf, pos + 28, pos + 28 + cap, wl if wl >= cap else cap, ts, lt, base + pos)
                pos += blen
            if problem:
                self.truncated = True
                self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                break
            if final:
                if avail - pos > 0:
                    self.truncated = True
                    self.warnings.append("cut off mid-packet")
                break
            tick(base + pos)
            more = f.read(CHUNK)
            if more:
                buf = buf[pos:avail] + more
                avail = len(buf)
            else:
                buf = buf[pos:avail] + pad
                avail = len(buf) - len(pad)
                need = 12
                final = True
            base += pos
            pos = 0

    @staticmethod
    def options(buf, pos, end, endian):
        while pos + 4 <= end:
            code, ln = struct.unpack_from(endian + "HH", buf, pos)
            pos += 4
            if code == 0 or pos + ln > end:
                return
            yield code, buf[pos:pos + ln]
            pos += (ln + 3) & ~3

    # -- output ---------------------------------------------------------------------------------

    def write(self, out):
        recs = self.recs
        nf = len(recs)
        cols = {name: array(code) for name, code in (
            ("proto", "B"), ("a", "I"), ("b", "I"), ("ap", "H"), ("bp", "H"), ("pka", "Q"), ("pkb", "Q"),
            ("bya", "Q"), ("byb", "Q"), ("t0", "d"), ("t1", "d"), ("fla", "B"), ("flb", "B"), ("syn", "B"),
            ("app", "B"), ("tlsv", "H"), ("name", "I"), ("ja3", "I"), ("ja3s", "I"), ("ja4", "I"),
            ("ja4s", "I"), ("ja4h", "I"), ("ja4x", "I"), ("ja4t", "I"), ("ja4ts", "I"), ("ja4ssh", "I"),
            ("l2", "I"))}
        for r, key in zip(recs, self.keys):
            if not r[26]:                       # no addresses: a link-layer pseudo flow
                proto = plo = phi = 0
                swap = False
                l2 = self.sid(key[1:].decode("ascii"))
            else:
                proto = key[0]
                plo = (key[18] << 8) | key[19]
                phi = (key[36] << 8) | key[37]
                l2 = 0
                syn = r[SYN]
                if syn == 1:
                    swap = False
                elif syn == 2:
                    swap = True
                else:
                    lo_known = plo in SERVER_PORTS
                    hi_known = phi in SERVER_PORTS
                    if proto not in PORT_PROTOCOLS or lo_known == hi_known and (not lo_known or plo == phi):
                        swap = r[FIRST] == 1
                    elif lo_known and hi_known:
                        swap = plo < phi               # the lower port is the server
                    else:
                        swap = lo_known                # the known port is the server
            s = self.ssh.get(r[FID])
            ssh = 0
            if s is not None:
                c, v = (1, 0) if swap else (0, 1)
                ssh = self.sid(fp.ja4ssh(s[c], s[v], s[2 + c], s[2 + v], s[4 + c], s[4 + v]))
            x, y = (1, 0) if swap else (0, 1)
            cols["proto"].append(proto)
            cols["a"].append(r[26 + x])
            cols["b"].append(r[26 + y])
            cols["ap"].append(phi if swap else plo)
            cols["bp"].append(plo if swap else phi)
            cols["pka"].append(r[PK0 + x])
            cols["pkb"].append(r[PK0 + y])
            cols["bya"].append(r[BY0 + x])
            cols["byb"].append(r[BY0 + y])
            cols["t0"].append(r[T0])
            cols["t1"].append(r[T1])
            cols["fla"].append(r[FL0 + x])
            cols["flb"].append(r[FL0 + y])
            cols["syn"].append(((r[SYN] >> x) & 1) | (((r[SYN] >> y) & 1) << 1))
            cols["app"].append(r[APP])
            cols["tlsv"].append(r[TLSV])
            cols["name"].append(r[NAME])
            for i, name in ((JA3, "ja3"), (JA3S, "ja3s"), (JA4, "ja4"), (JA4S, "ja4s"), (JA4H, "ja4h"),
                            (JA4X, "ja4x"), (JA4T, "ja4t"), (JA4TS, "ja4ts")):
                cols[name].append(r[i])
            cols["ja4ssh"].append(ssh)
            cols["l2"].append(l2)

        def dump(name, arr):
            if sys.byteorder == "big":
                arr = array(arr.typecode, arr)
                arr.byteswap()
            with open(os.path.join(out, name), "wb") as fh:
                arr.tofile(fh)

        ext = {"B": "u8", "H": "u16", "I": "u32", "Q": "u64", "d": "f64", "q": "i64"}
        for name, arr in cols.items():
            dump("%s.%s" % (name, ext[arr.typecode]), arr)
        with open(os.path.join(out, "ips.bin"), "wb") as fh:
            fh.write(b"".join(self.ip_list))
        with open(os.path.join(out, "strings.txt"), "wb") as fh:
            fh.write("\n".join(self.string_list).encode("ascii", "replace"))

        n = len(self.pkt_off)
        dump("pkt_off.u64", self.pkt_off)
        dump("pkt_flow.u32", self.pkt_flow)
        ix = array("Q", bytes(8 * (nf + 1)))
        for r in recs:
            ix[r[FID] + 1] = r[PK0] + r[PK1]
        for i in range(nf):
            ix[i + 1] += ix[i]
        cursor = array("Q", ix[:nf]) if nf else array("Q")
        grouped = array("I", bytes(4 * n))
        pkt_flow = self.pkt_flow
        for frame in range(n):
            f = pkt_flow[frame]
            grouped[cursor[f]] = frame
            cursor[f] += 1
        dump("flow_pk.u32", grouped)
        dump("flow_ix.u64", ix)

        keys = sorted(self.timeline)
        dump("tl_k.i64", array("q", keys))
        dump("tl_pk.u64", array("Q", [self.timeline[k][0] for k in keys]))
        dump("tl_by.u64", array("Q", [self.timeline[k][1] for k in keys]))

        lines = []
        for ip, names in self.names.items():
            for name, hits in names.items():
                lines.append("A\t%s\t%s\t%d" % (ip.hex(), name, hits))
        for name in set(self.queries) | set(self.nx):
            lines.append("Q\t%s\t%d\t%d" % (name, self.queries.get(name, 0), self.nx.get(name, 0)))
        lines.sort()
        with open(os.path.join(out, "dns.tsv"), "wb") as fh:
            fh.write("\n".join(lines).encode("ascii", "replace"))

        meta = dict(self.meta)
        meta.update(
            engine="python", version=VERSION, packets=n, bytes=self.bytes, flows=nf, ips=len(self.ip_list),
            first_ts=self.first_ts or 0.0, last_ts=self.last_ts or 0.0, truncated=self.truncated,
            warnings=self.warnings, linktypes=self.linktypes, sections=self.sections, ifaces=self.ifaces,
            interfaces=self.interfaces, tl_scale=self.tl_scale, overflow_packets=self.overflow_packets)
        with open(os.path.join(out, "meta.json"), "w", encoding="utf-8") as fh:
            json.dump(meta, fh)


def scan(path, out, progress=None, cancel=None, max_flows=DEFAULT_MAX_FLOWS):
    """Read ``path`` and write the result files into the directory ``out``."""
    size = os.path.getsize(path)
    if size == 0:
        raise CaptureError("empty file")
    sc = Scanner(max(16, int(max_flows)))

    def tick(done):
        if cancel is not None and cancel():
            raise Cancelled()
        if progress is not None:
            progress(done, size, len(sc.pkt_off))

    with open(path, "rb") as f:
        head = f.read(24)
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            sc.read_pcapng(f, head, tick)
        elif len(head) == 24 and head[:4] in _MAGICS:
            sc.read_pcap(f, head, tick)
        else:
            raise CaptureError("not a pcap or pcapng file")
    os.makedirs(out, exist_ok=True)
    sc.write(out)
    if progress is not None:
        progress(size, size, len(sc.pkt_off))
