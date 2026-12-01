"""Reference engine in pure Python (the fallback when the Rust core is not built).

One pass over the capture; writes a directory of flat little-endian arrays:

    proto.u8 a.u32 b.u32 ap.u16 bp.u16 pka.u64 pkb.u64 bya.u64 byb.u64 t0.f64 t1.f64
    fla.u8 flb.u8 syn.u8 app.u8 tlsv.u16 name.u32 ja3.u32 ja3s.u32 ja4.u32 ja4s.u32
    ja4h.u32 ja4x.u32 ja4t.u32 ja4ts.u32 ja4ssh.u32 l2.u32
    mark.u8 tun.u32 ta.u32 tb.u32 vlan.u16 hassh.u32 hasshs.u32 tid.u32
                                                                  one entry per flow, a = client
    ips.bin (17 bytes each: family + address)   strings.txt (one per line, id = line)
    pkt_off.u64 pkt_flow.u32 (per frame)   flow_pk.u32 flow_ix.u64 (frames grouped by flow)
    tl_k.i64 tl_pk.u64 tl_by.u64 (timeline)   dns.tsv   meta.json

core/src/main.rs must write byte-identical files; tests/test_engines.py checks that.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
import sys
from array import array

from . import detect
from . import fingerprint as fp
from . import quic
from .proto import ETHERTYPES, PORT_PROTOCOLS, SERVER_PORTS

VERSION = 6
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
TUNNEL_DEPTH = 8
LOGIN_WINDOW = 24              # payload packets of a mail or FTP session that are checked for a password
RESYNC_SPAN = 1 << 26          # how far past a damaged spot the next good record is looked for
RESYNC_STEP = 1 << 20
RESYNC_BLOCK = 1 << 19
RESYNC_RECORD = 1 << 20        # a record bigger than this is not a place to resume at
MAX_WIRE = 1 << 24             # a wire length beyond this is damage, not a packet
QUIC_PACKETS = 16              # datagrams of a QUIC flow that are looked at for its hellos
MAX_QUIC = 4096                # QUIC flows whose hellos are being put together at one time; then start over
FRAG_MAX = 1 << 16             # datagrams whose first fragment is remembered; then start over
FRAG_WAIT = 4096               # fragments that wait for the first one of their datagram
FRAG_TIME = 60.0               # seconds a datagram's fragments may lie apart
WAITING = 0xFFFFFFFF           # in pkt_flow: not known yet
_TL_LIMIT = 1 << 62

(PK0, PK1, BY0, BY1, T0, T1, FL0, FL1, SYN, FIRST, W0, W1, APP, NAME, TLSV, JA3, JA3S, JA4, JA4S,
 JA4H, JA4X, JA4T, JA4TS, ACK0, ACK1, FID, IPA, IPB, MARK, TUN, TA, TB, VLAN, LOG, TID, QN) = range(36)
DAMAGED, LOGIN, SELFSIGNED, FRAGMENTED = 1, 2, 4, 8  # mark bits

_Z12 = b"\x00" * 12
_Z2 = b"\x00\x00"
_VLAN = frozenset((0x8100, 0x88A8, 0x9100, 0x9200))
_RAW_IP = frozenset((12, 14, 101, 228, 229))
_HTTP = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ")
_UDP_TUN = {4789: 1, 8472: 1, 4790: 2, 6081: 3, 2152: 4, 3544: 5, 1701: 6, 6635: 7, 5247: 8}
_IP_TUN = frozenset((4, 41, 47, 97, 137))
_NG_TYPES = (1, 2, 3, 4, 5, 6, 10)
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
        self.damaged = 0
        self.skipped = 0
        # what dissect found besides the flow:
        # (vlan, tunnel, outer src, outer dst, bad, tunnel id + 1, fragment key, it is not the first fragment)
        self.x = None
        self.quics = {}                # flow -> the hellos of its Initial packets, as far as they are known
        self.frags = {}                # datagram -> (flow, direction, time) of its first fragment
        self.wait = {}                 # datagram -> its fragments that came before the first
        self.waiting = 0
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

    def new(self, key, ts, d, a=0, b=0, x=None):
        r = [0, 0, 0, 0, ts, ts, 0, 0, 0, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len(self.recs), a, b,
             0, 0, 0, 0, 0, 0, 0, 0]
        if x is not None:
            r[VLAN] = x[0]
            if x[1] is not None:
                r[TUN] = self.sid("/".join(x[1]))
            if x[2] is not None:
                r[TA] = self.ipid(x[2])
                r[TB] = self.ipid(x[3])
            r[TID] = x[5]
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
        snap = end - off < wlen
        hit = self.dissect(buf, off, end, lt, snap)
        x = self.x
        if x is not None:
            self.x = None
        d = 0
        if type(hit) is str:
            r = self.l2(hit, ts)
            hit = None
        elif x is not None and x[7]:
            # A fragment that is not the first of its datagram has no ports: it goes where the first went.
            e = self.frags.get(x[6])
            if e is None or not -FRAG_TIME <= ts - e[2] <= FRAG_TIME:
                if self.waiting >= FRAG_WAIT:                # the first has not come yet: wait for it
                    self.give_up(next(iter(self.wait)))
                w = self.wait.get(x[6])
                if w is None:
                    w = self.wait[x[6]] = []
                w.append((len(self.pkt_flow), wlen, ts, hit, x))
                self.waiting += 1
                self.pkt_off.append(file_off)
                self.pkt_flow.append(WAITING)
                return
            r, d = e[0], e[1]
            r[MARK] |= FRAGMENTED | DAMAGED if x[4] else FRAGMENTED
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
            if x is not None and x[5]:                       # the same addresses in another tunnel are other hosts
                key += x[5].to_bytes(4, "big")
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
                    r = self.flows[key] = self.new(key, ts, d, ic if d else ia, ia if d else ic, x)
                    if x is not None and x[4]:
                        r[MARK] |= DAMAGED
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
                    r = self.flows[key] = self.new(key, ts, d, r[IPA], r[IPB], x)
                if x is not None and x[4]:
                    r[MARK] |= DAMAGED
            if x is not None and x[6] is not None:           # the first fragment: the others go where it went
                r[MARK] |= FRAGMENTED
                if len(self.frags) >= FRAG_MAX:
                    self.frags.clear()
                self.frags[x[6]] = (r, d, ts)
                w = self.wait.pop(x[6], None)
                if w is not None:                            # ... and so do those that came before it
                    self.waiting -= len(w)
                    for frame, wl, t, _, y in w:
                        r[PK0 + d] += 1
                        r[BY0 + d] += wl
                        if t < r[T0]:
                            r[T0] = t
                        if t > r[T1]:
                            r[T1] = t
                        if y[4]:
                            r[MARK] |= DAMAGED
                        self.pkt_flow[frame] = r[FID]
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
            if pay >= l4 + 20 and pay <= pend:
                n = pend - pay
            else:
                n = 0
                if pay < l4 + 20 or not snap:
                    r[MARK] |= DAMAGED
            if n > 0:
                if r[W0 + d] != 2:
                    seq = (buf[l4 + 4] << 24) | (buf[l4 + 5] << 16) | (buf[l4 + 6] << 8) | buf[l4 + 7]
                    self.payload(r, d, buf, pay, pend, seq, sport, dport)
                if r[LOG]:
                    self.login(r, buf, pay, pend)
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
        elif proto == 17 and end - l4 >= 8 and sport is not _Z2:
            sp = (sport[0] << 8) | sport[1]
            dp = (dport[0] << 8) | dport[1]
            u = l4 + 8
            if sp == 53 or dp == 53:
                self.dns(r, buf, u, pend, 0)
            elif sp == 5353 or dp == 5353:
                self.dns(r, buf, u, pend, 1)
            elif sp == 5355 or dp == 5355:
                self.dns(r, buf, u, pend, 2)
            elif (sp == 67 or sp == 68) and (dp == 67 or dp == 68):
                self.dhcp(r, buf, u, pend)
            elif r[W0 + d] == 0:
                r[W0 + d] = 2
                if sp == 137 or dp == 137:
                    self.nbns(r, buf, u, pend)
                elif not r[APP] and pend > u:
                    r[APP] = detect.udp(bytes(buf[u:min(pend, u + detect.HEAD)]), pend - u, sp, dp)
                    if r[APP] == detect.QUIC:
                        r[QN] = QUIC_PACKETS
            if r[QN]:
                self.quic(r, d, buf, u, pend)

    def give_up(self, fk):
        """The first fragment of this datagram is not coming: its other fragments are a flow without ports."""
        w = self.wait.pop(fk)
        self.waiting -= len(w)
        for frame, wl, t, hit, x in w:
            proto, fam, src, dst = hit[:4]
            a = src + _Z2
            c = dst + _Z2
            d = 0
            if a <= c:
                key = bytes((proto, fam)) + a + c
            else:
                key = bytes((proto, fam)) + c + a
                d = 1
            if x[5]:
                key += x[5].to_bytes(4, "big")
            r = self.flows.get(key)
            if r is None:
                if len(self.recs) >= self.max_flows:
                    r = self.l2("flow limit", t)
                    self.overflow_packets += 1
                    d = 0
                else:
                    ia = self.ipid(bytes((fam,)) + src)
                    ic = self.ipid(bytes((fam,)) + dst)
                    r = self.flows[key] = self.new(key, t, d, ic if d else ia, ia if d else ic, x)
            r[PK0 + d] += 1
            r[BY0 + d] += wl
            if t < r[T0]:
                r[T0] = t
            if t > r[T1]:
                r[T1] = t
            r[MARK] |= FRAGMENTED | DAMAGED if x[4] else FRAGMENTED
            self.pkt_flow[frame] = r[FID]

    # -- link and network layers ---------------------------------------------------------

    def dissect(self, buf, off, end, lt, snap):
        """-> label (str) for non-IP frames, else (proto, fam, src, dst, sport, dport, l4, pend, tcp).

        Tunnels are opened, so the flow is the innermost one; what was around it goes to self.x.
        """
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
            got = self.wlan(buf, w, end)
            if type(got) is str:
                return got
            et, p = got
        else:
            return "Link type %d" % lt

        vlan = tid = 0
        tun = osrc = odst = fk = None
        bad = later = False
        depth = 0
        while True:
            while et != 0x0800 and et != 0x86DD:
                if et in _VLAN:
                    if end - p < 4:
                        return "Truncated frame"
                    if not vlan:
                        vlan = ((buf[p] << 8) | buf[p + 1]) & 0x0FFF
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
                    if tun is None:
                        tun = ["pppoe"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["pppoe"]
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
                    if tun is None:
                        tun = ["mpls"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["mpls"]
                elif et == 0x88E7:                           # provider backbone: I-TAG, then the customer frame
                    if end - p < 18:
                        return "Truncated frame"
                    et = (buf[p + 16] << 8) | buf[p + 17]
                    p += 18
                    if tun is None:                          # the name stops growing, the walk goes on
                        tun = ["pbb"]
                    elif len(tun) < TUNNEL_DEPTH:
                        tun = tun + ["pbb"]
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
                if tot >= ihl and p + tot <= end:
                    pend = p + tot
                else:
                    pend = end
                    if tot and (tot < ihl or not snap):      # 0 is what segmentation offload leaves
                        bad = True
                mf = buf[p + 6] & 0x20
                first = not (((buf[p + 6] & 0x1F) << 8) | buf[p + 7])
                if (mf or not first) and fk is None:         # a fragment: addresses, protocol and id name its datagram
                    fk = b"\x04" + buf[p + 12:p + 20] + buf[p + 9:p + 10] + buf[p + 4:p + 6]
                    later = not first
                l4 = p + ihl
                src = buf[p + 12:p + 16] + _Z12
                dst = buf[p + 16:p + 20] + _Z12
                fam = 4
                if proto == 51 and first and end - l4 >= 12:  # authentication header
                    proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 2) << 2)
            else:
                if end - p < 40:
                    return "IPv6 truncated"
                if buf[p] >> 4 != 6:
                    return "IPv6 malformed"
                proto = buf[p + 6]
                plen = (buf[p + 4] << 8) | buf[p + 5]
                if plen and p + 40 + plen <= end:
                    pend = p + 40 + plen
                else:
                    pend = end
                    if plen and not snap:
                        bad = True
                src = buf[p + 8:p + 24]
                dst = buf[p + 24:p + 40]
                l4 = p + 40
                first = True
                mf = 0
                for _ in range(12):
                    if proto in (0, 43, 60, 135, 139, 140):
                        if end - l4 < 8:
                            break
                        proto, l4 = buf[l4], l4 + ((buf[l4 + 1] + 1) << 3)
                    elif proto == 44:
                        if end - l4 < 8:
                            break
                        fo = (buf[l4 + 2] << 8) | buf[l4 + 3]
                        if fo >> 3:
                            first = False
                        if fo & 1:
                            mf = 1
                        if (fo >> 3 or fo & 1) and fk is None:
                            fk = b"\x06" + src + dst + buf[l4:l4 + 1] + buf[l4 + 4:l4 + 8]
                            later = fo >> 3 != 0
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

            # ---- something inside?
            if proto == 6 or not first:
                break
            if proto == 17:
                if end - l4 < 8:
                    break
                ul = (buf[l4 + 4] << 8) | buf[l4 + 5]
                if ul and (ul < 8 or (l4 + ul > pend and not snap and not mf)):
                    bad = True
                dp = (buf[l4 + 2] << 8) | buf[l4 + 3]
                k = _UDP_TUN.get(dp)
                to = True
                if k is None:
                    k = _UDP_TUN.get((buf[l4] << 8) | buf[l4 + 1])
                    to = False
                    if k is None:
                        break
                if depth >= TUNNEL_DEPTH:
                    break
                got = self.udp_tunnel(k, to, buf, l4 + 8, end)
            elif proto in _IP_TUN:
                if depth >= TUNNEL_DEPTH:
                    break
                got = self.ip_tunnel(proto, fam, buf, l4, end)
            else:
                break
            if got is None:
                break
            if mf:
                snap = True                                  # the first fragment of more: what is inside is cut short
            et2, p2, text = got
            if et2 == 0x0800:                                # an inner header has to look like one
                if end - p2 < 20 or buf[p2] >> 4 != 4 or buf[p2] & 15 < 5:
                    break
                tot = (buf[p2 + 2] << 8) | buf[p2 + 3]
                if tot and not snap and (tot < 20 or tot > end - p2):
                    break
            elif et2 == 0x86DD:
                if end - p2 < 40 or buf[p2] >> 4 != 6:
                    break
                if not snap and ((buf[p2 + 4] << 8) | buf[p2 + 5]) > end - p2 - 40:
                    break
            if osrc is None:
                osrc = bytes((fam,)) + src
                odst = bytes((fam,)) + dst
            if text:
                tun = [text] if tun is None else tun + [text]
                kind, _, num = text.partition(" ")
                if num and (kind == "vxlan" or kind == "geneve" or kind == "gre"):
                    tid = min(int(num) + 1, 0xFFFFFFFF)       # an id both directions share: part of the flow's key
            et = et2
            p = p2
            depth += 1

        if vlan or bad or tun is not None or osrc is not None or fk is not None:
            self.x = (vlan, tun, osrc, odst, bad, tid, fk, later)
        if first and proto in PORT_PROTOCOLS and end - l4 >= 4:
            sport = buf[l4:l4 + 2]
            dport = buf[l4 + 2:l4 + 4]
        else:
            sport = dport = _Z2
        return proto, fam, src, dst, sport, dport, l4, pend, proto == 6 and first and end - l4 >= 20

    @staticmethod
    def wlan(buf, w, end):
        """802.11 frame at w -> (ethertype, payload offset) or a label."""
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
        return (buf[q + 6] << 8) | buf[q + 7], q + 8

    @staticmethod
    def _eth(buf, q, end, text):
        if end - q < 14:
            return None
        return (buf[q + 12] << 8) | buf[q + 13], q + 14, text

    @staticmethod
    def _ppp(buf, q, end, text):
        if end - q >= 2 and buf[q] == 0xFF and buf[q + 1] == 0x03:
            q += 2
        if end - q < 1:
            return None
        pp = buf[q]
        if pp & 1:                                           # compressed protocol field
            q += 1
        else:
            if end - q < 2:
                return None
            pp = (pp << 8) | buf[q + 1]
            q += 2
        if pp == 0x21:
            return 0x0800, q, text
        if pp == 0x57:
            return 0x86DD, q, text
        return None

    def ip_tunnel(self, proto, fam, buf, l4, end):
        """IP protocol that carries frames -> (ethertype, offset, name) or None."""
        if proto == 4:
            return 0x0800, l4, "ipip" if fam == 4 else "4in6"
        if proto == 41:
            return 0x86DD, l4, "6in4" if fam == 4 else "6in6"
        if proto == 97:
            if end - l4 < 2 or buf[l4] >> 4 != 3:
                return None
            return self._eth(buf, l4 + 2, end, "etherip")
        if proto == 137:
            return (0x8847, l4, "") if end - l4 >= 4 else None
        if end - l4 < 4:                                     # GRE
            return None
        g0 = buf[l4]
        g1 = buf[l4 + 1]
        gp = (buf[l4 + 2] << 8) | buf[l4 + 3]
        if g1 & 7 == 0:
            if g0 & 0x40:
                return None
            q = l4 + 4
            if g0 & 0x80:
                q += 4
            text = "gre"
            if g0 & 0x20:
                if end - q < 4:
                    return None
                text = "gre %d" % ((buf[q] << 24) | (buf[q + 1] << 16) | (buf[q + 2] << 8) | buf[q + 3])
                q += 4
            if g0 & 0x10:
                q += 4
            if gp == 0x0800 or gp == 0x86DD or gp == 0x8847 or gp == 0x8848:
                return gp, q, text
            if gp == 0x6558:
                return self._eth(buf, q, end, text)
            if gp == 0x88BE:
                text = "erspan"
                if g0 & 0x10:
                    if end - q < 8:
                        return None
                    text = "erspan %d" % (((buf[q + 2] << 8) | buf[q + 3]) & 0x3FF)
                    q += 8
                return self._eth(buf, q, end, text)
            if gp == 0x22EB:
                if end - q < 12:
                    return None
                text = "erspan %d" % (((buf[q + 2] << 8) | buf[q + 3]) & 0x3FF)
                return self._eth(buf, q + (20 if buf[q + 11] & 1 else 12), end, text)
            if gp == 0x880B:
                return self._ppp(buf, q, end, text)
            return None
        if g1 & 7 == 1 and gp == 0x880B and g0 & 0x20 and g0 & 0x10:          # PPTP
            return self._ppp(buf, l4 + (16 if g1 & 0x80 else 12), end, "pptp")
        return None

    def udp_tunnel(self, k, to, buf, u, end):
        """UDP payload at u on a tunnel port (``to``: it is the destination port) -> like ip_tunnel."""
        m = end - u
        if k <= 3:
            if not to or m < 8:
                return None
            vni = (buf[u + 4] << 16) | (buf[u + 5] << 8) | buf[u + 6]
            if k == 1:                                       # VXLAN
                return self._eth(buf, u + 8, end, "vxlan %d" % vni) if buf[u] & 0x08 else None
            if k == 2:                                       # VXLAN-GPE
                if not buf[u] & 0x08:
                    return None
                nxt = buf[u + 3]
                if nxt == 1:
                    return 0x0800, u + 8, "vxlan %d" % vni
                if nxt == 2:
                    return 0x86DD, u + 8, "vxlan %d" % vni
                return self._eth(buf, u + 8, end, "vxlan %d" % vni) if nxt == 3 else None
            if buf[u] >> 6:                                  # Geneve
                return None
            q = u + 8 + ((buf[u] & 0x3F) << 2)
            gp = (buf[u + 2] << 8) | buf[u + 3]
            if gp == 0x6558:
                return self._eth(buf, q, end, "geneve %d" % vni)
            return (gp, q, "geneve %d" % vni) if gp == 0x0800 or gp == 0x86DD else None
        if k == 4:                                           # GTP-U, a G-PDU
            if m < 8:
                return None
            f = buf[u]
            if f >> 5 != 1 or not f & 0x10 or buf[u + 1] != 0xFF:
                return None
            q = u + 8
            if f & 7:
                q += 4
                if f & 4:
                    if q > end:
                        return None
                    nxt = buf[q - 1]
                    while nxt:
                        if end - q < 4:
                            return None
                        ln = buf[q] << 2
                        if not ln or q + ln > end:
                            return None
                        nxt = buf[q + ln - 1]
                        q += ln
            if q >= end:
                return None
            v = buf[q] >> 4
            if v != 4 and v != 6:
                return None
            teid = (buf[u + 4] << 24) | (buf[u + 5] << 16) | (buf[u + 6] << 8) | buf[u + 7]
            return 0x0800 if v == 4 else 0x86DD, q, "gtp %08x" % teid
        if k == 5:                                           # Teredo: optional authentication and origin
            q = u
            for _ in range(2):
                if end - q < 4 or buf[q]:
                    break
                if buf[q + 1] == 1:
                    q += 13 + buf[q + 2] + buf[q + 3]
                elif buf[q + 1] == 0:
                    q += 8
                else:
                    break
            return 0x86DD, q, "teredo"
        if k == 6:                                           # L2TPv2 data
            if m < 6:
                return None
            f = (buf[u] << 8) | buf[u + 1]
            if f & 0x8000 or f & 0x000F != 2:
                return None
            q = u + 2
            if f & 0x4000:
                q += 2
            if end - q < 4:
                return None
            text = "l2tp %d.%d" % ((buf[q] << 8) | buf[q + 1], (buf[q + 2] << 8) | buf[q + 3])
            q += 4
            if f & 0x0800:
                q += 4
            if f & 0x0200:
                if end - q < 2:
                    return None
                q += 2 + ((buf[q] << 8) | buf[q + 1])
            return self._ppp(buf, q, end, text)
        if k == 7:                                           # MPLS over UDP
            return (0x8847, u, "") if to and m >= 4 else None
        if m < 8 or buf[u] or buf[u + 3] & 0x80:             # CAPWAP data, not DTLS, not a fragment
            return None
        q = u + ((buf[u + 1] >> 3) << 2)
        if buf[u + 2] & 1:                                   # native frame: only 802.11 is known
            if (buf[u + 2] >> 1) & 0x1F != 1:
                return None
            got = self.wlan(buf, q, end)
            return None if type(got) is str else (got[0], got[1], "capwap")
        return self._eth(buf, q, end, "capwap")

    # -- content ------------------------------------------------------------------------

    def payload(self, r, d, buf, pay, pend, seq, sport, dport):
        n = pend - pay
        sk = (r[FID] << 1) | d
        if r[W0 + d] == 0:
            c = buf[pay]
            if c == 0x16 and n >= 6 and buf[pay + 1] == 3 and (buf[pay + 5] == 1 or buf[pay + 5] == 2):
                kind = 1
            elif 65 <= c <= 90 and buf[pay:min(pend, pay + 8)].startswith(_HTTP):
                kind = 2
            else:
                r[W0 + d] = 2
                if n >= 4 and buf[pay:pay + 4] == b"SSH-":
                    r[APP] = 3
                    s = self.ssh.get(r[FID])
                    if s is None:
                        s = self.ssh[r[FID]] = [{}, {}, 0, 0, r[ACK0], r[ACK1], 0, None, None]
                    if buf.find(b"\n", pay, pend) == pend - 1:
                        r[W0 + d] = 3                        # the banner and no more: the key exchange comes next
                        return
                    data = bytearray(buf[pay:pend])          # ... or follows at once, or the banner is not whole
                    if not self.kexinit(s, d, data) and n <= STREAM_CAP:
                        if len(self.streams) >= MAX_STREAMS:  # full of what never ended: start over
                            self.streams.clear()
                        self.streams[sk] = [(seq + n) & 0xFFFFFFFF, data, 3]
                        r[W0 + d] = 1
                    return
                sp = (sport[0] << 8) | sport[1]
                dp = (dport[0] << 8) | dport[1]
                if (sp == 53 or dp == 53) and n >= 14 and ((c << 8) | buf[pay + 1]) == n - 2:
                    self.dns(r, buf, pay + 2, pend, 0)       # DNS over TCP
                    if r[APP]:
                        return                               # (if not, it only looked like it)
                a = detect.tcp(bytes(buf[pay:min(pend, pay + detect.HEAD)]), n, sp, dp)
                if a:
                    if a & detect.LOGIN:
                        r[MARK] |= LOGIN
                    a &= 0xFF
                    # a mail or FTP greeting can be either until the client speaks
                    if not r[APP] or ((a == 5 or a == 6) and (r[APP] == 5 or r[APP] == 6)):
                        r[APP] = a
                        if 5 <= a <= 8:
                            r[LOG] = LOGIN_WINDOW
                return
            if len(self.streams) >= MAX_STREAMS:
                self.streams.clear()
            st = self.streams[sk] = [(seq + n) & 0xFFFFFFFF, bytearray(buf[pay:pend]), kind]
            r[W0 + d] = 1
        elif r[W0 + d] == 3:                                 # an SSH banner went before
            if n >= 4 and buf[pay:pay + 4] == b"SSH-":
                return                                       # ... and comes again
            r[W0 + d] = 2
            data = bytearray(buf[pay:pend])
            if not self.kexinit(self.ssh[r[FID]], d, data, False) and n <= STREAM_CAP:
                if len(self.streams) >= MAX_STREAMS:
                    self.streams.clear()
                self.streams[sk] = [(seq + n) & 0xFFFFFFFF, data, 4]
                r[W0 + d] = 1
            return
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
        if st[2] >= 3:
            done = self.kexinit(self.ssh[r[FID]], d, st[1], st[2] == 3)
        else:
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
                        if fp.self_issued(body[6:6 + cl]):
                            r[MARK] |= SELFSIGNED
                return True
            elif t == 14:
                return True
        return not more

    def http(self, r, data):
        i = data.find(b"\r\n\r\n")
        if i < 0:
            return len(data) > HTTP_CAP
        e = data.find(b"\r\n")
        if data[e - 9:e] == b" RTSP/1.0" or data[e - 8:e] == b" SIP/2.0":
            if r[APP] == 0:
                r[APP] = detect.RTSP if data[e - 9:e] == b" RTSP/1.0" else detect.SIP
            return True
        h = fp.http_request(data[:i])
        if h is not None:
            r[JA4H] = self.sid(h["ja4h"])
            if h["host"] and not r[NAME]:
                r[NAME] = self.sid(h["host"])
            if r[APP] == 0:
                r[APP] = 2
            low = bytes(data[:i]).lower()
            if b"\nauthorization: basic " in low or b"\nproxy-authorization: basic " in low:
                r[MARK] |= LOGIN
        return True

    @staticmethod
    def kexinit(s, d, data, banner=True):
        """SSH bytes of one direction so far, from the banner on or from after it; True when the key
        exchange was read or cannot be.

        HASSH is the MD5 of four of its name lists; which four depends on who sent it, known at the end.
        """
        p = 0
        if banner:
            p = data.find(b"\n") + 1
            if not p:
                return len(data) > 512                       # the banner is one short line
        for _ in range(4):                                   # ignore and debug messages may come first
            if len(data) - p < 6:
                return False
            ln = int.from_bytes(data[p:p + 4], "big")
            if ln < 2 or ln > 35000:
                return True
            if len(data) - p < 4 + ln:
                return False
            kind = data[p + 5]
            stop = p + 4 + ln - data[p + 4]
            if kind == 20:
                q = p + 22                                   # after the cookie
                lists = []
                for _ in range(8):
                    if q + 4 > stop:
                        return True
                    k = int.from_bytes(data[q:q + 4], "big")
                    q += 4
                    if q + k > stop:
                        return True
                    lists.append(bytes(data[q:q + k]))
                    q += k
                s[7 + d] = (hashlib.md5(b";".join((lists[0], lists[2], lists[4], lists[6]))).hexdigest(),
                            hashlib.md5(b";".join((lists[0], lists[3], lists[5], lists[7]))).hexdigest())
                return True
            if kind != 2 and kind != 3 and kind != 4:
                return True
            p += 4 + ln
        return True

    def login(self, r, buf, pay, pend):
        """A password sent in the clear by a mail or FTP client."""
        r[LOG] -= 1
        head = bytes(buf[pay:min(pend, pay + 64)]).upper()
        app = r[APP]
        if app == 6 or app == 7:
            hit = head.startswith(b"PASS ")
        elif app == 5:
            hit = head.startswith(b"AUTH PLAIN") or head.startswith(b"AUTH LOGIN")
        elif app == 8:
            hit = b" LOGIN " in head or b" AUTHENTICATE PLAIN" in head or b" AUTHENTICATE LOGIN" in head
        else:                                                # it became something else, TLS for one
            r[LOG] = 0
            return
        if hit:
            r[MARK] |= LOGIN
            r[LOG] = 0

    def dns(self, r, buf, p, end, mode):
        """mode 0: DNS, 1: mDNS, 2: LLMNR."""
        mdns = mode == 1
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
        r[APP] = 4 if mode == 0 else detect.MDNS if mdns else detect.LLMNR
        text = fp.printable(qname) if qname else ""
        if text and not r[NAME]:
            r[NAME] = self.sid(text)
        if not flags & 0x8000:
            if text and mode == 0:
                if text in self.queries:
                    self.queries[text] += 1
                elif len(self.queries) < MAX_DNS_NAMES:
                    self.queries[text] = 1
            return
        if flags & 0x000F == 3 and text and mode == 0:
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

    def quic(self, r, d, buf, p, end):
        """A datagram of a QUIC flow: its Initial packets can be opened, and the hellos in them say who it is."""
        r[QN] -= 1
        q = self.quics.get(r[FID])
        if q is None:
            if len(self.quics) >= MAX_QUIC:
                self.quics.clear()
            q = self.quics[r[FID]] = quic.Hello()
        for who, body in q.datagram(d, bytes(buf[p:end])):
            if who == 0:
                h = fp.client_hello(body, True)
                if h is not None:
                    r[JA3] = self.sid(h["ja3"])
                    r[JA4] = self.sid(h["ja4"])
                    if h["sni"]:
                        r[NAME] = self.sid(h["sni"])
                    r[TLSV] = 0x0304
            else:
                h = fp.server_hello(body, True)
                if h is not None:
                    r[JA3S] = self.sid(h["ja3s"])
                    r[JA4S] = self.sid(h["ja4s"])
                    r[TLSV] = 0x0304
        if q.done:
            r[QN] = 0
        if not r[QN]:
            del self.quics[r[FID]]

    def nbns(self, r, buf, p, end):
        """NetBIOS name service: the name asked for becomes the flow's name."""
        r[APP] = detect.NBNS
        if r[NAME] or end - p < 12 + 34 or buf[p + 12] != 32 or not ((buf[p + 4] << 8) | buf[p + 5]):
            return
        raw = bytearray()
        q = p + 13
        for i in range(15):
            hi = buf[q + 2 * i] - 0x41
            lo = buf[q + 2 * i + 1] - 0x41
            if not (0 <= hi <= 15 and 0 <= lo <= 15):
                return
            raw.append((hi << 4) | lo)
        text = fp.printable(raw.rstrip(b" \x00"))
        if text:
            r[NAME] = self.sid(text)

    def dhcp(self, r, buf, p, end):
        """The host name a DHCP client gives is a name for its address."""
        if end - p < 240 or buf[p + 236:p + 240] != b"\x63\x82\x53\x63":
            return
        r[APP] = detect.DHCP
        ip = buf[p + 12:p + 16]                              # the address the client already has
        name = b""
        q = p + 240
        while q + 2 <= end:
            code = buf[q]
            if code == 255:
                break
            if code == 0:
                q += 1
                continue
            ln = buf[q + 1]
            q += 2
            if q + ln > end:
                break
            if code == 12:
                name = buf[q:q + ln]
            elif code == 50 and ln == 4:                     # or the one it asks for
                ip = buf[q:q + 4]
            q += ln
        if buf[p] == 1 and name and ip != b"\x00\x00\x00\x00":
            host = fp.hostname(name.rstrip(b"\x00"))
            if host:
                self.add_name(b"\x04" + ip + _Z12, host)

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

    def read_pcap(self, f, head, tick, size):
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
        while True:
            limit = n - hdr
            bad = False
            while pos <= limit:
                sec, frac, incl, wlen = unpack(buf, pos)
                start = pos + hdr
                end = start + incl
                if end > n:
                    bad = incl > max_incl
                    break
                if wlen > MAX_WIRE or (not incl and not sec and not wlen):   # misread header, or zero fill
                    bad = True
                    break
                self.packet(buf, start, end, wlen if wlen >= incl else incl, sec + frac * scale, lt, base + pos)
                pos = end
            if bad:
                at = base + pos
                found = self.resync_pcap(f, at, size, endian, hdr, max_incl, nanos)
                if found < 0:
                    self.truncated = True
                    self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                    break
                self.damaged += 1
                self.skipped += found - at
                f.seek(found)
                buf = f.read(CHUNK)
                base = found
                pos = 0
                n = len(buf)
                continue
            tick(base + pos)
            more = f.read(CHUNK)
            if not more:
                if n - pos >= hdr:                           # the last packet lost its end: keep what is there
                    sec, frac, incl, wlen = unpack(buf, pos)
                    if wlen <= MAX_WIRE:
                        self.packet(buf, pos + hdr, n, wlen if wlen >= incl else incl, sec + frac * scale, lt,
                                    base + pos)
                if n - pos > 0:
                    self.truncated = True
                    self.warnings.append("cut off mid-packet")
                break
            buf = buf[pos:] + more
            base += pos
            pos = 0
            n = len(buf)

    def resync_pcap(self, f, at, size, endian, hdr, max_incl, nanos):
        """Offset of the first record after ``at`` that is followed by two more sane ones, or -1."""
        unpack = struct.Struct(endian + "IIII").unpack_from
        frac_max = 1_000_000_000 if nanos else 1_000_000
        cap = min(max_incl, RESYNC_RECORD)
        top = b"[\\x00-\\x%02x]" % (cap >> 24)
        frac = b"[\\x00-\\x3b]" if nanos else b"\\x00"
        if endian == "<":                                    # cheap test first: the high bytes of three fields
            pat = b"(?s)(?=.{7}" + frac + b".{3}" + top + b".{3}" + top + b")(?!.{8}\\x00{4})"
        else:
            pat = b"(?s)(?=.{4}" + frac + b".{3}" + top + b".{3}" + top + b")(?!.{8}\\x00{4})"
        pat = re.compile(pat)
        slack = 3 * hdr + 2 * cap

        def sane(win, p, ref):
            sec, fr, incl, wlen = unpack(win, p)
            if not 0 < incl <= cap or not incl <= wlen <= cap or fr >= frac_max:
                return -1, 0
            if ref is not None and not ref - 3600 <= sec <= ref + 2592000:
                return -1, 0
            return p + hdr + incl, sec

        lo = at + 1
        stop = min(size, at + 1 + RESYNC_SPAN)
        while lo < stop:
            f.seek(lo)
            win = f.read(RESYNC_STEP + slack)
            m = len(win)
            limit = min(stop - lo, RESYNC_STEP, max(0, m - hdr + 1))
            for hit in pat.finditer(win):                    # (an end given here would hide the bytes after it)
                p = hit.start()
                if p >= limit:
                    break
                q, ref = sane(win, p, None)
                for _ in range(2):                           # two more records, or the end of the file
                    if q < 0 or lo + q == size:
                        break
                    if q + hdr > m:
                        q = -1
                        break
                    q, ref = sane(win, q, ref)
                if q >= 0:
                    return lo + p
            lo += RESYNC_STEP
        return -1

    def read_pcapng(self, f, head, tick, size):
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
                        e = "<"
                    elif bom == b"\x1a\x2b\x3c\x4d":
                        e = ">"
                    else:
                        problem = True
                        break
                    blen = struct.unpack_from(e + "I", buf, pos + 4)[0]
                    if blen < 28 or blen & 3 or blen > MAX_BLOCK:
                        problem = True
                        break
                    if pos + blen > avail:
                        break
                    if buf[pos + blen - 4:pos + blen] != buf[pos + 4:pos + 8]:
                        problem = True
                        break
                    endian = e
                    epb = struct.Struct(endian + "IIIIIII").unpack_from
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
                if buf[pos + blen - 4:pos + blen] != buf[pos + 4:pos + 8]:
                    problem = True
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
                at = base + pos
                found = self.resync_pcapng(f, at, size, endian) if self.sections else -1
                if found < 0:
                    self.truncated = True
                    self.warnings.append("damaged after packet %d" % len(self.pkt_off))
                    break
                self.damaged += 1
                self.skipped += found - at
                f.seek(found)
                buf = f.read(CHUNK)
                base = found
                pos = 0
                avail = len(buf)
                need = 28
                final = problem = False
                continue
            if final:
                if avail - pos > 0:
                    # the last packet lost its end: keep what is there
                    if avail - pos >= 28:
                        btype, blen, iface, t_hi, t_lo, cap, wlen = epb(buf, pos)
                        if btype == 6 and blen >= 32 and iface < len(cur):
                            if cap > blen - 32:
                                cap = blen - 32
                            lt, mult, offs = cur[iface]
                            ts = ((t_hi << 32) | t_lo) * mult + offs
                            self.packet(buf, pos + 28, min(avail, pos + 28 + cap), wlen if wlen >= cap else cap, ts,
                                        lt, base + pos)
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

    def resync_pcapng(self, f, at, size, endian):
        """Offset of the first block after ``at`` that is followed by another sane one, or -1."""
        order = "little" if endian == "<" else "big"
        pat = re.compile(b"(?s)(?=" + b"|".join(
            re.escape(t.to_bytes(4, order)) for t in _NG_TYPES) + b"|\\n\\r\\r\\n)")
        slack = 2 * RESYNC_BLOCK + 16

        def sane(win, p, m, order):
            """-> (end of the block, byte order after it) or (-1, order)."""
            if p + 12 > m:
                return -1, order
            low = 12
            if win[p:p + 4] == b"\n\r\r\n":
                bom = win[p + 8:p + 12]
                if bom != b"\x4d\x3c\x2b\x1a" and bom != b"\x1a\x2b\x3c\x4d":
                    return -1, order
                order = "little" if bom == b"\x4d\x3c\x2b\x1a" else "big"
                low = 28
            elif int.from_bytes(win[p:p + 4], order) not in _NG_TYPES:
                return -1, order
            blen = int.from_bytes(win[p + 4:p + 8], order)
            if blen < low or blen & 3 or blen > RESYNC_BLOCK or p + blen > m \
                    or win[p + blen - 4:p + blen] != win[p + 4:p + 8]:
                return -1, order
            return p + blen, order

        lo = at + 1
        stop = min(size, at + 1 + RESYNC_SPAN)
        while lo < stop:
            f.seek(lo)
            win = f.read(RESYNC_STEP + slack)
            m = len(win)
            limit = min(stop - lo, RESYNC_STEP, m)
            for hit in pat.finditer(win):
                p = hit.start()
                if p >= limit:
                    break
                q, o = sane(win, p, m, order)
                if q >= 0 and (lo + q == size or sane(win, q, m, o)[0] >= 0):
                    return lo + p
            lo += RESYNC_STEP
        return -1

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
        for fk in list(self.wait):                       # fragments whose first one never came
            self.give_up(fk)
        recs = self.recs
        nf = len(recs)
        cols = {name: array(code) for name, code in (
            ("proto", "B"), ("a", "I"), ("b", "I"), ("ap", "H"), ("bp", "H"), ("pka", "Q"), ("pkb", "Q"),
            ("bya", "Q"), ("byb", "Q"), ("t0", "d"), ("t1", "d"), ("fla", "B"), ("flb", "B"), ("syn", "B"),
            ("app", "B"), ("tlsv", "H"), ("name", "I"), ("ja3", "I"), ("ja3s", "I"), ("ja4", "I"),
            ("ja4s", "I"), ("ja4h", "I"), ("ja4x", "I"), ("ja4t", "I"), ("ja4ts", "I"), ("ja4ssh", "I"),
            ("l2", "I"), ("mark", "B"), ("tun", "I"), ("ta", "I"), ("tb", "I"), ("vlan", "H"),
            ("hassh", "I"), ("hasshs", "I"), ("tid", "I"))}
        for r, key in zip(recs, self.keys):
            if not r[IPA]:                      # no addresses: a link-layer pseudo flow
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
            ssh = hassh = hasshs = 0
            if s is not None:
                c, v = (1, 0) if swap else (0, 1)
                ssh = self.sid(fp.ja4ssh(s[c], s[v], s[2 + c], s[2 + v], s[4 + c], s[4 + v]))
                if s[7 + c] is not None:                     # what the client offered, and what the server did
                    hassh = self.sid(s[7 + c][0])
                if s[7 + v] is not None:
                    hasshs = self.sid(s[7 + v][1])
            x, y = (1, 0) if swap else (0, 1)
            cols["proto"].append(proto)
            cols["a"].append(r[IPA + x])
            cols["b"].append(r[IPA + y])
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
            cols["mark"].append(r[MARK])
            cols["tun"].append(r[TUN])
            t = r[FIRST] != x                                # the first packet came from the server side
            cols["ta"].append(r[TB] if t else r[TA])
            cols["tb"].append(r[TA] if t else r[TB])
            cols["vlan"].append(r[VLAN])
            cols["hassh"].append(hassh)
            cols["hasshs"].append(hasshs)
            cols["tid"].append(r[TID])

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

        if self.damaged:
            self.warnings.insert(0, "%d damaged spot%s, %d bytes skipped" % (
                self.damaged, "" if self.damaged == 1 else "s", self.skipped))
        meta = dict(self.meta)
        meta.update(damaged=self.damaged, skipped=self.skipped)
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
            sc.read_pcapng(f, head, tick, size)
        elif len(head) == 24 and head[:4] in _MAGICS:
            sc.read_pcap(f, head, tick, size)
        else:
            raise CaptureError("not a pcap or pcapng file")
    os.makedirs(out, exist_ok=True)
    sc.write(out)
    if progress is not None:
        progress(size, size, len(sc.pkt_off))
