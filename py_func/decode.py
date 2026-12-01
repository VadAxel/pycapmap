"""Single packets on demand: read from the capture, field tree with byte ranges, one-line summary, stream.

A tree node is ``[label, value, offset, length, children]``; offsets are into the frame, so the
app can highlight the bytes behind any field.
"""

from __future__ import annotations

import bisect
import socket
import struct
import threading

from . import detect, engine_py, x509
from . import fingerprint as fp
from .proto import APP_NAMES, APPS, ETHERTYPES, IP_PROTOCOLS, LINKTYPES, service

MAX_FRAME = 1 << 18
_FLAGS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"),
          (0x40, "ECE"), (0x80, "CWR"))
_TCP_OPTS = {0: "EOL", 1: "NOP", 2: "MSS", 3: "Window scale", 4: "SACK permitted", 5: "SACK", 8: "Timestamps",
             28: "User timeout", 30: "MPTCP", 34: "Fast open"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
              41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
_DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_TLS_RECORDS = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "Application data", 24: "Heartbeat"}
_TLS_HS = {0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
           11: "Certificate", 12: "ServerKeyExchange", 13: "CertificateRequest", 14: "ServerHelloDone",
           15: "CertificateVerify", 16: "ClientKeyExchange", 20: "Finished"}
_TLS_VER = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
_TLS_EXT = {0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats",
            13: "signature_algorithms", 16: "alpn", 18: "sct", 21: "padding", 23: "extended_master_secret",
            27: "compress_certificate", 35: "session_ticket", 43: "supported_versions", 45: "psk_key_exchange_modes",
            51: "key_share", 0x4469: "application_settings", 0xFE0D: "encrypted_client_hello",
            0xFF01: "renegotiation_info"}
_ICMP = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}
_ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request",
          129: "Echo reply", 133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
          136: "Neighbor advertisement", 143: "MLDv2 report"}
_HTTP = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ", b"HTTP/")
_TEXT = frozenset(("smtp", "ftp", "pop3", "imap", "irc", "sip", "rtsp", "ssdp", "syslog", "redis", "rsync", "xmpp",
                   "stratum", "git"))
_SSH_MSG = {1: "Disconnect", 2: "Ignore", 5: "Service request", 6: "Service accept", 20: "Key exchange init",
            21: "New keys", 30: "Key exchange (client)", 31: "Key exchange (server)", 32: "Key exchange 32",
            33: "Key exchange 33", 34: "Key exchange 34"}
_SSH_LISTS = ("kex", "host key", "cipher c>s", "cipher s>c", "mac c>s", "mac s>c", "compression c>s",
              "compression s>c", "languages c>s", "languages s>c")
_DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
_DHCP_OPTS = {1: "Subnet mask", 3: "Router", 6: "DNS", 12: "Host name", 15: "Domain", 50: "Requested address",
              51: "Lease", 53: "Type", 54: "Server", 55: "Parameter list", 60: "Vendor class", 61: "Client id",
              81: "FQDN"}
_TUNNELS = {"etherip": "EtherIP", "teredo": "Teredo", "geneve": "Geneve", "ipip": "IP in IP", "6in4": "IPv6 in IPv4",
            "4in6": "IPv4 in IPv6", "6in6": "IPv6 in IPv6", "mpls": "MPLS in IP"}
_SC = engine_py.Scanner(16)                 # for its tunnel rules: the decode must open what the scan opened


def _mac(b):
    return ":".join("%02x" % x for x in b)


def _ip(b):
    return socket.inet_ntoa(bytes(b)) if len(b) == 4 else socket.inet_ntop(socket.AF_INET6, bytes(b))


def _u16(d, p):
    return (d[p] << 8) | d[p + 1]


def _u32(d, p):
    return (d[p] << 24) | (d[p + 1] << 16) | (d[p + 2] << 8) | d[p + 3]


class PacketReader:
    """Random access to frames by file offset."""

    def __init__(self, path, meta):
        self.path = path
        self.meta = meta
        self.lock = threading.Lock()
        self.fh = open(path, "rb")
        self.pcapng = meta["format"] == "pcapng"
        if self.pcapng:
            self.sec_off = [s[0] for s in meta["sections"]]
            self.sec_end = [s[1] for s in meta["sections"]]
            self.sec_if = [[] for _ in meta["sections"]]
            for sec, lt, mult, offs in meta["ifaces"]:
                self.sec_if[sec].append((lt, mult, offs))

    def close(self):
        self.fh.close()

    def read(self, off):
        """-> (ts, wire_len, linktype, bytes)"""
        with self.lock:
            fh = self.fh
            fh.seek(off)
            if not self.pcapng:
                m = self.meta
                sec, frac, incl, wlen = struct.unpack(m["endian"] + "IIII", fh.read(16))
                fh.seek(off + m["hdr"])
                return (sec + frac * (1e-9 if m["nanos"] else 1e-6), max(wlen, incl), m["linktypes"][0],
                        fh.read(min(incl, MAX_FRAME)))
            sec = max(0, bisect.bisect_right(self.sec_off, off) - 1)
            e = self.sec_end[sec]
            ifs = self.sec_if[sec]
            head = fh.read(28)
            btype, blen, a, b, c, cap, wl = struct.unpack(e + "IIIIIII", head)
            if btype == 6:
                lt, mult, offs = ifs[a]
                return ((b << 32 | c) * mult + offs, max(wl, cap), lt, fh.read(min(cap, blen - 32, MAX_FRAME)))
            if btype == 3:                                   # no time of its own
                fh.seek(off + 12)
                return None, a, ifs[0][0], fh.read(min(a, blen - 16, MAX_FRAME))
            ifid, _, t_hi, t_lo, cap, wl = struct.unpack(e + "HHIIII", head[8:])
            lt, mult, offs = ifs[ifid]
            return (t_hi << 32 | t_lo) * mult + offs, max(wl, cap), lt, fh.read(min(cap, blen - 32, MAX_FRAME))


# ---- dissection -----------------------------------------------------------------------------------

class Frame:
    """What the layers of one frame are and where they start."""

    def __init__(self, d, lt, snap=False, app=""):
        self.d = d
        self.lt = lt
        self.snap = snap
        self.app = app                      # what the scan called the flow
        self.depth = 0
        self.tree = []
        self.info = ""
        self.src = self.dst = ""
        self.proto = ""
        self.sport = self.dport = 0
        self.flags = 0
        self.seq = 0
        self.pay = len(d)
        self.end = len(d)
        self.l4 = ""
        try:
            self._link()
        except IndexError:
            self.tree.append(["Truncated", "", len(d), 0, []])

    def _link(self):
        d, lt, n = self.d, self.lt, len(self.d)
        p = 0
        if lt == 1:
            if n < 14:
                return
            et = _u16(d, 12)
            self.src, self.dst = _mac(d[6:12]), _mac(d[0:6])
            self.tree.append(["Ethernet", "%s → %s" % (self.src, self.dst), 0, 14,
                              [["Destination", self.dst, 0, 6, []], ["Source", self.src, 6, 6, []],
                               ["Type", "0x%04x %s" % (et, ETHERTYPES.get(et, "")), 12, 2, []]]])
            p = 14
        elif lt == 113:
            et = _u16(d, 14)
            self.tree.append(["Linux cooked", "", 0, 16, [["Protocol", "0x%04x" % et, 14, 2, []]]])
            p = 16
        elif lt == 276:
            et = _u16(d, 0)
            self.tree.append(["Linux cooked v2", "", 0, 20, [["Protocol", "0x%04x" % et, 0, 2, []]]])
            p = 20
        elif lt in (0, 108):
            self.tree.append(["Loopback", "", 0, 4, []])
            p = 4
            et = 0x0800 if d[4] >> 4 == 4 else 0x86DD
        elif lt in (12, 14, 101, 228, 229):
            et = 0x0800 if d[0] >> 4 == 4 else 0x86DD
        elif lt in (105, 127):
            if lt == 127:
                p = d[2] | (d[3] << 8)
                self.tree.append(["Radiotap", "%d bytes" % p, 0, p, []])
            got = self._wlan(p)
            if got is None:
                return
            et, p = got
        else:
            self.info = LINKTYPES.get(lt, "link type %d" % lt)
            return
        self._ether(et, p)

    def _wlan(self, p):
        d, n = self.d, len(self.d)
        fc0, fc1 = d[p], d[p + 1]
        kind = ("Management", "Control", "Data", "Extension")[(fc0 >> 2) & 3]
        hl = 24 + (6 if fc1 & 3 == 3 else 0) + (2 if fc0 >> 4 & 8 else 0) + (4 if fc0 >> 4 & 8 and fc1 & 0x80 else 0)
        self.tree.append(["802.11", "%s, subtype %d%s" % (kind, fc0 >> 4, ", protected" if fc1 & 0x40 else ""),
                          p, min(hl, n - p), []])
        self.info = "802.11 " + kind
        if kind != "Data" or fc1 & 0x40 or fc0 >> 4 & 4 or bytes(d[p + hl:p + hl + 3]) != b"\xaa\xaa\x03":
            return None
        return _u16(d, p + hl + 6), p + hl + 8

    def _ether(self, et, p):
        """What follows an Ethernet type field: tags and shims, then IP."""
        d, n = self.d, len(self.d)
        while True:
            if et in (0x8100, 0x88A8, 0x9100, 0x9200) and n - p >= 4:
                tci = _u16(d, p)
                et = _u16(d, p + 2)
                self.tree.append(["VLAN", str(tci & 0x0FFF), p, 4,
                                  [["Priority", str(tci >> 13), p, 1, []], ["ID", str(tci & 0x0FFF), p, 2, []],
                                   ["Type", "0x%04x" % et, p + 2, 2, []]]])
                p += 4
            elif et == 0x8864 and n - p >= 8:
                ppp = _u16(d, p + 6)
                self.tree.append(["PPPoE", "session 0x%04x" % _u16(d, p + 2), p, 8, []])
                p += 8
                et = 0x0800 if ppp == 0x21 else 0x86DD if ppp == 0x57 else 0
            elif et in (0x8847, 0x8848):
                start = p
                labels = []
                while n - p >= 4:
                    labels.append(str(_u32(d, p) >> 12))
                    p += 4
                    if d[p - 2] & 1:
                        break
                self.tree.append(["MPLS", " / ".join(labels), start, p - start, []])
                et = 0x0800 if p < n and d[p] >> 4 == 4 else 0x86DD if p < n and d[p] >> 4 == 6 else 0
            elif et == 0x88E7 and n - p >= 18:
                self.tree.append(["PBB", "service %d" % (_u32(d, p) & 0xFFFFFF), p, 18,
                                  [["Destination", _mac(d[p + 4:p + 10]), p + 4, 6, []],
                                   ["Source", _mac(d[p + 10:p + 16]), p + 10, 6, []]]])
                et = _u16(d, p + 16)
                p += 18
            else:
                break
        if et == 0x0800:
            self._ipv4(p)
        elif et == 0x86DD:
            self._ipv6(p)
        elif et == 0x0806:
            self._arp(p)
        else:
            self.proto = ETHERTYPES.get(et, "LLC" if et < 0x0600 else "0x%04x" % et)
            self.info = self.proto
            if n > p:
                self.tree.append(["Data", "%d bytes" % (n - p), p, n - p, []])

    def _tunnel(self, got, start):
        """``got`` is what the scan's tunnel rules returned for the bytes at ``start``: go inside if it holds."""
        d, n = self.d, len(self.d)
        if got is None or self.depth >= engine_py.TUNNEL_DEPTH:
            return False
        et, p, text = got
        if et == 0x0800:
            if n - p < 20 or d[p] >> 4 != 4 or d[p] & 15 < 5:
                return False
            tot = _u16(d, p + 2)
            if tot and not self.snap and (tot < 20 or tot > n - p):
                return False
        elif et == 0x86DD:
            if n - p < 40 or d[p] >> 4 != 6 or (not self.snap and _u16(d, p + 4) > n - p - 40):
                return False
        name, _, ident = (text or "mpls in ip").partition(" ")
        self.tree.append([_TUNNELS.get(name, name.upper()), ident, start, p - start, []])
        self.depth += 1
        self._ether(et, p)
        return True

    def _arp(self, p):
        d = self.d
        if len(d) - p < 28:
            return
        op = _u16(d, p + 6)
        spa, tpa = _ip(d[p + 14:p + 18]), _ip(d[p + 24:p + 28])
        self.proto = "ARP"
        self.info = "who has %s? tell %s" % (tpa, spa) if op == 1 else "%s is at %s" % (spa, _mac(d[p + 8:p + 14]))
        self.tree.append(["ARP", self.info, p, 28, [
            ["Opcode", "%d %s" % (op, {1: "request", 2: "reply"}.get(op, "")), p + 6, 2, []],
            ["Sender MAC", _mac(d[p + 8:p + 14]), p + 8, 6, []], ["Sender IP", spa, p + 14, 4, []],
            ["Target MAC", _mac(d[p + 18:p + 24]), p + 18, 6, []], ["Target IP", tpa, p + 24, 4, []]]])

    def _ipv4(self, p):
        d = self.d
        if len(d) - p < 20:
            return
        ihl = (d[p] & 15) << 2
        tot = _u16(d, p + 2)
        proto = d[p + 9]
        ff = _u16(d, p + 6)
        self.src, self.dst = _ip(d[p + 12:p + 16]), _ip(d[p + 16:p + 20])
        self.end = min(len(d), p + tot) if tot >= ihl else len(d)
        kids = [["Version", str(d[p] >> 4), p, 1, []], ["Header length", "%d bytes" % ihl, p, 1, []],
                ["DSCP / ECN", "%d / %d" % (d[p + 1] >> 2, d[p + 1] & 3), p + 1, 1, []],
                ["Total length", str(tot), p + 2, 2, []], ["Identification", "0x%04x" % _u16(d, p + 4), p + 4, 2, []],
                ["Flags", ("DF " if ff & 0x4000 else "") + ("MF" if ff & 0x2000 else "") or "-", p + 6, 1, []],
                ["Fragment offset", str((ff & 0x1FFF) * 8), p + 6, 2, []], ["TTL", str(d[p + 8]), p + 8, 1, []],
                ["Protocol", "%d %s" % (proto, IP_PROTOCOLS.get(proto, "")), p + 9, 1, []],
                ["Checksum", "0x%04x" % _u16(d, p + 10), p + 10, 2, []],
                ["Source", self.src, p + 12, 4, []], ["Destination", self.dst, p + 16, 4, []]]
        if ihl > 20:
            kids.append(["Options", "%d bytes" % (ihl - 20), p + 20, ihl - 20, []])
        self.tree.append(["IPv4", "%s → %s" % (self.src, self.dst), p, ihl, kids])
        if ff & 0x1FFF:
            self.proto = IP_PROTOCOLS.get(proto, str(proto))
            self.info = "fragment, offset %d" % ((ff & 0x1FFF) * 8)
            return
        q = p + ihl
        if proto == 51 and len(d) - q >= 12:
            ln = (d[q + 1] + 2) << 2
            self.tree.append(["Authentication header", "spi 0x%08x" % _u32(d, q + 4), q, ln, []])
            proto, q = d[q], q + ln
        self._l4(proto, q, 4)

    def _ipv6(self, p):
        d = self.d
        if len(d) - p < 40:
            return
        nh = d[p + 6]
        plen = _u16(d, p + 4)
        self.src, self.dst = _ip(d[p + 8:p + 24]), _ip(d[p + 24:p + 40])
        if plen and p + 40 + plen <= len(d):
            self.end = p + 40 + plen
        self.tree.append(["IPv6", "%s → %s" % (self.src, self.dst), p, 40, [
            ["Traffic class", str((_u16(d, p) >> 4) & 0xFF), p, 2, []],
            ["Flow label", "0x%05x" % (_u32(d, p) & 0xFFFFF), p + 1, 3, []],
            ["Payload length", str(plen), p + 4, 2, []],
            ["Next header", "%d %s" % (nh, IP_PROTOCOLS.get(nh, "")), p + 6, 1, []],
            ["Hop limit", str(d[p + 7]), p + 7, 1, []], ["Source", self.src, p + 8, 16, []],
            ["Destination", self.dst, p + 24, 16, []]]])
        q = p + 40
        for _ in range(12):
            if nh in (0, 43, 60, 135, 139, 140) and len(d) - q >= 8:
                ln = (d[q + 1] + 1) << 3
                self.tree.append(["Extension header", str(nh), q, ln, []])
                nh, q = d[q], q + ln
            elif nh == 51 and len(d) - q >= 8:
                ln = (d[q + 1] + 2) << 2
                self.tree.append(["Authentication header", "spi 0x%08x" % _u32(d, q + 4), q, ln, []])
                nh, q = d[q], q + ln
            elif nh == 44 and len(d) - q >= 8:
                off = _u16(d, q + 2) >> 3
                self.tree.append(["Fragment header", "offset %d" % (off * 8), q, 8, []])
                nh, q = d[q], q + 8
                if off:
                    self.proto = IP_PROTOCOLS.get(nh, str(nh))
                    self.info = "fragment, offset %d" % (off * 8)
                    return
            else:
                break
        self._l4(nh, q, 6)

    def _l4(self, proto, p, fam):
        d, end = self.d, self.end
        self.proto = IP_PROTOCOLS.get(proto, "ip/%d" % proto)
        if proto in engine_py._IP_TUN and self._tunnel(_SC.ip_tunnel(proto, fam, d, p, len(d)), p):
            return
        if proto == 17 and len(d) - p >= 8:
            k = engine_py._UDP_TUN.get(_u16(d, p + 2))
            to = k is not None
            if not to:
                k = engine_py._UDP_TUN.get(_u16(d, p))
            if k is not None:
                mark = len(self.tree)
                self.tree.append(["UDP", "%d → %d" % (_u16(d, p), _u16(d, p + 2)), p, 8, []])
                if self._tunnel(_SC.udp_tunnel(k, to, d, p + 8, len(d)), p + 8):
                    return
                del self.tree[mark:]
        if proto == 6 and end - p >= 20:
            self.l4 = "tcp"
            self.sport, self.dport = _u16(d, p), _u16(d, p + 2)
            self.seq = _u32(d, p + 4)
            ack = _u32(d, p + 8)
            hl = (d[p + 12] >> 4) << 2
            self.flags = fl = d[p + 13]
            names = ",".join(n for bit, n in _FLAGS if fl & bit)
            self.pay = min(end, p + max(hl, 20))
            n = end - self.pay
            kids = [["Source port", str(self.sport), p, 2, []], ["Destination port", str(self.dport), p + 2, 2, []],
                    ["Sequence", str(self.seq), p + 4, 4, []], ["Acknowledgment", str(ack), p + 8, 4, []],
                    ["Header length", "%d bytes" % hl, p + 12, 1, []],
                    ["Flags", "0x%02x %s" % (fl, names), p + 13, 1,
                     [[n_, "1" if fl & bit else "0", p + 13, 1, []] for bit, n_ in _FLAGS]],
                    ["Window", str(_u16(d, p + 14)), p + 14, 2, []],
                    ["Checksum", "0x%04x" % _u16(d, p + 16), p + 16, 2, []],
                    ["Urgent pointer", str(_u16(d, p + 18)), p + 18, 2, []]]
            if hl > 20:
                opts = []
                q, stop = p + 20, min(end, p + hl)
                while q < stop:
                    k = d[q]
                    if k < 2:
                        opts.append([_TCP_OPTS[k], "", q, 1, []])
                        q += 1
                        if k == 0:
                            break
                        continue
                    if q + 1 >= stop or d[q + 1] < 2 or q + d[q + 1] > stop:
                        break
                    ln = d[q + 1]
                    val = bytes(d[q + 2:q + ln])
                    text = str(_u16(val, 0)) if k == 2 and ln == 4 else str(val[0]) if k == 3 and ln == 3 else \
                        "%d, %d" % (_u32(val, 0), _u32(val, 4)) if k == 8 and ln == 10 else val.hex()
                    opts.append([_TCP_OPTS.get(k, "Option %d" % k), text, q, ln, []])
                    q += ln
                kids.append(["Options", "%d bytes" % (hl - 20), p + 20, hl - 20, opts])
                if fl & 0x02:
                    t = fp.ja4t(d, p, end)
                    if t:
                        kids.append(["JA4TS" if fl & 0x10 else "JA4T", t, p + 14, 2, []])
            self.tree.append(["TCP", "%d → %d [%s]" % (self.sport, self.dport, names), p, self.pay - p, kids])
            self.info = "[%s] seq=%d ack=%d win=%d len=%d" % (names, self.seq, ack, _u16(d, p + 14), n)
            if n > 0:
                self._app(self.pay, True)
        elif proto == 17 and end - p >= 8:
            self.l4 = "udp"
            self.sport, self.dport = _u16(d, p), _u16(d, p + 2)
            self.pay = p + 8
            self.tree.append(["UDP", "%d → %d" % (self.sport, self.dport), p, 8, [
                ["Source port", str(self.sport), p, 2, []], ["Destination port", str(self.dport), p + 2, 2, []],
                ["Length", str(_u16(d, p + 4)), p + 4, 2, []], ["Checksum", "0x%04x" % _u16(d, p + 6), p + 6, 2, []]]])
            self.info = "len=%d" % (end - self.pay)
            if end > self.pay:
                self._app(self.pay, False)
        elif proto in (1, 58) and end - p >= 4:
            t, c = d[p], d[p + 1]
            name = (_ICMP if proto == 1 else _ICMP6).get(t, "type %d" % t)
            self.info = name + (" code %d" % c if c else "")
            self.pay = p + 4
            self.tree.append([self.proto, self.info, p, end - p, [
                ["Type", "%d %s" % (t, name), p, 1, []], ["Code", str(c), p + 1, 1, []],
                ["Checksum", "0x%04x" % _u16(d, p + 2), p + 2, 2, []]]])
        elif end > p:
            self.pay = p
            self.tree.append(["Data", "%d bytes" % (end - p), p, end - p, []])

    def _app(self, p, tcp):
        d, end = self.d, self.end
        ports = (self.sport, self.dport)
        app = self.app
        try:
            if not tcp and (53 in ports or 5353 in ports or 5355 in ports) and end - p >= 12:
                return self._dns(p)
            if tcp and d[p] in (20, 21, 22, 23) and end - p >= 5 and d[p + 1] == 3 and d[p + 2] <= 4:
                return self._tls(p)
            if tcp and bytes(d[p:p + 8]).startswith(_HTTP):
                self._http(p)
                if app in ("rtsp", "sip"):
                    self.proto = APP_NAMES[app]
                return
            if not app:
                head = bytes(d[p:min(end, p + detect.HEAD)])
                app = APPS[(detect.tcp if tcp else detect.udp)(head, end - p, self.sport, self.dport) & 0xFF]
            if tcp and (app == "ssh" or bytes(d[p:p + 4]) == b"SSH-"):
                return self._ssh(p)
            if tcp and app == "dns" and end - p >= 14:
                return self._dns(p + 2)
            if app == "dhcp" and end - p >= 240:
                return self._dhcp(p)
            if app == "ntp" and end - p >= 48:
                return self._ntp(p)
            if app == "snmp":
                return self._snmp(p)
            if app == "quic":
                return self._quic(p)
            if app == "nbns" and end - p >= 50 and d[p + 12] == 32:
                raw = bytes(((d[p + 13 + 2 * i] - 0x41) << 4 | (d[p + 14 + 2 * i] - 0x41)) & 0xFF for i in range(16))
                self.proto = "NBNS"
                self.info = "%s <%02x>" % (fp.printable(raw[:15].rstrip()), raw[15])
                self.tree.append(["NetBIOS name", self.info, p, end - p, [["Name", self.info, p + 13, 32, []]]])
                return
            if app in _TEXT or (app == "telnet" and d[p] != 0xFF):
                return self._text(p, APP_NAMES.get(app, app))
        except (IndexError, struct.error, ValueError):
            pass
        name = APP_NAMES.get(app) or service(6 if tcp else 17, self.dport) or service(6 if tcp else 17, self.sport)
        if app:
            self.proto = APP_NAMES[app]
        self.tree.append([name or "Data", "%d bytes" % (end - p), p, end - p, []])

    def _text(self, p, name):
        """A line protocol: one node per line."""
        d, end = self.d, self.end
        raw = bytes(d[p:end])
        if sum(1 for c in raw[:64] if 32 <= c < 127 or c in (9, 10, 13)) * 10 < min(len(raw), 64) * 8:
            self.proto = name
            self.tree.append([name, "%d bytes" % (end - p), p, end - p, []])
            return
        kids = []
        q = p
        for line in raw.split(b"\n")[:60]:
            text = line.rstrip(b"\r").decode("latin-1")
            if text:
                kids.append(["Line", "".join(c if c.isprintable() else "." for c in text)[:400], q, len(line), []])
            q += len(line) + 1
        self.proto = name
        self.info = kids[0][1][:120] if kids else ""
        self.tree.append([name, self.info, p, end - p, kids])

    def _ssh(self, p):
        d, end = self.d, self.end
        self.proto = "SSH"
        if bytes(d[p:p + 4]) == b"SSH-":
            line = bytes(d[p:end]).split(b"\n")[0].strip().decode("latin-1")
            self.info = line
            self.tree.append(["SSH", line, p, end - p, [["Banner", line, p, len(line), []]]])
            return
        ln = _u32(d, p) if end - p >= 6 else 0
        if not 2 <= ln <= 35000 or d[p + 4] >= ln or d[p + 5] not in _SSH_MSG:
            self.info = "encrypted, %d bytes" % (end - p)
            self.tree.append(["SSH", self.info, p, end - p, []])
            return
        msg = d[p + 5]
        self.info = _SSH_MSG[msg]
        kids = [["Packet length", str(ln), p, 4, []], ["Padding", str(d[p + 4]), p + 4, 1, []],
                ["Message", "%d %s" % (msg, _SSH_MSG[msg]), p + 5, 1, []]]
        q = p + 6
        if msg == 20:
            kids.append(["Cookie", bytes(d[q:q + 16]).hex(), q, 16, []])
            q += 16
            for name in _SSH_LISTS:
                if q + 4 > end:
                    break
                n = _u32(d, q)
                kids.append([name, bytes(d[q + 4:min(end, q + 4 + n)]).decode("latin-1"), q, 4 + n, []])
                q += 4 + n
        elif msg in (31, 33) and q + 4 <= end:
            n = _u32(d, q)
            blob = bytes(d[q + 4:min(end, q + 4 + n)])
            kind = blob[4:4 + _u32(blob, 0)].decode("latin-1") if len(blob) >= 4 else ""
            kids.append(["Host key", kind, q, 4 + n, []])
        self.tree.append(["SSH", self.info, p, end - p, kids])

    def _dhcp(self, p):
        d, end = self.d, self.end
        self.proto = "DHCP"
        kids = [["Op", "request" if d[p] == 1 else "reply", p, 1, []],
                ["Transaction", "0x%08x" % _u32(d, p + 4), p + 4, 4, []],
                ["Client address", _ip(d[p + 12:p + 16]), p + 12, 4, []],
                ["Your address", _ip(d[p + 16:p + 20]), p + 16, 4, []],
                ["Client MAC", _mac(d[p + 28:p + 34]), p + 28, 6, []]]
        kind = ""
        host = ""
        q = p + 240
        while q + 2 <= end and d[q] != 255:
            if d[q] == 0:
                q += 1
                continue
            code, ln = d[q], d[q + 1]
            val = bytes(d[q + 2:q + 2 + ln])
            if code == 53 and ln:
                text = kind = _DHCP_TYPES.get(val[0], str(val[0]))
            elif code in (1, 3, 6, 50, 54) and ln % 4 == 0:
                text = ", ".join(_ip(val[i:i + 4]) for i in range(0, ln, 4))
            elif code in (12, 15, 60):
                text = fp.printable(val)
                if code == 12:
                    host = text
            elif code == 51 and ln == 4:
                text = "%d s" % _u32(val, 0)
            elif code == 55:
                text = " ".join(str(x) for x in val)
            else:
                text = val.hex()
            kids.append([_DHCP_OPTS.get(code, "Option %d" % code), text, q, 2 + ln, []])
            q += 2 + ln
        self.info = " ".join(x for x in (kind, host) if x)
        self.tree.append(["DHCP", self.info, p, end - p, kids])

    def _ntp(self, p):
        d = self.d
        mode = ("reserved", "symmetric active", "symmetric passive", "client", "server", "broadcast", "control",
                "private")[d[p] & 7]
        self.proto = "NTP"
        self.info = "v%d %s, stratum %d" % ((d[p] >> 3) & 7, mode, d[p + 1])
        ref = bytes(d[p + 12:p + 16])
        self.tree.append(["NTP", self.info, p, self.end - p, [
            ["Version", str((d[p] >> 3) & 7), p, 1, []], ["Mode", mode, p, 1, []],
            ["Stratum", str(d[p + 1]), p + 1, 1, []],
            ["Reference", fp.printable(ref) if d[p + 1] < 2 else _ip(ref), p + 12, 4, []]]])

    def _snmp(self, p):
        d, end = self.d, self.end
        h = p + 2 + (d[p + 1] & 0x7F if d[p + 1] & 0x80 else 0)
        ver = d[h + 2]
        self.proto = "SNMP"
        kids = [["Version", {0: "1", 1: "2c", 3: "3"}.get(ver, str(ver)), h, 3, []]]
        if d[h + 3] == 4:
            ln = d[h + 4]
            kids.append(["Community", fp.printable(d[h + 5:h + 5 + ln]), h + 3, 2 + ln, []])
            self.info = "v%s community %s" % (kids[0][1], kids[1][1])
        else:
            self.info = "v3"
        self.tree.append(["SNMP", self.info, p, end - p, kids])

    def _quic(self, p):
        d, end = self.d, self.end
        self.proto = "QUIC"
        if not d[p] & 0x80:
            self.info = "short header, %d bytes" % (end - p)
            self.tree.append(["QUIC", self.info, p, end - p, []])
            return
        ver = _u32(d, p + 1)
        dl = d[p + 5]
        sl = d[p + 6 + dl]
        kind = ("Initial", "0-RTT", "Handshake", "Retry")[(d[p] >> 4) & 3]
        self.info = "%s, version %s" % (kind, {1: "1", 0x6B3343CF: "2"}.get(ver, "0x%08x" % ver))
        self.tree.append(["QUIC", self.info, p, end - p, [
            ["Type", kind, p, 1, []], ["Version", "0x%08x" % ver, p + 1, 4, []],
            ["Destination ID", bytes(d[p + 6:p + 6 + dl]).hex(), p + 5, 1 + dl, []],
            ["Source ID", bytes(d[p + 7 + dl:p + 7 + dl + sl]).hex(), p + 6 + dl, 1 + sl, []]]])

    def _dns_name(self, pos, base):
        d, end = self.d, self.end
        labels, nxt, jumps = [], -1, 0
        while pos < end:
            ln = d[pos]
            if ln == 0:
                pos += 1
                break
            if ln & 0xC0 == 0xC0:
                if nxt < 0:
                    nxt = pos + 2
                pos = base + (((ln & 0x3F) << 8) | d[pos + 1])
                jumps += 1
                if jumps > 16:
                    break
                continue
            labels.append(fp.printable(d[pos + 1:pos + 1 + ln]))
            pos += 1 + ln
        return ".".join(labels) or ".", (nxt if nxt >= 0 else pos)

    def _dns(self, p):
        d, end = self.d, self.end
        flags = _u16(d, p + 2)
        counts = [_u16(d, p + 4 + 2 * i) for i in range(4)]
        kids = [["ID", "0x%04x" % _u16(d, p), p, 2, []],
                ["Flags", "0x%04x %s %s" % (flags, "response" if flags & 0x8000 else "query",
                                             _DNS_RCODES.get(flags & 15, str(flags & 15))), p + 2, 2, []],
                ["Questions", str(counts[0]), p + 4, 2, []], ["Answers", str(counts[1]), p + 6, 2, []],
                ["Authority", str(counts[2]), p + 8, 2, []], ["Additional", str(counts[3]), p + 10, 2, []]]
        pos = p + 12
        first = ""
        answers = []
        for _ in range(min(counts[0], 16)):
            start = pos
            name, pos = self._dns_name(pos, p)
            t = _u16(d, pos)
            pos += 4
            first = first or "%s %s" % (_DNS_TYPES.get(t, str(t)), name)
            kids.append(["Question", "%s %s" % (_DNS_TYPES.get(t, str(t)), name), start, pos - start, []])
        for _ in range(min(sum(counts[1:]), 64)):
            if pos + 10 > end:
                break
            start = pos
            name, pos = self._dns_name(pos, p)
            t, ln = _u16(d, pos), _u16(d, pos + 8)
            rd = pos + 10
            if t in (1, 28) and ln in (4, 16):
                val = _ip(d[rd:rd + ln])
            elif t in (2, 5, 12):
                val = self._dns_name(rd, p)[0]
            else:
                val = "%d bytes" % ln
            answers.append(val)
            kids.append(["Record", "%s %s %s ttl=%d" % (name, _DNS_TYPES.get(t, str(t)), val, _u32(d, pos + 4)),
                         start, rd + ln - start, []])
            pos = rd + ln
        self.proto = "mDNS" if 5353 in (self.sport, self.dport) else "DNS"
        if flags & 0x8000:
            self.info = "%s → %s" % (first, ", ".join(answers[:3]) or _DNS_RCODES.get(flags & 15, "?"))
        else:
            self.info = first
        self.tree.append([self.proto, self.info, p, end - p, kids])

    def _tls(self, p):
        d, end = self.d, self.end
        self.proto = "TLS"
        infos = []
        while end - p >= 5 and d[p] in _TLS_RECORDS and d[p + 1] == 3:
            ln = _u16(d, p + 3)
            rec_end = min(end, p + 5 + ln)
            kids = [["Type", "%d %s" % (d[p], _TLS_RECORDS[d[p]]), p, 1, []],
                    ["Version", _TLS_VER.get(_u16(d, p + 1), "0x%04x" % _u16(d, p + 1)), p + 1, 2, []],
                    ["Length", str(ln), p + 3, 2, []]]
            label = _TLS_RECORDS[d[p]]
            if d[p] == 22 and rec_end - p >= 9:
                q = p + 5
                while rec_end - q >= 4:
                    t = d[q]
                    hl = (d[q + 1] << 16) | _u16(d, q + 2)
                    name = _TLS_HS.get(t)
                    if name is None:
                        kids.append(["Encrypted handshake", "%d bytes" % (rec_end - q), q, rec_end - q, []])
                        label = "Encrypted handshake"
                        break
                    body = bytes(d[q + 4:min(rec_end, q + 4 + hl)])
                    kids.append([name, "%d bytes" % hl, q, min(rec_end - q, 4 + hl), self._hello(t, body, q + 4)])
                    label = name
                    infos.append(name)
                    q += 4 + hl
            elif d[p] == 21 and rec_end - p >= 7:
                kids.append(["Alert", "level %d, description %d" % (d[p + 5], d[p + 6]), p + 5, 2, []])
            if d[p] != 22:
                infos.append(label)
            self.tree.append(["TLS record", label, p, rec_end - p, kids])
            p += 5 + ln
        self.info = ", ".join(infos[:4])

    def _hello(self, kind, body, base):
        """Children for a hello or a certificate chain (other handshake messages get none)."""
        if kind == 11 and len(body) >= 3:
            out = []
            p, stop = 3, min(len(body), 3 + int.from_bytes(body[0:3], "big"))
            while p + 3 <= stop and len(out) < 16:
                ln = int.from_bytes(body[p:p + 3], "big")
                c = x509.parse(body[p + 3:p + 3 + ln])
                if c:
                    at = base + p + 3
                    out.append(["Certificate", c["cn"], at, ln, [
                        ["Subject", c["subject"], at, ln, []], ["Issuer", c["issuer"], at, ln, []],
                        ["Valid", "%s – %s" % (c["not_before"], c["not_after"]), at, ln, []],
                        ["Names", ", ".join(c["san"]) or "-", at, ln, []], ["Key", c["key"], at, ln, []],
                        ["Signature", c["signature"], at, ln, []], ["SHA-256", c["sha256"], at, ln, []],
                        ["JA4X", fp.ja4x(c["der"]), at, ln, []]]])
                p += 3 + ln
            return out
        if kind not in (1, 2) or len(body) < 35:
            return []
        out = [["Version", _TLS_VER.get(_u16(body, 0), "0x%04x" % _u16(body, 0)), base, 2, []],
               ["Random", body[2:34].hex(), base + 2, 32, []]]
        p = 35 + body[34]
        out.append(["Session ID", body[35:p].hex() or "-", base + 34, 1 + body[34], []])
        try:
            if kind == 1:
                cl = _u16(body, p)
                out.append(["Cipher suites", " ".join("%04x" % _u16(body, i) for i in range(p + 2, p + 2 + cl, 2)),
                            base + p, 2 + cl, []])
                p += 2 + cl
                p += 1 + body[p]
                h = fp.client_hello(body)
            else:
                out.append(["Cipher suite", "%04x" % _u16(body, p), base + p, 2, []])
                p += 3
                h = fp.server_hello(body)
            if p + 2 <= len(body):
                stop = min(len(body), p + 2 + _u16(body, p))
                p += 2
                while p + 4 <= stop:
                    t, ln = _u16(body, p), _u16(body, p + 2)
                    val = body[p + 4:p + 4 + ln]
                    if t == 0 and ln >= 5:
                        text = fp.printable(val[5:5 + _u16(val, 3)])
                    elif t == 16 and ln >= 3:
                        parts, q = [], 2
                        while q < len(val):
                            parts.append(fp.printable(val[q + 1:q + 1 + val[q]]))
                            q += 1 + val[q]
                        text = ", ".join(parts)
                    elif t == 43:
                        vs = [val[i:i + 2] for i in range(1 if kind == 1 else 0, len(val) - 1, 2)]
                        text = ", ".join(_TLS_VER.get(_u16(v, 0), v.hex()) for v in vs)
                    else:
                        text = val.hex() if ln <= 24 else "%d bytes" % ln
                    out.append(["%s (%d)" % (_TLS_EXT.get(t, "extension"), t), text, base + p, 4 + ln, []])
                    p += 4 + ln
            if h:
                for key in ("ja3", "ja3_raw", "ja4", "ja4_raw", "ja3s", "ja3s_raw", "ja4s", "ja4s_raw"):
                    if key in h:
                        out.append([key.upper().replace("_RAW", " string"), h[key], base, len(body), []])
        except IndexError:
            pass
        return out

    def _http(self, p):
        d, end = self.d, self.end
        head = bytes(d[p:end]).split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
        self.proto = "HTTP"
        self.info = lines[0].decode("latin-1")[:120]
        kids = []
        q = p
        for line in lines:
            kids.append([line.split(b":", 1)[0].decode("latin-1") if b":" in line and q > p else "Line",
                         line.decode("latin-1")[:400], q, len(line), []])
            q += len(line) + 2
        h = fp.http_request(head)
        if h and not head.startswith(b"HTTP/"):
            kids.append(["JA4H", h["ja4h"], p, len(head), []])
            kids.append(["JA4H string", h["ja4h_raw"], p, len(head), []])
        self.tree.append(["HTTP", self.info, p, min(end - p, len(head) + 4), kids])
        if end - p > len(head) + 4:
            self.tree.append(["Body", "%d bytes" % (end - p - len(head) - 4), p + len(head) + 4,
                              end - p - len(head) - 4, []])


def _app_of(session, flow):
    a = session.store.app[flow]
    return APPS[a] if a < len(APPS) else ""


def packet_rows(session, reader, flow, offset=0, limit=200, marks=None):
    """Packet list for one flow: [frame, ts, from_client, wire_len, proto, info, search hits]."""
    s = session.store
    frames = s.frames(flow, offset, limit)
    client = session.ip_text[s.a[flow]]
    cport = s.ap[flow]
    app = _app_of(session, flow)
    rows = []
    for n, off in zip(frames, s.offsets(frames)):
        ts, wlen, lt, data = reader.read(off)
        f = Frame(data, lt, len(data) < wlen, app)
        up = f.src == client and (not f.l4 or f.sport == cport or not cport) if client else True
        rows.append([n, s.t0[flow] if ts is None else ts, up, wlen, f.proto, f.info, len(marks.get(n, ())) if marks else 0])
    out = {"total": s.flow_ix[flow + 1] - s.flow_ix[flow], "rows": rows}
    if marks:                                                # where in the flow the first hit is
        out["first"] = bisect.bisect_left(s.frames(flow), min(marks))
    return out


def hit_rows(session, reader, hits):
    """The list of search hits: [frame, ts, client, server, offset, length, began earlier, before, match, after, flow]."""
    s = session.store

    def shown(raw):
        return "".join(chr(c) if 32 <= c < 127 else "." for c in raw)

    rows = []
    for (frame, off, ln, split, flow), pos in zip(hits, s.offsets([h[0] for h in hits])):
        ts, _, _, data = reader.read(pos)
        raw = bytes(data)
        rows.append([frame, s.t0[flow] if ts is None else ts, session.ip_text[s.a[flow]], session.ip_text[s.b[flow]], off, ln,
                     bool(split), shown(raw[max(0, off - 16):off]), shown(raw[off:off + min(ln, 64)]),
                     shown(raw[off + ln:off + ln + 24]), flow])
    return rows


def packet(session, reader, frame):
    s = session.store
    ts, wlen, lt, data = reader.read(s.offsets([frame])[0])
    flow = s.flow_of(frame)
    f = Frame(data, lt, len(data) < wlen, _app_of(session, flow))
    return {"frame": frame, "ts": s.t0[flow] if ts is None else ts, "wire": wlen, "captured": len(data), "linktype": LINKTYPES.get(lt, str(lt)),
            "hex": bytes(data).hex(), "tree": f.tree}


def stream(session, reader, flow, limit=262144, raw=False):
    """Payload of a flow as alternating chunks: [[from_client, hex], ...] (TCP is put back in order).
    With keys for it, a TLS session is shown as what was said inside, unless ``raw``."""
    from . import extract
    t = extract.read(session, reader, flow, limit)
    tls = None
    if not raw:
        t, r = extract.clear(session, reader, flow, limit, t)
        if r is not None:
            tls = {"ok": r.ok, "why": r.why, "version": r.version_name, "suite": r.suite_name, "alpn": r.alpn}
    elif len(getattr(session, "keys", None) or ()):
        tls = {"ok": False, "why": "", "version": "", "suite": "", "alpn": "", "raw": True}
    chunks = []
    total = 0
    for side, body in t.chunks:
        body = bytes(body[:limit - total])
        total += len(body)
        chunks.append([side == 0, body.hex()])
        if total >= limit:
            break
    out = {"chunks": chunks, "bytes": total, "cut": t.cut or total < t.bytes, "lost": t.lost}
    if tls is not None:
        out["tls"] = tls
    return out
