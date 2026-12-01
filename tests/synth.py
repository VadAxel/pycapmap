"""Synthetic capture generator used by the tests and for demo captures.

It writes real pcap / pcapng files (readable by tcpdump and Wireshark) and
keeps its own tally of what it wrote, so the reader can be checked against an
exact ground truth.  Run it directly to create a demo capture:

    python -m tests.synth demo.pcap --packets 2000000
"""

from __future__ import annotations

import gzip
import ipaddress
import random
import struct
import sys


def mac(n):
    return struct.pack("!HI", 0x0200, n & 0xFFFFFFFF)


def ip4(s):
    return ipaddress.IPv4Address(s).packed


def ip6(s):
    return ipaddress.IPv6Address(s).packed


# ---------------------------------------------------------------------------
# frame builders
# ---------------------------------------------------------------------------

def eth(payload, ethertype=0x0800, src=mac(1), dst=mac(2), vlan=None):
    tags = b""
    for vid in (vlan or ()):
        tags += struct.pack("!HH", 0x8100, vid)
    return dst + src + tags + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload, frag=0x4000, ident=0, options=b""):
    ihl = 5 + len(options) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, 20 + len(options) + len(payload),
                      ident, frag, 64, proto, 0, src, dst)
    return hdr + options + payload


def ipv6(src, dst, nh, payload, ext=b""):
    return struct.pack("!IHBB16s16s", 0x60000000, len(ext) + len(payload), nh, 64, src, dst) + ext + payload


def tcp(sport, dport, flags, payload=b"", seq=1, ack=1, options=b""):
    off = 5 + len(options) // 4
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, 65535, 0, 0) + options + payload


def udp(sport, dport, payload=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(name, qid=0x1234, qtype=1):
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(name, addrs, qid=0x1234, cname=None, rcode=0):
    """Answer for ``name``; uses compression pointers like real servers do."""
    q = dns_name(name) + struct.pack("!HH", 1, 1)
    answers = b""
    count = 0
    owner = b"\xc0\x0c"                                    # pointer to the question name
    if cname:
        target = dns_name(cname)
        answers += owner + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
        owner = struct.pack("!H", 0xC000 | (12 + len(q) + 12))   # pointer to the CNAME target
        count += 1
    for a in addrs:
        rtype = 1 if len(a) == 4 else 28
        answers += owner + struct.pack("!HHIH", rtype, 1, 60, len(a)) + a
        count += 1
    return struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, count, 0, 0) + q + answers


def mdns_announce(hostname, addr):
    """mDNS response carrying the A record in the additional section."""
    name = dns_name(hostname)
    ptr = dns_name("_services._dns-sd._udp.local")
    rtype = 1 if len(addr) == 4 else 28
    return (struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 1)
            + ptr + struct.pack("!HHIH", 12, 1, 120, len(name)) + name
            + name + struct.pack("!HHIH", rtype, 0x8001, 120, len(addr)) + addr)


def _ext(kind, data=b""):
    return struct.pack("!HH", kind, len(data)) + data


def _u16list(values, width=2):
    body = b"".join(struct.pack("!H", v) for v in values)
    return (struct.pack("!H", len(body)) if width == 2 else bytes([len(body)])) + body


# TCP SYN options: (window, option bytes)
_SYN_WIN11 = (64240, bytes([2, 4, 5, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2]))
_SYN_LINUX = (64240, bytes([2, 4, 5, 0xB4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7]))
_SYN_MAC = (65535, bytes([2, 4, 5, 0xB4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0]))
_SYN_BARE = (1024, bytes([2, 4, 5, 0xB4]))

PROFILES = [
    {"name": "chrome", "grease": True, "alpn": [b"h2", b"http/1.1"], "versions": [0x0304, 0x0303], "syn": _SYN_WIN11,
     "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C,
                 0x009D, 0x002F, 0x0035],
     "groups": [0x001D, 0x0017, 0x0018], "sigs": [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
     "more": [0x001B, 0x0033, 0x4469, 0x0017, 0x002D, 0x0005, 0x0023, 0x0012, 0xFF01, 0x0015]},
    {"name": "firefox", "grease": False, "alpn": [b"h2", b"http/1.1"], "versions": [0x0304, 0x0303], "syn": _SYN_LINUX,
     "ciphers": [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0xC00A, 0xC009, 0xC013,
                 0xC014, 0x009C, 0x009D, 0x002F, 0x0035],
     "groups": [0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101], "sigs": [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806],
     "more": [0x0017, 0xFF01, 0x0023, 0x0005, 0x0022, 0x0033, 0x002D, 0x001C]},
    {"name": "curl", "grease": False, "alpn": [b"http/1.1"], "versions": [0x0304, 0x0303], "syn": _SYN_MAC,
     "ciphers": [0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0x009F, 0xCCA9, 0xCCA8, 0xCCAA, 0xC02B, 0xC02F, 0x009E],
     "groups": [0x001D, 0x0017, 0x001E, 0x0019, 0x0018], "sigs": [0x0403, 0x0503, 0x0603, 0x0807, 0x0808],
     "more": [0x0016, 0x0017, 0x002D, 0x0033]},
    {"name": "old-tls12", "grease": False, "alpn": [], "versions": [], "syn": _SYN_WIN11,
     "ciphers": [0xC02F, 0xC030, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A], "groups": [0x0017, 0x0018],
     "sigs": [0x0401, 0x0501, 0x0201], "more": [0xFF01]},
    {"name": "implant", "grease": False, "alpn": [], "versions": [0x0303], "syn": _SYN_BARE, "sni": False,
     "ciphers": [0xC02F, 0x009C, 0x0035], "groups": [0x0017], "sigs": [0x0401], "more": []},
]


def tls_client_hello(sni, pad=0, profile=None):
    """A ClientHello.  ``pad`` bytes of padding go *before* the SNI."""
    pr = profile or PROFILES[3]
    exts = b""
    if pr["grease"]:
        exts += _ext(0x2A2A)
    if pad:
        exts += _ext(21, b"\x00" * pad)
    if sni and pr.get("sni", True):
        host = sni.encode()
        exts += _ext(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
    exts += _ext(10, _u16list(([0x3A3A] if pr["grease"] else []) + pr["groups"]))
    exts += _ext(11, b"\x01\x00")
    exts += _ext(13, _u16list(pr["sigs"]))
    if pr["alpn"]:
        body = b"".join(bytes([len(x)]) + x for x in pr["alpn"])
        exts += _ext(16, struct.pack("!H", len(body)) + body)
    if pr["versions"]:
        exts += _ext(43, _u16list(([0x1A1A] if pr["grease"] else []) + pr["versions"], width=1))
    for kind in pr["more"]:
        exts += _ext(kind)
    ciphers = _u16list(([0x0A0A] if pr["grease"] else []) + pr["ciphers"])
    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32) + ciphers + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _der(tag, body):
    n = len(body)
    if n < 128:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def _name(pairs):
    return _der(0x30, b"".join(_der(0x31, _der(0x30, _der(0x06, bytes.fromhex(oid)) + _der(0x0C, v.encode())))
                               for oid, v in pairs))


def certificate(cn, issuer="Synth CA", self_signed=False):
    """A structurally valid X.509 certificate (the signature is filler)."""
    sig = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01010b")) + b"\x05\x00")
    subject = _name([("550406", "SE"), ("55040a", "trawl"), ("550403", cn)])
    issuer_name = subject if self_signed else _name([("550406", "US"), ("55040a", issuer), ("550403", issuer + " R3")])
    exts = b"".join(_der(0x30, _der(0x06, bytes.fromhex(oid)) + _der(0x04, b"\x30\x00"))
                    for oid in (("551d13",) if self_signed else ("551d0f", "551d25", "551d13", "551d0e", "551d23", "551d11")))
    tbs = _der(0x30, _der(0xA0, b"\x02\x01\x02") + _der(0x02, bytes([1, len(cn) & 0x7F, 7]))
               + sig + issuer_name + _der(0x30, _der(0x17, b"250101000000Z") + _der(0x17, b"350101000000Z"))
               + subject + _der(0x30, sig + _der(0x03, bytes(140))) + _der(0xA3, _der(0x30, exts)))
    return _der(0x30, tbs + sig + _der(0x03, bytes(257)))


def _handshake(kind, body):
    return bytes([kind]) + struct.pack("!I", len(body))[1:] + body


def tls_server_flight(tls13=True, cipher=0x1301, alpn=None, cert=None):
    """ServerHello (+ Certificate + ServerHelloDone for TLS 1.2) as TLS records."""
    exts = b""
    if tls13:
        exts += _ext(43, b"\x03\x04") + _ext(51, bytes(36))
    else:
        exts += _ext(0xFF01, b"\x00") + _ext(0x000B, b"\x01\x00") + _ext(0x0017)
        if alpn:
            exts += _ext(16, struct.pack("!HB", len(alpn) + 1, len(alpn)) + alpn)
    body = b"\x03\x03" + bytes(range(64, 96)) + b"\x20" + bytes(32) + struct.pack("!H", cipher) + b"\x00" \
        + struct.pack("!H", len(exts)) + exts
    hs = _handshake(2, body)
    out = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    if tls13:
        return out + b"\x14\x03\x03\x00\x01\x01" + b"\x17\x03\x03" + struct.pack("!H", 600) + bytes(600)
    der = cert or certificate("server.example")
    certs = struct.pack("!I", len(der))[1:] + der
    hs = _handshake(11, struct.pack("!I", len(certs))[1:] + certs) + _handshake(14, b"")
    return out + b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def http_request(host, path="/"):
    return ("GET %s HTTP/1.1\r\nUser-Agent: synth\r\nHost: %s\r\nAccept: */*\r\n\r\n" % (path, host)).encode()


def arp_request(src_ip, dst_ip, src=mac(1)):
    return eth(struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, src, src_ip, b"\x00" * 6, dst_ip),
               ethertype=0x0806, src=src, dst=b"\xff" * 6)


# ---------------------------------------------------------------------------
# tunnels: each takes what goes inside and returns what the outer IP header carries
# ---------------------------------------------------------------------------

def gre(payload, proto=0x0800, key=None, seq=None, csum=False):
    flags = (0x8000 if csum else 0) | (0x2000 if key is not None else 0) | (0x1000 if seq is not None else 0)
    out = struct.pack("!HH", flags, proto)
    if csum:
        out += b"\x00" * 4
    if key is not None:
        out += struct.pack("!I", key)
    if seq is not None:
        out += struct.pack("!I", seq)
    return out + payload


def erspan2(frame, session):
    return gre(struct.pack("!HHI", 0x1000, session & 0x3FF, 0) + frame, proto=0x88BE, seq=1)


def erspan3(frame, session, platform=False):
    head = struct.pack("!HHIHH", 0x2000, session & 0x3FF, 0, 0, 1 if platform else 0)
    return gre(head + (b"\x00" * 8 if platform else b"") + frame, proto=0x22EB, seq=1)


def pptp(packet, call=7, seq=1, ack=None):
    """Enhanced GRE (version 1) carrying PPP."""
    ppp = b"\xff\x03\x00\x21" + packet
    flags = 0x3001 | (0x0080 if ack is not None else 0)
    out = struct.pack("!HHHHI", flags, 0x880B, len(ppp), call, seq)
    if ack is not None:
        out += struct.pack("!I", ack)
    return out + ppp


def vxlan(frame, vni, sport=51000, dport=4789):
    return udp(sport, dport, b"\x08\x00\x00\x00" + vni.to_bytes(3, "big") + b"\x00" + frame)


def vxlan_gpe(packet, vni, nxt=1):
    return udp(51000, 4790, bytes([0x0C, 0, 0, nxt]) + vni.to_bytes(3, "big") + b"\x00" + packet)


def geneve(payload, vni, proto=0x6558, options=b""):
    return udp(51000, 6081, bytes([len(options) // 4, 0]) + struct.pack("!H", proto) + vni.to_bytes(3, "big")
               + b"\x00" + options + payload)


def gtpu(packet, teid, seq=None, ext=False, sport=2152, dport=2152):
    body = b""
    flags = 0x30
    if seq is not None or ext:
        flags |= 0x02 | (0x04 if ext else 0)
        body = struct.pack("!HBB", seq or 0, 0, 0x85 if ext else 0)
        if ext:
            body += b"\x01\x00\x09\x00"                   # one extension header, then none
    body += packet
    return udp(sport, dport, struct.pack("!BBHI", flags, 0xFF, len(body), teid) + body)


def teredo(packet, origin=False, auth=False):
    head = b""
    if auth:
        head += b"\x00\x01\x00\x00" + bytes(9)
    if origin:
        head += b"\x00\x00" + bytes(6)
    return udp(51000, 3544, head + packet)


def l2tp(packet, tunnel, session, length=True, seq=False):
    ppp = b"\xff\x03\x00\x21" + packet
    flags = 0x0002 | (0x4000 if length else 0) | (0x0800 if seq else 0)
    body = struct.pack("!HH", tunnel, session) + (b"\x00" * 4 if seq else b"") + ppp
    head = struct.pack("!H", flags) + (struct.pack("!H", len(body) + 4) if length else b"")
    return udp(1701, 1701, head + body)


def etherip(frame):
    return b"\x30\x00" + frame


def mpls(packet, labels=(16,)):
    out = b""
    for i, label in enumerate(labels):
        out += struct.pack("!I", (label << 12) | (0x100 if i == len(labels) - 1 else 0) | 64)
    return out + packet


def pppoe(packet, session=1, proto=0x0021):
    return struct.pack("!BBHHH", 0x11, 0, session, len(packet) + 2, proto) + packet


def pbb(frame, isid=100):
    return struct.pack("!I", isid) + frame


def capwap(frame):
    """CAPWAP data channel carrying an 802.3 frame."""
    return udp(5247, 5247, bytes([0x00, 0x10, 0x00, 0x00, 0, 0, 0, 0]) + frame)


# ---------------------------------------------------------------------------
# SSH key exchange and QUIC Initial packets
# ---------------------------------------------------------------------------

def ssh_packet(payload):
    pad = 8 - (5 + len(payload)) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack("!IB", 1 + len(payload) + pad, pad) + payload + bytes(pad)


def ssh_kexinit(lists):
    """SSH_MSG_KEXINIT with the ten name lists given (bytes each)."""
    return ssh_packet(b"\x14" + bytes(range(16)) + b"".join(struct.pack("!I", len(x)) + x for x in lists) + bytes(5))


def quic_client_hello(sni, alpn=(b"h3",), grease=False, key_share=32, pad=0, ciphers=(0x1301, 0x1302, 0x1303)):
    """The handshake message of a TLS 1.3 ClientHello as QUIC carries it (no record around it)."""
    exts = _ext(0x3A3A) if grease else b""
    if sni:
        host = sni.encode()
        exts += _ext(0, struct.pack("!HBH", len(host) + 3, 0, len(host)) + host)
    exts += _ext(10, _u16list(([0x2A2A] if grease else []) + [0x001D, 0x0017, 0x0018]))
    exts += _ext(13, _u16list([0x0403, 0x0804, 0x0401, 0x0503, 0x0805]))
    if alpn:
        body = b"".join(bytes([len(x)]) + x for x in alpn)
        exts += _ext(16, struct.pack("!H", len(body)) + body)
    exts += _ext(43, _u16list(([0x1A1A] if grease else []) + [0x0304], width=1))
    exts += _ext(45, b"\x01\x01")
    share = struct.pack("!HH", 0x001D, key_share) + bytes(i * 7 & 255 for i in range(key_share))
    exts += _ext(51, struct.pack("!H", len(share)) + share)
    exts += _ext(57, b"\x01\x02\x67\x10\x04\x04\x80\x10\x00\x00\x0f\x00")      # QUIC transport parameters
    if pad:
        exts += _ext(21, bytes(pad))
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + _u16list(([0x0A0A] if grease else []) + list(ciphers)) + b"\x01\x00" \
        + struct.pack("!H", len(exts)) + exts
    return _handshake(1, body)


def quic_server_hello(cipher=0x1301):
    exts = _ext(43, b"\x03\x04") + _ext(51, struct.pack("!HH", 0x001D, 32) + bytes(range(64, 96)))
    return _handshake(2, b"\x03\x03" + bytes(range(96, 128)) + b"\x00" + struct.pack("!H", cipher) + b"\x00"
                      + struct.pack("!H", len(exts)) + exts)


def quic_crypto(data, offset=0):
    from py_func.quic import put_varint
    return b"\x06" + put_varint(offset) + put_varint(len(data)) + data


def quic_handshake(sni, version=1, dcid=bytes(range(1, 9)), scid=b"\xc1" * 5, pieces=1, datagrams=1, rnd=None, retry=False,
                   server=True, **hello):
    """The datagrams of a QUIC handshake as far as anyone can read it: [(from the client, UDP payload)].

    The ClientHello is cut into ``pieces`` CRYPTO frames (in random order with ``rnd``, PING and ACK frames
    between them) over ``datagrams`` Initial packets.  With ``retry`` the server asks the client to come again.
    """
    from py_func import quic
    message = quic_client_hello(sni, **hello)
    out = []

    def initials(k, token, first_pn):
        cuts = sorted(rnd.sample(range(1, len(message)), pieces - 1)) if rnd and pieces > 1 else \
            [len(message) * i // pieces for i in range(1, pieces)]
        parts = [(a, message[a:b]) for a, b in zip([0] + cuts, cuts + [len(message)])]
        if rnd:
            rnd.shuffle(parts)
        per = -(-len(parts) // datagrams)
        for n in range(datagrams):
            frames = b""
            for off, part in parts[n * per:(n + 1) * per]:
                if rnd and rnd.random() < 0.5:
                    frames += rnd.choice((b"\x01", bytes(rnd.randrange(1, 9)), b"\x02\x00\x40\x19\x00\x00",
                                          b"\x03\x09\x00\x01\x02\x01\x01\x01\x00\x00"))
                frames += quic_crypto(part, off)
            out.append((True, quic.seal_initial(k, frames, scid=scid, pn=first_pn + n, token=token,
                                                pn_size=rnd.randrange(1, 5) if rnd else 4)))

    k = quic.keys(version, dcid)
    initials(k, b"", 0)
    if retry:                                                # (its integrity tag is not a real one)
        again = b"\xd7" * 8
        kind = k.kinds[quic.RETRY]
        out.append((False, bytes((0xC0 | kind << 4 | 0x0F,)) + version.to_bytes(4, "big") + bytes((len(scid),)) + scid
                    + bytes((len(again),)) + again + b"token-from-the-server" + bytes(16)))
        k = quic.keys(version, again)
        initials(k, b"token-from-the-server", datagrams)
    if server:
        frames = b"\x02\x00\x00\x00\x00" + quic_crypto(quic_server_hello())
        first = quic.seal_initial(k, frames, dcid=scid, scid=b"\x5e" * 8, server=True, size=0)
        kind = k.kinds[quic.HANDSHAKE]                       # coalesced with it: a Handshake packet nobody can read
        rest = bytes((0xC0 | kind << 4,)) + version.to_bytes(4, "big") + bytes((len(scid),)) + scid + b"\x08" + b"\x5e" * 8 \
            + b"\x40\x64" + bytes(i * 13 & 255 for i in range(100))
        out.append((False, first + rest))
        out.append((True, b"\x40" + b"\x5e" * 8 + bytes(i * 5 & 255 for i in range(40))))    # short header: 1-RTT
    return out


# ---------------------------------------------------------------------------
# writers
# ---------------------------------------------------------------------------

class CaptureWriter:
    """Writes pcap or pcapng and counts what it wrote.

    ``truth`` maps ``(ip_proto, src, sport, dst, dport)`` (packed addresses) to
    ``[packets, wire_bytes]`` for every IP packet handed to :meth:`write_ip`.
    """

    def __init__(self, path, fmt="pcap", linktype=1, nanos=False, endian="<", compress=False,
                 snaplen=262144, tsresol=6):
        self.fmt = fmt
        self.endian = endian
        self.nanos = nanos
        self.snaplen = snaplen
        self.linktype = linktype
        self.tsresol = tsresol
        self.packets = 0
        self.wire_bytes = 0
        self.truth = {}
        self.l2 = {}
        raw = open(path, "wb", buffering=1 << 20)
        self.f = gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=1) if compress else raw
        self._raw = raw
        e = endian
        if fmt == "pcap":
            magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
            self.f.write(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
            self._rec = struct.Struct(e + "IIII").pack
            self._frac = 1e9 if nanos else 1e6
        else:
            app = b"trawl synth"
            opt = struct.pack(e + "HH", 4, len(app)) + app + b"\x00" * (-len(app) % 4) + struct.pack(e + "HH", 0, 0)
            body = struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1) + opt
            self._block(0x0A0D0D0A, body)
            self.add_interface(linktype)
            self._epb = struct.Struct(e + "IIIIIII").pack
            self._u32 = struct.Struct(e + "I").pack
            self._units = 10 ** tsresol

    def _block(self, btype, body):
        e = self.endian
        body += b"\x00" * (-len(body) % 4)
        total = len(body) + 12
        self.f.write(struct.pack(e + "II", btype, total) + body + struct.pack(e + "I", total))

    def add_interface(self, linktype, name=b"en0"):
        e = self.endian
        opts = struct.pack(e + "HH", 2, len(name)) + name + b"\x00" * (-len(name) % 4)
        opts += struct.pack(e + "HHB3x", 9, 1, self.tsresol)
        opts += struct.pack(e + "HH", 0, 0)
        self._block(1, struct.pack(e + "HHI", linktype, 0, self.snaplen) + opts)

    def write(self, ts, frame, wire_len=None, iface=0):
        n = len(frame)
        if wire_len is None:
            wire_len = n
        if n > self.snaplen:
            frame = frame[:self.snaplen]
            n = self.snaplen
        self.packets += 1
        self.wire_bytes += wire_len
        if self.fmt == "pcap":
            sec = int(ts)
            self.f.write(self._rec(sec, int(round((ts - sec) * self._frac)) % int(self._frac), n, wire_len))
            self.f.write(frame)
        else:
            units = int(round(ts * self._units))
            padn = -n % 4
            total = 32 + n + padn
            self.f.write(self._epb(6, total, iface, units >> 32, units & 0xFFFFFFFF, n, wire_len))
            self.f.write(frame)
            if padn:
                self.f.write(b"\x00" * padn)
            self.f.write(self._u32(total))

    def write_ip(self, ts, frame, key, wire_len=None, iface=0):
        """Write ``frame`` and remember it under flow ``key`` in the ground truth."""
        t = self.truth.get(key)
        wl = len(frame) if wire_len is None else wire_len
        if t is None:
            self.truth[key] = [1, wl]
        else:
            t[0] += 1
            t[1] += wl
        self.write(ts, frame, wire_len, iface)

    def write_l2(self, ts, frame, label):
        t = self.l2.setdefault(label, [0, 0])
        t[0] += 1
        t[1] += len(frame)
        self.write(ts, frame)

    def close(self):
        self.f.close()
        if self._raw is not self.f:
            self._raw.close()


# ---------------------------------------------------------------------------
# a realistic-ish office network
# ---------------------------------------------------------------------------

SITES = [
    "www.google.com", "mail.google.com", "www.youtube.com", "github.com", "api.github.com",
    "www.wikipedia.org", "outlook.office365.com", "teams.microsoft.com", "slack.com",
    "cdn.jsdelivr.net", "www.reddit.com", "s3.amazonaws.com", "www.netflix.com",
    "update.microsoft.com", "www.apple.com", "icloud.com", "zoom.us", "www.dropbox.com",
    "stackoverflow.com", "www.linkedin.com", "www.svt.se", "www.dn.se", "www.bbc.co.uk",
    "www.spotify.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org",
    "www.cloudflare.com", "discord.com", "www.twitch.tv",
]

# public address blocks, one per site, spread over several countries
_BLOCKS = ["142.250.74.", "172.217.21.", "140.82.121.", "185.199.108.", "91.198.174.", "52.96.165.",
           "52.113.194.", "3.65.102.", "104.16.85.", "151.101.1.", "52.216.8.", "54.74.73.",
           "13.107.4.", "17.253.144.", "17.248.145.", "170.114.52.", "162.125.64.", "198.252.206.",
           "108.174.10.", "194.132.162.", "193.181.4.", "212.58.237.", "35.186.224.", "104.16.25.",
           "151.101.64.", "151.101.128.", "104.17.110.", "162.159.137.", "185.42.204.", "99.86.4."]


def office_capture(path, packets=20000, seed=7, fmt="pcap", clients=24, bad_ips=(), compress=False,
                   start=1764400000.0, extras=True, scan_ports=600, sweep_hosts=120, tail_hosts=0, **kw):
    """Write a capture of a small office network.  Returns the writer (with truth)."""
    rnd = random.Random(seed)
    w = CaptureWriter(path, fmt=fmt, compress=compress, **kw)
    gw = ip4("192.168.1.1")
    hosts = [ip4("192.168.1.%d" % (10 + i)) for i in range(clients)]
    servers = {}
    for i, site in enumerate(SITES):
        servers[site] = [ip4(_BLOCKS[i % len(_BLOCKS)] + str(10 + j)) for j in range(1 + i % 3)]
    tail = [ip4("%d.%d.%d.%d" % (rnd.choice((23, 45, 62, 77, 80, 93, 109, 128, 146, 163, 178, 185, 193, 203, 212)),
                                 rnd.randrange(1, 255), rnd.randrange(1, 255), rnd.randrange(1, 255)))
            for _ in range(tail_hosts)]
    t = start
    budget = packets

    def tcp4(ts, src, dst, sport, dport, flags, payload=b"", vlan=None, wire=None, seq=1, syn=None):
        if syn is None:
            seg = tcp(sport, dport, flags, payload, seq=seq)
        else:
            seg = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, (5 + len(syn[1]) // 4) << 4, flags, syn[0], 0, 0) + syn[1]
        frame = eth(ipv4(src, dst, 6, seg), vlan=vlan)
        w.write_ip(ts, frame, (6, src, sport, dst, dport), wire)

    profile_of = {h: PROFILES[(0, 0, 0, 1, 1, 2)[i % 6]] for i, h in enumerate(hosts)}
    tls12_sites = set(SITES[3::4])

    def udp4(ts, src, dst, sport, dport, payload=b""):
        w.write_ip(ts, eth(ipv4(src, dst, 17, udp(sport, dport, payload))), (17, src, sport, dst, dport))

    def lookup(ts, client, site, addrs):
        sp = rnd.randrange(20000, 60000)
        udp4(ts, client, gw, sp, 53, dns_query(site, sp))
        cname = ("edge-%d.cdn.example.net" % rnd.randrange(99)) if rnd.random() < 0.3 else None
        udp4(ts + 0.004, gw, client, 53, sp, dns_response(site, addrs, sp, cname=cname))

    def session(ts, client, server, dport, n_data, first_payload, down_size=1460, vlan=None, reply=None):
        """One TCP connection: handshake, a request, a reply, ``n_data`` segments, teardown."""
        sp = rnd.randrange(20000, 65000)
        pr = profile_of.get(client, PROFILES[0])
        tcp4(ts, client, server, sp, dport, 0x02, vlan=vlan, syn=pr["syn"])
        tcp4(ts + 0.010, server, client, dport, sp, 0x12, vlan=vlan, syn=_SYN_LINUX)
        tcp4(ts + 0.011, client, server, sp, dport, 0x10, vlan=vlan)
        seq = 1
        for i, part in enumerate(first_payload if isinstance(first_payload, tuple) else (first_payload,)):
            if part:                                         # a tuple is a request split over segments
                tcp4(ts + 0.012 + i * 0.0005, client, server, sp, dport, 0x18, part, vlan=vlan, seq=seq)
                seq += len(part)
        seq = 1
        for i in range(0, len(reply or b""), 1000):          # the server's first flight, 1000 bytes a segment
            tcp4(ts + 0.02 + i * 1e-6, server, client, dport, sp, 0x18, reply[i:i + 1000], vlan=vlan, seq=seq)
            seq += len(reply[i:i + 1000])
        body = bytes(down_size)
        small = bytes(rnd.randrange(40, 400))
        tt = ts + 0.030
        used = 5
        for i in range(n_data):
            tt += 0.0007
            if i % 5 == 4:
                tcp4(tt, client, server, sp, dport, 0x10, vlan=vlan)
            elif i % 23 == 7:
                tcp4(tt, client, server, sp, dport, 0x18, small, vlan=vlan)
            else:
                tcp4(tt, server, client, dport, sp, 0x10, body, vlan=vlan)
            used += 1
        tcp4(tt + 0.01, client, server, sp, dport, 0x11, vlan=vlan)
        tcp4(tt + 0.02, server, client, dport, sp, 0x11, vlan=vlan)
        return used + 2

    if extras:
        # ---- name announcements, ARP, ping, NTP ------------------------------
        for i, h in enumerate(hosts[:12]):
            name = "%s-%d.local" % (rnd.choice(("macbook", "thinkpad", "iphone", "printer", "nas")), i)
            frame = eth(ipv4(h, ip4("224.0.0.251"), 17, udp(5353, 5353, mdns_announce(name, h))))
            w.write_ip(t + i * 0.01, frame, (17, h, 5353, ip4("224.0.0.251"), 5353))
            w.write_l2(t + i * 0.01 + 0.001, arp_request(h, gw), "ARP")
        for i in range(20):
            icmp = b"\x08\x00\x00\x00" + bytes(60)
            w.write_ip(t + 0.2 + i, eth(ipv4(hosts[0], ip4("1.1.1.1"), 1, icmp)), (1, hosts[0], 0, ip4("1.1.1.1"), 0))
            w.write_ip(t + 0.21 + i, eth(ipv4(ip4("1.1.1.1"), hosts[0], 1, icmp)), (1, ip4("1.1.1.1"), 0, hosts[0], 0))
        for i, h in enumerate(hosts):
            udp4(t + 0.3 + i * 0.05, h, ip4("17.253.14.125"), 123, 123, bytes(48))
            udp4(t + 0.32 + i * 0.05, ip4("17.253.14.125"), h, 123, 123, bytes(48))

        # ---- IPv6, VLAN, IP options, fragments ---------------------------------
        a6, b6 = ip6("2001:db8:1::10"), ip6("2606:4700::6810:84e5")
        hello = tls_client_hello("ipv6.cloudflare.com")
        for i, (src, dst, sp, dp, fl, pl) in enumerate([
                (a6, b6, 50000, 443, 0x02, b""), (b6, a6, 443, 50000, 0x12, b""), (a6, b6, 50000, 443, 0x10, b""),
                (a6, b6, 50000, 443, 0x18, hello)] + [(b6, a6, 443, 50000, 0x10, bytes(1200))] * 40):
            w.write_ip(t + 0.5 + i * 0.001, eth(ipv6(src, dst, 6, tcp(sp, dp, fl, pl)), ethertype=0x86DD),
                       (6, src, sp, dst, dp))
        frag_hdr = struct.pack("!BBHI", 17, 0, 0, 99)                      # first fragment, offset 0
        w.write_ip(t + 0.6, eth(ipv6(a6, b6, 44, udp(4000, 4001, bytes(64)), ext=frag_hdr), ethertype=0x86DD),
                   (17, a6, 4000, b6, 4001))
        frag_hdr = struct.pack("!BBHI", 17, 0, 185 << 3, 99)               # later fragment: no ports
        w.write_ip(t + 0.601, eth(ipv6(a6, b6, 44, bytes(80), ext=frag_hdr), ethertype=0x86DD), (17, a6, 0, b6, 0))
        hop = struct.pack("!BB6x", 58, 0)                                  # hop-by-hop then ICMPv6
        w.write_ip(t + 0.61, eth(ipv6(a6, ip6("ff02::16"), 0, b"\x8f\x00" + bytes(26), ext=hop), ethertype=0x86DD),
                   (58, a6, 0, ip6("ff02::16"), 0))
        vsrv = ip4("10.20.0.5")
        session(t + 0.7, hosts[1], vsrv, 8443, 30, tls_client_hello("intranet.corp.example"), vlan=(100,),
                reply=tls_server_flight(False, 0xC02F, b"h2", certificate("intranet.corp.example", self_signed=True)))
        session(t + 0.8, hosts[2], vsrv, 8443, 12, tls_client_hello("wiki.corp.example"), vlan=(200, 100))
        opt = b"\x94\x04\x00\x00"                                          # router alert option
        w.write_ip(t + 0.9, eth(ipv4(hosts[3], ip4("224.0.0.22"), 2, bytes(8), options=opt)),
                   (2, hosts[3], 0, ip4("224.0.0.22"), 0))
        w.write_ip(t + 0.91, eth(ipv4(hosts[3], servers[SITES[0]][0], 6, tcp(41000, 443, 0x18, bytes(100)), options=opt)),
                   (6, hosts[3], 41000, servers[SITES[0]][0], 443))
        big = udp(5000, 5001, bytes(2000))
        w.write_ip(t + 0.92, eth(ipv4(hosts[4], gw, 17, big[:1480], frag=0x2000, ident=7)), (17, hosts[4], 5000, gw, 5001))
        w.write_ip(t + 0.921, eth(ipv4(hosts[4], gw, 17, big[1480:], frag=185, ident=7)), (17, hosts[4], 5000, gw, 5001))   # with its first fragment

        # ---- things an analyst should notice ---------------------------------
        scanner = ip4("45.155.205.233")
        victim = hosts[5]
        for i in range(scan_ports):                                        # vertical port scan
            port = 1 + i
            tcp4(t + 2 + i * 0.002, scanner, victim, 54321, port, 0x02)
            if i % 3 == 0:
                tcp4(t + 2 + i * 0.002 + 0.0005, victim, scanner, port, 54321, 0x14)
        worm = hosts[6]
        for i in range(sweep_hosts):                                       # horizontal sweep on 445
            tcp4(t + 4 + i * 0.01, worm, ip4("192.168.1.%d" % (100 + i % 150)), 49000 + i, 445, 0x02)
        session(t + 5, hosts[7], ip4("192.168.1.250"), 23, 40, b"login: admin\r\n", down_size=80)   # telnet
        session(t + 5.5, hosts[8], ip4("192.168.1.251"), 21, 20, b"USER anonymous\r\n", down_size=120)
        session(t + 6, hosts[9], ip4("93.184.216.34"), 80, 60, http_request("example.com"))
        session(t + 6.2, hosts[9], ip4("93.184.216.34"), 80, 8, (
            "POST /login HTTP/1.1\r\nHost: example.com:80\r\nUser-Agent: synth\r\nAccept-Language: sv-SE,sv;q=0.9\r\n"
            "Cookie: sid=abc; theme=dark\r\nReferer: http://example.com/\r\nContent-Length: 0\r\n\r\n").encode())
        # SSH: banners, then an interactive session
        srv, sp = ip4("192.168.1.252"), 50222
        tcp4(t + 6.5, hosts[3], srv, sp, 22, 0x02, syn=_SYN_MAC)
        tcp4(t + 6.501, srv, hosts[3], 22, sp, 0x12, syn=_SYN_LINUX)
        tcp4(t + 6.502, hosts[3], srv, sp, 22, 0x10)
        tcp4(t + 6.51, srv, hosts[3], 22, sp, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n")
        tcp4(t + 6.52, hosts[3], srv, sp, 22, 0x18, b"SSH-2.0-OpenSSH_9.7\r\n")
        for i in range(140):
            tcp4(t + 6.6 + i * 0.05, hosts[3], srv, sp, 22, 0x18, bytes(36 if i % 4 else 52))
            tcp4(t + 6.61 + i * 0.05, srv, hosts[3], 22, sp, 0x18, bytes(36 if i % 3 else 84))
            tcp4(t + 6.62 + i * 0.05, hosts[3], srv, sp, 22, 0x10)
        # a beacon: the same tiny connection every 60 s, from a client with its own TLS stack
        profile_of[hosts[4]] = PROFILES[4]
        for i in range(14):
            session(t + 20 + i * 60 + rnd.uniform(-0.8, 0.8), hosts[4], ip4("203.0.113.77"), 443, 2,
                    tls_client_hello("", profile=PROFILES[4]), down_size=120,
                    reply=tls_server_flight(False, 0x0035, None, certificate("localhost", self_signed=True)))
        profile_of[hosts[4]] = PROFILES[0]
        # a long, thin session: a keep-alive every 30 s for half an hour
        for i in range(60):
            tcp4(t + 30 + i * 30, hosts[2], ip4("198.51.100.23"), 51000, 4444, 0x18, bytes(24))
            tcp4(t + 30.05 + i * 30, ip4("198.51.100.23"), hosts[2], 4444, 51000, 0x10)
        for i, bad in enumerate(bad_ips):
            session(t + 7 + i * 0.3, hosts[(10 + i) % len(hosts)], ip4(bad), 443, 25 + 30 * i,
                    tls_client_hello("cdn-%d.suspicious.example" % i, profile=PROFILES[3]),
                    reply=tls_server_flight(False, 0xC030, None, certificate("cdn-%d.suspicious.example" % i)))
        # ClientHello split over two segments with the SNI in the second one
        hello = tls_client_hello("split.hello.example", pad=1500, profile=PROFILES[0])
        session(t + 8, hosts[0], ip4("104.16.99.52"), 443, 20, (hello[:1400], hello[1400:]))
        udp4(t + 8.5, hosts[1], gw, 40001, 53, dns_query("no-such-host.invalid", 9))
        udp4(t + 8.51, gw, hosts[1], 53, 40001, dns_response("no-such-host.invalid", [], 9, rcode=3))

    # ---- long tail: many remote hosts with a little traffic each ------------
    for i, far in enumerate(tail):
        client = hosts[i % len(hosts)]
        sp = 30000 + i % 30000
        tcp4(t + 9 + i * 0.001, client, far, sp, 443, 0x02)
        tcp4(t + 9 + i * 0.001 + 0.0004, far, client, 443, sp, 0x12)
        tcp4(t + 9 + i * 0.001 + 0.0005, client, far, sp, 443, 0x10)
        tcp4(t + 9 + i * 0.001 + 0.0006, far, client, 443, sp, 0x18, bytes(rnd.randrange(100, 1400)))

    # ---- everyday browsing fills the rest of the packet budget -------------
    t += 10
    weights = [1.0 / (i + 1) ** 0.9 for i in range(len(SITES))]
    client_weights = [1.0 / (i + 1) ** 0.6 for i in range(len(hosts))]
    while w.packets < budget:
        client = rnd.choices(hosts, client_weights)[0]
        site = rnd.choices(SITES, weights)[0]
        addrs = servers[site]
        lookup(t, client, site, addrs)
        n = min(int(rnd.paretovariate(1.1) * 12), max(10, budget // 40), 60000)
        if rnd.random() < 0.12:                                           # QUIC-like UDP 443
            sp = rnd.randrange(20000, 65000)
            server = rnd.choice(addrs)
            for i in range(n):
                if i % 6 == 0:
                    udp4(t + 0.02 + i * 0.0008, client, server, sp, 443, bytes(60))
                else:
                    udp4(t + 0.02 + i * 0.0008, server, client, 443, sp, bytes(1250))
        else:
            session(t + 0.01, client, rnd.choice(addrs), 443, n, tls_client_hello(site, profile=profile_of[client]),
                    reply=tls_server_flight(site not in tls12_sites, 0x1301 if site not in tls12_sites else 0xC02F,
                                            b"h2", certificate(site)))
        t += rnd.expovariate(1.0) * 0.4 + n * 0.0008
    w.close()
    return w


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Write a synthetic office-network capture.")
    ap.add_argument("path")
    ap.add_argument("--packets", type=int, default=200000)
    ap.add_argument("--format", choices=("pcap", "pcapng"), default="pcap")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--tail-hosts", type=int, default=0, help="extra remote hosts with a few packets each")
    ap.add_argument("--gzip", action="store_true")
    ap.add_argument("--bad-ip", action="append", default=[], help="address to contact (repeatable)")
    args = ap.parse_args()
    out = office_capture(args.path, packets=args.packets, fmt=args.format, seed=args.seed,
                         compress=args.gzip, tail_hosts=args.tail_hosts, bad_ips=args.bad_ip)
    print("%s: %s packets, %s bytes on the wire, %s flows" % (
        args.path, format(out.packets, ","), format(out.wire_bytes, ","), format(len(out.truth), ",")), file=sys.stderr)
