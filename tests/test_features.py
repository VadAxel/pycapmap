"""What the engine reads out of a capture: tunnels, protocol names, marks, damaged files.

The captures built here also run through both engines in test_engines.py.
"""

import os
import random
import struct

import pytest

from py_func import detect, engine_py
from py_func.proto import APPS
from py_func.session import Session
from py_func.store import Store
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ip6, ipv4, ipv6, tcp, udp

A, B = ip4("10.1.1.10"), ip4("10.2.2.20")
OA, OB = ip4("192.0.2.1"), ip4("192.0.2.2")
GET = synth.http_request("inner.example")


def scan(path, tmp):
    out = os.path.join(str(tmp), os.path.basename(str(path)) + ".out")
    engine_py.scan(str(path), out)
    store = Store(out)
    return store, Session(store, str(path))


def inner(seq, to_b, flags, payload=b""):
    """One packet of the conversation every tunnel test carries: 10.1.1.10:40000 <-> 10.2.2.20:80."""
    if to_b:
        return ipv4(A, B, 6, tcp(40000, 80, flags, payload, seq=seq))
    return ipv4(B, A, 6, tcp(80, 40000, flags, payload, seq=seq))


def talk():
    return [inner(1, True, 0x02), inner(1, False, 0x12), inner(2, True, 0x18, GET),
            inner(2, False, 0x18, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")]


def outer(payload, proto, back):
    return eth(ipv4(OB if back else OA, OA if back else OB, proto, payload))


def frame6(packet):
    return eth(packet, ethertype=0x86DD)


TUNNELS = {
    "gre": lambda p, back: outer(synth.gre(p), 47, back),
    "gre 77": lambda p, back: outer(synth.gre(p, key=77, seq=5, csum=True), 47, back),
    "gre/mpls": lambda p, back: outer(synth.gre(synth.mpls(p, (100, 200)), proto=0x8847), 47, back),
    "gre 9": lambda p, back: outer(synth.gre(eth(p), proto=0x6558, key=9), 47, back),
    "erspan 5": lambda p, back: outer(synth.erspan2(eth(p), 5), 47, back),
    "erspan 6": lambda p, back: outer(synth.erspan3(eth(p), 6, platform=True), 47, back),
    "erspan": lambda p, back: outer(synth.gre(eth(p), proto=0x88BE), 47, back),
    "pptp": lambda p, back: outer(synth.pptp(p, ack=3), 47, back),
    "ipip": lambda p, back: outer(p, 4, back),
    "etherip": lambda p, back: outer(synth.etherip(eth(p)), 97, back),
    "mpls": lambda p, back: outer(synth.mpls(p), 137, back),
    "vxlan 5001": lambda p, back: outer(synth.vxlan(eth(p), 5001), 17, back),
    "vxlan 42": lambda p, back: outer(synth.vxlan_gpe(p, 42), 17, back),
    "geneve 7": lambda p, back: outer(synth.geneve(eth(p), 7, options=bytes(8)), 17, back),
    "geneve 8": lambda p, back: outer(synth.geneve(p, 8, proto=0x0800), 17, back),
    "gtp 0000beef": lambda p, back: outer(synth.gtpu(p, 0xBEEF), 17, back),
    "gtp 0000cafe": lambda p, back: outer(synth.gtpu(p, 0xCAFE, seq=3, ext=True), 17, back),
    "l2tp 3.4": lambda p, back: outer(synth.l2tp(p, 3, 4, seq=True), 17, back),
    "capwap": lambda p, back: outer(synth.capwap(eth(p)), 17, back),
    "vxlan 1/gre": lambda p, back: outer(synth.vxlan(eth(ipv4(ip4("172.16.0.1"), ip4("172.16.0.2"), 47, synth.gre(p))), 1), 17, back),
}


def tunnel_capture(path, name, fmt="pcap"):
    w = CaptureWriter(str(path), fmt=fmt)
    wrap = TUNNELS[name]
    for i, p in enumerate(talk()):
        w.write(100.0 + i * 0.01, wrap(p, i % 2 == 1))
    w.close()


@pytest.mark.parametrize("name", sorted(TUNNELS))
def test_tunnels_show_the_inner_flow(tmp_path, name):
    path = tmp_path / "t.pcap"
    tunnel_capture(path, name)
    store, s = scan(path, tmp_path)
    assert store.n == 1, [s.row(i)[2:9] for i in range(store.n)]
    r = s.row(0)
    assert r[2:6] == ["10.1.1.10", 40000, "10.2.2.20", 80] and r[6] == "inner.example" and r[30] == "http"
    assert r[31] == name and r[33:35] == ["192.0.2.1", "192.0.2.2"]
    assert r[12] == 4 and r[24] & 32768
    for q in ("is:tunnel", "tun:" + name.split()[0], "tun:192.0.2.1", 'tun:"=%s"' % name):
        assert list(s.match(q)) == [0], q
    assert list(s.match("-is:tunnel")) == [] and list(s.match("tun:nothing")) == []
    assert s.groups(by="tun")["rows"][0][0] == name


def test_ipv6_tunnels(tmp_path):
    a6, b6 = ip6("2001:db8::1"), ip6("2001:db8::2")
    v6 = ipv6(a6, b6, 6, tcp(40000, 443, 0x02))
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    w.write(1.0, eth(ipv4(OA, OB, 41, v6)))                                       # 6in4
    w.write(2.0, eth(ipv4(OA, OB, 17, synth.teredo(v6, origin=True, auth=True))))  # same flow, now in Teredo
    w.write(3.0, frame6(ipv6(a6, b6, 4, inner(1, True, 0x02))))                   # 4in6
    w.write(4.0, frame6(ipv6(a6, b6, 41, ipv6(b6, a6, 17, udp(5000, 6000, b"x")))))  # 6in6
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    rows = sorted((s.row(i) for i in range(store.n)), key=lambda r: r[1])
    assert [r[31] for r in rows] == ["6in4", "4in6", "6in6"]
    assert rows[0][2] == "2001:db8::1" and rows[0][12] == 2 and rows[0][33] == "192.0.2.1"
    assert rows[1][33] == "2001:db8::1" and rows[2][5] == 6000


def test_link_layer_wrappers_and_vlan(tmp_path):
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    w.write(1.0, eth(inner(1, True, 0x02), vlan=(10,)))
    w.write(2.0, eth(ipv4(A, B, 6, tcp(40001, 80, 0x02)), vlan=(100, 20)))            # QinQ: the outer tag counts
    w.write(3.0, eth(synth.pppoe(ipv4(A, B, 6, tcp(40002, 80, 0x02))), ethertype=0x8864))
    w.write(4.0, eth(synth.mpls(ipv4(A, B, 6, tcp(40003, 80, 0x02)), (5, 6, 7)), ethertype=0x8847))
    w.write(5.0, eth(synth.pbb(eth(ipv4(A, B, 6, tcp(40004, 80, 0x02))), 9), ethertype=0x88E7))
    w.write(6.0, eth(ipv4(A, B, 6, tcp(40005, 80, 0x02))))
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    rows = sorted((s.row(i) for i in range(store.n)), key=lambda r: r[1])
    assert [(r[31], r[32]) for r in rows] == [("", 10), ("", 100), ("pppoe", 0), ("mpls", 0), ("pbb", 0), ("", 0)]
    assert len(s.match("vlan:10")) == 1 and len(s.match("vlan:10,100")) == 2 and len(s.match("vlan:1-99")) == 1
    assert len(s.match("is:tunnel")) == 3
    assert [r[0] for r in s.groups(by="vlan", sort="value", desc=False)["rows"]] == ["10", "100", ""]


def test_things_that_only_look_like_tunnels(tmp_path):
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    w.write(1.0, eth(ipv4(A, B, 17, udp(4789, 4789, b"\x00" * 30))))                  # VXLAN port, no VNI flag
    w.write(2.0, eth(ipv4(A, B, 17, udp(40000, 2152, b"\x30\x01" + bytes(20)))))      # GTP echo, not a G-PDU
    w.write(3.0, eth(ipv4(A, B, 17, udp(3544, 53000, b"hello there, not ipv6" * 3))))
    w.write(4.0, eth(ipv4(A, B, 47, struct.pack("!HH", 0, 0x9999) + bytes(40))))      # GRE with an unknown payload
    w.write(5.0, eth(ipv4(A, B, 4, b"\x60" + bytes(39))))                             # says IPv4, is not
    w.write(6.0, eth(ipv4(A, B, 17, udp(1701, 1701, b"\xc8\x02" + bytes(20)))))       # L2TP control
    w.write(7.0, eth(ipv4(A, B, 47, synth.gre(inner(1, True, 0x02)), frag=0x2001)))  # a later fragment
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    assert store.n == 6 and not any(store.tun) and len(s.match("is:tunnel")) == 0      # both GRE packets are one flow
    assert sorted(set(store.proto)) == [4, 17, 47]


def test_tunnel_depth_is_limited(tmp_path):
    p = inner(1, True, 0x02)
    for _ in range(12):
        p = ipv4(OA, OB, 4, p)
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    w.write(1.0, eth(p))
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    r = s.row(0)
    assert r[31] == "/".join(["ipip"] * 8) and r[7] == "IP-in-IP" and r[2] == "192.0.2.1"


# ------------------------------------------------------------------------------------ protocol names

def _mysql():
    body = b"\x0a8.0.36\x00" + bytes(40)
    return struct.pack("<I", len(body))[:3] + b"\x00" + body


def _ldap_bind(password=b"secret"):
    dn = b"cn=admin,dc=example,dc=com"
    bind = b"\x02\x01\x03\x04" + bytes([len(dn)]) + dn + b"\x80" + bytes([len(password)]) + password
    msg = b"\x02\x01\x01\x60" + bytes([len(bind)]) + bind
    return b"\x30" + bytes([len(msg)]) + msg


def _dhcp(hostname=b"laptop-7", requested=ip4("10.1.1.77")):
    return bytes([1, 1, 6, 0]) + bytes(232) + b"\x63\x82\x53\x63" + b"\x35\x01\x03" + b"\x32\x04" + requested \
        + b"\x0c" + bytes([len(hostname)]) + hostname + b"\xff"


def _nbns(name=b"FILESERVER"):
    raw = name.ljust(15) + b"\x20"
    enc = bytes(x for c in raw for x in (0x41 + (c >> 4), 0x41 + (c & 15)))
    return struct.pack("!HHHHHH", 1, 0x0110, 1, 0, 0, 0) + b"\x20" + enc + b"\x00\x00\x20\x00\x01"


def _rdp():
    body = b"\xe0\x00\x00\x00\x00\x00Cookie: mstshash=axel\r\n\x01\x00\x08\x00\x03\x00\x00\x00"
    return b"\x03\x00" + struct.pack("!H", len(body) + 5) + bytes([len(body)]) + body


def _stun():
    return struct.pack("!HHI", 1, 0, 0x2112A442) + bytes(12)


def _quic():
    return b"\xc3\x00\x00\x00\x01\x08" + bytes(8) + b"\x00" + bytes(1185)


def _ike():
    return bytes(16) + b"\x21\x20\x22\x08" + bytes(4) + struct.pack("!I", 28 + 20) + bytes(20)


def _smb2():
    return b"\x00\x00\x00\x44\xfeSMB" + bytes(64)


def _tls_appdata():
    return b"\x17\x03\x03\x00\x20" + bytes(32)


def _dcerpc():
    return b"\x05\x00\x0b\x03\x10\x00\x00\x00\x48\x00\x00\x00" + bytes(60)


def _mqtt():
    body = b"\x00\x04MQTT\x04\xc2\x00\x3c\x00\x02id\x00\x01u\x00\x01p"
    return b"\x10" + bytes([len(body)]) + body


def _pg():
    body = b"\x00\x03\x00\x00user\x00axel\x00\x00"
    return struct.pack("!I", len(body) + 4) + body


# (name, transport, server port, what the client says first, what the server says first, flags it must have)
TALKS = [
    ("smtp", 6, 25, b"EHLO client.example\r\n", b"220 mail.example ESMTP Postfix\r\n", ""),
    ("smtp", 6, 2526, b"EHLO client.example\r\n", b"220 welcome\r\n", "offport"),
    ("ftp", 6, 21, b"USER axel\r\n", b"220 ProFTPD Server ready\r\n", ""),
    ("ftp", 6, 2100, b"USER axel\r\n", b"220 hello\r\n", "offport"),
    ("pop3", 6, 110, b"USER axel\r\n", b"+OK POP3 ready\r\n", ""),
    ("imap", 6, 143, b"a1 LOGIN axel secret\r\n", b"* OK IMAP4rev1 ready\r\n", "login"),
    ("ssh", 6, 22, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n", ""),
    ("ssh", 6, 443, b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-OpenSSH_9.6\r\n", "offport"),
    ("http", 6, 4444, GET, b"HTTP/1.1 200 OK\r\n\r\n", "offport"),
    ("http", 6, 80, b"PROPFIND /dav HTTP/1.1\r\nHost: x\r\n\r\n", b"HTTP/1.1 207 Multi-Status\r\n\r\n", ""),
    ("http", 6, 8080, b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YTpi\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", "login"),
    ("rtsp", 6, 554, b"OPTIONS rtsp://cam/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n", b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", ""),
    ("sip", 6, 5060, b"REGISTER sip:pbx.example SIP/2.0\r\nVia: x\r\n\r\n", b"SIP/2.0 200 OK\r\n\r\n", ""),
    ("telnet", 6, 23, b"\xff\xfb\x18\xff\xfb\x1f", b"\xff\xfd\x18\xff\xfd\x20", ""),
    ("tls", 6, 9999, _tls_appdata(), _tls_appdata(), "offport"),
    ("smb", 6, 445, _smb2(), _smb2(), ""),
    ("rdp", 6, 3389, _rdp(), b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00", ""),
    ("rdp", 6, 13389, _rdp(), b"", "offport"),
    ("mysql", 6, 3306, b"", _mysql(), ""),
    ("postgres", 6, 5432, _pg(), b"R\x00\x00\x00\x08\x00\x00\x00\x00", ""),
    ("ldap", 6, 389, _ldap_bind(), b"", "login"),
    ("ldap", 6, 389, _ldap_bind(b""), b"", ""),
    ("dcerpc", 6, 49152, _dcerpc(), b"", ""),
    ("vnc", 6, 5900, b"RFB 003.008\n", b"RFB 003.008\n", ""),
    ("redis", 6, 6379, b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n", b"+OK\r\n", "login"),
    ("mqtt", 6, 1883, _mqtt(), b"\x20\x02\x00\x00", "login"),
    ("irc", 6, 6667, b"NICK axel\r\nUSER axel 0 * :Axel\r\n", b":irc.example NOTICE * :hi\r\n", ""),
    ("socks", 6, 1080, b"\x05\x02\x00\x02", b"\x05\x00", ""),
    ("bittorrent", 6, 51413, b"\x13BitTorrent protocol" + bytes(48), b"", ""),
    ("rsync", 6, 873, b"@RSYNCD: 31.0\n", b"@RSYNCD: 31.0\n", ""),
    ("git", 6, 9418, b"0032git-upload-pack /project.git\x00host=example\x00", b"", ""),
    ("xmpp", 6, 5222, b"<?xml version='1.0'?><stream:stream to='x' xmlns='jabber:client'>", b"", ""),
    ("amqp", 6, 5672, b"AMQP\x00\x00\x09\x01", b"", ""),
    ("stratum", 6, 3333, b'{"id":1,"method":"mining.subscribe","params":[]}\n', b"", ""),
    ("bgp", 6, 179, b"\xff" * 16 + b"\x00\x1d\x01\x04" + bytes(9), b"", ""),
    ("pptp", 6, 1723, struct.pack("!HHI", 156, 1, 0x1A2B3C4D) + bytes(148), b"", ""),
    ("dns", 6, 53, struct.pack("!H", 29) + synth.dns_query("tcp.example"), b"", ""),
    ("ntp", 17, 123, b"\x23" + bytes(47), b"\x24" + bytes(47), ""),
    ("ntp", 17, 4123, b"\x23" + bytes(47), b"", "offport"),
    ("snmp", 17, 161, b"\x30\x26\x02\x01\x01\x04\x06public\xa0\x19" + bytes(25), b"", ""),
    ("stun", 17, 3478, _stun(), b"", ""),
    ("quic", 17, 443, _quic(), b"", ""),
    ("dtls", 17, 4433, b"\x16\xfe\xfd\x00\x00" + bytes(40), b"", ""),
    ("wireguard", 17, 51820, b"\x01\x00\x00\x00" + bytes(144), b"\x02\x00\x00\x00" + bytes(88), ""),
    ("wireguard", 17, 443, b"\x01\x00\x00\x00" + bytes(144), b"", "offport"),
    ("openvpn", 17, 1194, b"\x38" + bytes(13), b"\x40" + bytes(25), ""),
    ("ike", 17, 500, _ike(), b"", ""),
    ("tftp", 17, 69, b"\x00\x01boot.cfg\x00octet\x00", b"", ""),
    ("syslog", 17, 514, b"<34>Oct 11 22:14:15 host su: failed", b"", ""),
    ("ssdp", 17, 1900, b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n", b"", ""),
    ("sip", 17, 5060, b"INVITE sip:bob@example SIP/2.0\r\nVia: x\r\n\r\n", b"SIP/2.0 100 Trying\r\n\r\n", ""),
    ("radius", 17, 1812, b"\x01\x07\x00\x2c" + bytes(40), b"", ""),
    ("bittorrent", 17, 6881, b"d1:ad2:id20:" + bytes(20) + b"e1:q4:ping1:t2:aa1:y1:qe", b"", ""),
    ("netflow", 17, 2055, b"\x00\x05\x00\x01" + bytes(20 + 48), b"", ""),
    ("mdns", 17, 5353, synth.dns_query("printer.local"), b"", ""),
    ("llmnr", 17, 5355, synth.dns_query("fileserver"), b"", ""),
    ("nbns", 17, 137, _nbns(), b"", ""),
    ("dhcp", 17, 67, _dhcp(), b"", ""),
    ("", 6, 7000, b"\x01\x02\x03\x04 nothing known", b"\x09\x09\x09\x09", ""),
    ("", 17, 7001, b"\x99\x98\x97\x96 nothing known either", b"", ""),
]


def talks_capture(path, fmt="pcap"):
    w = CaptureWriter(str(path), fmt=fmt)
    for i, (name, proto, port, hello, reply, flags) in enumerate(TALKS):
        c, srv = ip4("10.0.%d.%d" % (i // 200, 10 + i % 200)), ip4("198.51.100.%d" % (1 + i))
        cport, t = 40000 + i, 1000.0 + i
        if proto == 6:
            seq = [1000, 9000]

            def seg(to_srv, flags_, data=b""):
                side = 0 if to_srv else 1
                pk = tcp(cport, port, flags_, data, seq=seq[0]) if to_srv else tcp(port, cport, flags_, data, seq=seq[1])
                seq[side] += len(data) + (1 if flags_ & 3 else 0)
                return eth(ipv4(c, srv, 6, pk) if to_srv else ipv4(srv, c, 6, pk))

            w.write(t, seg(True, 0x02))
            w.write(t + 0.01, seg(False, 0x12))
            first = name in ("smtp", "ftp", "pop3", "imap", "mysql")       # the server speaks first
            for k, (to_srv, data) in enumerate(((False, reply), (True, hello)) if first else ((True, hello), (False, reply))):
                if data:
                    w.write(t + 0.02 + k * 0.01, seg(to_srv, 0x18, data))
            if name in ("ftp", "pop3") and not flags:
                w.write(t + 0.05, seg(False, 0x18, b"331 password please\r\n"))
                w.write(t + 0.06, seg(True, 0x18, b"PASS hunter2\r\n"))
            if name == "smtp" and not flags:
                w.write(t + 0.05, seg(False, 0x18, b"250 ok\r\n"))
                w.write(t + 0.06, seg(True, 0x18, b"AUTH PLAIN AGF4ZWwAc2VjcmV0\r\n"))
        else:
            if name == "dhcp":
                c, srv, cport = ip4("0.0.0.0"), ip4("255.255.255.255"), 68
            w.write(t, eth(ipv4(c, srv, 17, udp(cport, port, hello))))
            if name == "dhcp":                                             # the address it asked for, in use
                w.write(t + 0.5, eth(ipv4(ip4("10.1.1.77"), ip4("10.1.1.1"), 1, b"\x08\x00" + bytes(6))))
            if reply:
                w.write(t + 0.01, eth(ipv4(srv, c, 17, udp(port, cport, reply))))
    w.close()


def test_protocols_are_named_from_the_payload(tmp_path):
    path = tmp_path / "talks.pcap"
    talks_capture(path)
    store, s = scan(path, tmp_path)
    rows = sorted((s.row(i) for i in range(store.n)), key=lambda r: r[1])
    rows = [r for r in rows if r[7] != "ICMP"]
    assert len(rows) == len(TALKS)
    for (name, proto, port, hello, reply, flags), r in zip(TALKS, rows):
        assert r[30] == name, (name, port, r[30], r[8])
        assert r[5] == port, (name, port, r[2:6])
        have = [k for k in ("offport", "login") if list(s.match("is:%s flow:%d" % (k, r[0])))]
        want = [k for k in ("offport", "login") if k == flags or (k == "login" and not flags and name in ("ftp", "pop3", "smtp"))]
        assert have == want, (name, port, have, want)
    assert s.row(rows[0][0])[8] == "SMTP" and rows[1][8] == "SMTP" and rows[7][8] == "SSH" and rows[8][8] == "HTTP"
    by = {r[0]: r[1] for r in s.groups(by="app")["rows"]}
    assert by["http"] == 3 and by["ssh"] == 2 and by[""] == 3 and by["wireguard"] == 2
    assert len(s.match("app:smtp,ftp")) == 4 and len(s.match("is:quic")) == 1
    names = {r[30]: r[6] for r in rows}
    assert names["nbns"] == "FILESERVER" and names["llmnr"] == "fileserver" and names["mdns"] == "printer.local"
    assert s.host_name[s.ip_text.index("10.1.1.77")] == "laptop-7"
    assert set(detect.__dict__[a.upper()] for a in APPS[1:]) == set(range(1, len(APPS)))


def test_self_signed_and_mid_stream(tmp_path):
    w = CaptureWriter(str(tmp_path / "t.pcap"))

    def conn(n, cert):
        c, srv = ip4("10.0.0.%d" % n), ip4("203.0.113.%d" % n)
        hello = synth.tls_client_hello("site%d.example" % n)
        flight = synth.tls_server_flight(tls13=False, cipher=0xC02F, cert=cert)
        w.write(n, eth(ipv4(c, srv, 6, tcp(50000, 443, 0x02, seq=1))))
        w.write(n + 0.1, eth(ipv4(srv, c, 6, tcp(443, 50000, 0x12, seq=1))))
        w.write(n + 0.2, eth(ipv4(c, srv, 6, tcp(50000, 443, 0x18, hello, seq=2))))
        w.write(n + 0.3, eth(ipv4(srv, c, 6, tcp(443, 50000, 0x18, flight, seq=2))))

    conn(1, synth.certificate("site1.example"))
    conn(2, synth.certificate("site2.example", self_signed=True))
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    assert [s.row(i)[2] for i in s.match("is:selfsigned")] == ["10.0.0.2"]
    assert len(s.match("-is:selfsigned is:tls")) == 1 and s.lens_counts["selfsigned"] == 1


def test_malformed_packets_mark_the_flow(tmp_path):
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    good = ipv4(A, B, 6, tcp(40000, 80, 0x18, b"hello"))
    w.write(1.0, eth(good))
    short = bytearray(ipv4(A, B, 6, tcp(40001, 80, 0x18, b"hello")))
    short[2:4] = struct.pack("!H", 900)                                   # says 900 bytes, has 45
    w.write(2.0, eth(bytes(short)))
    doff = bytearray(ipv4(A, B, 6, tcp(40002, 80, 0x18, b"hello")))
    doff[32] = 0x20                                                       # TCP header of 8 bytes
    w.write(3.0, eth(bytes(doff)))
    w.write(4.0, eth(ipv4(A, B, 17, struct.pack("!HHHH", 40003, 9, 3, 0) + b"hello")))   # UDP length 3
    cut = eth(ipv4(A, B, 6, tcp(40004, 80, 0x18, b"x" * 400)))
    w.write(5.0, cut[:100], wire_len=len(cut))                            # cut by the snap length: not damage
    tso = bytearray(ipv4(A, B, 6, tcp(40005, 80, 0x18, b"y" * 400)))
    tso[2:4] = b"\x00\x00"                                                # length 0 from segmentation offload
    w.write(6.0, eth(bytes(tso)))
    w.close()
    store, s = scan(tmp_path / "t.pcap", tmp_path)
    assert sorted(s.row(i)[3] for i in s.match("is:damaged")) == [40001, 40002, 40003]
    assert store.n == 6


# ------------------------------------------------------------------------------------ damaged files

def _plain(path, fmt, n=400, **kw):
    w = CaptureWriter(str(path), fmt=fmt, **kw)
    for i in range(n):
        w.write(1000.0 + i * 0.5, eth(ipv4(A, B, 6, tcp(1024 + i, 80, 0x18, bytes([1 + i % 250]) * (20 + i % 700)))))
    w.close()
    with open(str(path), "rb") as fh:
        return fh.read()


def damaged_files(tmp, fmt, **kw):
    """-> [(name, path, least packets that must survive of 400)]"""
    raw = _plain(os.path.join(str(tmp), "good." + fmt), fmt, **kw)
    rnd = random.Random(5)
    mid = len(raw) // 2
    junk = bytes(rnd.randrange(256) for _ in range(5000))
    out = []
    for name, data, least in (
            ("junk", raw[:mid] + junk + raw[mid + 5000:], 380),
            ("zeros", raw[:mid] + bytes(30000) + raw[mid + 30000:], 290),
            ("hole", raw[:mid] + raw[mid + 1234:], 395),
            ("extra", raw[:mid] + junk[:333] + raw[mid:], 397),
            ("twice", raw[:mid // 2] + junk[:1500] + raw[mid // 2 + 1500:mid] + junk[:999] + raw[mid:], 390),
            ("tail", raw[:mid] + junk, 190),
            ("cut", raw[:-11], 400)):
        path = os.path.join(str(tmp), "%s.%s" % (name, fmt))
        with open(path, "wb") as fh:
            fh.write(data)
        out.append((name, path, least))
    return out


@pytest.mark.parametrize("fmt,kw", [("pcap", {}), ("pcap", {"endian": ">", "nanos": True}), ("pcapng", {}),
                                    ("pcapng", {"endian": ">"})])
def test_damaged_files_are_read_past_the_damage(tmp_path, fmt, kw):
    for name, path, least in damaged_files(tmp_path, fmt, **kw):
        store, s = scan(path, tmp_path)
        m = store.meta
        assert least <= m["packets"] <= 401, (name, m["packets"], m["warnings"])
        assert (m["damaged"] > 0) == (name not in ("cut", "tail")), (name, m["damaged"], m["warnings"])
        assert m["truncated"] == (name in ("cut", "tail")), name
        assert m["warnings"], name
        if name == "twice":
            assert m["damaged"] == 2
        for i in range(0, store.meta["packets"], 37):          # what was kept can still be opened
            assert store.offsets([i])[0] < os.path.getsize(path)


def test_resync_agrees_with_a_plain_search(tmp_path):
    """The quick pre-check may never skip a spot the full test would accept."""
    rnd = random.Random(11)
    raw = _plain(tmp_path / "g.pcap", "pcap", n=60)
    for trial in range(40):
        cut = rnd.randrange(24, len(raw) - 2000)
        data = raw[:cut] + bytes(rnd.choice((0, 0, 1, 255, rnd.randrange(256))) for _ in range(rnd.randrange(1, 600))) \
            + raw[cut + rnd.randrange(0, 300):]
        path = tmp_path / ("r%d.pcap" % trial)
        path.write_bytes(data)
        sc = engine_py.Scanner(1000)
        with open(path, "rb") as fh:
            for at in (cut, cut + 7, cut + 150):
                quick = sc.resync_pcap(fh, at, len(data), "<", 16, engine_py.MAX_PACKET, False)
                slow = -1
                rec = struct.Struct("<IIII").unpack_from
                for p in range(at + 1, len(data) - 15):
                    q, ref, ok = p, None, True
                    for _ in range(3):
                        if q == len(data):
                            break
                        if q + 16 > len(data):
                            ok = False
                            break
                        sec, frac, incl, wlen = rec(data, q)
                        if not (0 < incl <= engine_py.MAX_PACKET and incl <= wlen <= engine_py.MAX_PACKET
                                and frac < 1000000 and (ref is None or ref - 3600 <= sec <= ref + 2592000)):
                            ok = False
                            break
                        q, ref = q + 16 + incl, sec
                    if ok:
                        slow = p
                        break
                assert quick == slow, (trial, at, quick, slow)


# ------------------------------------------------------------------------------------ names for nothing

def random_payloads(count, seed):
    """-> [(bytes, source port, destination port)]: any length up to 1500, the lengths some rules key on made common."""
    rnd = random.Random(seed)
    out = []
    for _ in range(count):
        n = rnd.choice((48, 48, 64, 72, 92, 148, 240, 300)) if rnd.random() < 0.4 else rnd.randrange(1, 1501)
        out.append((rnd.getrandbits(8 * n).to_bytes(n, "little"), 20000 + rnd.randrange(40000), 20000 + rnd.randrange(40000)))
    return out


def test_random_bytes_rarely_get_a_name():
    """Measured over 2 million such payloads: 0.002% named by detect.tcp, 0.005% by detect.udp."""
    named = {"tcp": 0, "udp": 0}
    for data, sp, dp in random_payloads(50000, 20241201):
        named["tcp"] += bool(detect.tcp(data[:detect.HEAD], len(data), sp, dp) & 0xFF)
        named["udp"] += bool(detect.udp(data[:detect.HEAD], len(data), sp, dp) & 0xFF)
    assert named["tcp"] < 50000 * 0.0002 and named["udp"] < 50000 * 0.0005, named


def test_names_need_more_than_a_lucky_byte():
    ntp = lambda *head: bytes(head) + bytes(48 - len(head))                                  # noqa: E731
    assert detect.udp(ntp(0x23, 200, 99, 0x55), 48, 40000, 4123) == detect.NONE              # stratum, poll, precision
    assert detect.udp(ntp(0x23, 200, 99, 0x55), 48, 40000, 123) == detect.NTP                # ... not asked on its port
    assert detect.udp(ntp(0x23, 2, 10, 0xEC), 48, 40000, 4123) == detect.NTP
    assert detect.udp(ntp(0x23), 48, 40000, 4123) == detect.NTP
    for head in ((0x23, 17, 10, 0xEC), (0x23, 2, 18, 0xEC), (0x23, 2, 10, 0x7F), (0x00, 2, 10, 0xEC), (0x26, 2, 10, 0xEC)):
        assert detect.udp(ntp(*head), 48, 40000, 4123) == detect.NONE, head
    krb = b"\x6a\x1e\x30\x1c" + bytes(28)
    assert detect.udp(krb, 32, 40000, 88) == detect.KERBEROS
    assert detect.udp(b"\x6a\x1e\x31\x1c" + bytes(28), 32, 40000, 88) == detect.NONE         # no SEQUENCE inside
    assert detect.udp(b"j\x1e" + b"ust some text that is 32 long.", 32, 40000, 88) == detect.NONE
    assert detect.tcp(struct.pack("!I", 32) + krb, 36, 40000, 88) == detect.KERBEROS
    assert detect.tcp(struct.pack("!I", 32) + b"\x6a\x1e\x31\x1c" + bytes(28), 36, 40000, 88) == detect.NONE
    assert detect.tcp(struct.pack("!I", 32) + b"\x6a\x1d\x30\x1c" + bytes(28), 36, 40000, 88) == detect.NONE   # wrong length
    data = b"\x04\x00\x00\x00" + bytes(60)
    assert detect.udp(data, 64, 40000, 41000) == detect.WIREGUARD
    for at in (12, 13, 14, 15):                                                              # a counter beyond 2^32
        assert detect.udp(data[:at] + b"\x01" + data[at + 1:], 64, 40000, 41000) == detect.NONE
    assert detect.udp(data[:8] + b"\xff\xff\xff\xff" + data[12:], 64, 40000, 41000) == detect.WIREGUARD
    assert detect.udp(b"\x04\x00\x00\x00" + bytes(8), 32, 40000, 41000) == detect.NONE       # too little of it captured
    assert detect.tcp(b"\xff\xfb\x18", 3, 40000, 23) == detect.TELNET
    assert detect.tcp(b"\xff\xfd\x3f", 3, 40000, 23) == detect.TELNET
    assert detect.tcp(b"\xff\xfb\x99", 3, 40000, 23) == detect.NONE                          # no such option
    assert detect.tcp(b"\xff\xfd\x40", 3, 40000, 23) == detect.NONE
