"""The Rust core must write exactly what the Python reference engine writes.

Every case runs both engines on the same capture and compares every output
file byte for byte (meta.json is compared after parsing; only "engine" differs).
"""

import hashlib
import json
import os
import random
import struct
import subprocess

import pytest

from py_func import engine_py
from py_func.proto import SERVER_PORTS
from py_func.store import Store
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp

CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core", "target", "release", "pycapmap-core")
if os.name == "nt":
    CORE += ".exe"

pytestmark = pytest.mark.skipif(
    not os.path.exists(CORE), reason="Rust core not built (run: cargo build --release in core/)")


def run_core(path, out, max_flows=None):
    cmd = [CORE, "scan", str(path), str(out)]
    if max_flows is not None:
        cmd += ["--max-flows", str(max_flows)]
    return subprocess.run(cmd, capture_output=True, text=True)


def same(path, tmp, max_flows=1_000_000, tag="x"):
    """Run both engines; assert identical output.  Returns the Python meta (None if not a capture)."""
    a, b = os.path.join(str(tmp), tag + "-py"), os.path.join(str(tmp), tag + "-rs")
    try:
        engine_py.scan(str(path), a, max_flows=max_flows)
    except engine_py.CaptureError as exc:
        res = run_core(path, b, max_flows)
        assert res.returncode == 2 and res.stdout.strip().splitlines()[-1] == "ERR %s" % exc, res.stdout
        return None
    res = run_core(path, b, max_flows)
    assert res.returncode == 0, (res.stdout[-300:], res.stderr[-300:])
    lines = res.stdout.strip().splitlines()
    assert lines[-1] == "OK" and all(line.startswith("P ") for line in lines[:-1])
    names = sorted(os.listdir(a))
    assert names == sorted(os.listdir(b))
    for name in names:
        with open(os.path.join(a, name), "rb") as fa, open(os.path.join(b, name), "rb") as fb:
            da, db = fa.read(), fb.read()
        if name == "meta.json":
            ma, mb = json.loads(da), json.loads(db)
            assert ma.pop("engine") == "python" and mb.pop("engine") == "rust"
            assert ma == mb
            for key in ("first_ts", "last_ts", "tl_scale"):          # floats, not ints that compare equal
                assert type(mb[key]) is float, key
            assert all(type(v) is float for row in mb["ifaces"] for v in row[2:])
        else:
            assert da == db, "%s differs (%d vs %d bytes)" % (name, len(da), len(db))
    st = Store(a)                                   # every packet and byte sits in exactly one flow
    assert sum(st.pka) + sum(st.pkb) == st.meta["packets"] == st.flow_ix[-1]
    assert sum(st.bya) + sum(st.byb) == st.meta["bytes"]
    return st.meta


# ---------------------------------------------------------------------------------- hashes

@pytest.mark.parametrize("size", [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 121, 1000, 4097])
def test_builtin_hashes_match_hashlib(size):
    data = bytes(random.Random(size).randrange(256) for _ in range(size))
    for algo in ("md5", "sha256"):
        out = subprocess.run([CORE, algo, data.hex()], capture_output=True, text=True).stdout.strip()
        assert out == hashlib.new(algo, data).hexdigest(), (algo, size)


# ---------------------------------------------------------------------------------- whole captures

FORMATS = {
    "pcap": {},
    "pcap-nanos-bigendian": {"nanos": True, "endian": ">"},
    "pcapng": {"fmt": "pcapng"},
    "pcapng-bigendian-nanos": {"fmt": "pcapng", "endian": ">", "tsresol": 9},
}


@pytest.mark.parametrize("variant", sorted(FORMATS))
def test_office_capture(tmp_path, variant):
    path = str(tmp_path / "office.cap")
    w = synth.office_capture(path, packets=20000, tail_hosts=200, bad_ips=["185.234.217.222"], **FORMATS[variant])
    meta = same(path, tmp_path)
    assert meta["packets"] == w.packets and meta["bytes"] == w.wire_bytes


def _ip_frame():
    return ipv4(ip4("10.1.1.1"), ip4("10.2.2.2"), 17, udp(1234, 5678, bytes(40)))


LINKS = [
    (101, lambda p: p),
    (228, lambda p: p),
    (113, lambda p: bytes(14) + b"\x08\x00" + p),
    (276, lambda p: b"\x08\x00" + bytes(18) + p),
    (0, lambda p: struct.pack("<I", 2) + p),
    (108, lambda p: struct.pack(">I", 2) + p),
    (127, lambda p: struct.pack("<BBHI", 0, 0, 8, 0) + b"\x08\x02" + bytes(22) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + p),
    (127, lambda p: struct.pack("<BBHI", 0, 0, 8, 0) + b"\x88\x02" + bytes(24) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + p),
    (1, lambda p: eth(b"\x11\x00\x00\x00\x00\x00\x00\x21" + p, ethertype=0x8864)),
    (1, lambda p: eth(b"\x00\x01\x40\x40" + b"\x00\x02\x41\x40" + p, ethertype=0x8847)),
    (1, lambda p: eth(p, vlan=(10, 20, 30))),
    (105, lambda p: b"\x08\x01" + bytes(22) + b"\xaa\xaa\x03\x00\x00\x00\x86\xdd" + p),
]


@pytest.mark.parametrize("index", range(len(LINKS)))
def test_link_types_and_encapsulations(tmp_path, index):
    linktype, wrap = LINKS[index]
    path = str(tmp_path / "lt.pcap")
    w = CaptureWriter(path, linktype=linktype)
    for i in range(5):
        w.write(1700000000 + i, wrap(_ip_frame()))
        w.write(1700000000 + i + 0.5, wrap(_ip_frame())[:9 + i])            # runts of several lengths
    w.close()
    assert same(path, tmp_path)["packets"] == 10


def test_frames_without_ip(tmp_path):
    path = str(tmp_path / "odd.pcap")
    w = CaptureWriter(path, linktype=147)
    for i in range(3):
        w.write(1700000000 + i, bytes(64))
    w.close()
    same(path, tmp_path, tag="a")

    path = str(tmp_path / "wifi.pcap")
    w = CaptureWriter(path, linktype=127)
    w.write(1700000000, struct.pack("<BBHI", 0, 0, 8, 0) + b"\x80\x00" + bytes(40))      # beacon
    w.write(1700000001, struct.pack("<BBHI", 0, 0, 8, 0) + b"\x08\x42" + bytes(60))      # encrypted data
    w.write(1700000002, struct.pack("<BBHI", 0, 0, 8, 0) + b"\x48\x02" + bytes(60))      # null data
    w.write(1700000003, struct.pack("<BBHI", 0, 0, 8, 0) + b"\x08\x02" + bytes(60))      # data, no SNAP
    w.write(1700000004, struct.pack("<BBHI", 0, 0, 900, 0) + bytes(30))                  # radiotap longer than frame
    w.write(1700000005, b"\x00\x00")                                                       # runt
    w.close()
    same(path, tmp_path, tag="b")

    path = str(tmp_path / "ether.pcap")
    w = CaptureWriter(path)
    for i, et in enumerate((0x0806, 0x8035, 0x88CC, 0x888E, 0x8863, 0x88E5, 0x88F7, 0x8809, 0x88A2, 0x8899, 0x9000,
                            0x88B5, 0x88E1, 0x893A, 0x2000, 0x0026, 0x05FF, 0x0600, 0xABCD, 0xFFFF, 0x8864, 0x8847)):
        w.write(1700000000 + i, eth(bytes(46), ethertype=et))
        w.write(1700000000 + i, eth(bytes(46), ethertype=et))
    w.write(1700000100, eth(bytes(2), ethertype=0x8100))                                   # tag cut short
    w.write(1700000101, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, b"")[:12]))          # IPv4 cut short
    w.write(1700000102, eth(b"\x35" + bytes(40)))                                          # bad IPv4 version
    w.write(1700000103, eth(b"\x41" + bytes(40)))                                          # header length < 20
    w.write(1700000104, eth(bytes(20), ethertype=0x86DD))                                  # IPv6 cut short
    w.write(1700000105, eth(b"\x40" + bytes(60), ethertype=0x86DD))                        # bad IPv6 version
    w.close()
    same(path, tmp_path, tag="c")


def test_ip_corner_cases(tmp_path):
    """Options, fragments, extension headers, odd protocols (including 76, whose key starts with 'L')."""
    a6, b6 = synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2")
    path = str(tmp_path / "ip.pcap")
    w = CaptureWriter(path)
    t = 1700000000.0
    for proto in (1, 2, 6, 17, 33, 41, 47, 50, 58, 76, 132, 136, 255):
        w.write(t, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), proto, struct.pack("!HH", 1000, 2000) + bytes(30))))
        w.write(t, eth(ipv4(ip4("10.0.0.2"), ip4("10.0.0.1"), proto, struct.pack("!HH", 2000, 1000) + bytes(30))))
        w.write(t, eth(synth.ipv6(a6, b6, proto, struct.pack("!HH", 1000, 2000) + bytes(30)), ethertype=0x86DD))
        t += 1
    opt = b"\x94\x04\x00\x00"
    w.write(t, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(40000, 443, 0x18, bytes(50)), options=opt)))
    w.write(t, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(5000, 5001, bytes(100))[:60], frag=0x2000)))
    w.write(t, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, bytes(60), frag=185)))
    for ext, nh in ((struct.pack("!BB6x", 17, 0), 0), (struct.pack("!BB6x", 17, 0), 43), (struct.pack("!BB6x", 17, 0), 60),
                    (struct.pack("!BBHI", 17, 0, 0, 9), 44), (struct.pack("!BBHI", 17, 0, 8 << 3, 9), 44),
                    (struct.pack("!BB10x", 17, 1), 51), (struct.pack("!BB6x", 59, 0), 0)):
        w.write(t, eth(synth.ipv6(a6, b6, nh, udp(4000, 4001, bytes(20)), ext=ext), ethertype=0x86DD))
    w.write(t, eth(synth.ipv6(a6, b6, 0, bytes(3)), ethertype=0x86DD))                    # extension header cut short
    chain = b"".join(struct.pack("!BB6x", 0, 0) for _ in range(14))                       # more headers than we follow
    w.write(t, eth(synth.ipv6(a6, b6, 0, chain + udp(1, 2)), ethertype=0x86DD))
    w.write(t, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(1, 2, 0x10)) + bytes(6)))  # Ethernet padding
    frame = bytearray(eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(3, 4, 0x18, bytes(40)))))
    frame[14 + 2:14 + 4] = struct.pack("!H", 24)                                           # total length < headers
    w.write(t, bytes(frame))
    frame = bytearray(eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(5, 6, 0x18, bytes(40)))))
    frame[14 + 20 + 12] = 0xF0                                                             # data offset past the end
    w.write(t, bytes(frame))
    frame[14 + 20 + 12] = 0x10                                                             # data offset < 20
    w.write(t, bytes(frame))
    w.close()
    same(path, tmp_path)


def test_every_server_port_orients_the_same(tmp_path):
    """No SYN, server speaks first: only the port table can tell client from server."""
    path = str(tmp_path / "ports.pcap")
    w = CaptureWriter(path)
    ports = sorted(SERVER_PORTS) + [19, 81, 1024, 4444, 8081, 50000, 65535]
    for i, port in enumerate(ports):
        for proto, seg in ((17, udp(port, 40000 + i % 100, bytes(12))), (6, tcp(port, 40000 + i % 100, 0x18, bytes(12)))):
            w.write(1700000000 + i, eth(ipv4(ip4("10.0.0.9"), ip4("10.0.1.%d" % (i % 250 + 1)), proto, seg)))
        other = ports[(i * 7 + 3) % len(ports)]                                           # both ends well known
        w.write(1700000000 + i, eth(ipv4(ip4("10.0.2.9"), ip4("10.0.3.%d" % (i % 250 + 1)), 17, udp(port, other, bytes(12)))))
    w.close()
    same(path, tmp_path)


def test_pcapng_interfaces_sections_and_old_block_types(tmp_path):
    path = str(tmp_path / "multi.pcapng")
    w = CaptureWriter(path, fmt="pcapng")
    w.add_interface(101, name=b"tun0")
    ether = eth(_ip_frame())
    w.write(1700000000.5, ether, iface=0)
    w.write(1700000001.5, _ip_frame(), iface=1)
    w._block(0x0BAD, b"custom block the reader has never heard of")
    w._block(3, struct.pack("<I", len(ether)) + ether)
    w._block(2, struct.pack("<HHIIII", 1, 0, 0, 0, len(_ip_frame()), len(_ip_frame())) + _ip_frame())
    w.write(1700000002.5, ether, iface=7)
    w._block(1, b"")                                                    # interface block with no body at all
    w._block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 0x83)       # 1/8 s ticks
             + struct.pack("<HHq", 14, 8, -1700000000) + struct.pack("<HH4s", 2, 3, b"e\x00\x00\x00") + bytes(4))
    w.write(1700000004.25, ether, iface=3)
    w._block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 30) + bytes(4))   # absurd resolution
    w._block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HHB3x", 9, 1, 0xFF) + bytes(4))
    w._block(6, struct.pack("<IIIII", 4, 0xFFFFFFFF, 0xFFFFFFFF, len(ether), len(ether)) + ether)   # wild timestamp
    w._block(6, struct.pack("<IIIII", 0, 5, 6, 9000, 20) + ether)       # captured length past the block
    w._block(6, b"")                                                    # packet block too short
    w._block(3, b"")
    w._block(2, b"")
    w.close()
    with open(path, "ab") as fh:                                        # second section, other byte order
        app = b"other \"tool\" \\ 2\x00\x07"
        opts = struct.pack(">HH", 4, len(app)) + app + bytes(-len(app) % 4) + struct.pack(">HH", 3, 2) + b"os\x00\x00" \
            + struct.pack(">HH", 2, 0) + struct.pack(">HH", 0, 0)
        body = struct.pack(">IHHq", 0x1A2B3C4D, 1, 0, -1) + opts
        fh.write(struct.pack(">II", 0x0A0D0D0A, len(body) + 12) + body + struct.pack(">I", len(body) + 12))
        idb = struct.pack(">HHI", 1, 0, 65535)
        fh.write(struct.pack(">II", 1, len(idb) + 12) + idb + struct.pack(">I", len(idb) + 12))
        pad = -len(ether) % 4
        total = 32 + len(ether) + pad
        units = int(1700000003.5 * 1e6)
        fh.write(struct.pack(">IIIIIII", 6, total, 0, units >> 32, units & 0xFFFFFFFF, len(ether), len(ether))
                 + ether + bytes(pad) + struct.pack(">I", total))
        fh.write(struct.pack(">III", 1, 12, 12))                        # empty interface block at the very end
    meta = same(path, tmp_path)
    assert meta["packets"] == 8 and len(meta["sections"]) == 2 and meta["app"] == 'other "tool" \\ 2'


def _simple(path, n=200, **kw):
    w = CaptureWriter(path, **kw)
    for i in range(n):
        w.write(1700000000 + i * 0.01,
                eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(1000 + i % 7, 80, 0x18, bytes(100)))))
    w.close()
    return w


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_damaged_files(tmp_path, fmt):
    path = str(tmp_path / "cut.cap")
    _simple(path, fmt=fmt)
    original = open(path, "rb").read()
    for cut in (37, 1, 3, 4, 8, 11, 12, 15, 16, 20, 27, 28, 29, 100, 154, 170, len(original) - 24, len(original) - 30):
        with open(path, "wb") as fh:
            fh.write(original[:len(original) - cut])
        meta = same(path, tmp_path, tag="cut%d" % cut)
        if cut == 37:
            assert meta["packets"] == 199 and meta["truncated"] and meta["warnings"] == ["cut off mid-packet"]
    data = bytearray(original)
    if fmt == "pcap":
        data[24 + 50 * 170 + 8:24 + 50 * 170 + 12] = struct.pack("<I", 0xFFFFFF00)        # impossible record length
    else:
        at = data.find(struct.pack("<II", 6, 188), 2000)
        data[at + 4:at + 8] = struct.pack("<I", 7)                                         # impossible block length
    with open(path, "wb") as fh:
        fh.write(data)
    meta = same(path, tmp_path, tag="bad")
    assert meta["truncated"] and meta["warnings"][0].startswith("damaged after packet")
    if fmt == "pcap":                                                                      # oversized but complete record
        data = bytearray(original[:24]) + struct.pack("<IIII", 1, 2, 300000, 300000) + bytes(300000) + original[24:]
        with open(path, "wb") as fh:
            fh.write(data)
        same(path, tmp_path, tag="big")
        with open(path, "wb") as fh:                                                       # ... and one that is not there
            fh.write(original + struct.pack("<IIII", 1, 2, 300000, 300000) + bytes(1000))
        same(path, tmp_path, tag="big2")


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_capture_without_packets(tmp_path, fmt):
    path = str(tmp_path / "empty.cap")
    CaptureWriter(path, fmt=fmt).close()
    assert same(path, tmp_path)["packets"] == 0


@pytest.mark.parametrize("content,message", [
    (b"", "empty file"), (b"hello", "not a pcap or pcapng file"), (b"\x00" * 64, "not a pcap or pcapng file"),
    (b"\xd4\xc3\xb2\xa1" + bytes(10), "not a pcap or pcapng file"), (b"this is not a capture" * 9, "not a pcap or pcapng file"),
])
def test_files_that_are_not_captures(tmp_path, content, message):
    path = tmp_path / "junk.pcap"
    path.write_bytes(content)
    res = run_core(path, tmp_path / "out")
    assert res.returncode == 2 and res.stdout.strip() == "ERR " + message
    assert not (tmp_path / "out").exists()
    assert same(path, tmp_path) is None
    res = run_core(tmp_path / "missing.pcap", tmp_path / "out")
    assert res.returncode == 2 and res.stdout.startswith("ERR ")


def test_short_pcapng_headers(tmp_path):
    for i, content in enumerate((b"\x0a\x0d\x0d\x0a", b"\x0a\x0d\x0d\x0a" + bytes(8), b"\x0a\x0d\x0d\x0a" + bytes(40),
                                 b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a" + bytes(7),
                                 b"\x0a\x0d\x0d\x0a\x1d\x00\x00\x00\x4d\x3c\x2b\x1a" + bytes(40))):
        path = tmp_path / ("ng%d.pcapng" % i)
        path.write_bytes(content)
        same(path, tmp_path, tag="ng%d" % i)


def test_snaplen_cut_packets(tmp_path):
    path = str(tmp_path / "snap.pcap")
    w = CaptureWriter(path, snaplen=60)
    big = eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 6, tcp(40000, 443, 0x10, bytes(1400))))
    for i in range(10):
        w.write(1700000000 + i, big, wire_len=len(big))
    for cut in range(14, 60):                                           # cut at every point of the headers
        w.write(1700000020 + cut, big[:cut], wire_len=1454)
    hello = eth(ipv4(ip4("10.0.0.3"), ip4("10.0.0.2"), 6, tcp(40001, 443, 0x18, synth.tls_client_hello("cut.example"))))
    w.snaplen = 262144
    for cut in range(54, len(hello), 7):                                # ClientHello cut at many points
        frame = bytearray(hello[:cut])
        frame[34:36] = struct.pack("!H", 40001 + cut)
        w.write(1700000100 + cut, bytes(frame), wire_len=len(hello))
    w.close()
    same(path, tmp_path)


def test_timestamps_out_of_order_and_wild(tmp_path):
    path = str(tmp_path / "time.pcap")
    w = CaptureWriter(path)
    frame = eth(_ip_frame())
    for ts in (1700000050.0, 1700000010.0, 0.0, 1700000030.0, 4000000000.0, 1700000020.0, 4294967295.999999):
        w.write(ts, frame)
    w.close()
    meta = same(path, tmp_path)
    assert meta["first_ts"] == 0.0 and meta["last_ts"] > 4.2e9


def test_long_sparse_capture(tmp_path):
    path = str(tmp_path / "long.pcap")
    w = CaptureWriter(path)
    frame = eth(_ip_frame())
    for i in range(30000):
        w.write(1600000000 + i * 3600.0, frame)                         # one packet an hour for 3.4 years
    w.close()
    assert same(path, tmp_path)["packets"] == 30000


def test_timeline_coarsens_identically(tmp_path):
    path = str(tmp_path / "ticks.pcap")
    w = CaptureWriter(path)
    frame = eth(_ip_frame())
    for i in range(125000):                                             # more buckets than the timeline may hold
        w.write(1600000000 + i * 1.0 + (i % 3) * 0.3, frame)
    w.close()
    meta = same(path, tmp_path)
    assert meta["tl_scale"] < 1000.0


def _many_flows(path, n):
    w = CaptureWriter(path)
    for i in range(n):
        src = ip4("10.%d.%d.%d" % (i % 7, i // 250 % 250, 1 + i % 250))
        w.write(1700000000 + i * 0.001, eth(ipv4(src, ip4("10.9.9.9"), 6, tcp(1024 + i % 60000, 80, 0x02))))
        if i % 5 == 0:
            w.write(1700000000 + i * 0.001, eth(ipv4(ip4("10.9.9.9"), src, 6, tcp(80, 1024 + i % 60000, 0x12))))
        if i % 50 == 0:
            w.write(1700000000 + i * 0.001, synth.arp_request(src, ip4("10.9.9.9")))
    w.close()


@pytest.mark.parametrize("limit", [16, 17, 1000, 6000, 6001, 1_000_000])
def test_flow_limit(tmp_path, limit):
    path = str(tmp_path / "many.pcap")
    _many_flows(path, 6000)
    meta = same(path, tmp_path, max_flows=limit)
    assert (meta["overflow_packets"] > 0) == (limit < 6001)             # 6000 flows + the ARP pseudo flow
    if limit == 16:
        res = run_core(path, tmp_path / "low", 3)                       # values below 16 are raised to 16
        assert res.returncode == 0
        for name in ("proto.u8", "pkt_flow.u32", "strings.txt"):
            assert (tmp_path / "low" / name).read_bytes() == (tmp_path / "x-rs" / name).read_bytes()


def test_content_corner_cases(tmp_path):
    """TLS, HTTP, SSH and DNS payloads that are split, repeated, reordered or wrong."""
    path = str(tmp_path / "content.pcap")
    w = CaptureWriter(path)
    srv = ip4("10.0.0.2")
    state = {"t": 1700000000.0, "port": 30000}

    def seg(port, to_server, payload, seq, flags=0x18):
        state["t"] += 0.001
        a, b = (ip4("10.0.0.1"), srv) if to_server else (srv, ip4("10.0.0.1"))
        ports = (port, 443) if to_server else (443, port)
        w.write(state["t"], eth(ipv4(a, b, 6, tcp(ports[0], ports[1], flags, payload, seq=seq))))

    def conn():
        state["port"] += 1
        return state["port"]

    hello = synth.tls_client_hello("split.example", pad=3000, profile=synth.PROFILES[0])
    flight = synth.tls_server_flight(False, 0xC02F, b"h2", synth.certificate("split.example"))
    for step in (1, 2, 5, 97, 700, 1460, 5000):                         # every segmentation
        p = conn()
        for i in range(0, len(hello), step):
            seg(p, True, hello[i:i + step], 1 + i)
        for i in range(0, len(flight), step):
            seg(p, False, flight[i:i + step], 1 + i)
    p = conn()                                                          # retransmission, then a hole
    seg(p, True, hello[:1000], 1)
    seg(p, True, hello[:1000], 1)
    seg(p, True, hello[1000:2000], 1001)
    seg(p, True, hello[2500:], 2501)
    seg(p, True, hello[2000:2500], 2001)
    p = conn()                                                          # sequence numbers wrapping around
    seg(p, True, hello[:1000], 0xFFFFFF00)
    seg(p, True, hello[1000:], (0xFFFFFF00 + 1000) & 0xFFFFFFFF)
    p = conn()                                                          # handshake spread over many TLS records
    body = hello[5:]
    recs = b"".join(b"\x16\x03\x01" + struct.pack("!H", len(body[i:i + 300])) + body[i:i + 300] for i in range(0, len(body), 300))
    seg(p, True, recs, 1)
    for junk in (b"\x16\x03\x01\xff\xff\x01" + bytes(50), b"\x16\x03\x01\x00\x04\x01\x00\x00\x00", b"\x16\x03\x01\x00\x02\x02\x00",
                 b"\x16\x03\x03\x00\x30\x02\x00\x00\x2c" + bytes(44), b"\x16\x03\x03\x00\x0a\x0b\x00\x00\x06\x00\x00\x03\x00\x00\x00",
                 b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00", b"\x16\x03\x01\x00\x05\x01\x00\x00\x40\x03" + bytes(10),
                 b"\x16\x02\x01\x00\x05\x01", b"\x16\x03\x01", b"\x17\x03\x03\x00\x10" + bytes(16), b"\x16"):
        seg(conn(), True, junk, 1)
        seg(state["port"], False, junk, 1)
    for i, mutate in enumerate(range(9, len(hello), 11)):                # ClientHellos with one byte changed
        bad = bytearray(hello)
        bad[mutate] ^= 1 + (0x5A + i) % 255
        seg(conn(), True, bytes(bad), 1)
    for i, mutate in enumerate(range(5, len(flight), 13)):               # server flights with one byte changed
        bad = bytearray(flight)
        bad[mutate] ^= 1 + (0x33 + i) % 255
        seg(conn(), False, bytes(bad), 1)
    for request in (b"GET / HTTP/1.1\r\n\r\n", b"GET /\r\n\r\n", b"GET  / HTTP/1.1\r\nHost\r\n: x\r\n:y\r\nA:\r\n\r\n",
                    b"POST / HTTP/1.0\r\nhost: [::1]:80\r\nCOOKIE: a=1;;b; c=3=4 ;\t\r\ncookie: z\r\nReferer:\r\n\r\n",
                    b"PUT /x HTTP/2.0\r\nAccept-Language: E\r\nHost: Example.COM.:8080\r\n\r\n",
                    b"DELETE /x HTTP/3.0\r\nAccept-Language: en-GB-oed,fr\r\nHost: a_b.c:x:9\r\n\r\n",
                    b"OPTIONS * HTTP/1.1\r\nAccept-Language: \xe5\xe4-\r\nHost: \xff\r\n\r\n",
                    b"PATCH /x HTTP/1.1\r\nAccept-Language:\r\nHost: :80\r\n\r\n", b"CONNECT a:1 HTTP/1.1\nHost: a\n\n\r\n\r\n",
                    b"TRACE / HTTP/1.1\r\n" + b"".join(b"H%d: v\r\n" % i for i in range(120)) + b"\r\n",
                    b"GET", b"GET ", b"POST", b"POST ", b"HEAD /", b"BREW / HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nHost: never-ends\r\n"):
        seg(conn(), True, request, 1)
    p = conn()                                                          # headers longer than we keep
    for i in range(12):
        seg(p, True, (b"GET / HTTP/1.1\r\n" if i == 0 else b"") + b"X-Pad: " + bytes(b"a") * 900 + b"\r\n", 1 + i * 925)
    for banner in (b"SSH-2.0-x\r\n", b"SSH-", b"SSH", b"ssh-2.0\r\n"):
        p = conn()
        seg(p, True, b"", 1, flags=0x10)
        seg(p, False, banner, 1)
        seg(p, True, banner, 1)
        for i in range(230):
            seg(p, i % 3 != 0, bytes(20 + i % 4 * 16), 100 + i)
            seg(p, i % 3 == 0, b"", 1, flags=0x10)
            if i % 50 == 0:
                seg(p, True, b"", 1, flags=0x11)
    w.close()
    same(path, tmp_path)


def _dns(qid, flags, qd, an, ns, ar, body):
    return struct.pack("!HHHHHH", qid, flags, qd, an, ns, ar) + body


def test_dns_corner_cases(tmp_path):
    path = str(tmp_path / "dns.pcap")
    w = CaptureWriter(path)
    n = synth.dns_name
    q = n("Www.Example.COM") + struct.pack("!HH", 1, 1)
    a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip4("93.184.216.34")
    aaaa = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + synth.ip6("2606:2800:220:1::1")
    loop = b"\xc0\x0c"
    messages = [
        _dns(1, 0x0100, 1, 0, 0, 0, q), _dns(1, 0x8180, 1, 2, 0, 0, q + a + aaaa), _dns(2, 0x8183, 1, 0, 0, 0, q),
        _dns(3, 0x8180, 0, 1, 0, 0, n("no.question.example") + struct.pack("!HHIH", 1, 1, 60, 4) + ip4("1.2.3.4")),
        _dns(4, 0x8180, 1, 3, 0, 0, q + a + a + a), _dns(5, 0x8180, 1, 200, 0, 0, q + a * 80),
        _dns(6, 0x0100, 17, 0, 0, 0, q * 17), _dns(7, 0x2800, 1, 0, 0, 0, q), _dns(8, 0x0100, 1, 0, 0, 0, b"\x00" + bytes(4)),
        _dns(9, 0x0100, 1, 0, 0, 0, loop + bytes(4)), _dns(10, 0x0100, 1, 0, 0, 0, b"\x40abc\x00" + bytes(4)),
        _dns(11, 0x0100, 1, 0, 0, 0, b"\x05ab"), _dns(12, 0x0100, 1, 0, 0, 0, n("bad name\t\xff.x") + bytes(4)),
        _dns(13, 0x0100, 1, 0, 0, 0, n(".".join(["a" * 60] * 5)) + bytes(4)), _dns(14, 0x0100, 2, 0, 0, 0, q + n("second.q") + bytes(4)),
        _dns(15, 0x8180, 1, 1, 0, 0, q + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 5) + bytes(5)),
        _dns(16, 0x8180, 1, 1, 0, 0, q + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 400)),
        _dns(17, 0x8180, 1, 1, 0, 0, q + n("under_score.Example.") + struct.pack("!HHIH", 5, 1, 60, 2) + b"\xc0\x0c"),
        _dns(18, 0x0100, 1, 0, 0, 0, q)[:11], _dns(19, 0x8180, 1, 1, 0, 0, q + b"\xc0"), bytes(12), b"",
        _dns(20, 0x8180, 1, 1, 0, 0, n("trailing.dot.example.") + struct.pack("!HH", 1, 1) + a),
    ]
    t = 1700000000.0
    for i, msg in enumerate(messages):
        for sport, dport in ((40000 + i, 53), (53, 40000 + i), (5353, 5353), (40000 + i, 5353)):
            t += 0.001
            w.write(t, eth(ipv4(ip4("10.0.0.5"), ip4("10.0.0.1"), 17, udp(sport, dport, msg))))
    host = n("printer.local")
    mdns = _dns(0, 0x8400, 0, 1, 1, 1, n("_ipp._tcp.local") + struct.pack("!HHIH", 12, 1, 120, len(host)) + host
                + host + struct.pack("!HHIH", 1, 0x8001, 120, 4) + ip4("10.0.0.77")
                + host + struct.pack("!HHIH", 28, 0x8001, 120, 16) + synth.ip6("fe80::77"))
    w.write(t + 1, eth(ipv4(ip4("10.0.0.77"), ip4("224.0.0.251"), 17, udp(5353, 5353, mdns))))
    for i in range(12):                                                 # more than 8 names for one address
        msg = _dns(100 + i, 0x8180, 1, 1, 0, 0, n("alias%d.example" % i) + struct.pack("!HH", 1, 1) + b"\xc0\x0c"
                   + struct.pack("!HHIH", 1, 1, 60, 4) + ip4("192.0.2.1"))
        for _ in range(1 + i % 3):
            w.write(t + 2 + i, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.5"), 17, udp(53, 41000 + i, msg))))
    frame = bytearray(eth(ipv4(ip4("10.0.0.5"), ip4("10.0.0.1"), 17, udp(40000, 53, messages[0]))))
    frame[16:18] = struct.pack("!H", 30)                                # IP length cuts the DNS message
    w.write(t + 20, bytes(frame))
    w.close()
    same(path, tmp_path)


# ---------------------------------------------------------------------------------- fuzz

@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_fuzzed_captures_give_identical_output(tmp_path, fmt):
    seed_path = str(tmp_path / "seed.cap")
    synth.office_capture(seed_path, packets=900, fmt=fmt, scan_ports=60, sweep_hosts=30, tail_hosts=20,
                         bad_ips=["185.234.217.222"], seed=5)
    original = open(seed_path, "rb").read()
    rnd = random.Random(20240607 if fmt == "pcap" else 20240608)
    path = str(tmp_path / "fuzz.cap")
    rejected = 0
    for round_no in range(300):
        data = bytearray(original)
        mode = rnd.random()
        if mode < 0.55:
            for _ in range(rnd.choice((1, 2, 5, 20, 100, 400))):
                data[rnd.randrange(len(data))] = rnd.randrange(256)
        elif mode < 0.75:
            a, b, ln = rnd.randrange(len(data)), rnd.randrange(len(data)), rnd.randrange(1, 300)
            data[a:a + ln] = data[b:b + ln]
        elif mode < 0.9:
            a = rnd.randrange(len(data))
            del data[a:a + rnd.choice((1, 3, 17, 100000))]
        else:
            a = rnd.randrange(len(data) // 4) * 4
            data[a:a + 4] = rnd.choice((b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", b"\x00\x00\x00\x80", b"\x7f\xff\xff\xff",
                                        b"\x01\x00\x00\x00", b"\x4c\x00\x00\x00"))
        with open(path, "wb") as fh:
            fh.write(data)
        if same(path, tmp_path, max_flows=rnd.choice((300, 1_000_000)), tag="f") is None:
            rejected += 1
    assert rejected < 100


# ---------------------------------------------------------------------------------- reused 5-tuples

A, B = ip4("10.0.0.1"), ip4("10.0.0.2")


class Talk:
    """Writes packets between A:sport and B:dport and remembers what it wrote."""

    def __init__(self, path, sport=40000, dport=443, proto=6):
        self.w = CaptureWriter(path)
        self.sport, self.dport, self.proto = sport, dport, proto
        self.sent = []                              # (ts, wire length) per packet, in file order

    def tcp(self, ts, to_b, flags, payload=b"", seq=1, syn=None):
        ports = (self.sport, self.dport) if to_b else (self.dport, self.sport)
        if syn is None:
            seg = tcp(ports[0], ports[1], flags, payload, seq=seq)
        else:
            seg = struct.pack("!HHIIBBHHH", ports[0], ports[1], seq, 0, (5 + len(syn[1]) // 4) << 4, flags, syn[0], 0, 0) + syn[1]
        self.raw(ts, eth(ipv4(A, B, 6, seg) if to_b else ipv4(B, A, 6, seg)))

    def udp(self, ts, to_b, payload=b"x" * 20):
        ports = (self.sport, self.dport) if to_b else (self.dport, self.sport)
        seg = udp(ports[0], ports[1], payload)
        self.raw(ts, eth(ipv4(A, B, 17, seg) if to_b else ipv4(B, A, 17, seg)))

    def ping(self, ts, to_b):
        icmp = (b"\x08\x00" if to_b else b"\x00\x00") + bytes(62)
        self.raw(ts, eth(ipv4(A, B, 1, icmp) if to_b else ipv4(B, A, 1, icmp)))

    def raw(self, ts, frame):
        sec = int(ts)                               # what a reader gets back: microseconds
        self.sent.append((sec + int(round((ts - sec) * 1e6)) % 1000000 * 1e-6, len(frame)))
        self.w.write(ts, frame)

    def session(self, t, hello=b"", flight=b"", syn=synth._SYN_WIN11, end="fin", data=3):
        """Handshake, optional TLS hellos, some data, then FIN/FIN, RST or nothing.  Returns its last timestamp."""
        self.tcp(t, True, 0x02, syn=syn)
        self.tcp(t + 0.001, False, 0x12, syn=synth._SYN_LINUX)
        self.tcp(t + 0.002, True, 0x10)
        t += 0.003
        if hello:
            self.tcp(t, True, 0x18, hello)
            self.tcp(t + 0.001, False, 0x18, flight)
            t += 0.002
        for i in range(data):
            self.tcp(t, False, 0x18, bytes(500), seq=5000 + i * 500)
            self.tcp(t + 0.0005, True, 0x10)
            t += 0.001
        if end == "fin":
            self.tcp(t, True, 0x11)
            self.tcp(t + 0.001, False, 0x11)
            self.tcp(t + 0.002, True, 0x10)
            t += 0.002
        elif end == "rst":
            self.tcp(t, False, 0x14)
        return self.sent[-1][0]

    def check(self, tmp, max_flows=1_000_000, tag="x"):
        """Close, compare the engines, return the Python engine's flows as dicts."""
        self.w.close()
        meta = same(self.w._raw.name, tmp, max_flows=max_flows, tag=tag)
        st = Store(os.path.join(str(tmp), tag + "-py"))
        assert meta["version"] == 2 and meta["packets"] == len(self.sent)
        flows = []
        for i in range(st.n):
            frames = list(st.frames(i))
            assert frames == sorted(frames) and len(frames) == st.pka[i] + st.pkb[i]
            assert st.bya[i] + st.byb[i] == sum(self.sent[f][1] for f in frames)
            assert st.t0[i] == min(self.sent[f][0] for f in frames) and st.t1[i] == max(self.sent[f][0] for f in frames)
            flows.append({"packets": len(frames), "frames": frames, "t0": st.t0[i], "t1": st.t1[i], "proto": st.proto[i],
                          "ap": st.ap[i], "bp": st.bp[i], "a": st.ips[st.a[i]], "b": st.ips[st.b[i]],
                          "fla": st.fla[i], "flb": st.flb[i], "label": st.strings[st.l2[i]],
                          **{k: st.strings[getattr(st, k)[i]] for k in ("name", "ja3", "ja4", "ja4s", "ja4t", "ja4ts")}})
        assert [f["frames"][0] for f in flows] == sorted(f["frames"][0] for f in flows)      # ids follow first packets
        return flows


def test_tcp_tuple_reused_after_close(tmp_path):
    talk = Talk(str(tmp_path / "reuse.pcap"))
    t = 1700000000.0
    flight13 = synth.tls_server_flight(True, 0x1301)
    flight12 = synth.tls_server_flight(False, 0xC02F, b"h2", synth.certificate("second.example"))
    end = talk.session(t, synth.tls_client_hello("first.example", profile=synth.PROFILES[0]), flight13)
    first_packets = len(talk.sent)
    talk.session(end + 1.0, synth.tls_client_hello("second.example", profile=synth.PROFILES[1]), flight12, syn=synth._SYN_MAC)
    one, two = talk.check(tmp_path)
    assert one["packets"] == first_packets and two["packets"] == len(talk.sent) - first_packets
    assert one["frames"] == list(range(first_packets)) and one["t0"] == t and one["t1"] == end
    assert two["t0"] == talk.sent[first_packets][0] and abs(two["t0"] - end - 1.0) < 1e-6
    for f in (one, two):
        assert (f["a"], f["ap"], f["b"], f["bp"]) == (A, 40000, B, 443) and f["fla"] & 0x01 and f["flb"] & 0x01
    assert one["ja4t"] == "64240_2-1-3-1-1-4_1460_8" and two["ja4t"] == "65535_2-1-3-1-1-8-4_1460_6"
    assert one["name"] == "first.example" and two["name"] == "second.example"
    assert one["ja4"].startswith("t13d1516h2_") and two["ja4"].startswith("t13d1714h2_") and one["ja3"] != two["ja3"]
    assert one["ja4s"].startswith("t1302") and two["ja4s"].startswith("t1204h2_c02f")


def test_tcp_tuple_reused_after_reset(tmp_path):
    talk = Talk(str(tmp_path / "rst.pcap"))
    end = talk.session(1700000000.0, end="rst")
    n = len(talk.sent)
    talk.session(end + 0.5, end="rst")
    talk.session(end + 0.9, end="none")
    talk.tcp(end + 0.95, True, 0x04)                                   # a reset from the client counts too
    talk.session(end + 1.0)
    flows = talk.check(tmp_path)
    assert [f["packets"] for f in flows] == [n, n, n, n + 2]
    assert flows[0]["flb"] & 0x04 and flows[2]["fla"] & 0x04


def test_syn_retransmissions_stay_one_flow(tmp_path):
    talk = Talk(str(tmp_path / "syn.pcap"))
    for dt in (0, 1, 3, 7, 15, 31, 63, 127, 240):                      # every gap is under 120 s
        talk.tcp(1700000000.0 + dt, True, 0x02, syn=synth._SYN_WIN11)
    (flow,) = talk.check(tmp_path)
    assert flow["packets"] == 9 and flow["fla"] == 0x02 and flow["flb"] == 0


@pytest.mark.parametrize("idle,expect", [(121.0, 2), (119.0, 1), (120.0, 1), (120.001, 2)])
def test_tcp_idle_then_new_syn(tmp_path, idle, expect):
    talk = Talk(str(tmp_path / "idle.pcap"))
    end = talk.session(1700000000.0, end="none")
    n = len(talk.sent)
    talk.session(end + idle, syn=synth._SYN_BARE)
    flows = talk.check(tmp_path)
    assert len(flows) == expect and flows[0]["packets"] == (n if expect == 2 else len(talk.sent))
    assert flows[-1]["ja4t"] == ("1024_2_1460_00" if expect == 2 else "64240_2-1-3-1-1-4_1460_8")


def test_tcp_idle_for_an_hour_without_syn_stays_one_flow(tmp_path):
    talk = Talk(str(tmp_path / "hour.pcap"))
    end = talk.session(1700000000.0, end="none")
    for i in range(5):
        talk.tcp(end + 3600 * (i + 1), True, 0x18, bytes(100), seq=9000 + i)
        talk.tcp(end + 3600 * (i + 1) + 0.01, False, 0x10)
    talk.tcp(end + 20000, False, 0x12, syn=synth._SYN_LINUX)           # a SYN-ACK is not a new connection either
    (flow,) = talk.check(tmp_path)
    assert flow["packets"] == len(talk.sent) and flow["t1"] - flow["t0"] > 19000


def test_udp_and_icmp_split_after_silence(tmp_path):
    talk = Talk(str(tmp_path / "udp.pcap"), sport=5000, dport=6000)
    t = 1700000000.0
    for dt in (0.0, 60.0, 179.9, 179.9 + 120.5, 179.9 + 120.5 + 120.0, 600.0):   # gaps: 60, 119.9, 120.5, 120.0, 179.6
        talk.udp(t + dt, dt != 60.0)
    udp_flows = talk.check(tmp_path, tag="u")
    assert [f["packets"] for f in udp_flows] == [3, 2, 1]
    assert [f["t0"] for f in udp_flows] == [t, t + 179.9 + 120.5, t + 600.0]
    assert all((f["a"], f["ap"], f["b"], f["bp"]) == (A, 5000, B, 6000) for f in udp_flows)

    talk = Talk(str(tmp_path / "ping.pcap"))
    for i in range(4):
        talk.ping(t + 300 * i, True)
        talk.ping(t + 300 * i + 0.01, False)
    pings = talk.check(tmp_path, tag="i")
    assert [f["packets"] for f in pings] == [2, 2, 2, 2] and all(f["proto"] == 1 and f["a"] == A for f in pings)


def test_out_of_order_timestamps_do_not_split_on_time(tmp_path):
    talk = Talk(str(tmp_path / "ooo.pcap"), sport=5000, dport=6000)
    for ts in (5000.0, 4000.0, 1000.0, 5120.0, 5241.0, 5200.0):         # only 5120 -> 5241 is a gap forwards
        talk.udp(ts, True)
    flows = talk.check(tmp_path, tag="u")
    assert [f["packets"] for f in flows] == [4, 2] and flows[0]["t0"] == 1000.0 and flows[0]["t1"] == 5120.0
    assert flows[1]["t0"] == 5200.0 and flows[1]["t1"] == 5241.0

    talk = Talk(str(tmp_path / "ooo-tcp.pcap"))
    end = talk.session(1700000000.0, end="none")
    talk.tcp(end - 500.0, True, 0x02, syn=synth._SYN_WIN11)              # an old SYN turning up late: same flow
    assert len(talk.check(tmp_path, tag="t")) == 1

    talk = Talk(str(tmp_path / "ooo-fin.pcap"))                         # after a FIN a SYN is a new connection,
    end = talk.session(1700000000.0)                                    # whatever its clock says
    n = len(talk.sent)
    talk.session(end - 0.0005, end="none")
    flows = talk.check(tmp_path, tag="f")
    assert [f["packets"] for f in flows] == [n, len(talk.sent) - n]


def test_no_split_at_the_flow_limit(tmp_path):
    def build(path):
        talk = Talk(path, sport=5000, dport=6000)
        for i in range(16):                                             # 16 flows
            talk.raw(1700000000.0 + i, eth(ipv4(A, ip4("10.0.1.%d" % (i + 1)), 17, udp(5000, 6000, bytes(20)))))
        talk.raw(1700000500.0, eth(ipv4(A, ip4("10.0.1.1"), 17, udp(5000, 6000, bytes(20)))))        # would split
        talk.raw(1700000600.0, eth(ipv4(A, ip4("10.0.1.99"), 17, udp(5000, 6000, bytes(20)))))       # a new key
        return talk

    flows = build(str(tmp_path / "limit16.pcap")).check(tmp_path, max_flows=16, tag="a")
    assert len(flows) == 17 and flows[0]["packets"] == 2 and flows[0]["t1"] == 1700000500.0
    assert flows[16]["label"] == "flow limit" and flows[16]["packets"] == 1
    flows = build(str(tmp_path / "limit17.pcap")).check(tmp_path, max_flows=17, tag="b")
    assert len(flows) == 18 and flows[0]["packets"] == 1 and flows[16]["packets"] == 1 and flows[16]["label"] == ""
    assert flows[17]["label"] == "flow limit"
    flows = build(str(tmp_path / "limit18.pcap")).check(tmp_path, max_flows=18, tag="c")
    assert len(flows) == 18 and all(f["label"] == "" for f in flows)


def test_split_flows_keep_their_own_state(tmp_path):
    """Reassembly and SSH state belong to the old flow; the new one starts clean."""
    talk = Talk(str(tmp_path / "state.pcap"))
    t = 1700000000.0
    hello = synth.tls_client_hello("one.example", pad=2000, profile=synth.PROFILES[0])
    talk.tcp(t, True, 0x02, syn=synth._SYN_WIN11)
    talk.tcp(t + 0.01, True, 0x18, hello[:900], seq=1)                 # a ClientHello that never completes ...
    talk.tcp(t + 0.02, True, 0x04)
    talk.tcp(t + 1, True, 0x02, syn=synth._SYN_MAC)                     # ... must not swallow the next connection's
    hello2 = synth.tls_client_hello("two.example", profile=synth.PROFILES[2])
    talk.tcp(t + 1.01, True, 0x18, hello2, seq=1)
    talk.tcp(t + 1.02, True, 0x18, hello[900:], seq=901)
    talk.tcp(t + 1.03, True, 0x11)
    talk.tcp(t + 2, True, 0x02, syn=synth._SYN_BARE)                    # third connection: SSH on the same ports
    talk.tcp(t + 2.01, False, 0x18, b"SSH-2.0-x\r\n")
    for i in range(10):
        talk.tcp(t + 2.1 + i * 0.01, True, 0x18, bytes(36), seq=100 + i)
    talk.tcp(t + 2.5, False, 0x04)
    talk.tcp(t + 3, True, 0x02, syn=synth._SYN_WIN11)                   # fourth: plain HTTP, no SSH left over
    talk.tcp(t + 3.01, True, 0x18, synth.http_request("four.example"))
    one, two, three, four = talk.check(tmp_path)
    assert (one["name"], one["ja4"]) == ("", "") and one["packets"] == 3
    assert two["name"] == "two.example" and two["ja4"].startswith("t13d1210h1_") and two["ja4t"].startswith("65535_")
    st = Store(os.path.join(str(tmp_path), "x-py"))
    assert [st.app[i] for i in range(4)] == [0, 1, 3, 2]
    assert [st.strings[st.ja4ssh[i]] for i in range(4)] == ["", "", "c36s11_c10s1_c0s0", ""]
    assert four["name"] == "four.example" and st.strings[st.ja4h[3]].startswith("ge11nn03")
