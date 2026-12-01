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
from tests import test_features as feat
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp

CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "core", "target", "release", "trawl-core")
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


# ---------------------------------------------------------------------------------- tunnels, names, damage

@pytest.mark.parametrize("name", sorted(feat.TUNNELS))
def test_tunnels(tmp_path, name):
    for fmt in ("pcap", "pcapng"):
        path = tmp_path / ("t." + fmt)
        feat.tunnel_capture(path, name, fmt)
        assert same(path, tmp_path, tag=fmt)["flows"] == 1


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_protocol_names(tmp_path, fmt):
    path = tmp_path / ("talks." + fmt)
    feat.talks_capture(path, fmt)
    same(path, tmp_path)


@pytest.mark.parametrize("fmt,kw", [("pcap", {}), ("pcap", {"endian": ">", "nanos": True}), ("pcapng", {}),
                                    ("pcapng", {"endian": ">"})])
def test_damaged_files_resync(tmp_path, fmt, kw):
    for name, path, least in feat.damaged_files(tmp_path, fmt, **kw):
        assert same(path, tmp_path, tag=name)["packets"] >= least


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
        if cut == 37:                                    # what is left of the last packet is kept
            assert meta["packets"] == 200 and meta["truncated"] and meta["warnings"] == ["cut off mid-packet"]
        if cut == 170:                                   # not even its whole header
            assert meta["packets"] == 199
    data = bytearray(original)
    if fmt == "pcap":
        data[24 + 50 * 170 + 8:24 + 50 * 170 + 12] = struct.pack("<I", 0xFFFFFF00)        # impossible record length
    else:
        at = data.find(struct.pack("<II", 6, 188), 2000)
        data[at + 4:at + 8] = struct.pack("<I", 7)                                         # impossible block length
    with open(path, "wb") as fh:
        fh.write(data)
    meta = same(path, tmp_path, tag="bad")                                                 # read on past the damage
    assert meta["packets"] == 199 and meta["damaged"] == 1 and not meta["truncated"]
    assert meta["warnings"][0].startswith("1 damaged spot, ")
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


@pytest.mark.parametrize("data,message", [
    (b"", "empty file"), (b"hello", "not a pcap or pcapng file"), (b"\x00" * 64, "not a pcap or pcapng file"),
    (b"\xd4\xc3\xb2\xa1" + bytes(10), "not a pcap or pcapng file"), (b"this is not a capture" * 9, "not a pcap or pcapng file"),
])
def test_files_that_are_not_captures(tmp_path, data, message):
    path = tmp_path / "junk.pcap"
    path.write_bytes(data)
    res = run_core(path, tmp_path / "out")
    assert res.returncode == 2 and res.stdout.strip() == "ERR " + message
    assert not (tmp_path / "out").exists()
    assert same(path, tmp_path) is None
    res = run_core(tmp_path / "missing.pcap", tmp_path / "out")
    assert res.returncode == 2 and res.stdout.startswith("ERR ")


def test_short_pcapng_headers(tmp_path):
    for i, data in enumerate((b"\x0a\x0d\x0d\x0a", b"\x0a\x0d\x0d\x0a" + bytes(8), b"\x0a\x0d\x0d\x0a" + bytes(40),
                                 b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a" + bytes(7),
                                 b"\x0a\x0d\x0d\x0a\x1d\x00\x00\x00\x4d\x3c\x2b\x1a" + bytes(40))):
        path = tmp_path / ("ng%d.pcapng" % i)
        path.write_bytes(data)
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
        assert meta["version"] == engine_py.VERSION and meta["packets"] == len(self.sent)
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


# ---------------------------------------------------------------------------------- tunnels, names, damage: more

def test_core_reports_its_version():
    res = subprocess.run([CORE, "version"], capture_output=True, text=True)
    assert res.returncode == 0 and res.stdout.strip() == str(engine_py.VERSION)


@pytest.mark.parametrize("name", [
    "test_ipv6_tunnels", "test_link_layer_wrappers_and_vlan", "test_things_that_only_look_like_tunnels",
    "test_tunnel_depth_is_limited", "test_protocols_are_named_from_the_payload", "test_self_signed_and_mid_stream",
    "test_malformed_packets_mark_the_flow"])
def test_feature_captures(tmp_path, monkeypatch, name):
    """The captures test_features.py builds, through both engines."""
    seen = []
    plain = feat.scan

    def both(path, tmp):
        seen.append(same(path, tmp, tag="f%d" % len(seen)))
        return plain(path, tmp)

    monkeypatch.setattr(feat, "scan", both)
    getattr(feat, name)(tmp_path)
    assert seen


def _flip(rnd, frame, count):
    data = bytearray(frame)
    for _ in range(count):
        data[rnd.randrange(len(data))] = rnd.choice((0, 0xFF, rnd.randrange(256), rnd.randrange(256)))
    return bytes(data)


@pytest.mark.parametrize("name", sorted(feat.TUNNELS))
def test_tunnels_cut_and_flipped(tmp_path, name):
    """Every tunnel frame cut at every length (by the snap length and for real) and with bytes changed."""
    rnd = random.Random(sum(name.encode()))
    wrap = feat.TUNNELS[name]
    frames = [wrap(p, i % 2 == 1) for i, p in enumerate(feat.talk())]
    for fmt in ("pcap", "pcapng"):
        path = tmp_path / ("cut." + fmt)
        w = CaptureWriter(str(path), fmt=fmt)
        t = 10.0
        for frame in frames:
            for k in range(len(frame) + 1):
                t += 0.001
                w.write(t, frame[:k], wire_len=len(frame))
                w.write(t, frame[:k])
            for _ in range(150):
                t += 0.001
                w.write(t, _flip(rnd, frame, rnd.choice((1, 1, 2, 3, 8))))
        w.close()
        same(path, tmp_path, tag=fmt)


def _wrappers():
    """Functions that put an IPv4 packet inside another IP packet."""
    a, b = ip4("192.0.2.1"), ip4("192.0.2.2")
    a6, b6 = synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2")
    v4 = lambda proto, payload: ipv4(a, b, proto, payload)                                  # noqa: E731
    v6 = lambda proto, payload: synth.ipv6(a6, b6, proto, payload)                          # noqa: E731
    out = []
    for ip in (v4, v6):
        out += [
            lambda p, ip=ip: ip(47, synth.gre(p)),
            lambda p, ip=ip: ip(47, synth.gre(p, key=5, seq=1, csum=True)),
            lambda p, ip=ip: ip(47, synth.gre(synth.mpls(p, (1, 2)), proto=0x8847)),
            lambda p, ip=ip: ip(47, synth.gre(eth(p, vlan=(7,)), proto=0x6558)),
            lambda p, ip=ip: ip(47, synth.erspan2(eth(p), 3)),
            lambda p, ip=ip: ip(47, synth.erspan3(eth(p), 4)),
            lambda p, ip=ip: ip(47, synth.pptp(p)),
            lambda p, ip=ip: ip(4, p),
            lambda p, ip=ip: ip(97, synth.etherip(eth(p))),
            lambda p, ip=ip: ip(137, synth.mpls(p)),
            lambda p, ip=ip: ip(51, bytes([4, 4, 0, 0]) + bytes(20) + p),                  # authentication header
            lambda p, ip=ip: ip(17, synth.vxlan(eth(p), 9)),
            lambda p, ip=ip: ip(17, synth.vxlan(eth(synth.pppoe(p), ethertype=0x8864), 9, dport=8472)),
            lambda p, ip=ip: ip(17, synth.vxlan_gpe(p, 9)),
            lambda p, ip=ip: ip(17, synth.geneve(eth(synth.pbb(eth(p)), ethertype=0x88E7), 2, options=bytes(4))),
            lambda p, ip=ip: ip(17, synth.geneve(p, 2, proto=0x0800)),
            lambda p, ip=ip: ip(17, synth.gtpu(p, 77, seq=1, ext=True)),
            lambda p, ip=ip: ip(17, synth.gtpu(p, 78, sport=40000)),
            lambda p, ip=ip: ip(17, synth.l2tp(p, 1, 2)),
            lambda p, ip=ip: ip(17, synth.l2tp(p, 1, 2, length=False, seq=True)),
            lambda p, ip=ip: ip(17, udp(6635, 6635, synth.mpls(p, (9, 8, 7)))),
            lambda p, ip=ip: ip(17, synth.capwap(eth(p))),
            lambda p, ip=ip: ip(17, synth.teredo(synth.ipv6(a6, b6, 4, p), origin=True)),
            lambda p, ip=ip: ip(41, synth.ipv6(a6, b6, 4, p)),
        ]
    return out


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_nested_tunnels_fuzzed(tmp_path, seed):
    """Random stacks of tunnels around small conversations, some of them damaged."""
    rnd = random.Random(900 + seed)
    wraps = _wrappers()
    path = tmp_path / "nest.pcapng"
    w = CaptureWriter(str(path), fmt="pcapng")
    t = 50.0
    for n in range(2500):
        c = ip4("10.%d.%d.%d" % (rnd.randrange(4), rnd.randrange(4), 1 + rnd.randrange(250)))
        srv = ip4("10.9.9.%d" % (1 + rnd.randrange(9)))
        cport, port = 30000 + rnd.randrange(2000), rnd.choice((80, 443, 53, 22, 4789, 2152, 3544, 1701))
        chain = [rnd.choice(wraps) for _ in range(rnd.choice((0, 1, 1, 1, 2, 2, 3, 5, 9, 11)))]
        udp_inside = rnd.random() < 0.3
        for i in range(rnd.choice((1, 2, 4))):
            to_srv = i % 2 == 0
            src, dst, sp, dp = (c, srv, cport, port) if to_srv else (srv, c, port, cport)
            data = rnd.choice((b"", feat.GET, synth.dns_query("x%d.example" % n), bytes(rnd.randrange(60))))
            if udp_inside:
                p = ipv4(src, dst, 17, udp(sp, dp, data))
            else:
                p = ipv4(src, dst, 6, tcp(sp, dp, 0x02 if i == 0 else 0x18, data, seq=1 + i))
            for wrap in chain:
                p = wrap(p)
            frame = eth(p, vlan=rnd.choice((None, None, (5,), (6, 7)))) if p[0] >> 4 == 4 else eth(p, ethertype=0x86DD)
            roll = rnd.random()
            t += 0.01
            if roll < 0.15:
                frame = _flip(rnd, frame, rnd.choice((1, 2, 6)))
            elif roll < 0.25:
                frame = frame[:rnd.randrange(len(frame))]
            elif roll < 0.35:
                w.write(t, frame[:rnd.randrange(14, len(frame))], wire_len=len(frame))
                continue
            w.write(t, frame)
    w.close()
    meta = same(path, tmp_path)
    assert meta["packets"] > 4000


def _mutate(rnd, data):
    data = bytearray(data)
    roll = rnd.random()
    if not data or roll < 0.2:
        return bytes(data)
    if roll < 0.45:
        for _ in range(rnd.choice((1, 1, 2, 4))):
            data[rnd.randrange(len(data))] = rnd.choice((0, 1, 2, 0xFF, rnd.randrange(256)))
    elif roll < 0.65:
        del data[rnd.randrange(len(data)):]
    elif roll < 0.8:
        data += bytes(rnd.randrange(256) for _ in range(rnd.choice((1, 2, 8, 300, 1200))))
    elif roll < 0.9:
        a = rnd.randrange(len(data))
        del data[a:a + rnd.choice((1, 2, 4))]
    else:
        data = bytearray(rnd.choice((0, 3, 4, 5, 0x10, 0x12, 0x16, 0x17, 0x30, 0x81, 0xFF, 42, 60, 100, 123))
                         for _ in range(1)) + data[1:]
    return bytes(data)


_ODD_PORTS = (21, 25, 53, 67, 68, 69, 80, 110, 123, 137, 143, 161, 443, 500, 1194, 2055, 3389, 4500, 5353, 5355, 9999)
_LINES = (b"PASS hunter2\r\n", b"pass x\r\n", b"AUTH PLAIN AGEAYg==\r\n", b"auth login\r\n", b"a1 LOGIN u p\r\n",
          b"a2 authenticate plain\r\n", b"250 ok\r\n", b"331 go on\r\n", b"* CAPABILITY IMAP4rev1 AUTH=LOGIN\r\n",
          b"\x16\x03\x01\x00\x05hello", b"QUIT\r\n", b"")


@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_protocol_names_fuzzed(tmp_path, seed):
    """The payloads of test_features.TALKS changed, cut, on other ports and against random bytes."""
    rnd = random.Random(700 + seed)
    path = tmp_path / ("names.pcap" if seed % 2 else "names.pcapng")
    w = CaptureWriter(str(path), fmt="pcap" if seed % 2 else "pcapng")
    t = 100.0
    for n in range(4000):
        name, proto, port, hello, reply, _ = rnd.choice(feat.TALKS)
        if rnd.random() < 0.15:                              # nothing in particular
            hello = bytes(rnd.randrange(256) for _ in range(rnd.choice((1, 3, 4, 8, 20, 48, 64, 92, 148, 400))))
            reply = bytes(rnd.randrange(256) for _ in range(rnd.choice((0, 2, 5, 16, 72, 240, 300))))
        hello, reply = _mutate(rnd, hello), _mutate(rnd, reply)
        if rnd.random() < 0.3:
            port = rnd.choice(_ODD_PORTS)
        if rnd.random() < 0.1:
            proto = 23 - proto                               # the other transport
        c, srv = ip4("10.0.%d.%d" % (n // 250, 1 + n % 250)), ip4("198.51.100.%d" % (1 + rnd.randrange(200)))
        cport = rnd.choice((40000 + n % 20000, 40000 + n % 20000, 110, 53, 137, 68, 3389))
        t += 0.01
        if proto == 6:
            seq = [100, 900]

            def seg(to_srv, flags, data=b""):
                pk = tcp(cport, port, flags, data, seq=seq[0]) if to_srv else tcp(port, cport, flags, data, seq=seq[1])
                seq[0 if to_srv else 1] += len(data) + (1 if flags & 3 else 0)
                return eth(ipv4(c, srv, 6, pk) if to_srv else ipv4(srv, c, 6, pk))

            if rnd.random() < 0.8:
                w.write(t, seg(True, 0x02))
                w.write(t, seg(False, 0x12))
            order = [(True, hello), (False, reply)]
            if rnd.random() < 0.5:
                order.reverse()
            for to_srv, data in order:
                if data:
                    w.write(t, seg(to_srv, 0x18, data))
            for _ in range(rnd.choice((0, 0, 2, 5, 30))):    # what a login would look like, or not
                w.write(t, seg(rnd.random() < 0.6, 0x18, _mutate(rnd, rnd.choice(_LINES))))
        else:
            if hello:
                w.write(t, eth(ipv4(c, srv, 17, udp(cport, port, hello))))
            if reply:
                w.write(t, eth(ipv4(srv, c, 17, udp(port, cport, reply))))
            if rnd.random() < 0.1:
                w.write(t, eth(ipv4(c, srv, 17, udp(cport, port, _mutate(rnd, feat._dhcp(b"host-%d" % n))))))
    w.close()
    meta = same(path, tmp_path)
    assert meta["flows"] > 3000


def test_detect_alone_on_random_bytes():
    """detect.tcp / detect.udp never fail, whatever they are given (the Rust port indexes the same way)."""
    from py_func import detect
    rnd = random.Random(31337)
    seeds = [t[3] for t in feat.TALKS] + [t[4] for t in feat.TALKS]
    for _ in range(60000):
        if rnd.random() < 0.5:
            b = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 40)))
        else:
            b = _mutate(rnd, rnd.choice(seeds))[:detect.HEAD]
        n = rnd.choice((len(b), len(b), len(b) + rnd.randrange(2000), rnd.randrange(1, 70000)))
        if n < len(b):
            b = b[:n]
        for fn in (detect.tcp, detect.udp):
            got = fn(b, n, rnd.choice(_ODD_PORTS), rnd.choice(_ODD_PORTS))
            assert 0 <= got & 0xFF <= 54 and got & ~0x1FF == 0


def _modified_pcap(path, frames):
    """The 'modified' pcap variant: 24-byte record headers."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2CD34, 2, 4, 0, 0, 65535, 1))
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIIIIHBB", 1000 + i, i, len(frame), len(frame), 1, 0x0800, 0, 0) + frame)


def _damage(rnd, data):
    """One spot of damage somewhere in ``data``."""
    data = bytearray(data)
    at = rnd.randrange(30, len(data))
    kind = rnd.randrange(8)
    size = rnd.choice((1, 2, 3, 4, 7, 16, 40, 200, 1000, 5000, 40000))
    if kind == 0:
        data[at:at + size] = bytes(rnd.randrange(256) for _ in range(size))
    elif kind == 1:
        data[at:at + size] = bytes(size)
    elif kind == 2:
        del data[at:at + size]
    elif kind == 3:
        data[at:at] = bytes(rnd.randrange(256) for _ in range(size))
    elif kind == 4:
        data[at:at] = bytes(size)
    elif kind == 5:                                          # a piece of the file again, somewhere else
        a = rnd.randrange(len(data))
        data[at:at] = data[a:a + size]
    elif kind == 6:                                          # lengths that cannot be
        data[at:at + 4] = rnd.choice((b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", b"\x00\x00\x10\x00", b"\x07\x00\x00\x00"))
    else:
        del data[at:]
    return bytes(data)


@pytest.mark.parametrize("fmt,kw", [("pcap", {}), ("pcap", {"endian": ">"}), ("pcap", {"nanos": True}),
                                    ("pcap", {"endian": ">", "nanos": True}), ("pcapng", {}), ("pcapng", {"endian": ">"}),
                                    ("modified", {})])
def test_random_damage_resyncs_the_same(tmp_path, fmt, kw):
    rnd = random.Random(4100 + len(fmt) + len(kw) * 7 + sum(map(ord, "".join(map(str, kw.values())))))
    seed_path = str(tmp_path / "seed.cap")
    if fmt == "modified":
        _modified_pcap(seed_path, [eth(ipv4(feat.A, feat.B, 6, tcp(1024 + i, 80, 0x18, bytes([1 + i % 250]) * (20 + i % 700))))
                                   for i in range(400)])
    elif kw or rnd.random() < 0.5:
        feat._plain(seed_path, fmt, **kw)
    else:
        synth.office_capture(seed_path, packets=700, fmt=fmt, seed=3)
    original = open(seed_path, "rb").read()
    path = str(tmp_path / "hurt.cap")
    spots = 0
    for round_no in range(120):
        data = original
        for _ in range(rnd.choice((1, 1, 2, 3, 6))):
            data = _damage(rnd, data)
        with open(path, "wb") as fh:
            fh.write(data)
        meta = same(path, tmp_path, tag="d")
        if meta is not None:
            spots += meta["damaged"]
    assert spots > 60


def _records(fmt, n=40):
    """-> (file header, [records]) of a small capture, so damage can be put exactly between two of them."""
    import io
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "x")
        w = CaptureWriter(path, fmt=fmt)
        for i in range(n):
            w.write(500.0 + i, eth(ipv4(feat.A, feat.B, 6, tcp(2000 + i, 80, 0x18, bytes([65 + i % 20]) * (30 + i)))))
        w.close()
        raw = open(path, "rb").read()
    fh = io.BytesIO(raw)
    recs = []
    if fmt == "pcap":
        head = fh.read(24)
        while True:
            h = fh.read(16)
            if len(h) < 16:
                break
            recs.append(h + fh.read(struct.unpack("<I", h[8:12])[0]))
    else:
        blocks = []
        while True:
            h = fh.read(8)
            if len(h) < 8:
                break
            blocks.append(h + fh.read(struct.unpack("<I", h[4:8])[0] - 8))
        head, recs = b"".join(blocks[:2]), blocks[2:]
    assert len(recs) == n
    return head, recs


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_resync_at_the_edges_of_its_windows(tmp_path, fmt):
    """Good records right before, on and after the 1 MiB steps of the search; all of them must be found."""
    head, recs = _records(fmt)
    step = engine_py.RESYNC_STEP
    for k in list(range(-17, 18)) + [step - 30, step - 1, step, step + 5, 2 * step - 2, 2 * step + 1]:
        gap = step + k                                      # bytes of junk between two records
        data = head + b"".join(recs[:10]) + b"\xff" * gap + b"".join(recs[10:])
        path = tmp_path / ("edge." + fmt)
        path.write_bytes(data)
        meta = same(path, tmp_path, tag="e")
        assert meta["packets"] == 40 and meta["damaged"] == 1 and meta["skipped"] == gap, (k, meta["warnings"])


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_resync_gives_up_at_the_same_place(tmp_path, fmt):
    """The search ends RESYNC_SPAN bytes after the damage: one byte less is found, one more is not."""
    head, recs = _records(fmt)
    span = engine_py.RESYNC_SPAN
    for gap, found in ((span, True), (span + 1, False)):
        path = tmp_path / ("far." + fmt)
        with open(path, "wb") as fh:
            fh.write(head + b"".join(recs[:10]))
            for _ in range(gap >> 20):
                fh.write(b"\xff" * (1 << 20))
            fh.write(b"\xff" * (gap & 0xFFFFF) + b"".join(recs[10:]))
        meta = same(path, tmp_path, tag="g")
        assert meta["packets"] == (40 if found else 10) and meta["truncated"] != found, (gap, meta["warnings"])
        assert meta["damaged"] == (1 if found else 0)
        os.unlink(path)


def _mqisdp():
    body = b"\x00\x06MQIsdp\x03\xc2\x00\x3c\x00\x02id"
    return b"\x10" + bytes([len(body)]) + body


def _tns():
    body = bytes(4) + b"(DESCRIPTION=(CONNECT_DATA=(SID=orcl)))"
    return struct.pack("!HHBB", len(body) + 6, 0, 1, 0) + body


# (transport, server port, first payload of the client, the name it must get, a login is seen)
MORE_TALKS = [
    (6, 27017, struct.pack("<iiii", 36, 1, 0, 2013) + bytes(20), "mongodb", False),
    (6, 6000, b"l\x00\x0b\x00" + bytes(8), "x11", False),
    (6, 6001, b"B\x00\x00\x0b" + bytes(8), "x11", False),
    (6, 2049, struct.pack("!IIIIIII", 0x80000000 | 40, 7, 0, 2, 100003, 3, 0) + bytes(16), "sunrpc", False),
    (17, 111, struct.pack("!IIIIII", 9, 0, 2, 100000, 2, 3) + bytes(8), "sunrpc", False),
    (6, 1521, _tns(), "tns", False),
    (6, 88, struct.pack("!I", 30) + b"\x6a\x1c\x30\x1a" + bytes(26), "kerberos", False),
    (17, 88, b"\x6a\x81\x20\x30\x1e" + bytes(30), "kerberos", False),
    (6, 1433, b"\x12\x01" + struct.pack("!H", 38) + b"\x00\x00\x01\x00" + bytes(30), "mssql", False),
    (6, 139, b"\x81\x00\x00\x44" + bytes(68), "netbios", False),
    (6, 1080, b"\x04\x01\x00\x50\x01\x02\x03\x04axel\x00", "socks", False),
    (17, 443, b"\x0d" + bytes(8) + b"Q043" + bytes(30), "quic", False),
    (17, 2055, b"\x00\x09\x00\x02" + bytes(40), "netflow", False),
    (17, 4739, b"\x00\x0a" + struct.pack("!H", 40) + bytes(36), "netflow", False),
    (17, 4500, bytes(20) + b"\x21\x20\x22\x08" + bytes(4) + struct.pack("!I", 48) + bytes(20), "ike", False),
    (6, 1194, struct.pack("!H", 14) + b"\x38" + bytes(13), "openvpn", False),
    (17, 161, b"\x30\x26\x02\x01\x03\x30" + bytes(34), "snmp", False),
    (17, 69, b"\x00\x02file.txt\x00netascii\x00", "tftp", False),
    (6, 1883, _mqisdp(), "mqtt", True),
    (6, 5432, b"\x00\x00\x00\x08\x04\xd2\x16\x2f", "postgres", False),
    (6, 3333, b'{"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"x","agent":"XMRig"}}\n', "stratum", False),
    (6, 6667, b"USER axel 0 * :Axel\r\n", "irc", False),
    (6, 8080, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "http", False),
    (6, 554, b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", "rtsp", False),
    (6, 21, b"220 welcome\r\n", "ftp", False),
    (6, 25, b"220 welcome\r\n", "smtp", False),
    (6, 2222, b"220 welcome\r\n", "", False),
    (6, 110, b"USER axel\r\n", "pop3", False),
    (6, 6379, b"*1\r\n$4\r\nPING\r\n", "redis", False),
    (6, 5000, b"\x05\x01\x00", "socks", False),
    (6, 3389, b"\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00", "rdp", False),
    (6, 102, b"\x03\x00\x00\x0b\x06\xe0\x00\x00\x00\x00\x00", "", False),
    (17, 3478, b"\x16\xfe\xff\x00\x00" + bytes(20), "dtls", False),
    (17, 5060, b"SIP/2.0 200 OK\r\n\r\n", "sip", False),
    (17, 514, b"<191>message", "syslog", False),
    (17, 6881, b"d2:ip6:\x01\x02\x03\x04\x05\x061:rd2:id20:" + bytes(20) + b"e1:t2:aa1:y1:re", "bittorrent", False),
    (17, 1812, b"\x02\x07\x00\x14" + bytes(16), "radius", False),
    (17, 40000, b"\x04\x00\x00\x00" + bytes(60), "wireguard", False),
    (17, 123, b"\x1b" + bytes(67), "ntp", False),
    (17, 5000, b"\x1b" + bytes(67), "", False),
    (17, 1194, b"\x50" + bytes(30), "openvpn", False),
]


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_more_protocol_names(tmp_path, fmt):
    """Signatures test_features.TALKS has no example of."""
    from py_func.proto import APPS
    path = tmp_path / ("more." + fmt)
    w = CaptureWriter(str(path), fmt=fmt)
    for i, (proto, port, hello, name, login) in enumerate(MORE_TALKS):
        c, srv = ip4("10.3.0.%d" % (1 + i)), ip4("203.0.113.%d" % (1 + i))
        if proto == 6:
            w.write(float(i), eth(ipv4(c, srv, 6, tcp(41000, port, 0x02, seq=5))))
            w.write(i + 0.1, eth(ipv4(c, srv, 6, tcp(41000, port, 0x18, hello, seq=6))))
        else:
            w.write(float(i), eth(ipv4(c, srv, 17, udp(41000, port, hello))))
    w.close()
    same(path, tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    order = sorted(range(st.n), key=lambda f: st.t0[f])
    got = [(APPS[st.app[f]], bool(st.mark[f] & 2)) for f in order]
    assert got == [(name, login) for _, _, _, name, login in MORE_TALKS]


# ---------------------------------------------------------------------------------- weak spots, closed

MAC_A, MAC_B = bytes.fromhex("3c22fb9a1b2c"), bytes.fromhex("a4c3f0851d7e")      # as real cards have them


def _real_frames(n=300):
    return [eth(ipv4(feat.A, feat.B, 6, tcp(3000 + i, 80, 0x18, bytes([66 + i % 20]) * (40 + i % 300))),
                src=MAC_A, dst=MAC_B) for i in range(n)]


def _pcap_bytes(tmp_path, frames, **kw):
    path = str(tmp_path / "base.pcap")
    w = CaptureWriter(path, **kw)
    for i, frame in enumerate(frames):
        w.write(2000.0 + i, frame)
    w.close()
    with open(path, "rb") as fh:
        return fh.read()


@pytest.mark.parametrize("endian", ["<", ">"])
def test_a_header_read_four_bytes_late_is_noticed(tmp_path, endian):
    """Bytes lost inside a packet (or a length that is 4 too big) shift every header that follows.

    The shifted records chain perfectly, with the start of the frame where the wire length should be.
    """
    frames = _real_frames()
    raw = _pcap_bytes(tmp_path, frames, endian=endian)
    offsets, at = [], 24
    for frame in frames:
        offsets.append(at)
        at += 16 + len(frame)
    mid = offsets[100] + 16 + 30
    lost = raw[:mid] + raw[mid + 4:]                                     # four bytes gone from packet 100
    longer = bytearray(raw)
    longer[offsets[100] + 8:offsets[100] + 12] = struct.pack(endian + "I", len(frames[100]) + 4)
    for name, data in (("lost", lost), ("longer", bytes(longer))):
        path = tmp_path / (name + ".pcap")
        path.write_bytes(data)
        meta = same(path, tmp_path, tag=name)
        st = Store(os.path.join(str(tmp_path), name + "-py"))
        assert meta["packets"] == 299 and meta["damaged"] == 1, (name, meta["packets"], meta["warnings"])
        assert meta["warnings"][0].startswith("1 damaged spot, ") and not meta["truncated"]
        assert meta["first_ts"] == 2000.0 and meta["last_ts"] == 2299.0           # nothing from 1970
        assert all(st.a) and max(st.bya[f] + st.byb[f] for f in range(st.n)) < 2000


def test_absurd_wire_length_is_damage(tmp_path):
    frames = _real_frames(50)
    raw = bytearray(_pcap_bytes(tmp_path, frames))
    at = 24 + sum(16 + len(f) for f in frames[:20])
    raw[at + 12:at + 16] = struct.pack("<I", 0x7FFFFFFF)                 # one record says it was 2 GiB on the wire
    path = tmp_path / "wire.pcap"
    path.write_bytes(bytes(raw))
    meta = same(path, tmp_path)
    assert meta["packets"] == 49 and meta["damaged"] == 1 and meta["bytes"] < 50 * 400
    path.write_bytes(bytes(raw[:at + 16 + 10]))                          # ... and as the cut-off last record
    meta = same(path, tmp_path, tag="cut")
    assert meta["packets"] == 20 and meta["truncated"] and meta["bytes"] < 20 * 400


class _Reads:
    """A file that remembers the biggest read asked of it."""

    def __init__(self, fh):
        self.fh, self.most = fh, 0

    def seek(self, pos):
        return self.fh.seek(pos)

    def read(self, count):
        self.most = max(self.most, count)
        return self.fh.read(count)


def test_huge_snap_length_does_not_mean_huge_reads(tmp_path):
    import time
    frames = _real_frames()
    raw = _pcap_bytes(tmp_path, frames, snaplen=0x0FFFFFFF)
    at = 24 + sum(16 + len(f) for f in frames[:150])
    path = tmp_path / "snap.pcap"
    path.write_bytes(raw[:at] + b"\xff" * 5000 + raw[at:])
    t = time.time()
    meta = same(path, tmp_path)
    assert time.time() - t < 20
    assert meta["snaplen"] == 0x0FFFFFFF and meta["packets"] == 300 and meta["damaged"] == 1 and meta["skipped"] == 5000
    with open(path, "rb") as fh:
        reads = _Reads(fh)
        found = engine_py.Scanner(100).resync_pcap(reads, at, os.path.getsize(path), "<", 16, 0x0FFFFFFF, False)
    assert found == at + 5000
    assert reads.most <= engine_py.RESYNC_STEP + 3 * 16 + 2 * engine_py.RESYNC_RECORD
    big = bytearray(raw)                                                  # a record of 2 MiB is not resumed at
    big[at:at] = b"\xff" * 16 + struct.pack("<IIII", 2150, 0, 1 << 21, 1 << 21) + bytes(1 << 21)
    path.write_bytes(bytes(big))
    meta = same(path, tmp_path, tag="big")
    assert meta["packets"] == 300 and meta["damaged"] == 1 and meta["skipped"] == 32 + (1 << 21)


def test_tunnel_names_stay_short(tmp_path):
    """pppoe, mpls and pbb are named only while the name has fewer than TUNNEL_DEPTH parts.

    Tunnels over IP are always named and there are at most TUNNEL_DEPTH of them, so 2 * TUNNEL_DEPTH is the most.
    """
    inner = ipv4(feat.A, feat.B, 6, tcp(40000, 80, 0x02))
    deep = eth(inner)
    for _ in range(200):
        deep = eth(synth.pbb(deep), ethertype=0x88E7)
    mixed = eth(synth.pppoe(ipv4(feat.A, feat.B, 6, tcp(40001, 80, 0x02))), ethertype=0x8864)
    mixed = eth(synth.mpls(ipv4(feat.OA, feat.OB, 17, synth.vxlan(mixed, 7))), ethertype=0x8847)
    for _ in range(200):
        mixed = eth(synth.pbb(mixed), ethertype=0x88E7)
    stack = ipv4(feat.A, feat.B, 6, tcp(40002, 80, 0x02))
    for _ in range(9):                                                   # one more than is opened
        stack = ipv4(feat.OA, feat.OB, 47, synth.gre(synth.mpls(stack), proto=0x8847))
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    for i, frame in enumerate((deep, mixed, eth(stack), eth(synth.pppoe(ipv4(feat.A, feat.B, 6, tcp(40003, 80, 0x02))),
                                                             ethertype=0x8864))):
        w.write(float(i), frame)
    w.close()
    same(tmp_path / "t.pcap", tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    names = [st.strings[st.tun[f]] for f in sorted(range(st.n), key=lambda f: st.t0[f])]
    eight = engine_py.TUNNEL_DEPTH
    assert names == ["/".join(["pbb"] * eight), "/".join(["pbb"] * eight + ["vxlan 7"]),
                     "/".join(["gre", "mpls"] * 4 + ["gre"] * 4), "pppoe"]
    assert max(len(n.split("/")) for n in names) <= 2 * eight
    assert [st.proto[f] for f in sorted(range(st.n), key=lambda f: st.t0[f])] == [6, 6, 47, 6]
    assert sorted(st.ap[f] for f in range(st.n) if st.proto[f] == 6) == [40000, 40001, 40003]


def test_cut_off_last_block_with_a_wrong_length(tmp_path):
    frames = _real_frames(30)
    path = str(tmp_path / "ng.pcapng")
    w = CaptureWriter(path, fmt="pcapng")
    for i, frame in enumerate(frames):
        w.write(2000.0 + i, frame)
    w.close()
    raw = bytearray(open(path, "rb").read())
    last = len(raw) - (32 + len(frames[-1]) + (-len(frames[-1]) % 4))
    assert struct.unpack("<II", raw[last:last + 8]) == (6, len(raw) - last)
    raw[last + 20:last + 24] = struct.pack("<I", 0xFFFFFF00)             # captured length: nonsense
    with open(path, "wb") as fh:
        fh.write(raw[:last + 28 + 50])                                    # and the block ends after 50 bytes of data
    meta = same(path, tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    whole = sum(len(f) for f in frames[:-1])
    block = len(raw) - last
    assert meta["packets"] == 30 and meta["truncated"] and meta["warnings"] == ["cut off mid-packet"]
    assert meta["bytes"] == whole + max(len(frames[-1]), block - 32) and sum(st.bya) + sum(st.byb) == meta["bytes"]


def test_what_only_looks_like_dns_over_tcp(tmp_path):
    """A first payload on port 53 that starts with its own length minus two, but is something else."""
    from py_func.proto import APPS
    record = b"\x17\x03\x03\x17\x00" + b"\x00\xff\xff" + bytes(0x1700 - 3)           # TLS data; as DNS: 65535 questions
    reply = (b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n").ljust(0x4854 + 2, b".")        # "HT" is its length, too
    real = struct.pack("!H", 29) + synth.dns_query("tcp.example")
    cases = [(record, "tls"), (reply, "http"), (real, "dns"), (struct.pack("!H", 30) + b"\x00\x00\x78" + bytes(27), "")]
    assert all(len(p) >= 14 and struct.unpack("!H", p[:2])[0] == len(p) - 2 for p, _ in cases)
    w = CaptureWriter(str(tmp_path / "t.pcap"))
    for i, (payload, _) in enumerate(cases):
        c, srv = ip4("10.5.0.%d" % (1 + i)), ip4("203.0.113.9")
        w.write(float(i), eth(ipv4(c, srv, 6, tcp(41000, 53, 0x02, seq=5))))
        w.write(i + 0.1, eth(ipv4(c, srv, 6, tcp(41000, 53, 0x18, payload, seq=6))))
    w.close()
    same(tmp_path / "t.pcap", tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    order = sorted(range(st.n), key=lambda f: st.t0[f])
    assert [APPS[st.app[f]] for f in order] == [name for _, name in cases]
    assert st.strings[st.name[order[2]]] == "tcp.example"


def test_login_window_closes_when_the_flow_turns_out_to_be_something_else(tmp_path):
    from py_func.proto import APPS
    hidden = b"\x17\x03\x03\x00\x30" + b"\x8a\x11 LOGIN \x90\x07 AUTHENTICATE PLAIN " + bytes(20)
    w = CaptureWriter(str(tmp_path / "t.pcap"))

    def flow(n, port, greeting, first, later):
        c, srv = ip4("10.6.0.%d" % n), ip4("203.0.113.%d" % n)
        seq = [10, 10]

        def seg(to_srv, flags, data=b""):
            pk = tcp(42000, port, flags, data, seq=seq[0]) if to_srv else tcp(port, 42000, flags, data, seq=seq[1])
            seq[0 if to_srv else 1] += len(data) + (1 if flags & 3 else 0)
            return eth(ipv4(c, srv, 6, pk) if to_srv else ipv4(srv, c, 6, pk))

        t = float(n)
        w.write(t, seg(True, 0x02))
        w.write(t + 0.1, seg(False, 0x12))
        w.write(t + 0.2, seg(False, 0x18, greeting))
        w.write(t + 0.3, seg(True, 0x18, first))
        for k, data in enumerate(later):
            w.write(t + 0.4 + k * 0.01, seg(k % 2 == 0, 0x18, data))

    hello = synth.tls_client_hello("mail.example")
    flow(1, 25, b"220 mail.example ESMTP\r\n", hello, [hidden, hidden, b"a1 LOGIN u p\r\n"])       # TLS after all
    flow(2, 25, b"220 mail.example ESMTP\r\n", b"EHLO x\r\n", [b"STARTTLS\r\n", b"220 go\r\n", hidden, hidden])
    flow(3, 143, b"* OK ready\r\n", b"a1 CAPABILITY\r\n", [b"a2 LOGIN u p\r\n"])                    # a real one
    flow(4, 21, b"220 ProFTPD\r\n", b"USER u\r\n", [hidden, b"331 ok\r\n", b"PASS p\r\n"])          # and another
    w.close()
    same(tmp_path / "t.pcap", tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    order = sorted(range(st.n), key=lambda f: st.t0[f])
    assert [(APPS[st.app[f]], bool(st.mark[f] & 2)) for f in order] == [
        ("tls", False), ("smtp", False), ("imap", True), ("ftp", True)]


# ---------------------------------------------------------------------------------- names for nothing

# (transport, server port, first payload, the name it must get)
TIGHT = [
    (17, 4123, bytes([0x23, 200, 99, 0x55]) + bytes(44), ""),             # a first byte NTP could have, then garbage
    (17, 123, bytes([0x23, 200, 99, 0x55]) + bytes(44), "ntp"),           # ... on its own port that is enough
    (17, 4123, bytes([0x23, 2, 10, 0xEC]) + bytes(44), "ntp"),
    (17, 4123, bytes([0x23, 17, 10, 0xEC]) + bytes(44), ""),
    (17, 4123, bytes([0x23, 2, 18, 0xEC]) + bytes(44), ""),
    (17, 4123, bytes([0x23, 2, 10, 0x7F]) + bytes(44), ""),
    (17, 88, b"\x6a\x1e\x30\x1c" + bytes(28), "kerberos"),
    (17, 88, b"\x6a\x1e\x31\x1c" + bytes(28), ""),                        # the right length, no SEQUENCE inside
    (17, 88, b"j\x1e" + b"ust some text that is 32 long.", ""),
    (6, 88, struct.pack("!I", 32) + b"\x6a\x1e\x30\x1c" + bytes(28), "kerberos"),
    (6, 88, struct.pack("!I", 32) + b"\x6a\x1e\x31\x1c" + bytes(28), ""),
    (6, 88, struct.pack("!I", 32) + b"\x6a\x1d\x30\x1c" + bytes(28), ""),
    (17, 41000, b"\x04\x00\x00\x00" + bytes(60), "wireguard"),
    (17, 41000, b"\x04\x00\x00\x00" + bytes(8) + b"\x00\x00\x01\x00" + bytes(48), ""),   # a counter beyond 2^32
    (17, 41000, b"\x04\x00\x00\x00" + bytes(4) + b"\xff\xff\xff\xff" + bytes(52), "wireguard"),
    (6, 23, b"\xff\xfb\x18", "telnet"),
    (6, 23, b"\xff\xfd\x3f", "telnet"),
    (6, 23, b"\xff\xfb\x99", ""),                                         # no such option
    (6, 23, b"\xff\xfd\x40\xff\xfb\x18", ""),
]


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_tightened_names(tmp_path, fmt):
    from py_func.proto import APPS
    path = tmp_path / ("tight." + fmt)
    w = CaptureWriter(str(path), fmt=fmt)
    for i, (proto, port, hello, _) in enumerate(TIGHT):
        c, srv = ip4("10.7.0.%d" % (1 + i)), ip4("203.0.113.%d" % (1 + i))
        w.write(float(i), eth(ipv4(c, srv, proto, tcp(40000, port, 0x18, hello) if proto == 6 else udp(40000, port, hello))))
    w.close()
    same(path, tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    got = [APPS[st.app[f]] for f in sorted(range(st.n), key=lambda f: st.t0[f])]
    assert got == [name for _, _, _, name in TIGHT]


def test_random_payloads_get_the_same_few_names(tmp_path):
    """50,000 flows of random bytes: both engines agree, and next to none of them gets a name."""
    path = tmp_path / "random.pcap"
    w = CaptureWriter(str(path))
    for i, (data, sp, dp) in enumerate(feat.random_payloads(50000, 77)):
        c, srv = ip4("10.%d.%d.%d" % (8 + i // 62500, i // 250 % 250, 1 + i % 250)), ip4("198.51.100.7")
        w.write(i * 0.001, eth(ipv4(c, srv, 6, tcp(sp, dp, 0x18, data)) if i % 2 else ipv4(c, srv, 17, udp(sp, dp, data))))
    w.close()
    meta = same(path, tmp_path)
    st = Store(os.path.join(str(tmp_path), "x-py"))
    assert meta["flows"] == 50000 and not any(st.tun)
    named = {6: 0, 17: 0}
    for f in range(st.n):
        named[st.proto[f]] += bool(st.app[f])
    assert named[6] < 25000 * 0.0002 and named[17] < 25000 * 0.0005, named


# ---------------------------------------------------------------------------------- search and digest

import inspect                                                 # noqa: E402
import shutil                                                  # noqa: E402
import sys                                                     # noqa: E402

from py_func import content, simsig                            # noqa: E402
from tests import test_content                                 # noqa: E402
from tests.test_extract import Conn                            # noqa: E402

FF = b"\xff"


def _scanned(path, tmp, tag, max_flows=1_000_000):
    """Both engines scan ``path`` into fresh folders (and agree) -> (Python's folder, the core's)."""
    a, b = os.path.join(str(tmp), tag + "-py"), os.path.join(str(tmp), tag + "-rs")
    shutil.rmtree(a, ignore_errors=True)
    shutil.rmtree(b, ignore_errors=True)
    assert same(path, tmp, max_flows=max_flows, tag=tag) is not None
    return a, b


def _core(*args):
    res = subprocess.run([CORE] + [str(a) for a in args], capture_output=True, text=True)
    return res.returncode, res.stdout.strip().splitlines()


def _spec(path, patterns):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<I", len(patterns)))
        for pat, mask in patterns:
            fh.write(struct.pack("<I", len(pat)) + bytes(pat) + bytes(mask))
    return path


def _search_both(path, a, b, tmp, patterns, limit=None, tag="s"):
    """Search with both engines over scans that exist; the hit files must be the same bytes.

    The core runs twice: on the folder it scanned itself and on the one Python scanned, whose meta.json
    another program wrote.  -> (hits as (frame, offset, pattern, length, across packets), cut short)
    """
    spec = _spec(os.path.join(str(tmp), tag + "-patterns"), patterns)
    out = os.path.join(str(tmp), tag + "-hits")
    more = [] if limit is None else ["--limit", limit]
    try:
        n, cut = content.search(str(path), a, patterns, out + "-py", limit=content.MAX_HITS if limit is None else limit)
    except ValueError as exc:
        code, lines = _core("search", path, b, spec, out + "-rs", *more)
        assert code == 2 and lines[-1] == "ERR %s" % exc, lines
        return None
    with open(out + "-py", "rb") as fh:
        want = fh.read()
    for folder in (b, a):
        code, lines = _core("search", path, folder, spec, out + "-rs", *more)
        assert code == 0 and lines[-1] == "OK %d %d" % (n, cut), (lines[-3:], n, cut)
        assert all(line.startswith("P ") for line in lines[:-1])
        with open(out + "-rs", "rb") as fh:
            got = fh.read()
        assert got == want, "hits differ (%d vs %d bytes)" % (len(got), len(want))
    raw = struct.unpack("<%dI" % (len(want) // 4), want)
    triples = [raw[i:i + 3] for i in range(0, len(raw), 3)]
    assert len(triples) == n and triples == sorted(set(triples))
    return [(f, o, v >> 16, v & 0x7FFF, bool(v & 0x8000)) for f, o, v in triples], cut


def _digest_files(folder):
    out = {}
    for name in sorted(os.listdir(folder)):
        if name.startswith("d_"):
            with open(os.path.join(folder, name), "rb") as fh:
                out[name] = fh.read()
    return out


def _digest_both(path, a, b):
    """Digest with both engines over scans that exist; every d_* file must be the same bytes.

    -> {kind: {key: (count, frame, offset, length)}, "flow": keys per flow, "full": kinds that ran into the limit,
        "sim": the similarity signature of every flow}
    """
    for folder in (b, a):                                       # the core first, in both folders
        code, lines = _core("digest", path, folder)
        assert code == 0 and lines[-1] == "OK" and all(line.startswith("P ") for line in lines[:-1]), lines[-3:]
    mine, also = _digest_files(b), _digest_files(a)
    content.digest(str(path), a)
    want = _digest_files(a)
    assert sorted(want) == sorted(["d_%s.u64" % k for k in content.KINDS] + ["d_flow.u64", "d_meta.json", "d_shape.txt", "d_sim.u8"])
    for name in want:
        assert mine.get(name) == want[name], "%s differs" % name
        assert also.get(name) == want[name], "%s differs (in Python's folder)" % name
    tables = {}
    for kind in content.KINDS:
        raw = struct.unpack("<%dQ" % (len(want["d_%s.u64" % kind]) // 8), want["d_%s.u64" % kind])
        tables[kind] = {raw[i]: (raw[i + 1], raw[i + 2], raw[i + 3] >> 32, raw[i + 3] & 0xFFFFFFFF) for i in range(0, len(raw), 4)}
        assert list(tables[kind]) == sorted(tables[kind])
    tables["flow"] = struct.unpack("<%dQ" % (len(want["d_flow.u64"]) // 8), want["d_flow.u64"])
    tables["full"] = json.loads(want["d_meta.json"])["full"]
    assert json.loads(want["d_meta.json"])["version"] == content.DIGEST_VERSION
    sims = want["d_sim.u8"]
    assert len(sims) == simsig.BINS * len(tables["flow"])
    tables["sim"] = [sims[i:i + simsig.BINS] for i in range(0, len(sims), simsig.BINS)]
    return tables


def same_search(path, tmp, patterns, limit=None, tag="s", max_flows=1_000_000):
    a, b = _scanned(path, tmp, tag, max_flows)
    return _search_both(path, a, b, tmp, patterns, limit, tag)


def same_digest(path, tmp, tag="d", max_flows=1_000_000):
    a, b = _scanned(path, tmp, tag, max_flows)
    return _digest_both(path, a, b)


def _patterns(rnd, raw, said=()):
    """Patterns that are in the capture (lifted from it, or from what one side said), under masks of every kind.

    -> (patterns, a limit to search with)
    """
    out = []
    limit = rnd.choice((None, None, None, 1, 3, 50, 1000))
    for _ in range(rnd.choice((0, 1, 1, 2, 3, 6))):
        size = rnd.choice((1, 2, 3, 4, 4, 6, 8, 10, 16, 31, 64, 200, 255, 256, rnd.randrange(1, 257)))
        src = rnd.choice(said) if said and rnd.random() < 0.5 else raw
        size = min(size, len(src))
        at = rnd.randrange(len(src) - size + 1)
        lit = src[at:at + size]
        kind = rnd.random()
        if kind < 0.45:
            mask = FF * size
        elif kind < 0.6:
            mask = bytes(0xDF if 65 <= c & 0xDF <= 90 else 0xFF for c in lit)
        elif kind < 0.92:
            mask = bytes(rnd.choice((0xFF, 0xFF, 0xFF, 0x00, 0xDF, 0xF0, 0x0F, 0x80, rnd.randrange(256))) for _ in range(size))
        else:
            mask = bytes(size)                                  # anything of this length
        if size < 3 or not any(mask):
            limit = rnd.choice((1, 20, 3000))                   # these are everywhere: do not collect them all
        out.append((bytes(c & m for c, m in zip(lit, mask)), mask))
    return out, limit


WORDS = [b"TOP-SECRET-PAYLOAD", b"password=hunter2&next=/home", b"\xde\xad\xbe\xef\x00\x01\x02", b"User-Agent: curl/8.4.0\r\n",
         b"\x00" * 9, b"AAAAAAAAAAAAAAAAAAAAAAAA", bytes(range(200, 256)) * 6, b"p\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00", b"\r\n\r\n"]


def _streams(path, rnd, fmt="pcap", flows=30, **kw):
    """Conversations in small segments (some repeated, shuffled or with a hole), datagrams, tunnels.

    -> what each side of each conversation said, in one piece
    """
    w = CaptureWriter(str(path), fmt=fmt, **kw)
    said = []

    def speech():
        return b"".join(rnd.choice(WORDS + [bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 90)))])
                        for _ in range(rnd.randrange(1, 7)))

    for i in range(flows):
        c = Conn(w, "10.4.%d.%d" % (i // 200, 1 + i % 200), "203.0.113.%d" % (1 + i % 9), 40000 + i,
                 rnd.choice((80, 443, 25, 8080)), t=1000.0 + i * 3, mss=rnd.choice((1, 2, 3, 5, 8, 16, 40, 100, 700)))
        sides = [b"", b""]
        for _ in range(rnd.randrange(1, 6)):
            data, side, roll = speech(), rnd.randrange(2), rnd.random()
            if roll < 0.1:
                c.say(side, data, twice=True)
            elif roll < 0.2:
                c.say(side, data, order=[2, 0, 1, 4, 3])
            elif roll < 0.25:
                c.say(side, data, drop=1)
            else:
                c.say(side, data)
            sides[side] += data
        c.close()
        said += [x for x in sides if x]
    for i in range(flows // 3):                                 # datagrams of one flow: they never join
        data = speech()
        for k in range(0, len(data), 7):
            w.write(5000.0 + i + k * 0.001, eth(ipv4(ip4("10.5.0.%d" % (1 + i)), ip4("198.51.100.9"), 17,
                                                    udp(5000 + i, rnd.choice((53, 9999, 4789)), data[k:k + 7]))))
        said.append(data)
    for i, name in enumerate(sorted(feat.TUNNELS)):             # the same, wrapped
        data = speech()
        for k in range(0, len(data), 11):
            p = ipv4(feat.A, feat.B, 6, tcp(41000 + i, 80, 0x18, data[k:k + 11], seq=1 + k))
            w.write(6000.0 + i + k * 0.001, feat.TUNNELS[name](p, False))
        said.append(data)
    w.write(7000.0, synth.arp_request(ip4("10.0.0.1"), ip4("10.0.0.2")))
    w.close()
    with open(str(path), "rb") as fh:
        return said, fh.read()


@pytest.mark.parametrize("name", sorted(n for n in dir(test_content) if n.startswith(("test_search", "test_digest"))
                                        and list(inspect.signature(getattr(test_content, n)).parameters) == ["tmp_path"]))
def test_content_tests_with_both_engines(tmp_path, monkeypatch, name):
    """What tests/test_content.py searches and digests, by the core as well."""
    seen = []
    search, digest = content.search, content.digest

    def both_search(path, folder, patterns, out, progress=None, cancel=None, limit=content.MAX_HITS, regexes=()):
        got = search(path, folder, patterns, out, progress, cancel, limit, regexes)
        code, lines = _core("search", path, folder, _spec(out + ".patterns", patterns), out + ".core", "--limit", limit)
        assert code == 0, lines
        with open(out, "rb") as fh:
            raw = fh.read()
        if regexes:                                             # the core has no expressions: take theirs out
            words = struct.unpack("<%dI" % (len(raw) // 4), raw)
            keep = [words[i:i + 3] for i in range(0, len(words), 3) if words[i + 2] >> 16 < len(patterns)]
            raw = b"".join(struct.pack("<III", *k) for k in keep)
        else:
            assert lines[-1] == "OK %d %d" % got
        with open(out + ".core", "rb") as fh:
            assert fh.read() == raw
        seen.append("search")
        return got

    def both_digest(path, folder, progress=None, cancel=None):
        digest(path, folder, progress, cancel)
        want = _digest_files(folder)
        code, lines = _core("digest", path, folder)
        assert code == 0 and lines[-1] == "OK", lines
        assert _digest_files(folder) == want
        seen.append("digest")

    monkeypatch.setattr(content, "search", both_search)
    monkeypatch.setattr(content, "digest", both_digest)
    getattr(test_content, name)(tmp_path)
    assert seen


@pytest.mark.parametrize("name", [
    "test_frames_without_ip", "test_ip_corner_cases", "test_pcapng_interfaces_sections_and_old_block_types",
    "test_damaged_files[pcap]", "test_damaged_files[pcapng]", "test_short_pcapng_headers", "test_snaplen_cut_packets",
    "test_content_corner_cases", "test_dns_corner_cases", "test_flow_limit[17]", "test_cut_off_last_block_with_a_wrong_length",
    "test_tunnel_names_stay_short", "test_a_header_read_four_bytes_late_is_noticed[<]",
    "test_link_types_and_encapsulations[*]", "test_feature_captures[*]"])
def test_second_passes_over_the_scan_tests(tmp_path, monkeypatch, name):
    """Every capture those tests scan is searched and digested as well, by both engines."""
    module = sys.modules[__name__]
    scan, done = same, []

    def both(path, tmp, max_flows=1_000_000, tag="x"):
        meta = scan(path, tmp, max_flows, tag)
        if meta is not None:
            with open(str(path), "rb") as fh:
                raw = fh.read()
            a, b = os.path.join(str(tmp), tag + "-py"), os.path.join(str(tmp), tag + "-rs")
            rnd = random.Random(len(raw))
            for _ in range(3):
                patterns, limit = _patterns(rnd, raw)
                _search_both(path, a, b, tmp, patterns, limit, tag)
            _digest_both(path, a, b)
            for folder in (a, b):                               # leave the folders as a scan leaves them
                for extra in _digest_files(folder):
                    os.unlink(os.path.join(folder, extra))
            done.append(path)
        return meta

    monkeypatch.setattr(module, "same", both)
    fn, _, arg = name.partition("[")
    arg = arg.rstrip("]")
    if fn == "test_link_types_and_encapsulations":
        for index in range(len(LINKS)):
            test_link_types_and_encapsulations(tmp_path, index)
    elif fn == "test_feature_captures":
        for inner in ("test_ipv6_tunnels", "test_link_layer_wrappers_and_vlan", "test_things_that_only_look_like_tunnels",
                      "test_malformed_packets_mark_the_flow", "test_self_signed_and_mid_stream"):
            test_feature_captures(tmp_path, monkeypatch, inner)
    elif arg:
        getattr(module, fn)(tmp_path, int(arg) if arg.isdigit() else arg)
    else:
        getattr(module, fn)(tmp_path)
    assert done


FUZZ = [("office", "pcap", {}), ("office", "pcapng", {}), ("office", "pcap", {"endian": ">", "nanos": True}),
        ("office", "pcapng", {"endian": ">"}), ("talks", "pcap", {}), ("talks", "pcapng", {}),
        ("streams", "pcap", {}), ("streams", "pcapng", {}), ("streams", "pcap", {"endian": ">"}),
        ("streams", "pcapng", {"endian": ">"}), ("streams", "pcap", {"snaplen": 80}), ("streams", "pcapng", {"snaplen": 97})]


def _fuzz_capture(path, kind, fmt, kw, rnd):
    """-> (what was said in it, its bytes)"""
    if kind == "office":
        synth.office_capture(str(path), packets=1500, seed=rnd.randrange(1000), fmt=fmt, scan_ports=40, sweep_hosts=20, **kw)
    elif kind == "talks":
        feat.talks_capture(path, fmt)
    else:
        return _streams(path, rnd, fmt, **kw)
    with open(str(path), "rb") as fh:
        return [], fh.read()


@pytest.mark.parametrize("kind,fmt,kw", FUZZ)
def test_search_and_digest_fuzzed(tmp_path, kind, fmt, kw, rounds=5):
    """Random patterns over captures of every sort, whole and damaged; both engines must agree on every byte."""
    rnd = random.Random(8800 + FUZZ.index((kind, fmt, kw)))
    path = tmp_path / ("c." + fmt)
    said, raw = _fuzz_capture(path, kind, fmt, kw, rnd)
    hits = 0
    for round_no in range(rounds):
        if round_no:                                            # after the first round: damaged somewhere
            data = raw
            for _ in range(rnd.choice((1, 1, 2, 3))):
                data = _damage(rnd, data)
            path.write_bytes(data)
        a, b = os.path.join(str(tmp_path), "x-py"), os.path.join(str(tmp_path), "x-rs")
        shutil.rmtree(a, ignore_errors=True)
        shutil.rmtree(b, ignore_errors=True)
        if same(path, tmp_path) is None:
            continue
        for _ in range(4):
            patterns, limit = _patterns(rnd, raw, said)
            got = _search_both(path, a, b, tmp_path, patterns, limit)
            hits += len(got[0])
        _digest_both(path, a, b)
    assert hits > 20


def test_search_patterns_that_cannot_be(tmp_path):
    path = tmp_path / "c.pcap"
    _streams(path, random.Random(1), flows=3)
    assert same_search(path, tmp_path, [(b"", b"")]) is None
    assert same_search(path, tmp_path, [(b"ok", FF * 2), (bytes(257), FF * 257)]) is None
    hits, cut = same_search(path, tmp_path, [(b"A" * 256, FF * 256), (bytes(256), bytes(256))], limit=40)
    assert cut and len(hits) >= 40
    assert same_search(path, tmp_path, []) == ([], False)
    assert same_search(path, tmp_path, [], limit=0) == ([], True)          # stops after the first packet
    code, lines = _core("search", path, os.path.join(str(tmp_path), "s-rs"), tmp_path / "missing", tmp_path / "out")
    assert code == 2 and lines[-1].startswith("ERR ")
    spec = _spec(str(tmp_path / "cut"), [(b"abc", FF * 3)])
    with open(spec, "rb") as fh:
        whole = fh.read()
    for k in (0, 3, 4, 7, 9, len(whole) - 1):                              # a patterns file that ends too soon
        with open(spec, "wb") as fh:
            fh.write(whole[:k])
        code, lines = _core("search", path, os.path.join(str(tmp_path), "s-rs"), spec, tmp_path / "out")
        assert code == 2 and lines[-1] == "ERR bad patterns file", (k, lines)


def test_search_limit_cuts_at_the_same_record(tmp_path):
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    for i in range(400):                                                   # 0, 1, 2 or 3 hits a packet
        w.write(1.0 + i, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(5000, 6000, b"-mark-" * (i % 4) + b"x"))))
    w.close()
    whole, cut = same_search(path, tmp_path, [(b"mark", FF * 4)])
    assert not cut and len(whole) == 600
    for limit in (1, 2, 3, 4, 5, 6, 7, 299, 300, 301, 599, 600, 601):
        hits, cut = same_search(path, tmp_path, [(b"mark", FF * 4)], limit=limit)
        assert cut == (limit <= 600) and hits == whole[:len(hits)] and limit <= len(hits) <= limit + 2 or not cut
        if cut:                                                            # the packet that reached the limit is whole
            assert hits[-1][0] != whole[len(hits)][0] if len(hits) < 600 else True


def test_search_across_three_packets_and_more(tmp_path):
    secret = b"The quick brown fox jumps over the lazy dog, twice."
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    for i, mss in enumerate((1, 2, 3, 7, 25, 26, 50, 51, 52, 700)):
        c = Conn(w, "10.0.1.%d" % (1 + i), "203.0.113.9", 40000 + i, 80, t=1000.0 + 10 * i, mss=mss)
        c.c2s(b"<<" + secret + b">>")
        c.s2c(secret[:20])                                                 # the other side must not help
        c.c2s(secret[20:])
        c.close()
    w.close()
    hits, cut = same_search(path, tmp_path, [(secret, FF * len(secret)), (secret.upper(), bytes(0xDF if 65 <= c & 0xDF <= 90 else 0xFF for c in secret))])
    for idx in (0, 1):
        mine = [h for h in hits if h[2] == idx]
        assert len(mine) == 10 and sum(1 for h in mine if h[4]) == 9       # in one packet only where it fits
    a = os.path.join(str(tmp_path), "s-py")
    flow_of = content._array(os.path.join(a, "pkt_flow.u32"), "I")
    assert len({flow_of[h[0]] for h in hits}) == 10


def test_search_datagrams_and_other_frames_do_not_join(tmp_path):
    secret = b"SPLIT-ACROSS-DATAGRAMS"
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    for i, (first, rest) in enumerate(((secret[:9], secret[9:]), (secret[:1], secret[1:]), (secret[:-1], secret[-1:]))):
        src, dst = ip4("10.0.2.%d" % (1 + i)), ip4("198.51.100.3")
        w.write(1.0 + i, eth(ipv4(src, dst, 17, udp(5000, 6000, first))))
        w.write(1.5 + i, eth(ipv4(src, dst, 17, udp(5000, 6000, rest))))
        w.write(2.0 + i, eth(ipv4(src, dst, 1, b"\x08\x00\x00\x00" + first)))            # ICMP
        w.write(2.5 + i, eth(ipv4(src, dst, 1, b"\x08\x00\x00\x00" + rest)))
        w.write(3.0 + i, eth(ipv4(src, dst, 6, tcp(5000, 6000, 0x18, first, seq=1), frag=0x2000)))   # a first fragment
        w.write(3.5 + i, eth(ipv4(src, dst, 6, tcp(5000, 6000, 0x18, rest, seq=1 + len(first)), frag=0x0003)))
        w.write(4.0 + i, eth(first, ethertype=0x88B5))                                   # not IP at all
        w.write(4.5 + i, eth(rest, ethertype=0x88B5))
    w.write(9.0, eth(ipv4(ip4("10.0.2.9"), ip4("198.51.100.3"), 17, udp(5000, 6000, b"whole: " + secret))))
    w.close()
    hits, _ = same_search(path, tmp_path, [(secret, FF * len(secret))])
    assert [(h[0], h[4]) for h in hits] == [(24, False)]
    # ... but the first fragment of a TCP segment is one, and what follows it in that direction joins it
    w = CaptureWriter(str(path))
    w.write(1.0, eth(ipv4(ip4("10.0.2.1"), ip4("198.51.100.3"), 6, tcp(5000, 6000, 0x18, secret[:9], seq=1), frag=0x2000)))
    w.write(2.0, eth(ipv4(ip4("10.0.2.1"), ip4("198.51.100.3"), 6, tcp(5000, 6000, 0x18, secret[9:], seq=10))))
    w.close()
    hits, _ = same_search(path, tmp_path, [(secret, FF * len(secret))])
    assert [(h[0], h[3], h[4]) for h in hits] == [(1, len(secret) - 9, True)]


def test_search_repeated_and_shuffled_segments(tmp_path):
    """Packets are taken as they come: whatever that gives, both engines give the same."""
    secret = b"0123456789abcdefghijklmnopqrstuvwxyz"
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    c = Conn(w, "10.0.3.1", "203.0.113.9", 40000, 80, mss=6)
    c.c2s(secret, twice=True)
    c.c2s(secret, order=[1, 0, 3, 2, 5, 4])
    c.c2s(secret, drop=2)
    c.c2s(secret)
    c.close()
    w.close()
    hits, _ = same_search(path, tmp_path, [(secret, FF * len(secret)), (b"56789a", FF * 6), (b"bcdefg", FF * 6), (b"f", FF)])
    assert [h for h in hits if h[2] == 0 and h[4]] and len([h for h in hits if h[2] == 3]) == 4


@pytest.mark.parametrize("others,joined", [(content.SEAMS - 1, True), (content.SEAMS, False)])
def test_search_forgets_the_seams_when_there_are_too_many(tmp_path, others, joined):
    """SEAMS flow directions are remembered; one more and all of them go, then it starts over."""
    secret = b"HALF-BEFORE/HALF-AFTER"
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    head = struct.Struct("<IIII").pack

    def seg(src, dst, sport, dport, data):
        return eth(ipv4(src, dst, 6, tcp(sport, dport, 0x18, data)))

    x, y, srv = ip4("10.9.0.1"), ip4("10.9.0.2"), ip4("203.0.113.9")
    w.write(1.0, seg(x, srv, 40000, 80, secret[:11]))                      # frame 0: the first half
    there = bytearray(seg(ip4("10.0.0.0"), ip4("172.16.0.1"), 1, 2, b"!"))
    back = bytearray(seg(ip4("172.16.0.1"), ip4("10.0.0.0"), 2, 1, b"?"))
    out = w.f
    for i in range(others):                                                # one byte each, in so many other directions
        addr = struct.pack("!I", 0x0A100000 + i // 2)
        there[26:30] = addr
        back[30:34] = addr
        frame = back if i & 1 else there
        out.write(head(2, i, len(frame), len(frame)) + frame)
    w.packets += others
    w.write(3.0, seg(x, srv, 40000, 80, secret[11:]))                      # the second half
    w.write(4.0, seg(y, srv, 40000, 80, secret[:11]))
    w.write(4.1, seg(y, srv, 40000, 80, secret[11:]))                      # after the start over: joined again
    w.close()
    hits, _ = same_search(path, tmp_path, [(secret, FF * len(secret))])
    assert [(h[0], h[3], h[4]) for h in hits] == ([(others + 1, 11, True)] if joined else []) + [(others + 3, 11, True)]


PRINT = bytes(range(0x21, 0x7F))


def _text(rnd, n):
    out = bytes(rnd.choice(PRINT) for _ in range(n))
    return out if len(set(out)) > 1 or n < 2 else out[:-1] + bytes([out[0] ^ 1])


def test_digest_edges(tmp_path):
    rnd = random.Random(42)
    h = content._h8
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path))
    t = [0.0]

    def datagram(n, data, port=7000):
        t[0] += 1.0
        w.write(t[0], eth(ipv4(ip4("10.1.0.%d" % n), ip4("198.51.100.1"), 17, udp(5000, port, data))))

    sized = {}
    for i, size in enumerate((7, 8, 15, 16, 23, 24, 4096, 4097)):         # where the kinds begin and the payload key ends
        sized[size] = bytes(rnd.randrange(1, 256) for _ in range(size - 1)) + b"\x00"
        datagram(1 + i, sized[size])
    runs = {n: _text(rnd, n) for n in (7, 8, 64, 65)}
    datagram(20, b"\x00".join(runs[n] for n in (7, 8, 64, 65)) + b"\x01\x02")
    many = [_text(rnd, 9) for _ in range(40)]                              # more runs than are looked at
    datagram(21, b"\n".join(many))
    filler = [b"A" * 20, b"-" * 8, b" " * 70]                              # runs of one character are not kept ...
    kept = [_text(rnd, 12) for _ in range(34)]
    datagram(22, b"\x00".join(filler + kept))                              # ... but count toward the 32
    datagram(23, b"\x00".join([kept[0], b"z" * 20, kept[1]]))
    for i, size in enumerate((16, 24, 32, 5000)):                          # nothing but zeros: no key at all
        datagram(30 + i, bytes(size))
    datagram(34, b"\x55" * 4096 + b"tail that differs")                    # filler as far as the payload key reads
    datagram(35, b"\x55" * 15 + b"x" + bytes(20))                          # not filler in its first 16
    for n, packets in ((40, 1), (41, 2), (42, 3), (43, 8), (44, 9), (45, 12)):   # how many payloads make a shape
        c = Conn(w, "10.2.0.%d" % n, "203.0.113.9", 40000, 80, t=1000.0 + n * 5, mss=4000)
        for k in range(packets):
            (c.c2s if k % 3 else c.s2c)(_text(rnd, 30 + k))
        c.close()
    w.write(9000.0, synth.arp_request(ip4("10.0.0.1"), ip4("10.0.0.2")))   # not IP: nothing to digest
    w.write(9001.0, eth(ipv4(ip4("10.3.0.1"), ip4("10.3.0.2"), 1, b"\x08\x00" + _text(rnd, 40))))
    w.close()
    tables = same_digest(path, tmp_path)
    payload, prefix, head, string, shape = (tables[k] for k in content.KINDS)
    pay = 42
    for size in (7, 8, 15, 16, 23, 24, 4096, 4097):
        body = sized[size]
        assert (h(struct.pack("<I", size) + body[:4096]) in payload) == (size >= 24)
        assert (h(body[:16]) in prefix) == (size >= 16) and (h(body[:32]) in head) == (size >= 8)
    assert payload[h(struct.pack("<I", 4097) + sized[4097][:4096])][2:] == (pay, 4096)
    assert head[h(sized[8])][2:] == (pay, 8) and head[h(sized[4096][:32])][2:] == (pay, 32)
    assert h(runs[7]) not in string and string[h(runs[8])][3] == 8 and string[h(runs[64])][3] == 64
    assert h(runs[65]) not in string and string[h(runs[65][:64])][3] == 64
    assert [h(m) in string for m in many] == [True] * 32 + [False] * 8
    assert [h(k) in string for k in kept] == [True] * 29 + [False] * 5      # three of the 32 were filler
    assert not any(h(f[:64]) in string for f in filler) and h(b"z" * 20) not in string
    assert string[h(kept[0])][0] == 2 and string[h(kept[1])][0] == 2
    for size in (16, 24, 32, 5000):
        zeros = bytes(size)
        assert h(struct.pack("<I", size) + zeros[:4096]) not in payload and h(zeros[:16]) not in prefix
        assert h(zeros[:32]) not in head
    assert h(struct.pack("<I", 4113) + b"\x55" * 4096) not in payload and h(b"\x55" * 16) not in prefix
    assert h(b"\x55" * 15 + b"x") in prefix and h(b"\x55" * 15 + b"x" + bytes(16)) in head
    # 1 and 2 payloads are no shape; with 8, 9 and 12 it is the first 8, the same for all three
    assert sorted((v[0], v[3]) for v in shape.values()) == [(1, 3), (3, 8)] and sum(1 for v in tables["flow"] if v) == 4
    assert tables["full"] == []
    # the same capture with room for 16 flows only: the rest share one, and so do their shapes
    tables = same_digest(path, tmp_path, max_flows=16)
    assert len(tables["flow"]) == 18 and tables["full"] == []               # 16, the shared one, and ARP
    assert tables["flow"][16] and not tables["flow"][17] and (1, 8) in [(v[0], v[3]) for v in tables["shape"].values()]


def test_digest_tables_fill_up_the_same_way(tmp_path):
    """More than DISTINCT keys of one kind: the first million stay, the rest only count where they are known."""
    path = tmp_path / "c.pcap"
    packets = content.DISTINCT // 32 + 300
    head = struct.Struct("<IIII").pack
    frame = bytearray(eth(ipv4(ip4("10.1.0.1"), ip4("198.51.100.1"), 17, udp(5000, 7000, bytes(32 * 9)))))
    with open(str(path), "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for i in range(packets):                                           # 32 runs a packet, all different
            k = i if i < packets - 100 else i - 5000                      # ... but the last 100 are old ones again
            body = b"".join(b"%08x\n" % (k * 32 + j) for j in range(32))
            frame[42:] = body
            fh.write(head(1000 + i // 1000, i % 1000, len(frame), len(frame)) + frame)
    tables = same_digest(path, tmp_path)
    assert tables["full"] == ["string"] and len(tables["string"]) == content.DISTINCT
    h = content._h8
    assert h(b"00000000") not in tables["string"] and tables["string"][h(b"00000001")][0] == 1     # (the first is filler)
    assert tables["string"][h(b"%08x" % ((packets - 5000 - 100) * 32))][0] == 2          # known: counted again
    assert h(b"%08x" % (content.DISTINCT + 64)) not in tables["string"]                 # came too late


@pytest.mark.parametrize("threads", ["1", "3", "8"])
def test_threads_change_nothing(tmp_path, monkeypatch, threads):
    monkeypatch.setenv("TRAWL_THREADS", threads)
    path = tmp_path / "c.pcap"
    said, raw = _streams(path, random.Random(5), flows=300)
    rnd = random.Random(6)
    a, b = _scanned(path, tmp_path, "t")
    for _ in range(6):
        patterns, limit = _patterns(rnd, raw, said)
        _search_both(path, a, b, tmp_path, patterns, limit)
    _digest_both(path, a, b)


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_capture_cut_after_the_scan(tmp_path, fmt):
    """The index names packets the file no longer has, or has part of: what is there is read, the rest is empty."""
    path = tmp_path / ("c." + fmt)
    said, raw = _streams(path, random.Random(9), fmt, flows=12)
    a, b = _scanned(path, tmp_path, "c")
    rnd = random.Random(10)
    sets = [_patterns(rnd, raw, said) for _ in range(3)] + [([(b"SECRET", FF * 6)], None)]
    whole = _search_both(path, a, b, tmp_path, *sets[-1])[0]
    for size in (len(raw) - 5, len(raw) - 20, len(raw) - 41, len(raw) // 2 + 7, len(raw) // 3, 500, 30, 24, 3, 0):
        path.write_bytes(raw[:size])
        for patterns, limit in sets:
            got = _search_both(path, a, b, tmp_path, patterns, limit)
        assert len(got[0]) <= len(whole) and (size > 500 or not got[0])
        _digest_both(path, a, b)


def test_frames_longer_than_the_cap(tmp_path):
    """Of a packet longer than MAX_FRAME only that much is read, by both."""
    cap = content.MAX_FRAME
    rnd = random.Random(300)
    noise = lambda n: bytearray(rnd.getrandbits(8 * n).to_bytes(n, "little"))                # noqa: E731
    big, other = noise(300000), noise(300000)
    for at, word in ((1000, b"NEEDLE-ONE"), (cap - 14 - 10, b"NEEDLE-END"), (290000, b"NEEDLE-TWO")):
        big[at:at + len(word)] = word                                      # END ends where the reading does
    other[cap - 14 - 5:cap - 14 + 5] = b"NEEDLE-CUT"                       # half of it is read
    tso = bytearray(ipv4(feat.A, feat.B, 6, tcp(40000, 80, 0x18, b"")))
    tso[2:4] = b"\x00\x00"                                                 # no length: segmentation offload
    body = noise(299000)
    body[99:121] = b"\x00printable run no. 01\x00"                         # a run of its own, whatever is next to it
    body[280000:280010] = b"NEEDLE-TWO"
    path = tmp_path / "c.pcap"
    w = CaptureWriter(str(path), snaplen=400000)
    w.write(1.0, eth(bytes(big), ethertype=0x88B5))
    w.write(1.5, eth(bytes(other), ethertype=0x88B5))
    w.write(2.0, eth(bytes(tso) + bytes(body)))
    w.write(3.0, eth(ipv4(feat.A, feat.B, 17, udp(5000, 6000, b"NEEDLE-ONE and NEEDLE-TWO, both"))))
    w.close()
    needles = [(w_, FF * 10) for w_ in (b"NEEDLE-ONE", b"NEEDLE-END", b"NEEDLE-CUT", b"NEEDLE-TWO")]
    hits, _ = same_search(path, tmp_path, needles)
    assert [(h[0], h[1], h[2]) for h in hits] == [(0, 1014, 0), (0, cap - 10, 1), (3, 42, 0), (3, 57, 3)]
    tables = same_digest(path, tmp_path)
    h = content._h8
    assert tables["string"][h(b"printable run no. 01")][1:] == (2, 54 + 100, 20)
    assert tables["payload"][h(struct.pack("<I", cap - 54) + bytes(body[:4096]))][1:] == (2, 54, 4096)


def test_second_passes_on_other_headers(tmp_path):
    """The pcap variant with 24-byte record headers, and nanosecond stamps."""
    frames = [eth(ipv4(feat.A, feat.B, 6, tcp(1024 + i % 5, 80, 0x18, b"<%04d> some words, and more of them" % i, seq=1 + 40 * i)))
              for i in range(300)]
    path = tmp_path / "m.pcap"
    _modified_pcap(str(path), frames)
    hits, _ = same_search(path, tmp_path, [(b"WORDS", b"\xdf" * 5), (b"0299", FF * 4), (b"them<", FF * 5)])
    assert len(hits) == 300 + 1 + 295                                      # "them" + "<" of the next packet of the flow
    assert same_digest(path, tmp_path)["string"]
    path = tmp_path / "n.pcap"
    w = CaptureWriter(str(path), nanos=True, endian=">")
    for i, frame in enumerate(frames):
        w.write(5.0 + i * 1e-7, frame)
    w.close()
    assert len(same_search(path, tmp_path, [(b"WORDS", b"\xdf" * 5), (b"0299", FF * 4), (b"them<", FF * 5)])[0]) == 596
    assert same_digest(path, tmp_path)["string"]


# ---------------------------------------------------------------------------------- version 5
# HASSH, tunnel ids in the flow key, IP fragments, the hellos of QUIC

from py_func import detect, quic                                  # noqa: E402
from py_func import fingerprint as fp                             # noqa: E402
from py_func.store import COLUMNS                                 # noqa: E402

TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
FRAGMENTED = engine_py.FRAGMENTED


def _tshark(path, *fields):
    """What tshark reads in the packets that have one of ``fields`` (after the first two, which say where)."""
    if not os.path.exists(TSHARK):
        pytest.skip("no tshark")
    cmd = [TSHARK, "-r", str(path), "-T", "fields", "-E", "separator=|"]
    for field in fields:
        cmd += ["-e", field]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr[-300:]
    rows = [line.split("|") for line in res.stdout.splitlines()]
    return [row for row in rows if len(row) == len(fields) and any(row[2:])]


def _store(path, tmp, tag="x", max_flows=1_000_000):
    """Both engines scan and agree -> what they wrote."""
    return Store(_scanned(path, tmp, tag, max_flows)[0])


def _by_port(st):
    """{client port: flow}; the tests give every conversation its own"""
    return {st.ap[i]: i for i in range(st.n) if st.proto[i]}


def _string(st, column, i):
    return st.strings[getattr(st, column)[i]]


def _interleave(rnd, lists):
    """One list of the items of all, the order within each kept."""
    lists = [list(x) for x in lists if x]
    out = []
    while lists:
        i = rnd.randrange(len(lists))
        out.append(lists[i].pop(0))
        if not lists[i]:
            lists.pop(i)
    return out


# ---- HASSH

LISTS = [b"curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256", b"ssh-ed25519,rsa-sha2-512",
         b"chacha20-poly1305@openssh.com,aes256-ctr", b"aes256-gcm@openssh.com,aes128-ctr",
         b"umac-64-etm@openssh.com,hmac-sha2-256", b"hmac-sha2-512", b"none,zlib@openssh.com", b"none", b"", b""]
BANNER = (b"SSH-2.0-OpenSSH_9.6\r\n", b"SSH-2.0-dropbear_2022.83\r\n")


def _lists(n):
    return [b"kex-%d," % n + LISTS[0]] + LISTS[1:]


def _hassh(lists):
    """(as a client's, as a server's): the MD5 over four of the name lists"""
    pick = lambda idx: hashlib.md5(b";".join(lists[i] for i in idx)).hexdigest()           # noqa: E731
    return pick((0, 2, 4, 6)), pick((0, 3, 5, 7))


def test_hassh(tmp_path):
    """The key exchange messages, however they are cut into segments, and what does not count as one."""
    path = tmp_path / "ssh.pcap"
    w = CaptureWriter(str(path))
    cl, sv = _lists(1), _lists(2)
    kc, ks = synth.ssh_kexinit(cl), synth.ssh_kexinit(sv)
    bc, bs = BANNER
    hc, hs = _hassh(cl)[0], _hassh(sv)[1]
    ignore, debug = synth.ssh_packet(b"\x02" + bytes(9)), synth.ssh_packet(b"\x04\x00" + bytes(12))
    want = {}
    ports = iter(range(40000, 41000))

    def talk(expect, mss=700, client="10.0.0.5", server="10.0.0.9"):
        p = next(ports)
        want[p] = expect
        return Conn(w, client, server, p, 22, t=1000.0 + p, mss=mss)

    c = talk((hc, hs))                                                 # the usual order
    c.c2s(bc), c.s2c(bs), c.c2s(kc), c.s2c(ks)
    c = talk((hc, hs))                                                 # banner and key exchange in one segment
    c.c2s(bc + kc), c.s2c(bs + ks)
    for mss in (4, 9, 30):                                             # ... and in many
        c = talk((hc, hs), mss=mss)
        c.s2c(bs + ks), c.c2s(bc + kc)
    c = talk((hc, hs), client="10.0.0.200")                            # the client has the higher address
    c.c2s(bc), c.s2c(bs), c.s2c(ks), c.c2s(kc)
    c = talk((hc, hs))                                                 # other messages may come first: three of them
    c.c2s(bc + ignore + debug + ignore + kc), c.s2c(bs + debug), c.s2c(ks)
    c = talk(("", hs))                                                 # ... not four
    c.c2s(bc + ignore * 4 + kc), c.s2c(bs + ks)
    c = talk(("", hs))                                                 # the server alone
    c.s2c(bs), c.s2c(ks)
    c = talk(("", hs), mss=100)                                        # a segment of the client's is missing
    c.c2s(bc + kc, drop=2), c.s2c(bs + ks)
    c = talk((hc, ""), mss=100)                                        # ... or came too early
    c.c2s(bc + kc), c.s2c(bs), c.s2c(ks, order=[1, 0])
    c = talk((hc, hs), mss=100)                                        # every segment twice
    c.c2s(bc + kc, twice=True), c.s2c(bs + ks, twice=True)
    c = talk((hc, hs))                                                 # the banner twice, then the rest
    c.c2s(bc, twice=True), c.c2s(kc), c.s2c(bs, twice=True), c.s2c(ks, twice=True)
    c = talk(("", ""), mss=100)                                        # after the banner, something from further on
    c.c2s(bc), c.c2s(kc, order=[1, 0]), c.s2c(bs), c.s2c(ks, drop=0)
    c = talk((hc, hs), mss=50)                                         # the banner alone, the rest in small pieces
    c.c2s(bc), c.c2s(ignore + kc), c.s2c(bs), c.s2c(debug + ks)
    c = talk(("", hs))                                                 # not a key exchange message
    c.c2s(bc + synth.ssh_packet(b"\x15") + kc), c.s2c(bs + ks)
    c = talk(("", hs))                                                 # a packet length nobody sends
    c.c2s(bc + struct.pack("!IB", 40000, 4) + kc), c.s2c(bs + ks)
    c = talk(("", hs))                                                 # a name list that runs past the packet
    c.c2s(bc + synth.ssh_packet(b"\x14" + bytes(16) + struct.pack("!I", 5000) + b"abc")), c.s2c(bs + ks)
    c = talk(("", hs))                                                 # ... and too few of them
    c.c2s(bc + synth.ssh_packet(b"\x14" + bytes(16) + b"".join(struct.pack("!I", len(x)) + x for x in cl[:5])))
    c.s2c(bs + ks)
    c = talk(("", hs))                                                 # padding longer than the packet
    odd = bytearray(kc)
    odd[4] = 255
    c.c2s(bc + bytes(odd)), c.s2c(bs + ks)
    c = talk(("", hs))                                                 # a banner that does not end
    c.c2s(b"SSH-2.0-" + b"x" * 600), c.c2s(b"\r\n" + kc), c.s2c(bs + ks)
    big = [b"x" * 30000] + cl[1:]
    c = talk((_hassh(big)[0], hs), mss=1400)                           # a long one, and one too long to keep
    c.c2s(bc + synth.ssh_kexinit(big)), c.s2c(bs + ks)
    c = talk(("", hs), mss=1400)
    c.c2s(bc + synth.ssh_kexinit([b"x" * 34000] + cl[1:])), c.s2c(bs + ks)
    seq = [1, 1]
    for side, data in ((1, bs), (0, bc), (1, ks), (0, kc)):            # no SYN: the port says who the server is
        src, dst, sp, dp = (ip4("10.0.0.5"), ip4("10.0.0.9"), 41000, 22) if side == 0 else (ip4("10.0.0.9"), ip4("10.0.0.5"), 22, 41000)
        w.write(50000.0 + seq[0] + seq[1], eth(ipv4(src, dst, 6, tcp(sp, dp, 0x18, data, seq=seq[side]))))
        seq[side] += len(data)
    want[41000] = (hc, hs)
    w.close()
    st = _store(path, tmp_path)
    flows = _by_port(st)
    assert len(flows) == len(want) == st.n
    for p, expect in want.items():
        assert (_string(st, "hassh", flows[p]), _string(st, "hasshs", flows[p])) == expect, p
        assert st.app[flows[p]] == 3 and _string(st, "ja4ssh", flows[p])


def test_hassh_is_what_tshark_computes(tmp_path):
    path = tmp_path / "ssh.pcap"
    w = CaptureWriter(str(path))
    for n in range(9):
        c = Conn(w, "10.0.0.%d" % (5 + n), "10.0.1.9", 40000 + n, 22, t=1000.0 + n, mss=(1400, 536, 100)[n % 3])
        c.c2s(b"SSH-2.0-client_%d\r\n" % n), c.s2c(b"SSH-2.0-server_%d\r\n" % n)
        c.c2s(synth.ssh_kexinit(_lists(2 * n))), c.s2c(synth.ssh_kexinit(_lists(2 * n + 1)))
    w.close()
    st = _store(path, tmp_path)
    flows = _by_port(st)
    seen = {}
    for sp, dp, h, hs in _tshark(path, "tcp.srcport", "tcp.dstport", "ssh.kex.hassh", "ssh.kex.hasshserver"):
        if h:
            seen[int(sp), "hassh"] = h
        if hs:
            seen[int(dp), "hasshs"] = hs
    assert len(seen) == 18
    for (p, column), value in seen.items():
        assert _string(st, column, flows[p]) == value
    assert len({_string(st, "hassh", i) for i in flows.values()}) == 9


# ---- tunnel ids

def test_tunnel_ids_are_part_of_the_flow(tmp_path):
    """The same addresses and ports under two VXLAN ids are two conversations; under one id, one."""
    a, b = ip4("192.0.2.1"), ip4("192.0.2.2")
    c, s = ip4("10.0.0.1"), ip4("10.0.0.2")
    path = tmp_path / "t.pcap"
    w = CaptureWriter(str(path))
    want = {}
    clock = [100.0]

    def put(port, tid, wrap, back=False, vlan=None):
        """One packet of the conversation with ``port``, from the server if ``back``, inside what ``wrap`` adds."""
        p = ipv4(s, c, 17, udp(7000, port, b"pong")) if back else ipv4(c, s, 17, udp(port, 7000, b"ping"))
        p = wrap(p)
        if type(p) is tuple:
            proto, p = p
            p = ipv4(b, a, proto, p) if back else ipv4(a, b, proto, p)
        clock[0] += 0.01
        w.write(clock[0], eth(p, vlan=vlan))
        want[port, tid] = want.get((port, tid), 0) + 1

    plain = lambda p: p                                                                     # noqa: E731
    vx = lambda vni: lambda p: (17, synth.vxlan(eth(p), vni))                               # noqa: E731
    gre = lambda key: lambda p: (47, synth.gre(p, key=key))                                 # noqa: E731
    for back in (False, True):
        put(31000, 8, vx(7), back), put(31000, 9, vx(8), back)                              # two ids, two flows
        put(31001, 1, vx(0), back), put(31001, 0, plain, back)                              # id 0 is an id
        put(31002, 301, lambda p: (17, synth.geneve(eth(p), 300)), back)
        put(31002, 302, lambda p: (17, synth.vxlan_gpe(p, 301)), back)
        put(31003, 6, gre(5), back)
        put(31004, 0, gre(None), back), put(31004, 0, plain, back)                          # no key, no id
        put(31005, 0, lambda p, back=back: (17, synth.gtpu(p, 200 if back else 100)), back)  # ids of one direction
        put(31006, 0, lambda p, back=back: (17, synth.l2tp(p, 3 if back else 1, 4 if back else 2)), back)
        put(31007, 0, plain, back, vlan=(6,) if back else (5,))
        put(31008, 0, lambda p, back=back: (137, synth.mpls(p, (17,) if back else (16,))), back)
        put(31009, 0, lambda p, back=back: (47, synth.erspan2(eth(p), 4 if back else 3)), back)
        put(31010, 0x1000000, vx(0xFFFFFF), back)
    put(31003, 7, gre(6))
    put(31011, 8, lambda p: (47, synth.gre(ipv4(a, b, 17, synth.vxlan(eth(p), 7)), key=5)))  # the innermost id counts
    put(31011, 6, lambda p: (17, synth.vxlan(eth(ipv4(a, b, 47, synth.gre(p, key=5))), 7)))
    put(31012, 0xFFFFFFFF, gre(0xFFFFFFFF)), put(31012, 0xFFFFFFFF, gre(0xFFFFFFFE))         # where the ids end
    for flags in (0x02, 0x11, 0x02, 0x10):                                                   # a second flow keeps the id
        clock[0] += 0.01
        w.write(clock[0], eth(ipv4(a, b, 17, synth.vxlan(eth(ipv4(c, s, 6, tcp(31013, 80, flags))), 9))))
    want[31013, 10] = 4
    w.close()
    st = _store(path, tmp_path)
    got = {}
    for i in range(st.n):
        got[st.ap[i], st.tid[i]] = got.get((st.ap[i], st.tid[i]), 0) + st.pka[i] + st.pkb[i]
    assert got == want
    assert st.n == len(want) + 1 and list(st.ap).count(31013) == 2
    assert {_string(st, "tun", i) for i in range(st.n) if st.ap[i] == 31000} == {"vxlan 7", "vxlan 8"}


# ---- fragments

def _frag4(src, dst, proto, payload, size, ident):
    """An IPv4 packet as fragments that carry ``size`` bytes each (a multiple of 8)."""
    return [ipv4(src, dst, proto, payload[at:at + size], frag=(0x2000 if at + size < len(payload) else 0) | at >> 3, ident=ident)
            for at in range(0, len(payload), size)]


def _frag6(src, dst, nh, payload, size, ident):
    return [synth.ipv6(src, dst, 44, payload[at:at + size], ext=struct.pack("!BBHI", nh, 0, at | (at + size < len(payload)), ident))
            for at in range(0, len(payload), size)]


def _frame(packet, vlan=None):
    return eth(packet, vlan=vlan) if packet[0] >> 4 == 4 else eth(packet, ethertype=0x86DD, vlan=vlan)


def _flows(st):
    """{(protocol, client port, server port): (packets a, packets b, bytes a, bytes b, mark)}"""
    return {(st.proto[i], st.ap[i], st.bp[i]): (st.pka[i], st.pkb[i], st.bya[i], st.byb[i], st.mark[i])
            for i in range(st.n) if st.proto[i]}


def test_fragments_go_where_the_first_one_went(tmp_path):
    a, b = ip4("10.0.0.1"), ip4("10.0.0.2")
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    clock = [100.0]
    size = {}

    def put(key, side, packets):
        for p in packets:
            clock[0] += 0.01
            w.write(clock[0], eth(p))
            pk = size.setdefault(key, [0, 0, 0, 0])
            pk[side] += 1
            pk[2 + side] += 14 + len(p)

    body = bytes(range(256)) * 12
    put((17, 5000, 7000), 0, _frag4(a, b, 17, udp(5000, 7000, body), 1000, 1))            # in order
    put((17, 5000, 7000), 1, _frag4(b, a, 17, udp(7000, 5000, body), 1000, 2)[::-1])      # the answer, last one first
    put((17, 0, 0), 0, _frag4(a, b, 17, udp(5001, 7000, body), 1000, 3)[1:])              # the first never comes
    put((6, 6000, 80), 0, [ipv4(a, b, 6, tcp(6000, 80, 0x02))])
    put((6, 6000, 80), 0, _frag4(a, b, 6, tcp(6000, 80, 0x18, body), 512, 4))             # TCP: the header is in the first
    x, y = _frag4(a, b, 17, udp(5005, 7000, body), 1480, 5), _frag4(a, b, 17, udp(5006, 7000, body), 1480, 6)
    put((17, 5005, 7000), 0, [x[1], x[2]]), put((17, 5006, 7000), 0, [y[2], y[1], y[0]])   # two at a time
    put((17, 5005, 7000), 0, [x[0]])
    put((17, 5007, 7000), 0, _frag4(a, b, 17, udp(5007, 7000, body), 1000, 1))            # an id used before
    put((17, 5008, 7000), 0, _frag4(a, b, 17, udp(5008, 7000, body), 1000, 7) * 2)        # everything twice
    put((17, 5009, 7000), 0, [ipv4(a, b, 17, udp(5009, 7000, body))])                     # not a fragment
    bad = bytearray(_frag4(a, b, 17, udp(5010, 7000, body), 1000, 8)[1])
    bad[2:4] = struct.pack("!H", 3000)                                                    # longer than the frame says
    put((17, 5010, 7000), 0, _frag4(a, b, 17, udp(5010, 7000, body), 1000, 8)[:1] + [bytes(bad)])
    w.close()
    st = _store(path, tmp_path)
    got = _flows(st)
    assert set(got) == set(size)
    for key, row in got.items():
        assert list(row[:4]) == size[key], key
        mark = 0 if key[1] == 5009 else FRAGMENTED | (engine_py.DAMAGED if key[1] == 5010 else 0)
        assert row[4] == mark, key
    assert WAITING not in st.pkt_flow()


WAITING = engine_py.WAITING


@pytest.mark.parametrize("order", ["reversed", "shuffled", "first one last"])
def test_fragments_in_any_order_give_the_same_flows(tmp_path, order):
    """Whatever order the fragments of a datagram come in, the flows are what they are when the first comes first."""
    rnd = random.Random(order)
    a6, b6 = synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2")
    datagrams = []
    for n in range(240):
        back = n % 4 == 1
        port = 20000 + n % 9
        data = rnd.getrandbits(8 * 3000).to_bytes(3000, "big")[:rnd.choice((40, 1400, 3000))]
        l4 = tcp(port, 80, 0x18, data, seq=1 + 3000 * n) if n % 5 == 0 else udp(7000, port, data) if back else udp(port, 7000, data)
        proto = 6 if n % 5 == 0 else 17
        size = rnd.choice((8, 64, 512, 1480))
        if n % 3 == 2:
            parts = _frag6(b6 if back else a6, a6 if back else b6, proto, l4, size, n)
        else:
            parts = _frag4(ip4("10.0.0.2" if back else "10.0.0.1"), ip4("10.0.0.1" if back else "10.0.0.2"), proto, l4, size, n)
        if n % 7 == 3:                                                 # in a tunnel, each fragment for itself
            parts = [ipv4(ip4("192.0.2.1"), ip4("192.0.2.2"), 17, synth.vxlan(_frame(p), 40 + n % 2)) for p in parts]
        elif n % 7 == 5:                                               # the tunnel's packet in fragments
            whole = ipv4(ip4("10.0.0.2" if back else "10.0.0.1"), ip4("10.0.0.1" if back else "10.0.0.2"), proto, l4)
            parts = _frag4(ip4("192.0.2.1"), ip4("192.0.2.2"), 17, synth.vxlan(eth(whole), 50), 800, 1000 + n)
        datagrams.append(parts)

    def write(name, arrange):
        w = CaptureWriter(str(tmp_path / name))
        t = 100.0
        for parts in datagrams:
            for p in arrange(list(parts)):
                t += 0.001
                w.write(t, _frame(p))
        w.close()
        return _store(tmp_path / name, tmp_path, tag=name)

    arrange = {"reversed": lambda p: p[::-1], "shuffled": lambda p: rnd.sample(p, len(p)), "first one last": lambda p: p[1:] + p[:1]}
    plain, mixed = write("plain.pcap", lambda p: p), write("mixed.pcap", arrange[order])
    for name, _ in COLUMNS:
        assert getattr(plain, name) == getattr(mixed, name), name
    assert plain.pkt_flow() == mixed.pkt_flow() and plain.strings == mixed.strings and plain.ips == mixed.ips
    assert sum(1 for m in plain.mark if m & FRAGMENTED) > 20 and WAITING not in mixed.pkt_flow()


def test_fragments_far_apart_in_time(tmp_path):
    a, b = ip4("10.0.0.1"), ip4("10.0.0.2")
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    for n, (gap, first_at) in enumerate(((59.0, 0), (61.0, 0), (-59.0, 0), (-61.0, 0), (61.0, 1), (500.0, 1))):
        x = _frag4(a, b, 17, udp(5000 + n, 7000, bytes(2000)), 1000, n)
        frames = [(1000.0 * n + 500, x[0]), (1000.0 * n + 500 + gap, x[1]), (1000.0 * n + 500 + gap, x[2])]
        for t, p in (frames if first_at == 0 else frames[1:] + frames[:1]):
            w.write(t, eth(p))
    w.close()
    got = _flows(_store(path, tmp_path))
    # the stamps may be up to a minute apart, either way; fragments that were waiting take any first one
    assert {k[1]: v[0] for k, v in got.items()} == {5000: 3, 5001: 1, 5002: 3, 5003: 1, 5004: 3, 5005: 3, 0: 4}


def test_more_fragments_waiting_than_there_is_room_for(tmp_path):
    """The oldest give up when FRAG_WAIT fragments wait; their datagrams' first fragments then come too late."""
    b = ip4("10.9.9.9")
    extra = 10
    n = engine_py.FRAG_WAIT + extra
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    sets = [_frag4(ip4("10.%d.%d.1" % (i >> 8, i & 255)), b, 17, udp(5000, 7000, bytes(16)), 16, i) for i in range(n)]
    t = 100.0
    for k in (1, 0):
        for parts in sets:
            t += 0.001
            w.write(t, eth(parts[k]))
    w.close()
    st = _store(path, tmp_path)
    assert st.n == n + extra and [st.pka[i] for i in range(st.n) if st.ap[i] == 0] == [1] * extra
    assert sorted(st.pka[i] for i in range(st.n) if st.ap[i] == 5000) == [1] * extra + [2] * engine_py.FRAG_WAIT
    assert set(st.mark) == {FRAGMENTED} and not any(st.pkb)


def test_more_first_fragments_than_are_remembered(tmp_path):
    """After FRAG_MAX datagrams the table starts over: what belongs to the forgotten ones is on its own."""
    b = ip4("10.9.9.9")
    extra = 50
    n = engine_py.FRAG_MAX + extra
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    t = 100.0
    for k in (0, 1):
        for i in range(n):
            src = struct.pack("!I", 0x0B000000 + (i >> 4))
            p = _frag4(src, b, 17, udp(5000 + (i & 15), 7000, bytes(16)), 8, i & 0xFFFF)[k]
            t += 0.0001
            w.write(t, eth(p))
    w.close()
    st = _store(path, tmp_path)
    alone = sum(st.pka[i] + st.pkb[i] for i in range(st.n) if st.ap[i] == 0)
    assert alone == engine_py.FRAG_MAX and sum(1 for i in range(st.n) if st.pka[i] == 2) == extra


@pytest.mark.parametrize("limit", [16, 30, 59])
def test_fragments_at_the_flow_limit(tmp_path, limit):
    rnd = random.Random(limit)
    b = ip4("10.9.9.9")
    frames = []
    for i in range(60):
        parts = _frag4(ip4("10.1.1.%d" % (1 + i)), b, 17, udp(5000, 7000, bytes(40)), 16, i)
        if i % 3 == 0:
            parts = parts[1:]
        frames.append(rnd.sample(parts, len(parts)))
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    for t, p in enumerate(_interleave(rnd, frames)):
        w.write(100.0 + t * 0.01, eth(p))
    w.close()
    st = _store(path, tmp_path, max_flows=limit)
    assert st.n == limit + 1 and st.meta["overflow_packets"] > 0
    assert "flow limit" in {st.strings[i] for i in st.l2}


def test_fragments_of_ipv6_and_in_tunnels(tmp_path):
    a6, b6 = synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2")
    a, b = ip4("192.0.2.1"), ip4("192.0.2.2")
    c, s = ip4("10.0.0.1"), ip4("10.0.0.2")
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    t = [100.0]

    def put(packets):
        for p in packets:
            t[0] += 0.01
            w.write(t[0], _frame(p))

    body = bytes(range(250)) * 8
    put(_frag6(a6, b6, 17, udp(5000, 7000, body), 800, 1))
    put(_frag6(b6, a6, 17, udp(7000, 5000, body), 800, 2)[::-1])
    put(_frag6(a6, b6, 17, udp(5001, 7000, body), 800, 3)[1:])                            # no first one
    put(_frag6(a6, b6, 17, udp(5002, 7000, b"all of it"), 800, 4))                        # an atomic fragment is none
    put([ipv4(a, b, 17, synth.vxlan(eth(p), 7)) for p in _frag4(c, s, 17, udp(5003, 7000, body), 800, 5)[::-1]])
    put([ipv4(a, b, 17, synth.vxlan(eth(p), 8)) for p in _frag4(c, s, 17, udp(5003, 7000, body), 800, 5)])
    put(_frag4(a, b, 17, synth.vxlan(eth(ipv4(c, s, 17, udp(5004, 7000, body))), 9), 800, 6)[::-1])
    put(_frag4(a, b, 47, synth.gre(synth.ipv6(a6, b6, 17, udp(5005, 7000, body)), proto=0x86DD, key=3), 800, 7))
    w.close()
    st = _store(path, tmp_path)
    got = {(st.ap[i], st.tid[i]): (st.pka[i], st.pkb[i], st.mark[i], _string(st, "tun", i)) for i in range(st.n)}
    assert len(got) == st.n and got == {
        (5000, 0): (3, 3, FRAGMENTED, ""), (0, 0): (2, 0, FRAGMENTED, ""), (5002, 0): (1, 0, 0, ""),
        (5003, 8): (3, 0, FRAGMENTED, "vxlan 7"), (5003, 9): (3, 0, FRAGMENTED, "vxlan 8"),
        (5004, 10): (3, 0, FRAGMENTED, "vxlan 9"), (5005, 4): (3, 0, FRAGMENTED, "gre 3")}


def test_second_passes_take_fragments_as_they_lie(tmp_path):
    """Search and digest read frames: a later fragment is bytes of its flow, not a payload, and joins nothing."""
    a, b = ip4("10.0.0.1"), ip4("10.0.0.2")
    body = bytearray(b"0123456789abcdef" * 150)
    body[1100:1116] = b"NEEDLE-IN-SECOND"
    body[1592 - 6:1592 + 6] = b"OVER-THE-CUT"                                             # the datagram is cut at 1600 - 8
    path = tmp_path / "f.pcap"
    w = CaptureWriter(str(path))
    for i, p in enumerate(_frag4(a, b, 17, udp(5000, 7000, bytes(body)), 800, 1)):
        w.write(100.0 + i, eth(p))
    for i in range(3):
        w.write(200.0 + i, eth(ipv4(a, b, 17, udp(5000, 7000, b"plain datagram no. %d" % i))))
    w.close()
    hits, _ = same_search(path, tmp_path, [(b"NEEDLE-IN-SECOND", FF * 16), (b"OVER-THE-CUT", FF * 12), (b"plain", FF * 5)])
    assert [(h[0], h[2]) for h in hits] == [(1, 0), (4, 2), (5, 2), (6, 2)]         # found in a frame, not across two
    tables = same_digest(path, tmp_path)
    assert sum(v[0] for v in tables["payload"].values()) == 1 and tables["flow"][0]
    assert {v[1] for kind in ("payload", "prefix", "head", "string") for v in tables[kind].values()} <= {0, 4, 5, 6}


# ---- QUIC

QUIC_VERSIONS = {"v1": 1, "v2": 0x6B3343CF, "draft-29": 0xFF00001D}
QSERVER = ip4("203.0.113.9")


def _quic_talks(path, talks, fmt="pcap"):
    """talks: [[(from the client, UDP payload)]], one after the other, each from a client port of its own (30000 + n)"""
    w = CaptureWriter(str(path), fmt=fmt)
    t = 100.0
    for n, talk in enumerate(talks):
        client = ip4("10.0.%d.%d" % (n >> 8, n & 255))
        for from_client, data in talk:
            t += 0.001
            w.write(t, eth(ipv4(client, QSERVER, 17, udp(30000 + n, 443, data)) if from_client
                           else ipv4(QSERVER, client, 17, udp(443, 30000 + n, data))))
    w.close()


def _quic_row(st, i):
    return tuple(_string(st, c, i) for c in ("name", "ja3", "ja4", "ja3s", "ja4s")) + (st.tlsv[i],)


def _hello_row(sni, server=True, **hello):
    """What a flow says when its hellos were read."""
    ch = fp.client_hello(synth.quic_client_hello(sni, **hello)[4:], True)
    sh = fp.server_hello(synth.quic_server_hello()[4:], True) if server else {"ja3s": "", "ja4s": ""}
    return (sni, ch["ja3"], ch["ja4"], sh["ja3s"], sh["ja4s"], 0x0304)


NOTHING = ("", "", "", "", "", 0)


@pytest.mark.parametrize("version", sorted(QUIC_VERSIONS))
def test_quic_hellos_are_read(tmp_path, version):
    """Initial packets are opened: the server name and the fingerprints of both hellos."""
    v = QUIC_VERSIONS[version]
    rnd = random.Random(version)
    cases = [dict(), dict(pieces=5, datagrams=2, rnd=rnd), dict(retry=True), dict(server=False), dict(alpn=()),
             dict(grease=True, pieces=3, rnd=rnd), dict(pieces=9, datagrams=3, rnd=rnd, retry=True, key_share=1216),
             dict(pieces=8, datagrams=8, pad=6500), dict(dcid=b"", scid=b""), dict(dcid=bytes(range(20)), scid=bytes(20)),
             dict(ciphers=(0x1303,), alpn=(b"h3", b"hq-interop"), datagrams=4, pieces=4)]
    talks, want = [], []
    for n, kw in enumerate(cases):
        sni = "quic%d.example.org" % n
        talks.append(synth.quic_handshake(sni, version=v, **kw))
        hello = {k: kw[k] for k in ("alpn", "grease", "key_share", "pad", "ciphers") if k in kw}
        want.append(_hello_row(sni, kw.get("server", True), **hello))
    talks.append(synth.quic_handshake("", version=v))                    # a hello without a name
    want.append(_hello_row("", True))
    path = tmp_path / "q.pcap"
    _quic_talks(path, talks)
    st = _store(path, tmp_path)
    flows = _by_port(st)
    for n, row in enumerate(want):
        assert _quic_row(st, flows[30000 + n]) == row, cases[n] if n < len(cases) else "no name"
        assert st.app[flows[30000 + n]] == detect.QUIC
        assert row[2].startswith("q13d" if row[0] else "q13i") and (not row[4] or row[4].startswith("q13"))


def _junk(n=1200):
    """A long-header packet nobody can open."""
    return b"\xc3\x00\x00\x00\x01\x08" + bytes(8) + b"\x00" + bytes(n - 15)


def test_quic_packets_that_say_nothing(tmp_path):
    """Changed bytes, other versions, hellos that are too long or come too late: no name is made up."""
    dcid = bytes(range(1, 9))
    k = quic.keys(1, dcid)
    hello = synth.quic_client_hello("secret.example.org")
    good = quic.seal_initial(k, synth.quic_crypto(hello))
    talks, want = [], []

    def case(talk, row=NOTHING):
        talks.append(talk)
        want.append(row)

    row = _hello_row("secret.example.org", False)
    case([(True, good)], row)
    for at in (6, 13, 30, 600, len(good) - 1):                            # connection id, length, number, text, tag
        bad = bytearray(good)
        bad[at] ^= 0x04
        case([(True, bytes(bad))])
    case([(True, good[:900])])                                           # cut short
    case([(True, good[:1] + b"\xff\x00\x00\x1c" + good[5:])])            # draft-28: a version without keys here
    case([(True, good[:1] + b"\x6b\x33\x43\xcf" + good[5:])])            # the bytes of version 1 named version 2
    case(synth.quic_handshake("late.example.org")[1:])                   # the server's packets alone
    case(synth.quic_handshake("long.example.org", pieces=9, datagrams=9, pad=8200),      # longer than is kept:
         NOTHING[:3] + _hello_row("")[3:])                                               # the server's is still read
    spoiled = bytearray(good)
    spoiled[700] ^= 1
    case([(True, bytes(spoiled))] * 7 + [(True, good)], row)             # seven packets that do not open, then one
    case([(True, bytes(spoiled))] * 8 + [(True, good)])                  # ... after eight nothing is tried any more
    case([(True, bytes(spoiled) * 3)] * 3 + [(True, good)])              # (they may come three in a datagram)
    case([(True, _junk())] * 15 + [(True, good)], row)                   # the sixteenth datagram is still read
    case([(True, _junk())] * 16 + [(True, good)])                        # the seventeenth is not
    case([(True, quic.seal_initial(k, synth.quic_crypto(b"\x02" + hello[1:]))), (True, good)])   # not a ClientHello
    case([(True, quic.seal_initial(k, b"\x1c\x00\x00\x00" + synth.quic_crypto(hello)))])  # a frame of another kind first
    case([(True, quic.seal_initial(k, b"\x02\xc0" + synth.quic_crypto(hello)))])          # an ACK that ends too early
    case([(True, good), (True, good), (False, _junk()), (True, good)], row)              # sent three times
    half = len(hello) // 2
    case([(True, quic.seal_initial(k, synth.quic_crypto(hello[half:], half), pn=1))])    # the second half alone
    case([(True, quic.seal_initial(k, synth.quic_crypto(hello[half:], half), pn=1)),     # ... and then the first,
          (True, quic.seal_initial(k, synth.quic_crypto(hello[:half]), dcid=b"\x5e" * 8, pn=2))], row)   # to another id
    other = synth.quic_handshake("second.example.org", dcid=b"\x77" * 8, server=False)
    case([(True, good)] + other, _hello_row("second.example.org", False))                # a new attempt: the last one says
    case([(True, quic.seal_initial(k, synth.quic_crypto(hello, 8000)))])                 # an offset nothing leads up to
    case([(True, quic.seal_initial(k, synth.quic_crypto(hello[:300]) + synth.quic_crypto(hello[200:], 200), size=0)),
          (False, b"")], row)                                                            # overlapping pieces, a short packet
    path = tmp_path / "q.pcap"
    _quic_talks(path, talks)
    st = _store(path, tmp_path)
    flows = _by_port(st)
    for n, expect in enumerate(want):
        assert _quic_row(st, flows[30000 + n]) == expect, n


def test_more_quic_flows_at_once_than_are_kept(tmp_path):
    """Hellos in two datagrams, the second halves after all the first ones: only the flows still remembered get a name."""
    extra = 100
    n = engine_py.MAX_QUIC + extra
    halves = []
    for i in range(n):
        hello = synth.quic_client_hello("h%d.example" % i, alpn=())
        k = quic.keys(1, struct.pack("!Q", i))
        cut = len(hello) // 2
        halves.append((quic.seal_initial(k, synth.quic_crypto(hello[:cut]), size=0),
                       quic.seal_initial(k, synth.quic_crypto(hello[cut:], cut), pn=1, size=0)))
    path = tmp_path / "q.pcap"
    w = CaptureWriter(str(path))
    t = 100.0
    for which, order in ((0, range(n)), (1, range(n - 1, -1, -1))):
        for i in order:
            t += 0.001
            w.write(t, eth(ipv4(struct.pack("!I", 0x0A000000 + i), QSERVER, 17, udp(30000, 443, halves[i][which]))))
    w.close()
    st = _store(path, tmp_path)
    named = sorted(int(_string(st, "name", i)[1:].split(".")[0]) for i in range(st.n) if st.name[i])
    assert named == list(range(engine_py.MAX_QUIC, n)) and set(st.app) == {detect.QUIC}


def test_quic_names_are_what_tshark_reads(tmp_path):
    rnd = random.Random(29)
    talks = []
    for n in range(12):
        talks.append(synth.quic_handshake(
            "quic%d.example.org" % n, version=sorted(QUIC_VERSIONS.values())[n % 3], pieces=1 + n % 5, datagrams=1 + n % 3,
            rnd=rnd if n % 2 else None, retry=n % 4 == 3, key_share=(32, 1216)[n % 2], alpn=((b"h3",), (), (b"h3", b"hq-29"))[n % 3],
            grease=n % 5 == 0, dcid=struct.pack("!Q", 0x0101010101010101 * (n + 1)), scid=bytes([0xC0 + n]) * 5))
    path = tmp_path / "q.pcap"
    _quic_talks(path, talks)
    st = _store(path, tmp_path)
    flows = _by_port(st)
    seen = set()
    for sp, dp, name, ja4, ja3, ja3s in _tshark(path, "udp.srcport", "udp.dstport", "tls.handshake.extensions_server_name",
                                               "tls.handshake.ja4", "tls.handshake.ja3", "tls.handshake.ja3s"):
        port = int(sp) if int(dp) == 443 else int(dp)
        for column, value in (("name", name), ("ja4", ja4), ("ja3", ja3), ("ja3s", ja3s)):
            for v in filter(None, value.split(",")):
                assert _string(st, column, flows[port]) == v, (port, column)
                seen.add((port, column))
    assert len(seen) == 12 * 4


# ---- all of it, at random

def _v5_capture(path, seed, fmt="pcap", talks=160):
    """SSH sessions, fragments, tunnels with ids and QUIC handshakes, mixed, some of it cut or changed."""
    rnd = random.Random(seed)
    a6, b6 = synth.ip6("2001:db8::1"), synth.ip6("2001:db8::2")
    lists = []

    class Frames:                                                    # what Conn writes into
        def __init__(self):
            self.out = []

        def write(self, t, frame):
            self.out.append(frame)

    def wrapped(packets):
        kind = rnd.randrange(8)
        vni = rnd.choice((0, 1, 2, 0xFFFFFF))
        out = []
        for p in packets:
            back = rnd.random() < 0.5 and kind < 6
            ends = (ip4("192.0.2.2"), ip4("192.0.2.1")) if back else (ip4("192.0.2.1"), ip4("192.0.2.2"))
            if kind == 0:
                p = ipv4(*ends, 17, synth.vxlan(_frame(p), vni))
            elif kind == 1:
                p = ipv4(*ends, 17, synth.geneve(_frame(p), vni))
            elif kind == 2:
                p = ipv4(*ends, 47, synth.gre(p, proto=0x0800 if p[0] >> 4 == 4 else 0x86DD, key=rnd.choice((None, vni, 0xFFFFFFFF))))
            elif kind == 3 and p[0] >> 4 == 4:
                p = ipv4(*ends, 17, synth.gtpu(p, rnd.randrange(4)))
            out.append(p)
        if kind == 4:                                                # the tunnel's own packets in fragments
            out = [f for p in out for f in _frag4(ip4("192.0.2.1"), ip4("192.0.2.2"), 17, synth.vxlan(_frame(p), vni),
                                                  rnd.choice((64, 512)), rnd.randrange(8))]
            if rnd.random() < 0.5:
                rnd.shuffle(out)
        return out

    for n in range(talks):
        kind = rnd.randrange(4)
        packets = []
        if kind == 0:                                                # SSH
            w = Frames()
            c = Conn(w, "10.1.%d.%d" % (rnd.randrange(3), 1 + rnd.randrange(250)), "10.9.9.%d" % rnd.randrange(1, 4),
                     20000 + rnd.randrange(3000), rnd.choice((22, 22, 2222)), mss=rnd.choice((4, 20, 100, 536, 1400)))
            noise = b"".join(synth.ssh_packet(bytes([rnd.choice((2, 3, 4, 21))]) + bytes(rnd.randrange(20)))
                             for _ in range(rnd.choice((0, 0, 1, 2, 5))))
            for side in rnd.sample((0, 1), 2):
                kex = bytearray(synth.ssh_kexinit(_lists(rnd.randrange(6))[:rnd.choice((10, 10, 10, 8, 5))]))
                if rnd.random() < 0.2:
                    kex[rnd.randrange(len(kex))] ^= 1 << rnd.randrange(8)
                data = BANNER[side][:rnd.choice((99, 99, 99, 3, 10))] + noise + bytes(kex)
                kw = rnd.choice(({}, {}, {}, {"drop": rnd.randrange(4)}, {"twice": True}, {"order": [1, 0]}))
                c.say(side, data, **kw)
            packets = [f[14:] for f in w.out]
        elif kind == 1:                                              # datagrams in fragments
            v6 = rnd.random() < 0.3
            hosts = (a6, b6) if v6 else (ip4("10.2.0.%d" % rnd.randrange(1, 5)), ip4("10.2.1.%d" % rnd.randrange(1, 3)))
            for _ in range(rnd.randrange(1, 5)):
                src, dst = hosts if rnd.random() < 0.7 else hosts[::-1]
                data = bytes(rnd.randrange(256) for _ in range(rnd.choice((30, 300, 2000))))
                l4, proto = (tcp(rnd.randrange(1024, 1030), 80, 0x18, data), 6) if rnd.random() < 0.3 else \
                    (udp(rnd.randrange(1024, 1030), rnd.choice((7000, 4789, 53)), data), 17)
                size, ident = rnd.choice((8, 16, 64, 512, 1480)), rnd.randrange(6)
                parts = _frag6(src, dst, proto, l4, size, ident) if v6 else _frag4(src, dst, proto, l4, size, ident)
                roll = rnd.random()
                if roll < 0.3:
                    rnd.shuffle(parts)
                elif roll < 0.5:
                    parts = parts[1:] or parts
                elif roll < 0.6:
                    parts = parts + parts[:2]
                packets += parts[:40]
        elif kind == 2:                                              # QUIC
            talk = synth.quic_handshake(
                "q%d.example" % n, version=rnd.choice(sorted(QUIC_VERSIONS.values())), dcid=bytes(rnd.randrange(256) for _ in range(rnd.choice((0, 8, 20)))),
                pieces=rnd.randrange(1, 6), datagrams=rnd.randrange(1, 4), rnd=rnd, retry=rnd.random() < 0.3,
                server=rnd.random() < 0.7, key_share=rnd.choice((32, 1216)), pad=rnd.choice((0, 0, 3000)))
            if rnd.random() < 0.3:
                rnd.shuffle(talk)
            client, port = ip4("10.3.0.%d" % rnd.randrange(1, 9)), 30000 + rnd.randrange(40)
            for from_client, data in talk:
                roll = rnd.random()
                if roll < 0.1:
                    data = _flip(rnd, data, rnd.choice((1, 2)))
                elif roll < 0.15:
                    data = data[:rnd.randrange(len(data))]
                elif roll < 0.2:
                    data = data + data                               # the same packets once more in one datagram
                packets.append(ipv4(client, QSERVER, 17, udp(port, 443, data)) if from_client
                               else ipv4(QSERVER, client, 17, udp(443, port, data)))
        else:                                                        # plain conversations under tunnel ids
            c, s, port = ip4("10.4.0.%d" % rnd.randrange(1, 4)), ip4("10.4.1.1"), 5000 + rnd.randrange(4)
            for i in range(rnd.randrange(1, 5)):
                packets.append(ipv4(c, s, 17, udp(port, 7000, b"ping %d" % i)) if i % 2 == 0 else ipv4(s, c, 17, udp(7000, port, b"pong")))
        if rnd.random() < 0.35 or kind == 3:
            packets = wrapped(packets)
        lists.append(packets)
    w = CaptureWriter(str(path), fmt=fmt)
    t = 1000.0
    for p in _interleave(rnd, lists):
        t += rnd.choice((0.0001, 0.001, 0.01, 0.01, 2.0, 70.0)) if rnd.random() < 0.02 else 0.0005
        frame = _frame(p, vlan=rnd.choice((None, None, None, (5,))))
        roll = rnd.random()
        if roll < 0.02:
            frame = _flip(rnd, frame, rnd.choice((1, 2, 6)))
        elif roll < 0.03:
            frame = frame[:rnd.randrange(14, len(frame))]
        elif roll < 0.04:
            w.write(t, frame[:rnd.randrange(14, len(frame))], wire_len=len(frame))
            continue
        w.write(t, frame)
    w.close()


@pytest.mark.parametrize("seed", range(8))
def test_version_5_fuzzed(tmp_path, seed):
    path = tmp_path / ("v5." + ("pcapng" if seed % 2 else "pcap"))
    _v5_capture(path, 5000 + seed, fmt="pcapng" if seed % 2 else "pcap")
    limit = (1_000_000, 1_000_000, 1_000_000, 60)[seed % 4]
    a, b = _scanned(path, tmp_path, "f", max_flows=limit)
    st = Store(a)
    assert WAITING not in st.pkt_flow() and st.meta["packets"] > 500
    if limit > 60:
        assert any(st.hassh) and any(st.hasshs) and any(st.tid) and any(m & FRAGMENTED for m in st.mark)
        assert any(st.tlsv[i] == 0x0304 and st.name[i] for i in range(st.n) if st.app[i] == detect.QUIC)
    rnd = random.Random(seed)
    with open(path, "rb") as fh:
        raw = fh.read()
    for _ in range(3):
        patterns, limit = _patterns(rnd, raw)
        _search_both(path, a, b, tmp_path, patterns, limit)
    _digest_both(path, a, b)


def test_core_without_what_only_some_processors_have(tmp_path, monkeypatch):
    """TRAWL_PORTABLE: the core's plain AES, GHASH and SHA-256 give what the processor's own give."""
    rnd = random.Random(77)
    talks = [synth.quic_handshake("quic%d.example.org" % n, version=sorted(QUIC_VERSIONS.values())[n % 3], pieces=1 + n % 4,
                                  datagrams=1 + n % 3, rnd=rnd, retry=n % 4 == 3, key_share=(32, 1216)[n % 2],
                                  dcid=bytes(rnd.randrange(256) for _ in range(n % 21))) for n in range(40)]
    for talk in talks[::5]:
        talk[0] = (True, _flip(rnd, talk[0][1], 1))
    path = tmp_path / "q.pcap"
    _quic_talks(path, talks)
    office = tmp_path / "o.pcap"
    synth.office_capture(str(office), packets=3000, seed=3)
    for mode in ("", "1"):
        if mode:
            monkeypatch.setenv("TRAWL_PORTABLE", mode)
        st = _store(path, tmp_path, tag="q" + mode)
        assert sum(1 for i in range(st.n) if st.name[i]) >= 30 and same(office, tmp_path, tag="o" + mode)
        for size in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
            data = bytes(rnd.randrange(256) for _ in range(size))
            assert _core("sha256", data.hex() or "-")[1] == [hashlib.sha256(data).hexdigest()]


@pytest.mark.parametrize("stale", [True, False])
def test_streams_that_never_end_do_not_block_the_others(tmp_path, stale):
    """Key exchanges that stop half way fill the table of streams; it starts over, and what was in it is let go.
    A banner nothing follows does not get into it."""
    hello = synth.tls_client_hello("late.example")
    cut = len(hello) // 2
    srv = ip4("10.9.9.9")
    said = BANNER[0] + synth.ssh_kexinit(LISTS)[:40] if stale else BANNER[0]
    path = tmp_path / "s.pcap"
    w = CaptureWriter(str(path))

    def half(n, which, t):
        data, seq = (hello[:cut], 1) if which == 0 else (hello[cut:], 1 + cut)
        w.write(t, eth(ipv4(ip4("10.8.0.%d" % n), srv, 6, tcp(40000 + n, 443, 0x18, data, seq=seq))))

    half(1, 0, 10.0)
    for i in range(engine_py.MAX_STREAMS):
        w.write(20.0 + i * 0.0001, eth(ipv4(struct.pack("!I", 0x0A000000 + i), srv, 6, tcp(50000, 22, 0x18, said))))
    half(2, 0, 30.0), half(2, 1, 30.1)                                    # this one starts the table anew
    half(1, 1, 31.0)                                                      # the rest of the first comes too late
    w.close()
    st = _store(path, tmp_path)
    flows = _by_port(st)
    assert _string(st, "name", flows[40002]) == "late.example" and st.ja4[flows[40002]]
    assert (_string(st, "name", flows[40001]), bool(st.ja4[flows[40001]])) == (("", False) if stale else ("late.example", True))
    assert sum(1 for a in st.app if a == 3) == engine_py.MAX_STREAMS


# ---------------------------------------------------------------------------------- similarity signatures (d_sim.u8)

def _sims(path, tmp, tag="d", max_flows=1_000_000):
    """Both engines scan and digest, and agree -> (what the scan wrote, the signature of every flow)"""
    a, b = _scanned(path, tmp, tag, max_flows)
    return Store(a), _digest_both(path, a, b)["sim"]


def test_similarity_signatures(tmp_path):
    """The first 128 payload bytes of the client and of the server, as the packets lie in the capture."""
    rnd = random.Random(128)
    text = lambda n: bytes(rnd.randrange(32, 127) for _ in range(n))                       # noqa: E731
    a, b = text(1400), text(1400)
    path = tmp_path / "s.pcap"
    w = CaptureWriter(str(path))
    want, none = {}, set()
    clock = [5000.0]

    def talk(port, client="10.0.0.5", mss=700):
        want[port] = [bytearray(), bytearray()]
        return Conn(w, client, "10.0.9.9", port, 80, t=1000.0 + port, mss=mss)

    def said(port, client, server):
        want[port] = [client, server]

    def dgram(port, side, data, wrap=lambda p: p, v6=False):
        hosts = (synth.ip6("2001:db8::5"), synth.ip6("2001:db8::9")) if v6 else (ip4("10.0.0.5"), ip4("10.0.9.9"))
        src, dst = hosts if side == 0 else hosts[::-1]
        l4 = udp(port, 9000, data) if side == 0 else udp(9000, port, data)
        clock[0] += 0.001
        w.write(clock[0], _frame(wrap(synth.ipv6(src, dst, 17, l4) if v6 else ipv4(src, dst, 17, l4))))
        want.setdefault(port, [bytearray(), bytearray()])[side] += data

    c = talk(40001)                                                    # the usual
    c.c2s(a[:300]), c.s2c(b[:300]), said(40001, a[:300], b[:300])
    c = talk(40002)                                                    # one side only
    c.c2s(a[:90]), said(40002, a[:90], b"")
    c = talk(40003)
    c.s2c(b[:90]), said(40003, b"", b[:90])
    c = talk(40004)                                                    # the server speaks first: it is still the server
    c.s2c(b[:200]), c.c2s(a[:200]), said(40004, a[:200], b[:200])
    c = talk(40005, client="10.0.200.5")                               # the client is the higher end
    c.c2s(a[:200]), c.s2c(b[:200]), said(40005, a[:200], b[:200])
    c = talk(40006)                                                    # too little
    c.c2s(b"abc"), c.s2c(b"xy"), said(40006, b"abc", b"xy"), none.add(40006)
    c = talk(40007)                                                    # 31 pieces, 32 pieces, 17 and 17
    c.c2s(a[:34]), said(40007, a[:34], b""), none.add(40007)
    c = talk(40008)
    c.c2s(a[:35]), said(40008, a[:35], b"")
    c = talk(40009)
    c.c2s(a[:20]), c.s2c(b[:20]), said(40009, a[:20], b[:20])
    c = talk(40010)                                                    # filler says nothing
    c.c2s(bytes(200)), c.s2c(b[:200]), said(40010, bytes(200), b[:200])
    c = talk(40011)
    c.c2s(bytes(200)), c.s2c(b"\xff" * 200), said(40011, bytes(200), b"\xff" * 200), none.add(40011)
    c = talk(40012)                                                    # ... also when words follow it, past the window
    c.c2s(bytes(128) + a[:300]), c.s2c(b[:300]), said(40012, bytes(128), b[:300])
    c = talk(40013, mss=1)                                             # a byte a packet
    c.c2s(a[:150]), c.s2c(b[:150]), said(40013, a[:150], b[:150])
    c = talk(40014, mss=7)
    c.s2c(b[:200]), c.c2s(a[:200]), said(40014, a[:200], b[:200])
    c = talk(40015, mss=1400)                                          # more than the window in the first packet
    c.c2s(a), c.s2c(b), said(40015, a, b)
    c = talk(40016, mss=20)                                            # as the packets lie: sent twice is there twice
    c.c2s(a[:60], twice=True), c.s2c(b[:100])
    said(40016, a[:20] * 2 + a[20:40] * 2 + a[40:60] * 2, b[:100])
    c = talk(40017, mss=50)                                            # ... and what came early comes first
    c.c2s(a[:150], order=[1, 0]), c.s2c(b[:100])
    said(40017, a[50:100] + a[:50] + a[100:150], b[:100])
    dgram(41001, 0, a[:60]), dgram(41001, 1, b[:70]), dgram(41001, 0, a[60:100]), dgram(41001, 0, a[100:400])    # UDP
    dgram(41002, 1, b[:90]), dgram(41002, 0, a[:5]), dgram(41002, 1, b[90:100])
    dgram(41003, 0, a[:100], v6=True), dgram(41003, 1, b[:100], v6=True)
    for p in _frag4(ip4("10.0.0.5"), ip4("10.0.9.9"), 17, udp(41004, 9000, a[:400]), 64, 7):       # fragments: the first
        clock[0] += 0.001                                                                         # counts, as far as it goes
        w.write(clock[0], eth(p))
    want[41004] = [bytearray(a[:56]), bytearray()]
    dgram(41004, 0, a[400:500]), dgram(41004, 1, b[:50])
    for vni, data in ((1, a[:100]), (2, b[:100])):                     # the same ends in two tunnels: two flows
        dgram(41005, 0, data, wrap=lambda p, vni=vni: ipv4(ip4("192.0.2.1"), ip4("192.0.2.2"), 17, synth.vxlan(eth(p), vni)))
    del want[41005]
    w.close()
    st, sims = _sims(path, tmp_path)
    flows = _by_port(st)
    for port, (client, server) in want.items():
        expect = simsig.signature(client, server)
        assert sims[flows[port]] == expect, port
        assert (expect == simsig.NONE) == (port in none), port
    assert {sims[i] for i in range(st.n) if st.ap[i] == 41005} == {simsig.signature(a[:100], b""), simsig.signature(b[:100], b"")}
    same = {sims[flows[port]] for port in (40001, 40004, 40005, 40013, 40014, 40015)}   # who spoke first, who is the
    assert len(same) == 1 and same != {simsig.NONE}                    # higher end, how it was cut: all one beginning
    assert simsig.alike(sims[flows[40002]], sims[flows[40003]]) < 8    # ... but not who said it


def test_similarity_at_the_flow_limit(tmp_path):
    """What is over the flow limit lands in one flow without addresses: it has no client, all of it is the other's."""
    rnd = random.Random(16)
    path = tmp_path / "s.pcap"
    w = CaptureWriter(str(path))
    said = []
    for i in range(40):
        data = bytes(rnd.randrange(256) for _ in range(12))
        said.append(data)
        src, dst = (ip4("10.1.1.%d" % (1 + i)), ip4("10.9.9.9"))[::1 if i % 2 else -1]
        w.write(100.0 + i, eth(ipv4(src, dst, 17, udp(5000 if i % 2 else 9000, 9000 if i % 2 else 5000, data))))
    w.close()
    st, sims = _sims(path, tmp_path, max_flows=16)
    assert st.n == 17 and st.strings[st.l2[16]] == "flow limit"
    assert sims[16] == simsig.signature(b"", b"".join(said[16:])) != simsig.NONE
    assert sims[:16] == [simsig.NONE] * 16


def test_more_beginnings_than_are_gathered_at_once(tmp_path):
    """When SIMS flows are waiting for more, the older half is closed with what it has."""
    n = content.SIMS + 20
    half = content.SIMS // 2
    first = lambda i: b"flow %06d says hello, and then some more text" % i                  # noqa: E731
    more = lambda i: b" ... and %06d goes on a little" % i                                 # noqa: E731
    srv = ip4("10.200.0.1")
    path = tmp_path / "s.pcap"
    w = CaptureWriter(str(path))
    for i in range(n):
        w.write(100.0 + i * 0.0001, eth(ipv4(struct.pack("!I", 0x0A000000 + i), srv, 17, udp(40000, 9000, first(i)))))
    late = (5, half - 1, half, n - 1)
    for k, i in enumerate(late):
        w.write(200.0 + k, eth(ipv4(struct.pack("!I", 0x0A000000 + i), srv, 17, udp(40000, 9000, more(i)))))
    w.close()
    st, sims = _sims(path, tmp_path)
    assert st.n == n
    for i in late:
        assert sims[i] == simsig.signature(first(i) + (b"" if i < half else more(i)), b""), i
    assert sims[7] == simsig.signature(first(7), b"") and simsig.NONE not in sims


# ---------------------------------------------------------------------------------- regular expressions in the core

import re                                                         # noqa: E402

from py_func import engine, pattern, rxprog                        # noqa: E402

_SAID = [
    b"GET /api/v1/status?id=%d HTTP/1.1\r\nHost: c2.example.net\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n{\"ok\": true, \"n\": 17}",
    b"POST /login HTTP/1.0\r\nhost: Intranet.Example\r\ncontent-length: %d\r\n\r\nuser=alice&password=Secret%%21&next=/home",
    b"220 mail.example.org ESMTP\r\nEHLO laptop-%d\r\nAUTH LOGIN\r\nUSER bob\nPASS hunter2\n",
    b"implant/2.7 beacon %d\nIMPLANT ready; pass=x9; password=abc_DEF-123\n",
    b"line one\nline two %d\n\nlast line without an end",
    b"aaaaabbbbbcccccaaaaa%dxxxxxxxyxxxxx hello helllo heo abc abbbc ac",
    b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo%dYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\n",
    b"\x00\x00\x00\x00\xff\xfb\x18\xff\xfd\x20%d\x00\x01\x02\x03\x7f\x80\x81\xfe\xff\r\n\x00",
    b"p\x00a\x00s\x00s\x00w\x00o\x00r\x00d\x00=\x00%d\x00",
    b"10.0.0.%d 192.168.1.254 2001:db8::1 aa:bb:cc:dd:ee:ff 1999-12-31T23:59:59Z\n",
    b"\n", b"x", b"", b"_", b"\r\n",
]


def _words_capture(path, rnd, packets=700, fmt="pcap"):
    """Small packets with things a regular expression finds: text of many kinds, bytes, ends of lines at the end."""
    w = CaptureWriter(str(path), fmt=fmt)
    for n in range(packets):
        said = rnd.choice(_SAID)
        data = said % rnd.randrange(1000) if b"%d" in said else said
        roll = rnd.random()
        if roll < 0.25:
            at = rnd.randrange(len(data) + 1)
            data = data[at:at + rnd.randrange(1, 120)]
        elif roll < 0.35:
            data = data + bytes(rnd.randrange(256) for _ in range(rnd.randrange(40)))
        elif roll < 0.4:
            data = data.swapcase()
        c, s = ip4("10.0.%d.%d" % (rnd.randrange(3), 1 + rnd.randrange(200))), ip4("10.9.9.%d" % (1 + rnd.randrange(5)))
        if rnd.random() < 0.6:
            p = ipv4(c, s, 6, tcp(1024 + rnd.randrange(50), 80, 0x18, data, seq=1 + n))
        else:
            p = ipv4(s, c, 17, udp(9000, 1024 + rnd.randrange(50), data))
        frame = eth(p) if rnd.random() > 0.03 else eth(data, ethertype=0x88B5)
        w.write(100.0 + n * 0.01, frame, wire_len=len(frame) + (40 if rnd.random() < 0.05 else 0))
    w.close()


_RX_CLASS = [rb"a-z", rb"A-Z", rb"0-9", rb"a-f", rb"A-z", rb"\x00-\x1f", rb"\x80-\xff", rb"\w", rb"\d", rb"\s", rb"\W", rb"\D", rb"\S",
             rb"\.", rb"\-", rb"\\", rb"\]", rb"\n", rb"\r", rb"\t", rb" ", rb":", rb"/", rb"=", rb"_", rb"e", rb"E", rb"\x00", rb"\xff"]
_RX_ANCHOR = [rb"^", rb"$", rb"\A", rb"\Z", rb"\b", rb"\B"]
_RX_SCOPE = [rb"(?i:%s)", rb"(?-i:%s)", rb"(?s:%s)", rb"(?-s:%s)", rb"(?m:%s)", rb"(?-m:%s)", rb"(?im-s:%s)", rb"(?s-im:%s)"]


def _rx_piece(rnd):
    said = rnd.choice(_SAID).replace(b"%d", b"7").replace(b"%%", b"%")
    if not said or rnd.random() < 0.15:
        return re.escape(bytes((rnd.choice((0, 0xFF, 0x0A, 0x0D, 0x20, 0x41, 0x61, 0x7A, rnd.randrange(256))),)))
    at = rnd.randrange(len(said))
    return re.escape(said[at:at + rnd.choice((1, 1, 1, 2, 2, 3, 4, 6))])


_RX_ONE = (rb".", rb"\d", rb"\w", rb"\s", rb"\D", rb"\W", rb"\S")
_RX_NARROW = (rb"\d", rb"\s", rb"[a-f]", rb"[A-Z]", rb"[0-9]", rb"e", rb"\x00", rb"[\r\n]", rb"[_\-/]", rb"l", rb"a")
_RX_WAYS = 150                 # ways through an expression at one place: more take Python too long


def _rx_class(rnd):
    items = b"".join(rnd.sample(_RX_CLASS, rnd.randrange(1, 4)))
    return b"[" + (b"^" if rnd.random() < 0.3 else b"") + items + b"]"


def _rx_atom(rnd, depth, wide):
    """-> (source, it may be repeated, the ways through it; 0: it has a repeat without an end)"""
    roll = rnd.random()
    if roll < 0.30:
        return _rx_piece(rnd), True, 1
    if roll < 0.42:
        return rnd.choice(_RX_ONE), True, 1
    if roll < 0.57:
        return _rx_class(rnd), True, 1
    if roll < 0.67 and depth < 3:
        src, ways = _rx_alt(rnd, depth + 1, wide)
        return rnd.choice((b"(%s)", b"(?:%s)")) % src, True, ways
    if roll < 0.73 and depth < 3:
        src, ways = _rx_alt(rnd, depth + 1, wide)
        return rnd.choice(_RX_SCOPE) % src, True, ways
    if roll < 0.79 and depth < 2:
        src, ways = _rx_alt(rnd, depth + 2, wide)
        return rnd.choice((b"(?=%s)", b"(?!%s)")) % src, rnd.random() < 0.2, ways
    if roll < 0.90:
        return rnd.choice(_RX_ANCHOR), False, 1
    return _rx_piece(rnd)[:8], True, 1


def _rx_seq(rnd, depth, wide):
    out, total = b"", 1
    for _ in range(rnd.choice((1, 1, 2, 2, 3, 4)) if depth else rnd.choice((1, 2, 3, 3, 4, 5))):
        if rnd.random() < 0.12:
            # a repeat without an end, of something plain: one byte, or a few one after the other
            if wide:
                body = rnd.choice((_rx_piece(rnd)[:1] if rnd.random() < 0.5 else rnd.choice(_RX_ONE), _rx_class(rnd),
                                   b"(?:%s%s)" % (_rx_class(rnd), rnd.choice(_RX_ONE)), b"(%s)" % rnd.choice(_RX_ONE)))
            else:                                                        # of few bytes: long packets do not take long
                body = rnd.choice((rnd.choice(_RX_NARROW), b"(?:%s%s)" % (rnd.choice(_RX_NARROW), rnd.choice(_RX_NARROW)),
                                   b"(%s)" % rnd.choice(_RX_NARROW)))
            if body[:1] == b"\\" and body[1:2] not in b"dwsDWS":
                body = b"(?:%s)" % body
            src = body + rnd.choice((b"*", b"+", b"{%d,}" % rnd.randrange(4))) + (b"?" if rnd.random() < 0.3 else b"")
            out, total = out + src, 0 if total == 0 else -total
            continue
        src, may, ways = _rx_atom(rnd, depth, wide)
        if may and rnd.random() < 0.4:
            if len(src) > 1 and src[:1] not in (b"(", b"[", b"\\") or src[:2] == b"\\x" and len(src) > 4 or src.count(b"\\") > 1:
                src = b"(?:%s)" % src                                    # the repeat is of all of it
            lo, hi = rnd.randrange(3), rnd.randrange(1, 5)
            lo, hi = min(lo, hi), max(lo, hi)
            if ways <= 0 or abs(ways) ** hi * (hi - lo + 1) > _RX_WAYS:
                lo, hi, quant = 0, 1, b"?"
            else:
                quant = rnd.choice((b"?", b"{%d}" % hi, b"{%d,%d}" % (lo, hi), b"{,%d}" % hi))
                lo, hi = (0, 1) if quant == b"?" else (hi, hi) if quant == b"{%d}" % hi else (0, hi) if quant[:2] == b"{," else (lo, hi)
            src += quant + (b"?" if rnd.random() < 0.3 else b"")
            ways = (1 if ways > 0 else -1) * (abs(ways) ** hi * (hi - lo + 1) or 1)
        out += src
        total = 0 if total == 0 or ways == 0 else (-1 if total < 0 or ways < 0 else 1) * abs(total) * abs(ways)
    return out, total


def _rx_alt(rnd, depth, wide=True):
    """-> (source, ways through it: negative if it has a repeat without an end)"""
    parts = [_rx_seq(rnd, depth, wide) for _ in range(rnd.choice((1, 1, 1, 2, 2, 3)))]
    if rnd.random() < 0.05:
        parts.append((b"", 1))                                           # an alternative that takes nothing
    ways = sum(abs(p[1]) for p in parts)
    return b"|".join(p[0] for p in parts), -ways if any(p[1] < 0 for p in parts) else ways


def _random_regexes(rnd, count, wide=True):
    """Compiled expressions over what the core runs, with flags as the search terms set them.
    ``wide``: repeats without an end may be of anything (for captures of short packets)."""
    out = []
    while len(out) < count:
        src, ways = _rx_alt(rnd, 0, wide)
        if abs(ways) > _RX_WAYS or src.count(b"*") + src.count(b"+") + src.count(b",}") > 2:
            continue
        flags = re.DOTALL | rnd.choice((0, 0, re.IGNORECASE, re.MULTILINE, re.IGNORECASE | re.MULTILINE))
        if rnd.random() < 0.1:
            src = rnd.choice((b"(?i)", b"(?m)", b"(?im)", b"(?x) ", b"(?a)")) + src
        try:
            out.append(re.compile(src, flags))
        except (re.error, RecursionError, OverflowError):
            continue
    return out


def _rx_file(path, programs, patterns=()):
    with open(path, "wb") as fh:
        fh.write(struct.pack("<I", len(patterns) + len(programs)))
        for pat, mask in patterns:
            fh.write(struct.pack("<I", len(pat)) + bytes(pat) + bytes(mask))
        for program in programs:
            fh.write(struct.pack("<I", 0x80000000 | len(program)) + program)
    return path


def _triples(raw):
    flat = struct.unpack("<%dI" % (len(raw) // 4), raw)
    return [flat[i:i + 3] for i in range(0, len(flat), 3)]


def _regex_both(path, a, b, tmp, regexes, patterns=(), limit=None, tag="x"):
    """The expressions searched by Python, and by the core as programs: the hit files must be the same bytes.
    -> hits as (frame, offset, index, length)"""
    programs = [rxprog.compile(r) for r in regexes]
    assert None not in programs, [(r.pattern, r.flags) for r, p in zip(regexes, programs) if p is None]
    out = os.path.join(str(tmp), tag + "-rx")
    n, cut = content.search(str(path), a, patterns, out + "-py", regexes=regexes, limit=content.MAX_HITS if limit is None else limit)
    with open(out + "-py", "rb") as fh:
        want = fh.read()
    spec = _rx_file(out + "-spec", programs, patterns)
    for folder in (b, a):
        code, lines = _core("search", path, folder, spec, out + "-rs", *([] if limit is None else ["--limit", limit]))
        assert code == 0 and lines[-1] == "OK %d %d" % (n, cut), (lines[-2:], n, cut, [r.pattern for r in regexes][:5])
        with open(out + "-rs", "rb") as fh:
            got = fh.read()
        if got != want:
            mine, theirs = set(_triples(got)), set(_triples(want))
            odd = min(mine ^ theirs)
            rx = regexes[(odd[2] >> 16) - len(patterns)]
            raise AssertionError("%r (flags %d): frame %d offset %d length %d is %s" % (
                rx.pattern, rx.flags, odd[0], odd[1], odd[2] & 0xFFFF, "only the core's" if odd in mine else "only Python's"))
    return [(f, o, v >> 16, v & 0x7FFF) for f, o, v in _triples(want)]


@pytest.mark.parametrize("seed", range(6))
def test_random_regexes_find_what_python_finds(tmp_path, seed):
    """Random expressions over everything the core runs, on text and bytes: the same hits, record for record."""
    rnd = random.Random(7000 + seed)
    path = tmp_path / ("w." + ("pcapng" if seed % 2 else "pcap"))
    _words_capture(path, rnd, fmt="pcapng" if seed % 2 else "pcap")
    a, b = _scanned(path, tmp_path, "w")
    hits = 0
    for _ in range(4):
        hits += len(_regex_both(path, a, b, tmp_path, _random_regexes(rnd, 40)))
    assert hits > 1000


_TERMS = [r"/pass(word)?=\w+/i", r"\xff\xfb.", "/ab+c/", "/hel+o/", r"/implant\/\d\.\d/", "/IMPLANT/", "/IMPLANT/i", "/x+/",
          r"/GET .*? HTTP\/1\.[01]\r$/m", r"/host:\s*(\S+)/i", r"/\b(?:\d{1,3}\.){3}\d{1,3}\b/", r"/[A-Za-z0-9+\/]{20,}={0,2}/",
          r"/(?:[0-9a-f]{2}:){5}[0-9a-f]{2}/i", r"/\x00{4}/", r"/(?i:user|pass) \w+$/m", r"/(?=.*beacon)implant.*$/m", r"/a{5}b{5}c{5}/"]
_EMPTY = [rb"\b", rb"\B", rb"^", rb"$", rb"(?m)^", rb"(?m)$", rb"a*", rb"a*?", rb"a??", rb"(?:)", rb"x*\b", rb"(?=a)", rb"(?!a)", rb"\Z",
          rb"(?:a|)*", rb"(?:a|)+?", rb"(?:\b)*x?", rb"(?:a*?)*", rb"(?:^|x)*y?", rb"(?:(?=a)|b)+", rb"(?:\B|\b){2,3}a?", rb"l*?|l+",
          rb"(?:|a)+", rb"(?:a??){2,}", rb"(?:x{0})*h?", rb"(?:\n?$)+", rb"(?m:$)\n?", rb"(?:(?:a|b)*?c|a*)"]
_NOT_RUN = [rb"(a)\1", rb"(?P<x>a)(?P=x)", rb"(?<=a)b", rb"(?<!a)b", rb"(?>a+)b", rb"a++b", rb"a*+", rb"x?+y", rb"(a)?(?(1)b|c)", rb"(?L)\w+"]


def test_regexes_of_the_search_tests_and_empty_matches(tmp_path):
    """The expressions the other tests search for, and ones that match nothing at all in places."""
    rnd = random.Random(31)
    path = tmp_path / "w.pcap"
    _words_capture(path, rnd, packets=400)
    a, b = _scanned(path, tmp_path, "w")
    terms = [pattern.parse("re", t).regex for t in _TERMS]
    hits = _regex_both(path, a, b, tmp_path, terms)
    assert {h[2] for h in hits} >= set(range(len(_TERMS))) - {1, 2}        # all but two find something here
    for flags in (0, re.IGNORECASE, re.MULTILINE, re.IGNORECASE | re.MULTILINE):
        empty = [re.compile(src, re.DOTALL | flags) for src in _EMPTY]
        got = _regex_both(path, a, b, tmp_path, empty, tag="e%d" % flags)
        assert all(h[3] > 0 for h in got) and len({h[2] for h in got}) > 8
    words = [(b"HOST", b"\xdf" * 4), (b"\x00\x00", FF * 2)]                 # beside patterns, and up to a limit
    mixed = _regex_both(path, a, b, tmp_path, terms[:4], patterns=words, tag="m")
    assert {h[2] for h in mixed} >= {0, 1, 2}
    assert len(_regex_both(path, a, b, tmp_path, terms, patterns=words, limit=50, tag="l")) >= 50
    for src in _NOT_RUN:
        assert rxprog.compile(re.compile(src, re.DOTALL)) is None, src
    assert rxprog.compile(re.compile("text", re.DOTALL)) is None and rxprog.compile(re.compile(rb"\w", re.LOCALE)) is None


def test_one_byte_things_take_what_python_takes():
    """Classes, escapes and letters without regard to case: byte for byte what Python's own matcher takes."""
    sources = [rb"a", rb"Z", rb"\x00", rb"[^a]", rb"[^Q]", rb".", rb"\d", rb"\D", rb"\w", rb"\W", rb"\s", rb"\S", rb"[a-f]", rb"[A-z]",
               rb"[^A-Z]", rb"[\w.-]", rb"[^\W_]", rb"[\x00-\x1f\x7f]", rb"[\D\d]", rb"[^\S\n]", rb"[k-m\d]", rb"[K\xe4\xc4]", rb"[^k]",
               rb"(?i:[a-c])", rb"(?-i:[a-c])", rb"(?-s:.)", rb"(?s:.)", rb"[\]\\^-]", rb"[_`{]", rb"[^\x00-\xff]", rb"[@-\[]"]
    for src in sources:
        for flags in (re.DOTALL, re.DOTALL | re.IGNORECASE, 0, re.IGNORECASE):
            rx = re.compile(src, flags)
            tree = rxprog._parser.parse(src, flags)
            what = rxprog._Build().single(list(tree), tree.state.flags)
            assert what is not None, src
            takes = set(range(256)) if what[0] == "any" else {what[1]} if what[0] == "byte" else what[1]
            assert takes == {v for v in range(256) if rx.fullmatch(bytes((v,)))}, (src, flags)


def test_regex_search_through_the_engine(tmp_path, monkeypatch):
    """engine.search: the core runs what it can, Python the rest, and what costs the core too much."""
    rnd = random.Random(32)
    path = tmp_path / "w.pcap"
    _words_capture(path, rnd, packets=300)
    with open(path, "ab") as fh:                                           # one long packet that costs a lot to search
        frame = eth(ipv4(feat.A, feat.B, 17, udp(5000, 9000, b"a" * 12000)))
        fh.write(struct.pack("<IIII", 200, 0, len(frame), len(frame)) + frame)
    a, _ = _scanned(path, tmp_path, "w")
    ran = []
    real = engine._core
    monkeypatch.setattr(engine, "_core", lambda args, *more: (ran.append(args[1]), real(args, *more))[1])
    for term, by_core in ((r"/pass(word)?=\w+/i", True), (r"/(?<=pass)word/", False), (r"/(\w)\1{3}/", False), (r"/(?:ab|a)*c/", None)):
        spec = pattern.parse("re", term)
        want = os.path.join(str(tmp_path), "want.u32")
        n, _ = content.search(str(path), a, (), want, regexes=[spec.regex])
        del ran[:]
        out = os.path.join(str(tmp_path), "out.u32")
        try:
            engine.search(str(path), a, spec, out)
            assert by_core is not None or rxprog.compile(spec.regex) is not None
        finally:
            assert ran == (["search"] if by_core is not False else []), term
        with open(out, "rb") as fa, open(want, "rb") as fb:
            assert fa.read() == fb.read() and (n > 0 or by_core is None), term
    code, lines = _core("search", path, a, _rx_file(str(tmp_path / "spec"), [rxprog.compile(re.compile(rb"(?:ab|a)*c", re.DOTALL))]),
                        tmp_path / "x")
    assert code == 2 and lines[-1].startswith("ERR regex")
    for junk in (b"", b"TRX1", b"TRX1" + bytes(12), rxprog.compile(re.compile(rb"ab+c", re.DOTALL))[:-1],
                 rxprog.compile(re.compile(rb"a|b{2}", re.DOTALL)).replace(b"\x06", b"\x63", 1)):
        code, lines = _core("search", path, a, _rx_file(str(tmp_path / "spec"), [junk]), tmp_path / "x")
        assert code == 2 and lines[-1] == "ERR bad regex program", junk


# ---------------------------------------------------------------------------------- the lens pass in the core

from py_func import session as session_mod                        # noqa: E402
from py_func.session import Session                               # noqa: E402


def _lens_capture(path, rnd, fmt="pcap", scale=1):
    """Flows around every limit of the lens pass: beacons with more and less jitter, scans and sweeps of about as
    many ports and hosts as it takes, uploads either way, pings, long thin flows, names and fingerprints few use."""
    w = CaptureWriter(str(path), fmt=fmt)
    frames = []                                                      # (time, frame, wire length)
    inside = [ip4("10.%d.%d.%d" % (rnd.randrange(2), rnd.randrange(3), 1 + rnd.randrange(250))) for _ in range(rnd.choice((3, 6, 12)))]
    outside = [ip4("%d.%d.%d.%d" % (rnd.choice((8, 23, 93, 151)), rnd.randrange(256), rnd.randrange(256), 1 + rnd.randrange(250)))
               for _ in range(12)]
    six = [synth.ip6("fd00::%x" % (1 + i)) for i in range(4)] + [synth.ip6("2a00:1450::%x" % (1 + i)) for i in range(4)]

    def flow(t, c, s, port, cport=None, answered=True, up=60, down=60, proto=6, extra=0, hello=None):
        cport = cport or rnd.randrange(1024, 65000)
        v6 = len(c) == 16
        ip = (lambda a, b, p, l4: synth.ipv6(a, b, p, l4)) if v6 else (lambda a, b, p, l4: ipv4(a, b, p, l4))
        ether = 0x86DD if v6 else 0x0800
        if proto == 6:
            frames.append((t, eth(ip(c, s, 6, tcp(cport, port, 0x02)), ethertype=ether), None))
            if answered:
                frames.append((t + 0.001, eth(ip(s, c, 6, tcp(port, cport, 0x12)), ethertype=ether), None))
                frames.append((t + 0.002, eth(ip(c, s, 6, tcp(cport, port, 0x18, hello or b"hi", seq=2)), ethertype=ether), up))
                frames.append((t + 0.003 + extra, eth(ip(s, c, 6, tcp(port, cport, 0x18, b"ok", seq=2)), ethertype=ether), down))
        else:
            frames.append((t, eth(ip(c, s, 17, udp(cport, port, b"ping")), ethertype=ether), up))
            if answered:
                frames.append((t + 0.001 + extra, eth(ip(s, c, 17, udp(port, cport, b"pong")), ethertype=ether), down))

    least, jitter = session_mod.BEACON_MIN, session_mod.BEACON_JITTER
    for _ in range(12 * scale):                                      # beacons
        c, s, port = rnd.choice(inside), rnd.choice(outside + inside), rnd.choice((443, 8443, 53, 4444))
        period = rnd.choice((0.4, 0.99, 1.0, 1.01, 5.0, 60.0, 61.7, 300.0))
        wobble = rnd.choice((0.0, 0.5, 0.9, 0.999, 1.0, 1.001, 1.1, 2.0, 5.0)) * jitter * period
        t = 1000.0 + rnd.random() * 100
        for k in range(rnd.choice((least - 2, least - 1, least, least, least + 1, least + 5, 30))):
            flow(t, c, s, port, proto=rnd.choice((6, 6, 17)) if k == 0 else 6)
            t += period + rnd.choice((-1, 1, 1, 0)) * wobble * rnd.choice((1.0, 1.0, 0.5, rnd.random()))
    for _ in range(4 * scale):                                       # scans: ports of one host, hosts of one port
        c, s = rnd.choice(inside + outside), rnd.choice(inside + outside)
        ports = rnd.sample(range(1, 2000), session_mod.SCAN_PORTS + rnd.choice((-2, -1, 0, 0, 1, 10)))
        for port in ports + ports[:rnd.randrange(4)]:
            flow(2000.0 + rnd.random(), c, s, port, answered=rnd.random() < 0.03)
        port = rnd.choice((22, 445, 3389))
        for k in range(session_mod.SWEEP_HOSTS + rnd.choice((-2, -1, 0, 0, 1, 10))):
            flow(2100.0 + rnd.random(), c, ip4("10.7.%d.%d" % (k >> 8, 1 + (k & 0xFF) % 250)), port, answered=rnd.random() < 0.03)
    big, ratio = session_mod.UPLOAD_BYTES, session_mod.UPLOAD_RATIO
    for _ in range(8 * scale):                                       # uploads, either way round
        c, s = rnd.choice(inside), rnd.choice(outside)
        if rnd.random() < 0.3:
            c, s = s, c
        total = rnd.choice((big - 1000, big - 1, big, big + 1, 3 * big))
        parts = rnd.choice((1, 1, 2, 5))
        back = rnd.choice((total // ratio - 500, total // ratio, total // ratio + 500, 100, total))
        for k in range(parts):
            up, down = total // parts + (total % parts if k == 0 else 0), max(60, back // parts)
            if rnd.random() < 0.3:
                up, down = down, up
            flow(3000.0 + rnd.random() * 50, c, s, 443, up=up, down=down)
    for _ in range(8 * scale):                                       # pings that carry a lot, or lopsided ones
        v6 = rnd.random() < 0.3
        c, s = (rnd.choice(six[:4]), rnd.choice(six)) if v6 else (rnd.choice(inside), rnd.choice(outside + inside))
        count = session_mod.ICMPTUN_PACKETS + rnd.choice((-2, -1, 0, 1, 20))
        size_a = rnd.choice((98, session_mod.ICMPTUN_SIZE - 1, session_mod.ICMPTUN_SIZE, session_mod.ICMPTUN_SIZE + 1, 1400))
        size_b = rnd.choice((size_a, size_a, int(size_a * 0.76), int(size_a * 0.74), int(size_a * 0.5), 2000))
        t = 4000.0 + rnd.random() * 10
        for k in range(count):
            back = k % 2 == 1 and rnd.random() < 0.9
            body = struct.pack("!BBHHH", (129 if back else 128) if v6 else (0 if back else 8), 0, 0, 7, k) + bytes(8)
            p = synth.ipv6(s if back else c, c if back else s, 58, body) if v6 else ipv4(s if back else c, c if back else s, 1, body)
            frames.append((t + k * 0.5, _frame(p), size_b if back else size_a))
    for _ in range(8 * scale):                                       # long flows that say little
        c, s = rnd.choice(inside), rnd.choice(outside)
        dur = rnd.choice((session_mod.THIN_SECONDS - 1, session_mod.THIN_SECONDS, session_mod.THIN_SECONDS + 1, 5000.0))
        rate = rnd.choice((session_mod.THIN_RATE * 0.5, session_mod.THIN_RATE, session_mod.THIN_RATE * 1.01, 5000.0))
        flow(5000.0 + rnd.random(), c, s, 443, up=int(rate * dur / 2), down=int(rate * dur / 2), extra=dur)
    for n in range(30 * scale):                                      # names and fingerprints that few or many use
        c = rnd.choice(inside)
        s = rnd.choice(outside[:3]) if rnd.random() < 0.6 else rnd.choice(outside)
        hello = synth.tls_client_hello("site%d.example" % rnd.randrange(6), profile=rnd.choice(synth.PROFILES))
        flow(6000.0 + n, c, s, 443, hello=hello)
        if rnd.random() < 0.3:
            flow(6000.5 + n, rnd.choice(six[:4]), rnd.choice(six[4:]), 443, hello=hello)
    for n in range(3):                                               # ... one of a kind, and an upload that is one
        own = dict(rnd.choice(synth.PROFILES), ciphers=[0x1301, 0xC02B + n, 0x009C, 0x1300 + rnd.randrange(1, 4)])
        flow(6500.0 + n, inside[n % len(inside)], rnd.choice(outside), 443, hello=synth.tls_client_hello("own%d.example" % n, profile=own))
        flow(6600.0 + n, inside[n % len(inside)], outside[n], 443, up=3 * big, down=100 + n)
    for n in range(10):
        frames.append((7000.0 + n, eth(synth.arp_request(ip4("10.0.0.1"), ip4("10.0.0.2")), ethertype=0x0806), None))
        frames.append((7000.5 + n, eth(ipv4(rnd.choice(inside), ip4("10.0.0.255"), 17, udp(137, 137, bytes(50)))), None))
    frames.sort(key=lambda f: f[0])
    for t, frame, wire in frames:
        w.write(t, frame, wire_len=wire if wire and wire > len(frame) else None)
    w.close()


def _lens_both(path, tmp, monkeypatch, tag="l", max_flows=1_000_000, **kw):
    """The capture scanned and opened twice: the lens pass by Python, and by the core.  The flags and the periods
    must be the same bytes.  -> the session whose pass the core did"""
    out = os.path.join(str(tmp), tag + "-scan")
    shutil.rmtree(out, ignore_errors=True)
    engine_py.scan(str(path), out, max_flows=max_flows)
    monkeypatch.setattr(Session, "lens_core", 1 << 60)
    by_python = Session(Store(out), str(path), **kw)
    monkeypatch.setattr(Session, "lens_core", 0)
    monkeypatch.setattr(Session, "_lenses_py", lambda self: pytest.fail("the core did not do the lens pass"))
    by_core = Session(Store(out), str(path), **kw)
    monkeypatch.undo()
    assert by_core.flags.tobytes() == by_python.flags.tobytes(), "flags differ"
    assert by_core.period.tobytes() == by_python.period.tobytes(), "periods differ"
    assert by_core.lens_counts == by_python.lens_counts
    return by_core


@pytest.mark.parametrize("seed", range(6))
def test_lens_pass_by_the_core_gives_what_python_gives(tmp_path, monkeypatch, seed):
    rnd = random.Random(9000 + seed)
    path = tmp_path / "l.pcap"
    _lens_capture(path, rnd, fmt="pcapng" if seed % 2 else "pcap")
    se = _lens_both(path, tmp_path, monkeypatch, max_flows=(1_000_000, 1_000_000, 300)[seed % 3])
    if seed % 3 != 2:
        assert all(se.lens_counts[name] for name in ("thin", "rare", "beacon", "rarefp", "scan", "upload", "icmptun")), se.lens_counts
    assert not os.path.isdir(engine.CACHE) or not [name for name in os.listdir(engine.CACHE) if name.startswith("lens-")]


def test_lens_pass_on_office_captures_and_none(tmp_path, monkeypatch):
    for n, (packets, seed) in enumerate(((400, 1), (3000, 2), (12000, 3), (12000, 4))):
        path = tmp_path / ("o%d.pcap" % n)
        synth.office_capture(str(path), packets=packets, seed=seed)
        se = _lens_both(path, tmp_path, monkeypatch, tag="o%d" % n, max_flows=1_000_000 if n != 2 else 200)
        assert se.n > 20
    path = tmp_path / "none.pcap"
    CaptureWriter(str(path)).close()
    assert _lens_both(path, tmp_path, monkeypatch, tag="none").n == 0
    path = tmp_path / "l2.pcap"
    w = CaptureWriter(str(path))
    w.write(1.0, eth(synth.arp_request(ip4("10.0.0.1"), ip4("10.0.0.2")), ethertype=0x0806))
    w.close()
    assert _lens_both(path, tmp_path, monkeypatch, tag="l2").n == 1


def test_lens_pass_falls_back(tmp_path, monkeypatch):
    """Limits of another kind, a core that fails or is not there: the pass is done by Python, with the same answer."""
    rnd = random.Random(9100)
    path = tmp_path / "l.pcap"
    _lens_capture(path, rnd)
    want = _lens_both(path, tmp_path, monkeypatch)
    out = os.path.join(str(tmp_path), "l-scan")
    monkeypatch.setattr(Session, "lens_core", 0)
    for name, value in (("UPLOAD_RATIO", 4.0), ("BEACON_MIN", 7.0), ("THIN_RATE", "200"), ("SCAN_PORTS", -1), ("BEACON_MIN", 1)):
        with monkeypatch.context() as m:
            m.setattr(session_mod, name, value)
            assert want._lenses_core() is False, name                      # a limit the core does not count with
            if type(value) is float:
                assert Session(Store(out), str(path)).flags == want.flags, name
    with monkeypatch.context() as m:
        m.setattr(engine, "core_path", lambda: None)
        assert Session(Store(out), str(path)).flags == want.flags
    with monkeypatch.context() as m:
        m.setattr(engine, "core_path", lambda: "/nonexistent/trawl-core")
        assert Session(Store(out), str(path)).flags == want.flags
    work = tmp_path / "work"
    work.mkdir()
    code, lines = _core("lenses", out, work)                               # nothing to read there
    assert code == 2 and lines[-1].startswith("ERR ")
    (work / "limits.txt").write_text("NOISE 1\nEXTERNAL 512\n")
    for name in ("flags.u32", "label.u32"):
        (work / name).write_bytes(bytes(4 * want.n))
    (work / "kind.u8").write_bytes(bytes(len(want.kind)))
    assert _core("lenses", out, work) == (2, ["ERR limits.txt lacks a name"])
    (work / "kind.u8").write_bytes(bytes(3))
    assert _core("lenses", out, work) == (2, ["ERR the columns are not of one length"])


def test_lens_tests_of_the_session_with_the_core(tmp_path):
    """tests/test_session.py and tests/test_streams.py once more, the lens pass of every session done by the core."""
    code = ("import sys, pytest\n"
            "from py_func.session import Session\n"
            "Session.lens_core = 0\n"
            "def no(self):\n"
            "    raise AssertionError('the core did not do the lens pass')\n"
            "Session._lenses_py = no\n"
            "sys.exit(pytest.main(['-q', '-x', '-p', 'no:cacheprovider', 'tests/test_session.py', 'tests/test_streams.py']))\n")
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    res = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True)
    assert res.returncode == 0, res.stdout[-1500:]
