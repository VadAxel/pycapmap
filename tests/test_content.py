"""Pattern syntax, the search pass and the digest pass (Python side; test_engines.py runs both engines)."""

import base64
import os
import struct

import pytest

from py_func import content, engine_py
from py_func.pattern import PatternError, parse
from py_func.store import Store
from tests.synth import CaptureWriter, eth, ip4, ipv4, udp
from tests.test_extract import Conn

FF = b"\xff"


def alts(kind, value):
    return parse(kind, value).alts


def test_hex_in_every_notation():
    want = [(b"\xde\xad\xbe\xef", FF * 4)]
    for v in ("de ad be ef", "deadbeef", "DEADBEEF", "0xdeadbeef", "0xDE 0xAD 0xBE 0xEF", "de:ad:be:ef", "de-ad-be-ef",
              r"\xde\xad\xbe\xef", "{0xde, 0xad, 0xbe, 0xef}", "{ DE AD BE EF }", "[0xde,0xad,0xbe,0xef]", "de,ad,be,ef",
              "dead_beef", "de.ad.be.ef", "|de ad be ef|", "  de ad\tbe ef  "):
        assert alts("hex", v) == want, v
    assert alts("hex", "de ?? be e?") == [(b"\xde\x00\xbe\xe0", b"\xff\x00\xff\xf0")]
    assert alts("hex", "?d ad") == [(b"\x0d\xad", b"\x0f\xff")]
    assert alts("hex", "de [1-2] ef") == [(b"\xde\x00\xef", b"\xff\x00\xff"), (b"\xde\x00\x00\xef", b"\xff\x00\x00\xff")]
    assert alts("hex", "de [2] ef") == [(b"\xde\x00\x00\xef", b"\xff\x00\x00\xff")]
    assert alts("hex", "|16 03|GET|0d 0a|") == [(b"\x16\x03GET\r\n", b"\xff\xff\xdf\xdf\xdf\xff\xff")]
    for bad in ("", "xyz", "dea", "?? ??", "de [0-999] ef", "[1-2]", "de ad zz"):
        with pytest.raises(PatternError):
            parse("hex", bad)


def test_text_bits_base64_regex():
    assert alts("text", "Ab1") == [(b"AB1", b"\xdf\xdf\xff"), (b"A\x00B\x001\x00", b"\xdf\xff\xdf\xff\xff\xff")]
    assert alts("text", "=Ab1") == [(b"Ab1", FF * 3)]
    assert alts("text", r"a\r\n\x00\"") == [(b"A\r\n\x00\"", b"\xdf" + FF * 4), (b"A\x00\r\x00\n\x00\x00\x00\"\x00", b"\xdf" + FF * 9)]
    assert alts("text", "å")[0] == ("å".encode(), FF * 2)
    assert alts("bits", "1101xxxx 10101101") == [(b"\xd0\xad", b"\xf0\xff")]
    assert alts("bits", "0b11011110_10101101") == [(b"\xde\xad", FF * 2)]
    for bad in ("1101", "2222 2222", "xxxxxxxx"):
        with pytest.raises(PatternError):
            parse("bits", bad)
    for word in (b"secret", b"hunter2", b"a much longer passphrase"):
        got = [p for p, _ in alts("b64", word.decode())]
        for lead in (b"", b"x", b"xy"):
            for tail in (b"", b"z", b"zz", b"zzz"):
                enc = base64.b64encode(lead + word + tail)
                assert any(p in enc for p in got), (word, lead, tail)
    rx = parse("re", r"/pass(word)?=\w+/i").regex
    assert rx.search(b"x PASSWORD=abc") and not rx.search(b"pass =")
    assert parse("re", r"\xff\xfb.").regex.search(b"\x00\xff\xfb\x18")
    for bad in ("(", "/a/q", "a*"):
        with pytest.raises(PatternError):
            parse("re", bad)


def test_find_takes_a_guess():
    assert (b"\xde\xad\xbe\xef", FF * 4) in alts("find", "deadbeef") and alts("find", "deadbeef")[0][0] == b"DEADBEEF"
    assert (b"\xde\xad", FF * 2) in alts("find", "de ad") and (b"\x16\x03\x01", FF * 3) in alts("find", "16:03:01")
    assert len(alts("find", "login failed")) == 2 and len(alts("find", "added")) == 2          # text only
    assert alts("find", "=Exact") == [(b"Exact", FF * 5)]
    assert (b"\xde\xad", FF * 2) in alts("find", "0b1101111010101101")
    assert parse("find", "/ab+c/").regex is not None
    assert parse("find", "abc").key == parse("text", "abc").key != parse("text", "abd").key
    with pytest.raises(PatternError):
        parse("hex", "aa" * 300)


def searched(tmp_path, build, patterns, limit=content.MAX_HITS, regexes=()):
    path = str(tmp_path / "c.pcap")
    w = CaptureWriter(path)
    build(w)
    w.close()
    out = str(tmp_path / "out")
    engine_py.scan(path, out)
    n, cut = content.search(path, out, patterns, os.path.join(out, "hits.u32"), limit=limit, regexes=regexes)
    raw = content._array(os.path.join(out, "hits.u32"), "I")
    hits = [(raw[i], raw[i + 1], raw[i + 2] >> 16, raw[i + 2] & 0x7FFF, bool(raw[i + 2] & 0x8000)) for i in range(0, len(raw), 3)]
    assert n == len(hits)
    return hits, cut, Store(out), path


def test_search_inside_packets(tmp_path):
    def build(w):
        w.write(1.0, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(5000, 6000, b"hello PassWord=x hello"))))
        w.write(2.0, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.3"), 17, udp(5000, 6000, b"aaaa\xde\xad\xbe\xefaaaa"))))
        w.write(3.0, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.4"), 17, udp(5000, 6000, b"nothing here"))))
        w.write(4.0, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.5"), 17, udp(5000, 6000, "p\x00a\x00s\x00s\x00".encode("latin-1")))))

    pats = alts("text", "password") + alts("hex", "de ?? be ef") + alts("text", "aa") + alts("text", "pass")
    hits, cut, store, _ = searched(tmp_path, build, pats, regexes=[parse("re", r"/hel+o/").regex])
    assert not cut
    pay = 42                                                 # Ethernet + IPv4 + UDP
    assert (0, pay + 6, 0, 8, False) in hits                 # PassWord, any case
    assert (1, pay + 4, 2, 4, False) in hits                 # de ad be ef through the wildcard
    assert [(h[0], h[1]) for h in hits if h[2] == 3] == [(1, pay), (1, pay + 2), (1, pay + 8), (1, pay + 10)]     # aa: side by side, no overlap
    assert (3, pay, 6, 8, False) in hits                     # "pass" as UTF-16
    assert [(h[0], h[1], h[3]) for h in hits if h[2] == 7] == [(0, pay, 5), (0, pay + 17, 5)]     # the regex
    assert (0, pay + 6, 5, 4, False) in hits and not [h for h in hits if h[0] == 2]
    assert hits == sorted(hits)
    # the address 10.0.0.5 as bytes sits in the IP header: the whole frame is searched
    hits, _, _, _ = searched(tmp_path, build, alts("hex", "0a 00 00 05"))
    assert [(h[0], h[1]) for h in hits] == [(3, 30)]


def test_search_across_packets(tmp_path):
    secret = b"TOP-SECRET-PAYLOAD"

    def build(w):
        c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 80, mss=40)
        c.c2s(b"0123456789" + b"abcde" + secret[:5])          # the packet ends inside the secret
        c.c2s(secret[5:] + b"tail")
        c.s2c(b"other side " + secret[:4])                    # the other direction must not join in
        c.c2s(secret[4:])
        c.close()
        d = Conn(w, "10.0.0.6", "203.0.113.9", 40001, 80, t=2000.0, mss=3)
        d.c2s(b"xx" + secret + b"yy")                         # three bytes a packet, as typed on a terminal
        d.close()
        e = Conn(w, "10.0.0.7", "203.0.113.9", 40002, 80, t=3000.0, mss=40)
        e.c2s(b"whole " + secret + b" here")
        e.close()

    hits, _, store, path = searched(tmp_path, build, alts("text", "=" + secret.decode()))
    whole = [h for h in hits if not h[4]]
    split = [h for h in hits if h[4]]
    assert len(whole) == 1 and whole[0][3] == len(secret) and len(split) == 2
    reader = __import__("py_func.decode", fromlist=["x"]).PacketReader(path, store.meta)
    for (frame, off, _, n, _), want in zip(split, (secret[5:], b"AD")):                # what the last packet holds of it
        assert bytes(reader.read(store.offsets([frame])[0])[3][off:off + n]) == want
    flows = sorted({content._array(os.path.join(store.folder, "pkt_flow.u32"), "I")[h[0]] for h in hits})
    assert len(flows) == 3


def test_search_stops_at_the_limit(tmp_path):
    def build(w):
        for i in range(300):
            w.write(1.0 + i, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(5000, 6000, b"xx marker xx"))))

    hits, cut, _, _ = searched(tmp_path, build, alts("text", "=marker"), limit=100)
    assert cut and len(hits) == 100 and hits[-1][0] == 99
    hits, cut, _, _ = searched(tmp_path, build, alts("text", "=marker"))
    assert not cut and len(hits) == 300


def digested(tmp_path, build, fmt="pcap"):
    path = str(tmp_path / ("c." + fmt))
    w = CaptureWriter(path, fmt=fmt)
    build(w)
    w.close()
    out = str(tmp_path / "out")
    engine_py.scan(path, out)
    content.digest(path, out)
    tables = {}
    for kind in content.KINDS:
        raw = content._array(os.path.join(out, "d_%s.u64" % kind), "Q")
        tables[kind] = {raw[i]: (raw[i + 1], raw[i + 2], raw[i + 3] >> 32, raw[i + 3] & 0xFFFFFFFF) for i in range(0, len(raw), 4)}
        assert list(tables[kind]) == sorted(tables[kind])
    return tables, Store(out), out


def test_digest(tmp_path):
    beacon = b"\x01\x02\x03\x04" * 8                                         # 32 bytes, sent again and again
    get = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent/1.0\r\n\r\n"

    def build(w):
        for i in range(5):
            w.write(10.0 + i, eth(ipv4(ip4("10.0.0.1"), ip4("198.51.100.7"), 17, udp(5000 + i, 9999, beacon))))
        for i in range(3):
            c = Conn(w, "10.0.0.%d" % (2 + i), "203.0.113.9", 40000 + i, 80, t=100.0 + i * 10)
            c.c2s(get)
            c.s2c(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            c.c2s(get)
            c.close()
        w.write(500.0, eth(ipv4(ip4("10.0.0.9"), ip4("10.0.0.8"), 1, b"\x08\x00" + bytes(40))))       # ICMP: not looked at

    tables, store, out = digested(tmp_path, build)
    h = content._h8
    payload = tables["payload"][h(struct.pack("<I", 32) + beacon)]
    assert payload[0] == 5 and payload[1] == 0 and payload[2:] == (42, 32)
    assert tables["prefix"][h(beacon[:16])][0] == 5 and tables["prefix"][h(get[:16])][0] == 6
    assert tables["head"][h(get[:32])][0] == 3 and tables["head"][h(beacon)][0] == 5              # once per flow direction
    assert tables["string"][h(b"GET /index.html HTTP/1.1")][0] == 6
    assert tables["string"][h(b"User-Agent: test-agent/1.0")][0] == 6 and tables["string"][h(b"Host: example.com")][2] > 54
    shape = "+%d -%d +%d" % (len(get), 40, len(get))
    key = h(shape.encode())
    assert tables["shape"][key][0] == 3 and tables["shape"][key][3] == 3
    per_flow = content._array(os.path.join(out, "d_flow.u64"), "Q")
    assert len(per_flow) == store.n and sum(1 for v in per_flow if v == key) == 3 and sum(1 for v in per_flow if v) == 3
    with open(os.path.join(out, "d_shape.txt")) as fh:
        assert fh.read() == "%016x %s\n" % (key, shape)
    assert len(tables["shape"]) == 1                                                             # one packet is no shape
