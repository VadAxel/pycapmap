"""Beginnings that are alike: the signature, the sim: filter and the rows in the comparison of two captures."""

import os
import random

import pytest

from py_func import compare, decode, engine_py, extract, simsig
from py_func.session import FilterError, Session
from py_func.store import Store
from tests.synth import CaptureWriter
from tests.test_extract import Conn

RESP = (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nDate: Sat, 29 Nov 2025 07:00:00 GMT\r\nContent-Type: text/html\r\n"
        b"Content-Length: 4821\r\nConnection: keep-alive\r\n\r\n<html>")


def req(path, host="c2.example.net"):
    return ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)"
            "\r\nAccept: */*\r\n\r\n" % (path, host)).encode()


def test_signature_grades_likeness():
    base = simsig.signature(req("/api/v1/status?id=100000"), RESP)
    assert len(base) == simsig.BINS and 0 not in base
    assert simsig.signature(req("/api/v1/status?id=100000"), RESP) == base
    rnd = random.Random(3)
    close = [simsig.alike(base, simsig.signature(req("/api/v1/status?id=%06d" % rnd.randrange(10 ** 6)), RESP)) for _ in range(200)]
    far = [simsig.alike(base, simsig.signature(req("/p%d/%s" % (i, "x" * (i % 40)), "host%d.other.test" % i),
                                               b"HTTP/1.1 404 Not Found\r\nServer: Apache\r\n\r\n")) for i in range(200)]
    noise = [simsig.alike(base, simsig.signature(bytes(rnd.randrange(256) for _ in range(128)), b"")) for _ in range(200)]
    assert sum(1 for v in close if v >= simsig.NEAR) >= 190 and max(far) < simsig.NEAR - 6 and max(noise) <= 3
    # the side that spoke matters, order of the two does not exist: client and server bytes are told apart
    assert simsig.alike(simsig.signature(RESP, b""), simsig.signature(b"", RESP)) <= 3
    # too little, or filler, is no signature; only the first WINDOW bytes of each side count
    for a, b in ((b"", b""), (b"short", b""), (bytes(200), bytes(200)), (b"\xff" * 64, b"abc")):
        assert simsig.signature(a, b) == simsig.NONE
    assert simsig.signature(b"0123456789abcdefghijklmnopqrstuvwxyz", b"") != simsig.NONE
    long = req("/api/v1/status?id=100000")
    assert simsig.signature(long + b"tail that is beyond the window", RESP + b"more") == simsig.signature(long, RESP)
    assert simsig.signature(bytearray(long), memoryview(RESP)) == base


def test_near_finds_what_comparing_everything_finds():
    rnd = random.Random(11)
    a = {simsig.signature(req("/a?id=%d" % rnd.randrange(10 ** 6), "h%d.example" % rnd.randrange(12)), RESP) for _ in range(400)}
    b = {simsig.signature(req("/a?id=%d" % rnd.randrange(10 ** 6), "h%d.example" % rnd.randrange(12)), RESP) for _ in range(400)}
    b |= {simsig.NONE} | {bytes(rnd.randrange(1, 256) for _ in range(simsig.BINS)) for _ in range(200)}
    for least in (simsig.NEAR, simsig.BINS):
        brute = {s: {t for t in b if t != simsig.NONE and simsig.alike(s, t) >= least} for s in a}
        got = simsig.near(a | {simsig.NONE}, b, least)
        assert {s: set(v) for s, v in got.items()} == {s: v for s, v in brute.items() if v}
    assert simsig.near([simsig.NONE], [simsig.NONE]) == {}
    some = sorted(a)[0]
    few = simsig.near([some], a, most=1)                                   # bounded work, never a wrong pair
    assert not few or (len(few[some]) == 1 and simsig.alike(some, few[some][0]) >= simsig.NEAR)


def build(folder, name, fill):
    path = str(folder / (name + ".pcap"))
    w = CaptureWriter(path)
    fill(w)
    w.close()
    out = str(folder / (name + ".out"))
    engine_py.scan(path, out)
    store = Store(out)
    s = Session(store, path)
    s.reader = decode.PacketReader(path, store.meta)
    s.capture = path
    return s


def signed(s):
    """Signatures straight from the reassembled streams: what the digest pass must have written."""
    want = b"".join(simsig.signature(*extract.read(s, s.reader, i, 4 * simsig.WINDOW).data) for i in range(s.n))
    have = s.store.sims()
    if have:                                                 # the engine wrote them: they must be these
        assert have == want
    else:
        with open(os.path.join(s.store.folder, "d_sim.u8"), "wb") as fh:
            fh.write(want)
    s._sims = None
    return s


def talk(w, client, server, port, t, c2s, s2c):
    c = Conn(w, client, server, 40000 + int(t) % 20000, port, t=t)
    c.c2s(c2s)
    c.s2c(s2c)
    c.close()


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    folder = tmp_path_factory.mktemp("sim")

    def first(w):
        for k, ident in enumerate((100001, 100002, 884213)):
            talk(w, "10.0.0.5", "203.0.113.9", 80, 1000.0 + 10 * k, req("/api/v1/status?id=%d" % ident), RESP)
        talk(w, "10.0.0.6", "203.0.113.9", 80, 1100.0, req("/exactly/the/same"), RESP)
        talk(w, "10.0.0.7", "198.51.100.7", 4444, 1200.0, bytes(range(40, 200)), bytes(range(200, 40, -1)))
        talk(w, "10.0.0.8", "198.51.100.8", 9000, 1300.0, b"hi", b"yo")                # too little to go by

    def second(w):
        for k, ident in enumerate((555555, 100009)):
            talk(w, "10.9.0.5", "203.0.113.77", 8080, 5000.0 + 10 * k, req("/api/v1/status?id=%d" % ident), RESP)
        talk(w, "10.9.0.6", "203.0.113.77", 8080, 5100.0, req("/exactly/the/same"), RESP)
        talk(w, "10.9.0.7", "192.0.2.50", 5555, 5200.0, os.urandom(160), os.urandom(160))
        talk(w, "10.9.0.8", "192.0.2.51", 9000, 5300.0, b"hi", b"yo")

    a, b = build(folder, "a", first), build(folder, "b", second)
    for s in (a, b):
        s.searcher.digest(block=True)
        signed(s)
    return a, b


def test_sim_filter(pair):
    a, b = pair
    index = a.sims()
    assert sum(len(v) for v in index.values()) == a.n - 1                  # all but the one with two bytes each way
    one = next(sig for sig, ids in index.items() if a.store.bp[ids[0]] == 80 and a.store.a[ids[0]] == a.store.a[0])
    term = "sim:" + one.hex()
    assert sorted(a.store.t0[i] for i in a.match(term)) == [a.store.t0[i] for i in range(3)]      # the three status calls
    assert len(b.match(term)) == 2 and {b.store.bp[i] for i in b.match(term)} == {8080}           # the same in the other capture
    assert a.match(term + " -" + term) == [] or len(a.match(term + " -" + term)) == 0
    assert len(a.match("-" + term)) == a.n - 3
    for bad in ("sim:xyz", "sim:00", "sim:" + "g" * 64):
        with pytest.raises(FilterError):
            a.match(bad)
    assert len(a.match("sim:" + "ab" * simsig.BINS)) == 0


def test_similar_rows_in_the_comparison(pair):
    a, b = pair
    sh = compare.Shared(a, b, block=True)
    assert "similar" in compare.KINDS and sh.score["similar"][1:] == [len(a.sims()), len(b.sims())]
    rows = sh.page(kind="similar", limit=100)["rows"]
    assert len(rows) == 1                                                  # one row for the three alike in a
    kind, value, count_a, count_b, term = rows[0]
    assert (kind, count_a, count_b) == ("similar", 3, 2) and value.startswith("GET /api/v1/status?id=") and term.startswith("sim:")
    assert len(a.match(term)) == 3 and len(b.match(term)) == 2
    # what is byte for byte the same is listed as that, not as alike
    same = [r for r in sh.page(limit=1000)["rows"] if r[0] == "string" and r[1] == "GET /exactly/the/same HTTP/1.1"]
    assert same and not any("exactly" in r[1] for r in rows)
    assert sh.score["similar"][0] >= 4                                     # three alike plus the identical one
    assert sh.page(limit=1000)["rows"][-1][0] == "similar"                 # after the other kinds
