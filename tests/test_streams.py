"""Rows as streams: numbering, conversations, the lenses under `more`, and saving what a filter matches."""

import json
import shutil
import struct
import subprocess
import threading
import urllib.request

import pytest

from py_func import decode, engine, engine_py, export
from py_func.server import App, serve
from py_func.session import FilterError, Session
from py_func.store import Store
from tests.synth import CaptureWriter, dns_query, dns_response, eth, ip4, ipv4, udp
from tests.test_extract import Conn
from tests.test_server import call, wait_ready

TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"


def ping(w, t, a, b, n, size, back=None):
    for i in range(n):
        w.write(t + i, eth(ipv4(ip4(a), ip4(b), 1, b"\x08\x00\x00\x00" + struct.pack(">HH", 7, i) + bytes(size))))
        w.write(t + i + 0.01, eth(ipv4(ip4(b), ip4(a), 1, b"\x00\x00\x00\x00" + struct.pack(">HH", 7, i)
                                       + bytes(size if back is None else back))))


def fill(w):
    # three connections of one client to one web server, one to another port, and one the other way round
    for k in range(3):
        c = Conn(w, "10.0.0.5", "203.0.113.9", 40000 + k, 443, t=1000.0 + 10 * k)
        c.c2s(b"hello %d" % k)
        c.s2c(b"world" * 100)
        c.close()
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40010, 8443, t=1100.0)
    c.c2s(b"other port")
    c.close()
    c = Conn(w, "203.0.113.9", "10.0.0.5", 50000, 443, t=1200.0)          # the server calls back: its own conversation
    c.c2s(b"reverse")
    c.close()

    # upload: two streams that together send over a megabyte out and get little back
    for k in range(2):
        c = Conn(w, "10.0.0.6", "198.51.100.50", 41000 + k, 443, t=2000.0 + 5 * k, mss=1400)
        c.c2s(bytes(range(256)) * 2400)                                    # 614 kB
        c.s2c(b"ok")
        c.close()
    c = Conn(w, "10.0.0.6", "198.51.100.51", 41010, 443, t=2100.0, mss=1400)   # a download: not flagged
    c.c2s(b"GET")
    c.s2c(bytes(range(256)) * 4800)
    c.close()
    c = Conn(w, "198.51.100.60", "10.0.0.7", 42000, 80, t=2200.0, mss=1400)    # an outside client pulls from inside
    c.c2s(b"GET /dump")
    c.s2c(bytes(range(256)) * 4800)
    c.close()

    # dns: 24 long names under one domain, 24 short ones under another, 24 reverse lookups
    for k in range(24):
        for n, name in enumerate(("%032x.t.evil.example" % (k * 7919 + 1), "www%d.normal.example" % k,
                                  ".".join("%x" % ((k + j) % 16) for j in range(32)) + ".ip6.arpa")):
            port = 30000 + 3 * k + n
            w.write(3000.0 + k + n * 0.1, eth(ipv4(ip4("10.0.0.8"), ip4("9.9.9.9"), 17, udp(port, 53, dns_query(name)))))
            w.write(3000.05 + k + n * 0.1, eth(ipv4(ip4("9.9.9.9"), ip4("10.0.0.8"), 17,
                                                    udp(53, port, dns_response(name, [ip4("192.0.2.1")])))))

    # icmp: an ordinary ping, one that carries a lot, one whose answers are not echoes
    ping(w, 4000.0, "10.0.0.9", "192.0.2.10", 30, 56)
    ping(w, 4100.0, "10.0.0.9", "192.0.2.11", 25, 600)
    ping(w, 4200.0, "10.0.0.9", "192.0.2.12", 40, 60, back=400)


@pytest.fixture(scope="module")
def cap(tmp_path_factory):
    folder = tmp_path_factory.mktemp("streams")
    path = str(folder / "c.pcap")
    w = CaptureWriter(path)
    fill(w)
    w.close()
    out = str(folder / "out")
    engine_py.scan(path, out)
    store = Store(out)
    s = Session(store, path)
    s.reader = decode.PacketReader(path, store.meta)
    return s, path, folder


def test_a_row_is_a_stream_seen_from_who_opened_it(cap):
    s, _, _ = cap
    rows = s.flows("port:443 ip:203.0.113.9", "stream", False)["rows"]
    assert [r[0] for r in rows] == sorted(r[0] for r in rows) and len(rows) == 4
    assert [(r[2], r[4], r[5]) for r in rows[:3]] == [("10.0.0.5", "203.0.113.9", 443)] * 3      # both directions, one row each
    assert (rows[3][2], rows[3][4]) == ("203.0.113.9", "10.0.0.5")                                # it sent the SYN
    first = rows[0][0]
    assert [r[0] for r in s.flows("stream:%d,%d" % (first, rows[2][0]), "stream", False)["rows"]] == [first, rows[2][0]]
    assert s.match("stream:%d" % first) == s.match("flow:%d" % first)
    assert [r[0] for r in s.flows("", "stream", True, 0, 2)["rows"]] == [s.n - 1, s.n - 2]
    with pytest.raises(FilterError, match="stream"):
        s.match("stream:x")


def test_conversations_fold_repeats(cap):
    s, _, _ = cap
    got = s.conversations("ip:203.0.113.9")
    by = {(r[0], r[1], r[2]): r for r in got["rows"]}
    assert got["total"] == 3 and set(by) == {("10.0.0.5", "203.0.113.9", 443), ("10.0.0.5", "203.0.113.9", 8443),
                                             ("203.0.113.9", "10.0.0.5", 443)}
    web = by[("10.0.0.5", "203.0.113.9", 443)]
    ids = s.match(web[13])
    assert web[5] == 3 == len(ids) and web[13] == "client:10.0.0.5 server:203.0.113.9 dport:443 proto:tcp"
    assert web[6] == sum(s.store.bya[i] for i in ids) and web[7] == sum(s.store.byb[i] for i in ids)
    assert web[8] == sum(s.pk[i] for i in ids) and web[9] == min(s.store.t0[i] for i in ids) and web[10] == max(s.store.t1[i] for i in ids)
    everything = s.conversations("", limit=10000)["rows"]
    assert sum(r[5] for r in everything) == s.n and all(len(s.match(r[13])) == r[5] for r in everything)
    assert len(everything) < s.n
    icmp = [r for r in everything if r[3] == "ICMP"]
    assert len(icmp) == 3 and all(r[2] == 0 and "dport" not in r[13] and r[13].endswith("proto:icmp") for r in icmp)
    for sort, col in (("streams", 5), ("up", 6), ("down", 7), ("pkts", 8), ("time", 9)):
        vals = [r[col] for r in s.conversations("", sort, True, 0, 10000)["rows"]]
        assert vals == sorted(vals, reverse=True), sort
    names = [r[1] for r in s.conversations("", "server", False, 0, 10000)["rows"]]
    assert names == sorted(names, key=lambda v: tuple(int(x) for x in v.split(".")))
    assert s.conversations("", "bytes", True, 2, 3)["rows"] == s.conversations("", "bytes", True, 0, 10000)["rows"][2:5]
    assert s.conversations("port:1")["total"] == 0


def test_lenses_for_tunnels_and_uploads(cap):
    s, _, _ = cap
    up = s.flows("is:upload", "time", False)["rows"]
    assert [(r[2], r[4]) for r in up] == [("10.0.0.6", "198.51.100.50")] * 2 + [("198.51.100.60", "10.0.0.7")]
    assert not s.match("is:upload ip:198.51.100.51")
    names = {r[6] for r in s.flows("is:dnstun", limit=1000)["rows"]}
    assert len(names) == 24 and all(n.endswith(".t.evil.example") for n in names)
    assert s.match("app:dns name:*.normal.example") and not s.match("is:dnstun name:*.normal.example")
    assert not s.match("is:dnstun name:*.arpa")
    assert sorted(r[4] for r in s.flows("is:icmptun")["rows"]) == ["192.0.2.11", "192.0.2.12"]
    assert s.lens_counts["upload"] == 3 and s.lens_counts["dnstun"] == 24 and s.lens_counts["icmptun"] == 2
    assert s.lens_counts["frag"] == 0 and s.summary()["lenses"]["dnstun"] == 24
    assert max(s.flags) < 1 << 20 and s.flows("is:upload")["rows"][0][24] & 262144


def test_tunnel_ids_keep_streams_apart(tmp_path):
    from tests.synth import vxlan
    path = str(tmp_path / "t.pcap")
    w = CaptureWriter(path)
    inner = eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(1000, 2000, b"same addresses, another tenant")))
    back = eth(ipv4(ip4("10.0.0.2"), ip4("10.0.0.1"), 17, udp(2000, 1000, b"answer")))
    for k, vni in enumerate((5001, 5002, 5001)):
        w.write(1.0 + k, eth(ipv4(ip4("192.0.2.1"), ip4("192.0.2.2"), 17, vxlan(inner, vni))))
        w.write(1.5 + k, eth(ipv4(ip4("192.0.2.2"), ip4("192.0.2.1"), 17, vxlan(back, vni))))
    w.write(9.0, inner)                                                    # and once outside any tunnel
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    s = Session(Store(str(tmp_path / "out")), path)
    assert s.n == 3 and sorted(s.pk) == [1, 2, 4]                          # one stream per tunnel id, both directions in it
    assert [s.pk[i] for i in s.match("tid:5001")] == [4] and [s.pk[i] for i in s.match("tid:5002")] == [2]
    assert len(s.match("tid:5001,5002")) == 2 and len(s.match("-tid:5001")) == 2 and s.match("tid:7") == s.match("tid:0")
    assert s.row(s.match("tid:5001")[0])[39] == 5002 and s.row(s.match("-is:tunnel")[0])[39] == 0
    assert sorted((r[0], r[1]) for r in s.groups("", "tid")["rows"]) == [("", 1), ("5001", 1), ("5002", 1)]
    assert [r[39] for r in s.flows("", "tid", True)["rows"]] == [5003, 5002, 0]
    with pytest.raises(FilterError):
        s.match("tid:x")
    fields, rows = export.table(s, None, "flows", "tid:5001", "bytes", True)
    row = dict(zip(fields, next(rows)))
    assert row["tunnel_id"] == 5001 and row["tunnel"] == "vxlan 5001" and row["hassh"] == ""


def read_pcap(data):
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    out, p = [], 24
    while p < len(data):
        sec, usec, incl, orig = struct.unpack_from("<IIII", data, p)
        out.append((sec + usec / 1e6, orig, data[p + 16:p + 16 + incl]))
        p += 16 + incl
    return out


def test_packets_of_a_filter_as_a_capture(cap, tmp_path):
    s, path, _ = cap
    ids = s.match("ip:203.0.113.9", "time", False)
    data = b"".join(export.pcap(s, s.reader, ids))
    got = read_pcap(data)
    frames = sorted(n for i in ids for n in s.store.frames(i))
    want = [s.reader.read(off) for off in s.store.offsets(frames)]
    assert len(got) == len(want) == sum(s.pk[i] for i in ids)
    assert [g[2] for g in got] == [bytes(w[3]) for w in want] and [g[1] for g in got] == [w[1] for w in want]
    assert all(abs(g[0] - w[0]) < 2e-6 for g, w in zip(got, want)) and [g[0] for g in got] == sorted(g[0] for g in got)
    assert struct.unpack_from("<I", data, 20)[0] == s.meta["linktypes"][0]
    out = tmp_path / "part.pcap"
    out.write_bytes(data)
    # scanned again it is the same streams
    engine_py.scan(str(out), str(tmp_path / "again"))
    again = Session(Store(str(tmp_path / "again")), str(out))
    assert again.n == len(ids) and sorted(again.pk) == sorted(s.pk[i] for i in ids)
    try:
        res = subprocess.run([TSHARK, "-r", str(out), "-T", "fields", "-e", "frame.number"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return
    assert res.returncode == 0 and len(res.stdout.split()) == len(got)


def test_several_link_types_are_saved_as_pcapng(tmp_path):
    path = str(tmp_path / "two.pcapng")
    w = CaptureWriter(path, fmt="pcapng")
    frame = eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.2"), 17, udp(1000, 2000, b"on ethernet")))
    w.write(1.0, frame)
    w.write(2.5, frame)
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    store = Store(str(tmp_path / "out"))
    s = Session(store, path)
    s.reader = decode.PacketReader(path, store.meta)
    s.meta["linktypes"] = [1, 101]                               # as if a second interface were raw IP
    data = b"".join(export.pcap(s, s.reader, s.match("")))
    assert data[:4] == b"\x0a\x0d\x0d\x0a" and struct.unpack_from("<I", data, 8)[0] == 0x1A2B3C4D
    p, blocks = 0, []
    while p < len(data):
        kind, size = struct.unpack_from("<II", data, p)
        assert size % 4 == 0 and struct.unpack_from("<I", data, p + size - 4)[0] == size
        blocks.append((kind, data[p:p + size]))
        p += size
    assert [k for k, _ in blocks] == [0x0A0D0D0A, 1, 1, 6, 6]
    assert [struct.unpack_from("<H", b, 8)[0] for k, b in blocks if k == 1] == [1, 101]
    for (k, b), ts in zip(blocks[3:], (1.0, 2.5)):
        iface, hi, lo, n, orig = struct.unpack_from("<IIIII", b, 8)
        assert iface == 0 and (hi << 32 | lo) == int(ts * 1e6) and n == orig == len(frame) and b[28:28 + n] == frame
    out = tmp_path / "again.pcapng"
    out.write_bytes(data)
    engine_py.scan(str(out), str(tmp_path / "again"))
    assert Store(str(tmp_path / "again")).meta["packets"] == 2


def test_lists_as_csv_and_json(cap):
    s, _, _ = cap
    fields, rows = export.table(s, s.reader, "flows", "ip:203.0.113.9", "stream", False)
    text = b"".join(export.csv(fields, rows)).decode()
    lines = text.split("\r\n")
    assert lines[0].split(",")[:6] == ["stream", "start", "client", "client_port", "server", "server_port"] and lines[-1] == ""
    assert len(lines) == 1 + 5 + 1 and lines[1].split(",")[2:6] == ["10.0.0.5", "40000", "203.0.113.9", "443"]
    assert lines[1].split(",")[1].endswith("Z") and "external" in lines[1]
    fields, rows = export.table(s, s.reader, "conv", "ip:203.0.113.9", "streams", True)
    got = json.loads(b"".join(export.as_json(fields, rows)))
    assert got[0] == {"client": "10.0.0.5", "server": "203.0.113.9", "port": 443, "protocol": got[0]["protocol"], "streams": 3,
                      "bytes_up": got[0]["bytes_up"], "bytes_down": got[0]["bytes_down"], "packets": got[0]["packets"],
                      "first": got[0]["first"], "last": got[0]["last"],
                      "filter": "client:10.0.0.5 server:203.0.113.9 dport:443 proto:tcp"}
    fields, rows = export.table(s, s.reader, "group", "", "flows", True, "server")
    got = json.loads(b"".join(export.as_json(fields, rows)))
    assert got[0]["value"] == "9.9.9.9" and got[0]["streams"] == 72 and sum(g["streams"] for g in got) == s.n
    fields, rows = export.table(s, s.reader, "hits", 'find:"reverse"', "bytes", True)
    hit = b"".join(export.csv(fields, rows)).decode().split("\r\n")
    assert hit[0].startswith("frame,time,client,server,offset") and len(hit) == 3 and ",reverse," in hit[1]
    assert json.loads(b"".join(export.as_json(("a",), []))) == []
    # a cell from the network never starts a formula, and separators are quoted
    odd = b"".join(export.csv(("a", "b", "c", "d"), [["=cmd|x", '-1+1', 'say "hi", you', 5], ["@x", "", None, 1.5]])).decode()
    assert odd == 'a,b,c,d\r\n\'=cmd|x,\'-1+1,"say ""hi"", you",5\r\n\'@x,,,1.5\r\n'


@pytest.fixture(scope="module")
def web(cap, tmp_path_factory):
    s, path, folder = cap
    engine.CACHE = str(tmp_path_factory.mktemp("cache"))
    app = App("python", None, str(folder))
    server, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = url.split("/#")[0]
    call(base, "open", app.token, post={"path": path})
    wait_ready(app, base)
    yield app, base, s
    server.shutdown()


def fetch(base, token, name, **params):
    qs = "&".join("%s=%s" % (k, urllib.request.quote(str(v))) for k, v in params.items())
    req = urllib.request.Request("%s/api/%s?%s" % (base, name, qs), headers={"X-Trawl": token} if token else {})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.headers, r.read()


def test_conversations_and_saving_over_http(web):
    app, base, s = web
    code, res = call(base, "convs", app.token, q="ip:203.0.113.9", sort="streams", desc=1)
    assert code == 200 and res["total"] == 3 and res["rows"][0][5] == 3
    assert call(base, "flows", app.token, q=res["rows"][0][13])[1]["total"] == 3
    assert call(base, "convs", app.token, q="((")[0] == 400 and call(base, "convs", None)[0] == 403
    assert [r[0] for r in call(base, "flows", app.token, sort="stream", desc=0, limit=3)[1]["rows"]] == [0, 1, 2]

    head, body = fetch(base, app.token, "export", kind="pcap", q="ip:203.0.113.9")
    assert head["Content-Disposition"] == 'attachment; filename="c-part.pcap"' and head["Transfer-Encoding"] == "chunked"
    assert head["X-Content-Type-Options"] == "nosniff" and head["Content-Type"] == "application/octet-stream"
    assert body == b"".join(export.pcap(s, s.reader, s.match("ip:203.0.113.9", "time", False)))
    big = fetch(base, app.token, "export", kind="pcap", q="is:upload")[1]                # many pieces
    assert len(big) > 2_000_000 and len(read_pcap(big)) == sum(s.pk[i] for i in s.match("is:upload"))
    head, body = fetch(base, app.token, "export", kind="csv", view="conv", q="", sort="streams", desc=1)
    assert head["Content-Disposition"] == 'attachment; filename="c-conv.csv"' and body.startswith(b"client,server,port,")
    assert len(body.split(b"\r\n")) == 2 + s.conversations("")["total"]
    head, body = fetch(base, app.token, "export", kind="json", view="group", by="app", q="")
    assert head["Content-Disposition"] == 'attachment; filename="c-app.json"' and {g["value"] for g in json.loads(body)} >= {"dns"}
    assert len(json.loads(fetch(base, app.token, "export", kind="json", q="is:icmptun")[1])) == 2
    assert call(base, "export", app.token, kind="pcap", q="port:1")[0] == 400
    assert call(base, "export", app.token, kind="zip")[0] == 400 and call(base, "export", app.token, kind="csv", q="((")[0] == 400
    assert call(base, "export", None, kind="pcap")[0] == 403

    flow = s.match("is:upload", "time", False)[0]
    head, body = fetch(base, app.token, "raw", flow=flow, side=0)
    assert head["Content-Disposition"] == 'attachment; filename="stream-%d-client.bin"' % flow and body == bytes(range(256)) * 2400
    assert fetch(base, app.token, "raw", flow=flow, side=1)[1] == b"ok"
    assert call(base, "raw", app.token, flow=10 ** 9)[0] == 400
