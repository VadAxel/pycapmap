"""Engine output -> session: totals, orientation, fingerprints, lenses, filters, queries, packets."""


import pytest

from py_func import decode, engine_py
from py_func.session import FilterError, Session, load_badfp
from py_func.store import Store
from tests import synth

BAD = "185.234.217.222"


class Blocklist:
    def __contains__(self, ip):
        return ip == synth.ip4(BAD)


@pytest.fixture(scope="module")
def cap(tmp_path_factory):
    folder = tmp_path_factory.mktemp("cap")
    path = str(folder / "office.pcap")
    w = synth.office_capture(path, packets=16000, tail_hosts=150, bad_ips=[BAD])
    engine_py.scan(path, str(folder / "out"))
    store = Store(str(folder / "out"))
    badfp = folder / "badfp.txt"
    badfp.write_text("# test\nt12i030400_870ad31196fc_6544370ae379 implant\n")
    se = Session(store, path, None, Blocklist(), load_badfp(str(badfp)))
    return w, se, decode.PacketReader(path, store.meta)


def test_totals_and_direction(cap):
    w, se, _ = cap
    s = se.store
    assert s.meta["packets"] == w.packets and s.meta["bytes"] == w.wire_bytes
    assert sum(se.pk) == w.packets and sum(se.tot) == w.wire_bytes
    assert s.flow_ix[-1] == w.packets
    for i in se.match("port:443,53,80,23,22"):
        assert s.bp[i] in (443, 53, 80, 23, 22) or s.ap[i] in (443, 53, 80, 23, 22)
    assert all(s.bp[i] == 443 for i in se.match("svc:=https"))         # the server side is the service port
    got = {}                                                           # a reused 5-tuple is several flows
    for i in se.match("-proto:arp"):
        for key, pk, by in (((s.proto[i], s.ips[s.a[i]], s.ap[i], s.ips[s.b[i]], s.bp[i]), s.pka[i], s.bya[i]),
                            ((s.proto[i], s.ips[s.b[i]], s.bp[i], s.ips[s.a[i]], s.ap[i]), s.pkb[i], s.byb[i])):
            if pk:
                t = got.setdefault(key, [0, 0])
                t[0] += pk
                t[1] += by
    assert got == w.truth


def test_fingerprints_reach_the_flows(cap):
    _, se, _ = cap
    s = se.store
    st = s.strings
    assert {st[v] for v in s.ja4 if v} >= {"t13d1516h2_8daaf6152771_e5627efa2ab1", "t12i030400_870ad31196fc_6544370ae379"}
    assert "t130200_1301_a56c5b993250" in {st[v] for v in s.ja4s if v}
    assert "64240_2-1-3-1-1-4_1460_8" in {st[v] for v in s.ja4t if v}
    assert {st[v] for v in s.ja4ssh if v} == {"c36s36_c100s100_c99s0"}
    assert any(st[v].startswith("po11cr04svse_") for v in s.ja4h if v)
    assert len({st[v] for v in s.ja4x if v}) == 2
    split = se.flows("name:split.hello.example")["rows"][0]            # ClientHello over two segments
    assert split[15].startswith("t13d") and split[6] == "split.hello.example"
    assert se.flows("ip:2001:db8:1::10 app:tls")["rows"][0][6] == "ipv6.cloudflare.com"
    assert all(se.store.tlsv[i] == 0x0303 for i in se.match("tls:1.2")) and len(se.match("tls:1.2")) > 0


def test_lenses(cap):
    _, se, _ = cap
    beacon = se.flows("is:beacon")
    assert beacon["total"] == 14 and all(r[4] == "203.0.113.77" and 59 < r[25] < 61 for r in beacon["rows"])
    thin = se.flows("is:thin")["rows"]
    assert [r[4] for r in thin] == ["198.51.100.23"]
    assert {r[4] for r in se.flows("is:rarefp", limit=500)["rows"]} >= {"203.0.113.77"}
    assert {r[2] for r in se.flows("is:scan", limit=1000)["rows"]} == {"45.155.205.233", "192.168.1.16"}
    assert {r[4] for r in se.flows("is:bad")["rows"]} == {BAD}
    assert {r[4] for r in se.flows("is:badfp", limit=100)["rows"]} == {"203.0.113.77"}
    assert "203.0.113.77" in {r[4] for r in se.flows("is:rare", limit=1000)["rows"]}
    assert not any(r[6] == "www.google.com" for r in se.flows("is:rare", limit=1000)["rows"])
    noise = se.flows("is:noise", limit=1000)["rows"]
    assert noise and all(r[8] in ("mDNS", "ARP", "IGMP", "ICMPv6") or r[4].endswith(".255") or r[4].startswith(("224.", "ff02"))
                         for r in noise)
    assert se.summary()["lenses"]["beacon"] == 14


def test_filter_language(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    assert count("") == n and count("is:noise") + count("-is:noise") == n
    assert count("port:443") == count("port:443 or port:99999999"[:8])
    assert count("(port:22 or port:23)") == count("port:22,23") == count("port:22-23")
    assert count("ip:192.168.1.0/24") >= count("ip:192.168.1.14") > 0
    assert count("client:192.168.1.14") + count("server:192.168.1.14") >= count("ip:192.168.1.14")
    assert count("name:google") > count("name:=www.google.com") > 0 and count("name:*.google.com") > 0
    assert count("google") >= count("name:google")
    assert count("bytes>100k") + count("bytes<=100k") == n
    assert count("dur>10m") == 1 and count("up>10k down<1k") >= 0
    assert count("ja4:t13d1516h2") == count("fp:t13d1516h2_8daaf6152771")
    assert count("not is:noise") == count("-is:noise") == count("!is:noise")
    assert count("t:0-5") < n and count("t:0-999999") == n
    assert count('name:"www.google.com"') == count("name:www.google.com")
    assert count("proto:udp") + count("proto:tcp") < n and count("proto:arp") == 1
    assert count("app:ssh") == 1 and count("is:tls") == count("app:tls")
    assert count("flow:0,1,2") == 3
    for bad in ("bogus:1", "port:abc", "(port:1", "bytes>x", "tls:9", "is:nothing", "not", "port:1 )"):
        with pytest.raises(FilterError):
            se.match(bad)
    with pytest.raises(FilterError):                                   # nothing in a filter reaches eval as code
        se.match("__import__('os'):1")
    assert count("__import__('os').system('x')") == 0


def test_sorting_and_paging(cap):
    _, se, _ = cap
    rows = se.flows("", "bytes", True, 0, 50)["rows"]
    assert [r[10] + r[11] for r in rows] == sorted((r[10] + r[11] for r in rows), reverse=True)
    rows = se.flows("-is:noise", "time", False, 0, 50)["rows"]
    assert [r[1] for r in rows] == sorted(r[1] for r in rows)
    a = se.flows("", "bytes", True, 0, 10)["rows"] + se.flows("", "bytes", True, 10, 10)["rows"]
    assert a == se.flows("", "bytes", True, 0, 20)["rows"]


def test_groups(cap):
    _, se, _ = cap
    g = se.groups("-is:noise", "ja4", "clients", False)
    assert g["rows"][0][0] in ("t12i030400_870ad31196fc_6544370ae379", "t13d1517h2_8daaf6152771_5fb3489db586")
    assert g["rows"][0][4] == 1
    implant = [r for r in g["rows"] if r[0].startswith("t12i0304")][0]
    assert implant[7] == "implant" and implant[1] == 14                # label from badfp.txt
    g = se.groups("", "svc")
    assert sum(r[2] for r in g["rows"]) == sum(se.tot) and sum(r[1] for r in g["rows"]) == se.n
    assert se.groups("", "server")["rows"][0][7] or True
    with pytest.raises(FilterError):
        se.groups("", "nonsense")


@pytest.mark.parametrize("nodes", [1, 5, 40, 1000])
def test_graph_keeps_every_byte(cap, nodes):
    _, se, _ = cap
    for q in ("", "-is:noise", "is:beacon"):
        g = se.graph(q, nodes)
        ids = [i for i in se.match(q) if se.store.a[i]]
        total = sum(se.tot[i] for i in ids)
        same_group = total - sum(e[2] + e[3] for e in g["edges"])
        assert 0 <= same_group <= total
        if nodes >= 1000:
            assert same_group == sum(se.tot[i] for i in ids if se.store.a[i] == se.store.b[i])
        shown = sum(1 for n in g["nodes"] if "other" not in n) + sum(n.get("other", 0) for n in g["nodes"])
        assert shown == g["hosts"]
    assert BAD in {n["id"] for n in se.graph("", 3)["nodes"]}          # blocklisted hosts are never folded away


def test_timeline(cap):
    w, se, _ = cap
    tl = se.timeline("", 100)
    assert sum(tl["all"]) == w.wire_bytes and tl["match"] is None and len(tl["all"]) <= 101
    tl = se.timeline("is:beacon", 100)
    assert abs(sum(tl["match"]) - se.totals("is:beacon")["bytes"]) < 1


def test_packets_tree_and_stream(cap):
    w, se, rd = cap
    flow = se.flows("is:beacon")["rows"][0][0]
    pk = decode.packet_rows(se, rd, flow)
    assert pk["total"] == len(pk["rows"]) == se.pk[flow]
    assert [r[5] for r in pk["rows"]][3:5] == ["ClientHello", "ServerHello, Certificate, ServerHelloDone"]
    assert pk["rows"][0][2] is True and pk["rows"][1][2] is False and "[SYN]" in pk["rows"][0][5]
    p = decode.packet(se, rd, pk["rows"][3][0])
    assert [n[0] for n in p["tree"]] == ["Ethernet", "IPv4", "TCP", "TLS record"]
    hello = p["tree"][3][4][3]
    fields = {c[0]: c[1] for c in hello[4]}
    assert fields["JA4"] == "t12i030400_870ad31196fc_6544370ae379" and fields["JA3 string"].startswith("771,")
    raw = bytes.fromhex(p["hex"])
    for node in p["tree"]:                                             # every field points inside the frame
        stack = [node]
        while stack:
            n = stack.pop()
            assert 0 <= n[2] and n[2] + n[3] <= len(raw), n[:4]
            stack.extend(n[4])
    tcp = p["tree"][2]
    sport = [c for c in tcp[4] if c[0] == "Source port"][0]
    assert int.from_bytes(raw[sport[2]:sport[2] + sport[3]], "big") == int(sport[1])
    http = se.flows("app:http", "bytes", False)["rows"][0][0]
    st = decode.stream(se, rd, http)
    assert st["chunks"][0][0] is True and bytes.fromhex(st["chunks"][0][1]).startswith(b"POST /login HTTP/1.1\r\n")
    dns = decode.packet_rows(se, rd, se.flows("app:dns")["rows"][0][0])["rows"]
    assert dns[0][4] == "DNS" and dns[0][5].startswith("A ")
    arp = decode.packet_rows(se, rd, se.flows("proto:arp")["rows"][0][0])["rows"]
    assert arp[0][5].startswith("who has 192.168.1.1")


@pytest.mark.parametrize("fmt", ["pcap", "pcapng"])
def test_every_frame_decodes(tmp_path, fmt):
    """Random access by offset gives back exactly the frames the scan saw, in both formats."""
    path = str(tmp_path / "c.cap")
    w = synth.office_capture(path, packets=1500, fmt=fmt, scan_ports=40, sweep_hosts=30)
    engine_py.scan(path, str(tmp_path / "out"))
    store = Store(str(tmp_path / "out"))
    se = Session(store, path)
    rd = decode.PacketReader(path, store.meta)
    seen = wire = 0
    for flow in range(se.n):
        for row in decode.packet_rows(se, rd, flow, 0, 1000)["rows"]:
            seen += 1
            wire += row[3]
    assert seen == w.packets and wire == w.wire_bytes
    for n in range(0, w.packets, 97):
        decode.packet(se, rd, n)


def test_damaged_frames_decode_without_errors():
    import random
    rnd = random.Random(5)
    frame = synth.eth(synth.ipv4(synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2"), 6,
                                 synth.tcp(50000, 443, 0x18, synth.tls_client_hello("a.example", profile=synth.PROFILES[0]))))
    for _ in range(3000):
        data = bytearray(frame[:rnd.randrange(1, len(frame))])
        for _ in range(rnd.randrange(4)):
            data[rnd.randrange(len(data))] = rnd.randrange(256)
        for lt in (1, 101, 113, 127, 0, 276):
            decode.Frame(bytes(data), lt)


def test_comparisons_and_quoted_values(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    s = se.store
    assert count("port>1023") == sum(1 for i in range(n) if s.bp[i] > 1023)
    assert count("port=443") == sum(1 for i in range(n) if s.bp[i] == 443) <= count("port:443")
    assert count("cport<1024") == sum(1 for i in range(n) if s.ap[i] < 1024)
    assert count("-port=443") == n - count("port=443")
    assert count("t>5") + count("-t>5") == n and count("t<5") == count("t:0-5")
    assert count("t>5 t<6") == count("t:5-6")
    assert count('svc:"=HTTPS alt"') == sum(1 for i in range(n) if se.svcs[se.svc[i]] == "HTTPS alt") > 0
    assert count('svc:"=HTTPS alt" or svc:=Telnet') == count('svc:"=HTTPS alt"') + count("svc:=Telnet")
    assert count("up>=1000 up<=1000") == sum(1 for i in range(n) if s.bya[i] == 1000)
    assert count("tls>1.2") == count("tls:1.3") and count("dur>=0") == n
    assert count("name:*.google.com") == count("name:=www.google.com") + count("name:=mail.google.com")
    assert count("ja4:t13d1516h2_") == count("ja4:t13d1516h2_8daaf6152771_e5627efa2ab1")


def test_alternatives_and_sorting(cap):
    _, se, _ = cap
    n = se.n
    count = lambda q: len(se.match(q))
    assert count("server:142.250.74.10,185.199.108.10") == count("server:142.250.74.10") + count("server:185.199.108.10") > 0
    assert count("ip:192.168.1.10,192.168.1.11") == len({*se.match("ip:192.168.1.10"), *se.match("ip:192.168.1.11")})
    assert count("name:=www.google.com,=github.com") == count("name:=www.google.com") + count("name:=github.com")
    assert count('svc:"=HTTPS alt,=Telnet"') == count('svc:"=HTTPS alt"') + count("svc:=Telnet")
    assert count("tls:1.2,1.3") == count("tls:1.2") + count("tls:1.3") and count("app:tls,http") == count("app:tls") + count("app:http")
    assert count("cc:US,SE") == count("cc:US") + count("cc:SE")
    assert count("-(server:142.250.74.10 port:443)") == n - count("server:142.250.74.10 port:443")
    assert count("ja4:t13d1516h2_,t12i030400_") == count("ja4:t13d1516h2_") + count("ja4:t12i030400_")
    for bad in ("tls:1.2,9", "app:tls,nope"):
        with pytest.raises(FilterError):
            se.match(bad)

    def column(sort, desc, pick, q="-is:noise"):
        return [pick(r) for r in se.flows(q, sort, desc, 0, 3000)["rows"]]

    for sort, pick in (("name", lambda r: r[6].lower()), ("svc", lambda r: r[8].lower()), ("cc", lambda r: r[9]),
                       ("ja4", lambda r: r[15])):
        for desc in (False, True):
            vals = column(sort, desc, pick)
            filled = [v for v in vals if v]
            assert filled == sorted(filled, reverse=desc), sort
            assert vals[:len(filled)] == filled                         # rows without a value come last either way
    import ipaddress
    addrs = [ipaddress.ip_address(v) for v in column("server", False, lambda r: r[4])]
    assert addrs == sorted(addrs, key=lambda a: (a.version, int(a)))
    tls = [v for v in column("tls", True, lambda r: r[14]) if v]
    assert tls == sorted(tls, reverse=True) and len(set(tls)) == 2
    ports = column("port", False, lambda r: r[5], "")
    assert [v for v in ports if v] == sorted(v for v in ports if v) and ports[0] > 0 and ports[-1] == 0
    assert len(se.match("", "server", False)) == n                      # every flow is still there
    assert se.flows("", "nonsense")["rows"] == se.flows("", "bytes")["rows"]
    g = se.groups("", "port", "value", False)["rows"]
    ports = [int(r[0]) for r in g]
    assert ports == sorted(ports)
    for desc in (False, True):                                          # no name: last either way
        names = [r[0].lower() for r in se.groups("-is:noise", "name", "value", desc)["rows"]]
        assert names[-1] == "" and names[:-1] == sorted(names[:-1], reverse=desc)
    ips = [r[0] for r in se.groups("", "client", "value", False)["rows"] if "." in r[0]]
    assert ips == sorted(ips, key=lambda t: [int(x) for x in t.split(".")])     # by address, not as text


def test_filter_corners(cap):
    w, se, rd = cap
    n = se.n

    def count(q):
        return len(se.match(q))

    for bad in ("bytes>", "tls<", "t>", "name:", "is:", "port:", "flow:x", "dur=", "- )", '""', '"open', "flow:²",
                "flow:" + "9" * 5000, "tls:9", "not or x", "(" * 60 + "port:1" + ")" * 60, "t:99:99:99:99", "nmae:x"):
        with pytest.raises(FilterError):
            se.match(bad)
    assert count(" or ".join("port:%d" % p for p in range(600))) == count("port:0-599")       # long, but flat
    assert count("- " * 30 + "port:443") == count("port:443")
    assert count("proto:6") == count("proto:tcp") and count("proto:6,17") == count("proto:tcp,udp")
    assert count("2001:db8::1") == 0 and count("fe80::/10") >= 0                               # addresses, not keys
    row = se.row(se.match("app:tls")[0])
    assert count("sport:%d client:%s" % (row[3], row[2])) >= 1 and count("dport:%d" % row[5]) == count("port>=%d port<=%d" % (row[5], row[5]))
    assert count('name:"=www.google.com"') == count("name:=www.google.com") > 0
    assert count('name:"=www.google.com,=github.com"') == count("name:=www.google.com") + count("name:=github.com")
    assert count(r'name:"=no\,such\"name"') == 0
    tcp = count("svc:=TCP")
    assert tcp > 0 and tcp == sum(1 for i in range(n) if se.row(i)[8] == "TCP")
    ja4 = se.row(se.match("app:tls")[0])[15]
    assert count("ja4:=" + ja4) == sum(1 for i in range(n) if se.row(i)[15] == ja4)
    assert count("ja4:%s*" % ja4[:8]) >= count("ja4:=" + ja4)
    assert count("tls:0x0303") == count("tls:1.2") and count("tls<0x0304") == count("tls<1.3")
    assert _same_spacing(se)
    from py_func.session import _glob
    for pat, text, want in (("*", "", True), ("a*", "abc", True), ("*c", "abc", True), ("a*c", "ac", True), ("a*c", "abd", False),
                            ("*b*", "abc", True), ("a**c", "abbbc", True), ("ab*ba", "aba", False), ("*a*a*a", "aa", False),
                            ("*.example.com", "x.example.com", True), ("*.example.com", "example.com", False)):
        assert _glob(pat)(text) is want, (pat, text)
    import time
    t = time.time()
    assert count("name:" + "*a" * 3000 + "*b") == 0 and count("name:" + "*" * 20000 + "zz") == 0
    assert time.time() - t < 2                                            # a pattern cannot make it crawl


def _same_spacing(se):
    """Spaces inside quotes are part of the value; outside they only separate."""
    return se.match('port:443   is:tls') is se.match("port:443 is:tls") and se.match('name:"a  b"') is not se.match('name:"a b"')


def test_empty_capture_opens(tmp_path):
    path = str(tmp_path / "empty.pcap")
    synth.CaptureWriter(path).close()
    engine_py.scan(path, str(tmp_path / "out"))
    se = Session(Store(str(tmp_path / "out")), path)
    assert se.flows("")["total"] == 0 and se.flows("port:443", "name", False)["rows"] == []
    assert se.graph("")["nodes"] == [] and se.totals("")["packets"] == 0
    assert se.timeline("")["all"] == [] and se.groups("", "server")["rows"] == []
    assert se.summary()["flows"] == 0


def test_stray_timestamps_do_not_stretch_the_capture(tmp_path):
    path = str(tmp_path / "t.pcap")
    w = synth.CaptureWriter(path)
    frame = synth.eth(synth.ipv4(synth.ip4("10.0.0.1"), synth.ip4("10.0.0.2"), 17, synth.udp(1000, 2000, bytes(50))))
    for i in range(3000):
        w.write(1700000000 + i * 0.1, frame)
    w.write(0.0, synth.eth(synth.ipv4(synth.ip4("10.0.0.3"), synth.ip4("10.0.0.2"), 17, synth.udp(1, 2, bytes(50)))))
    w.write(4000000000.0, synth.eth(synth.ipv4(synth.ip4("10.0.0.4"), synth.ip4("10.0.0.2"), 17, synth.udp(1, 2, bytes(50)))))
    w.close()
    engine_py.scan(path, str(tmp_path / "out"))
    se = Session(Store(str(tmp_path / "out")), path)
    su = se.summary()
    assert 1699999999 < su["first"] < 1700000001 and 299 < su["last"] - su["first"] < 302
    assert any("2 packets with timestamps outside" in w_ for w_ in su["warnings"])
    tl = se.timeline("", 100)
    assert sum(tl["all"]) == 3000 * len(frame) and len(tl["all"]) <= 101 and min(tl["all"]) > 0
    assert len(se.match("t:0-400")) == 1 and se.n == 3                 # the two strays are still flows
    clean = Session(Store(str(tmp_path / "out")), path)
    assert clean.t_start == su["first"]


def test_dns_lookups_are_found_by_name(cap):
    _, se, _ = cap
    rows = se.flows("app:dns name:no-such-host.invalid")["rows"]
    assert len(rows) == 1 and rows[0][6] == "no-such-host.invalid" and rows[0][5] == 53
    lookups = se.groups("app:dns", "name")["rows"]
    assert lookups[0][0] and sum(r[1] for r in lookups) == len(se.match("app:dns"))
    assert len(se.match("name:=www.google.com app:dns")) > 0 and len(se.match("name:=www.google.com app:tls")) > 0


def test_bad_time_is_a_filter_error(cap):
    _, se, _ = cap
    for bad in ("t:ab:cd", "t>x:y", "t:1:2:3:4", "t:12:3x-12:40"):
        with pytest.raises(FilterError):
            se.match(bad)
    assert len(se.match("t:00:00-23:59:59")) >= 0


def test_missing_databases_are_reported(cap, monkeypatch):
    from py_func import enrich, session
    _, se, _ = cap
    monkeypatch.setattr(enrich, "DEFAULT_GEO_DB", "/nonexistent/db.mmdb")
    monkeypatch.setattr(enrich.GeoIP, "__init__", lambda self, path="/nonexistent/db.mmdb": (_ for _ in ()).throw(OSError("no db")))
    monkeypatch.setattr(enrich.Blocklist, "__init__", lambda self, path="x": (_ for _ in ()).throw(OSError("no list")))
    warned = session.open_session(se.store, se.path).summary()["warnings"]
    assert any("no country lookup" in w for w in warned) and any("no bad-IP check" in w for w in warned)
