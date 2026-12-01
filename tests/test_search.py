"""Search terms in the filter, the list of hits, two captures side by side, country codes, and the MCP server."""

import base64
import io
import json
import os
import threading
import time

import pytest

from py_func import compare, decode, engine, engine_py, mcp, search
from py_func.search import FilterError, Pending
from py_func.server import App, serve
from py_func.session import Session
from py_func.store import Store
from tests.synth import CaptureWriter, eth, ip4, ipv4, udp
from tests.test_extract import Conn
from tests.test_server import call, wait_ready

SECRET = b"TOP-SECRET-PAYLOAD"
BEACON = b"\xde\xad\xbe\xef" + b"beacon-id-0001" + bytes(range(64, 78))
GET = b"GET /stage2.bin HTTP/1.1\r\nHost: files.example\r\nUser-Agent: implant/1.0\r\n\r\n"
PLAIN = base64.b64encode(b"\x00axel\x00hunter2")


def first(w):
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 80)                       # HTTP, the answer holds the secret
    c.c2s(GET)
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n" + SECRET)
    c.close()
    for i in range(4):                                                      # the same datagram again and again
        w.write(1100.0 + i * 30, eth(ipv4(ip4("10.0.0.6"), ip4("198.51.100.7"), 17, udp(5000, 4444, BEACON))))
    c = Conn(w, "10.0.0.7", "203.0.113.25", 40001, 25, t=1200.0)           # mail, with a login
    c.s2c(b"220 mail.example ESMTP\r\n")
    c.c2s(b"EHLO laptop\r\n")
    c.s2c(b"250 ok\r\n")
    c.c2s(b"AUTH PLAIN " + PLAIN + b"\r\n")
    c.s2c(b"235 ok\r\n")
    c.close()
    c = Conn(w, "10.0.0.8", "203.0.113.9", 40002, 8080, t=1300.0, mss=7)   # the secret, seven bytes a packet
    c.c2s(b"xx" + SECRET + b"yy")
    c.close()


def second(w):
    c = Conn(w, "10.9.9.9", "203.0.113.9", 51000, 80, t=5000.0)             # another client, the same request
    c.c2s(GET)
    c.s2c(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    c.close()
    for i in range(3):
        w.write(5100.0 + i * 30, eth(ipv4(ip4("10.9.9.8"), ip4("192.0.2.77"), 17, udp(6000, 4444, BEACON))))
    c = Conn(w, "10.9.9.7", "203.0.113.200", 51001, 9000, t=5200.0)
    c.c2s(b"nothing the first capture has, at all\r\n")
    c.close()


class Geo:
    def country(self, ip):
        return {ip4("203.0.113.9"): ("SE", "Sweden"), ip4("198.51.100.7"): ("DE", "Germany")}.get(bytes(ip), ("", ""))


def build(folder, name, fill, geo=None):
    path = str(folder / (name + ".pcap"))
    w = CaptureWriter(path)
    fill(w)
    w.close()
    out = str(folder / (name + ".out"))
    engine_py.scan(path, out)
    store = Store(out)
    s = Session(store, path, geo)
    s.reader = decode.PacketReader(path, store.meta)
    return s


@pytest.fixture(scope="module")
def pair(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pair")
    return build(folder, "a", first, Geo()), build(folder, "b", second), folder


def port(s, i):
    return s.store.bp[i]


def test_content_terms_select_flows(pair):
    a, _, _ = pair
    for term, ports in (('find:top-secret', [80, 8080]), ("text:=TOP-SECRET", [80, 8080]), ("text:=top-secret", []),
                        ('hex:"de ad be ef"', [4444]), ("hex:deadbeef", [4444]), ('hex:"de ?? be ef 62"', [4444]),
                        ('hex:"|de ad be ef|BEACON|2d|"', [4444]), ('hex:"de ad [2] 62 65"', [4444]),
                        ('bits:"11011110 1010xxxx 10111110"', [4444]), ("b64:hunter2", [25]), ("b64:axel", [25]),
                        ('re:"/implant\\/\\d\\.\\d/"', [80]), ('re:"/IMPLANT/"', []), ('re:"/IMPLANT/i"', [80]),
                        ('find:"/user-agent: \\w+/i"', [80]), ('text:"1.1\\r\\nHost"', [80]),
                        ("find:implant port:80", [80]), ("find:implant port:25", []),
                        ("(find:implant or hex:deadbeef)", [80, 4444]), ("find:top-secret -port:80", [8080]),
                        ('find:"auth plain"', [25]), ("find:nowhere-to-be-found", [])):
        assert sorted(port(a, i) for i in a.match(term)) == sorted(ports), term
    assert len(a.match("-find:implant")) == a.n - 1 and len(a.match("not find:implant")) == a.n - 1
    for bad in ("hex:zz", "bits:101", 're:"("', "find:", 'hex:"?? ??"', "b64:a", "shape:xyz"):
        with pytest.raises(FilterError):
            a.match(bad)
    assert not isinstance(pytest.raises(FilterError, a.match, "hex:zz").value, Pending)


def test_hits_point_at_the_bytes(pair):
    a, _, _ = pair
    got = a.hits("find:implant")
    assert got["total"] == 1 and not got["cut"]
    frame, off, ln, split, flow = got["rows"][0]
    raw = bytes(a.reader.read(a.store.offsets([frame])[0])[3])
    assert raw[off:off + ln] == b"implant" and not split and port(a, flow) == 80
    assert a.marks("find:implant", flow) == {frame: [[off, ln, False]]}
    row = decode.hit_rows(a, a.reader, got["rows"])[0]
    assert row[0] == frame and row[2:4] == ["10.0.0.5", "203.0.113.9"] and row[8] == "implant" and row[7].endswith("User-Agent: ")
    assert row[9].startswith("/1.0") and row[10] == flow
    rows = decode.packet_rows(a, a.reader, flow, 0, 50, a.marks("find:implant", flow))
    assert [r[0] for r in rows["rows"] if r[6]] == [frame] and rows["rows"][rows["first"]][0] == frame
    assert "first" not in decode.packet_rows(a, a.reader, flow, 0, 50)

    # one that runs over several packets is one hit, on the packet that completes it
    got = a.hits("text:=%s port:8080" % SECRET.decode())
    assert got["total"] == 1 and got["rows"][0][3] == 1
    frame, off, ln, _, flow = got["rows"][0]
    raw = bytes(a.reader.read(a.store.offsets([frame])[0])[3])
    assert SECRET.endswith(raw[off:off + ln]) and 0 < ln < len(SECRET)
    assert decode.hit_rows(a, a.reader, got["rows"])[0][6] is True

    # hits stay within the flows the rest of the filter leaves, and every search term counts
    assert a.hits("find:top-secret")["total"] == 2 and a.hits("find:top-secret port:80")["total"] == 1
    assert a.hits("find:top-secret ip:10.99.0.1")["total"] == 0
    both = a.hits("(find:implant or hex:deadbeef)")
    assert both["total"] == 5 and [r[0] for r in both["rows"]] == sorted(r[0] for r in both["rows"])
    assert a.hits("(find:implant or hex:deadbeef)", 1, 2)["rows"] == both["rows"][1:3]
    assert a.hits("port:80") == {"total": 0, "rows": [], "cut": False}


def test_negated_terms_are_not_hits(pair):
    a, _, _ = pair
    texts = lambda q: [s.text for s in a.content_specs(q)]
    assert texts("find:a1 -find:b2 not find:c3 !find:d4 hex:ff00") == ["find:a1", "hex:ff00"]
    assert texts("not (find:a1 or text:b2) (re:/x+/ or -bits:11110000)") == ["re:/x+/"]
    assert texts('port:80 "find:two words" hex:zz') == ["find:two words"]
    assert a.hits("-find:implant")["total"] == 0


def test_a_search_is_kept_beside_the_scan(pair, monkeypatch):
    a, _, _ = pair
    spec = a.content_specs("find:esmtp")[0]
    assert a.match("find:esmtp")
    path = os.path.join(a.store.folder, "s_%s.u32" % spec.key)
    assert os.path.isfile(path) and os.path.getsize(path) == 12

    def never(*args, **kw):
        raise AssertionError("searched again")

    monkeypatch.setattr(engine, "search", never)
    again = Session(a.store, a.path)
    again.capture = a.capture
    assert [port(again, i) for i in again.match("find:ESMTP")] == [25]          # the same bytes: the same file


def test_a_long_search_is_pending(pair, monkeypatch):
    a, _, _ = pair
    go = threading.Event()
    real = engine.search

    def slow(*args, **kw):
        go.wait(20)
        return real(*args, **kw)

    monkeypatch.setattr(engine, "search", slow)
    monkeypatch.setattr(search, "SYNC_PACKETS", 0)
    with pytest.raises(Pending) as exc:
        a.match("find:mail.example")
    assert exc.value.what == "find:mail.example" and isinstance(exc.value, FilterError)
    with pytest.raises(Pending):
        a.hits("find:mail.example")
    go.set()
    for _ in range(200):
        try:
            got = a.match("find:mail.example")
            break
        except Pending:
            time.sleep(0.02)
    assert [port(a, i) for i in got] == [25]

    def broken(*args, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(engine, "search", broken)
    monkeypatch.setattr(search, "SYNC_PACKETS", 10 ** 9)
    with pytest.raises(FilterError, match="disk full") as exc:
        a.match("find:something-new")
    assert not isinstance(exc.value, Pending)


def test_what_two_captures_share(pair):
    a, b, _ = pair
    sh = compare.Shared(a, b, block=True)
    assert set(sh.score) == set(compare.KINDS)
    assert sh.score["host"] == [1, 7, 6] and sh.score["server"][0] == 1 and sh.score["name"][0] == 1
    rows = sh.page(limit=1000)
    assert rows["total"] == len(rows["rows"]) and not rows["cut"]
    by = {}
    for kind, value, ca, cb, term in rows["rows"]:
        by.setdefault(kind, {})[value] = (ca, cb, term)
        assert ca > 0 and cb > 0 and a.match(term) and b.match(term), (kind, value, term)      # every row is a working filter
    assert by["host"] == {"203.0.113.9": (2, 1, "ip:203.0.113.9")}
    assert by["server"] == {"203.0.113.9 tcp/80": (1, 1, "server:203.0.113.9 dport:80 proto:tcp")}
    assert by["name"]["files.example"][2] == "name:=files.example"
    assert by["string"]["User-Agent: implant/1.0"] == (1, 1, 'text:"=User-Agent: implant/1.0"')
    assert "GET /stage2.bin HTTP/1.1" in by["string"] and "beacon-id-0001@ABCDEFGHIJKLM" in by["string"]
    assert not any("SECRET" in v or "404" in v for v in by["string"])
    beacon = [v for v in by["payload"] if v.startswith("de ad be ef")]
    assert len(beacon) == 1 and by["payload"][beacon[0]][:2] == (4, 3) and by["payload"][beacon[0]][2] == "hex:" + BEACON.hex()
    assert [port(b, i) for i in b.match(by["payload"][beacon[0]][2])] == [4444]
    assert any(t.startswith("shape:") for _, _, t in by.get("shape", {}).values()) or sh.score["shape"][0] == 0

    assert [r[0] for r in sh.page(kind="string")["rows"]] == ["string"] * sh.score["string"][0]
    counts = [r[2] for r in sh.page("a", True)["rows"]]
    assert counts == sorted(counts, reverse=True)
    values = [r[1].lower() for r in sh.page("value", False, kind="string")["rows"]]
    assert values == sorted(values)
    assert sh.page(offset=1, limit=2)["rows"] == rows["rows"][1:3]
    assert compare.quote('a b') == '"a b"' and compare.quote('a,b"c\\') == '"a\\,b\\"c\\\\"' and compare.quote("plain") == "plain"


def test_country_codes_follow_the_addresses(pair):
    a, _, _ = pair
    row = a.flows("port:80")["rows"][0]
    assert row[2:5:2] == ["10.0.0.5", "203.0.113.9"] and row[9] == "SE" and row[35:37] == ["", "SE"]
    assert a.flows("port:25")["rows"][0][35:37] == ["", ""]                       # an address nobody knows
    servers = {r[0]: r for r in a.groups("", "server")["rows"]}
    assert servers["203.0.113.9"][8] == "SE" and servers["198.51.100.7"][8] == "DE" and servers["203.0.113.25"][8] == ""
    clients = a.groups("", "client")["rows"]
    assert {r[8] for r in clients} == {""}
    countries = {r[0]: r for r in a.groups("", "cc")["rows"]}
    assert countries["SE"][7:9] == ["Sweden", "SE"] and countries["DE"][7:9] == ["Germany", "DE"]
    assert sorted(port(a, i) for i in a.match("cc:se")) == [80, 8080]


# ---- over HTTP ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def web(pair, tmp_path_factory):
    a, b, folder = pair
    engine.CACHE = str(tmp_path_factory.mktemp("cache"))
    app = App("python", None, str(folder))
    server, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = url.split("/#")[0]
    call(base, "open", app.token, post={"path": a.path})
    wait_ready(app, base)
    yield app, base, a.path, b.path
    server.shutdown()


def test_hits_and_marks_over_http(web):
    app, base, pa, pb = web
    code, res = call(base, "hits", app.token, q="find:implant")
    assert code == 200 and res["total"] == 1 and not res["cut"]
    frame, ts, client, server, off, ln, split, before, match, after, flow = res["rows"][0]
    assert (client, server, match, split) == ("10.0.0.5", "203.0.113.9", "implant", False)
    code, res = call(base, "packets", app.token, flow=flow, q="find:implant", frame=frame)
    assert code == 200 and res["rows"][res["first"]][0] == frame and res["at"] == res["first"]
    assert [r[6] for r in res["rows"]].count(1) == 1
    code, res = call(base, "packet", app.token, n=frame, q="find:implant")
    assert res["hits"] == [[off, ln, False]] and bytes.fromhex(res["hex"])[off:off + ln] == b"implant"
    assert call(base, "packet", app.token, n=frame)[1]["hits"] == []
    assert call(base, "hits", app.token, q="hex:zz")[0] == 400
    assert call(base, "hits", app.token, q="port:80")[1] == {"total": 0, "rows": [], "cut": False}
    assert call(base, "flows", app.token, q='text:"=TOP-SECRET-PAYLOAD"')[1]["total"] == 2


def test_a_running_search_answers_202(web, monkeypatch):
    app, base, pa, pb = web
    go = threading.Event()
    real = engine.search

    def slow(*args, **kw):
        go.wait(20)
        return real(*args, **kw)

    monkeypatch.setattr(engine, "search", slow)
    monkeypatch.setattr(search, "SYNC_PACKETS", 0)
    code, res = call(base, "flows", app.token, q="find:laptop")
    assert code == 202 and res["pending"]["what"] == "find:laptop" and set(res["pending"]) == {"what", "done", "total"}
    assert call(base, "hits", app.token, q="find:laptop")[0] == 202
    assert call(base, "flows", app.token, q="port:25")[0] == 200                  # the rest keeps answering
    threading.Timer(0.3, go.set).start()
    code, res = call(base, "flows", app.token, q="find:laptop", wait=1)          # waits for it instead
    assert code == 200 and res["total"] == 1


def test_second_capture_and_the_shared_list(web):
    app, base, pa, pb = web
    assert call(base, "shared", app.token)[1] == {"state": "none", "total": 0, "rows": []}
    assert call(base, "status", app.token)[1]["other"] is None
    assert call(base, "flows", app.token, cap=1)[0] == 400
    loads = app.loads
    call(base, "open", app.token, post={"path": pb, "slot": 1})
    st = wait_ready(app, base)
    assert st["loads"] == loads + 1 and st["summary"]["file"] == pa and st["other"]["file"] == pb
    one = call(base, "flows", app.token, limit=1000)[1]
    two = call(base, "flows", app.token, limit=1000, cap=1)[1]
    assert one["total"] == st["summary"]["flows"] and two["total"] == st["other"]["flows"] != one["total"]
    assert {r[2] for r in two["rows"]} == {"10.9.9.9", "10.9.9.8", "10.9.9.7"}
    assert call(base, "hits", app.token, q="find:implant", cap=1)[1]["rows"][0][2] == "10.9.9.9"

    code, res = call(base, "shared", app.token, wait=1, limit=1000)
    assert code == 200 and res["state"] == "done" and res["total"] == len(res["rows"]) > 5
    assert res["score"]["host"] == [1, 7, 6]
    for kind, value, ca, cb, term in res["rows"]:
        assert call(base, "flows", app.token, q=term)[1]["total"] > 0, term
        assert call(base, "flows", app.token, q=term, cap=1)[1]["total"] > 0, term
    only = call(base, "shared", app.token, wait=1, kind="string", sort="value", desc=0)[1]
    assert {r[0] for r in only["rows"]} == {"string"} and [r[1].lower() for r in only["rows"]] == sorted(r[1].lower() for r in only["rows"])

    assert call(base, "close", app.token, post={})[1] == {"ok": True}
    st = call(base, "status", app.token)[1]
    assert st["other"] is None and st["loads"] == loads + 2 and st["summary"]["file"] == pa
    assert call(base, "shared", app.token)[1]["state"] == "none"
    call(base, "open", app.token, post={"path": pb})                              # without a slot it replaces the first
    assert wait_ready(app, base)["summary"]["file"] == pb
    call(base, "open", app.token, post={"path": pa})
    wait_ready(app, base)


# ---- as tools for an LLM client ------------------------------------------------------------------------


class Client:
    def __init__(self):
        self.server = mcp.Server("python")
        self.n = 0

    def rpc(self, method, params=None):
        self.n += 1
        msg = {"jsonrpc": "2.0", "id": self.n, "method": method}
        if params is not None:
            msg["params"] = params
        out = self.server.handle(json.loads(json.dumps(msg)))
        assert out["jsonrpc"] == "2.0" and out["id"] == self.n and ("result" in out) != ("error" in out)
        json.dumps(out)                                                           # everything can go on the wire
        return out

    def call(self, name, **args):
        res = self.rpc("tools/call", {"name": name, "arguments": args})["result"]
        assert res["content"][0]["type"] == "text"
        if res["isError"]:
            assert "structuredContent" not in res
            return {"error": res["content"][0]["text"]}
        if name != "filter_help":
            assert json.loads(res["content"][0]["text"]) == res["structuredContent"]
        return res["structuredContent"]


@pytest.fixture(scope="module")
def llm(pair, tmp_path_factory):
    engine.CACHE = str(tmp_path_factory.mktemp("mcpcache"))
    return Client(), pair[0].path, pair[1].path


def test_mcp_handshake_and_tool_list(llm):
    c, pa, pb = llm
    init = c.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})["result"]
    assert init["protocolVersion"] == "2025-06-18" and init["capabilities"] == {"tools": {}}
    assert init["serverInfo"]["name"] == "trawl" and "untrusted" in init["instructions"]
    assert c.rpc("initialize", {"protocolVersion": "2024-11-05"})["result"]["protocolVersion"] == "2024-11-05"
    assert c.rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == mcp.VERSIONS[0]
    assert c.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert c.rpc("ping")["result"] == {}
    tools = c.rpc("tools/list")["result"]["tools"]
    names = [t["name"] for t in tools]
    assert len(names) == len(set(names)) and {"open_capture", "summary", "flows", "hits", "packet", "stream", "items", "shared"} <= set(names)
    for t in tools:
        assert hasattr(c.server, t["name"]) and t["description"] and t["title"]
        assert t["inputSchema"]["type"] == "object" and set(t["inputSchema"]["required"]) <= set(t["inputSchema"]["properties"])
        assert t["annotations"]["readOnlyHint"] is True
    assert c.rpc("tools/call", {"name": "nope", "arguments": {}})["error"]["code"] == -32602
    assert c.rpc("resources/list")["error"]["code"] == -32601
    assert c.call("summary") == {"error": "no capture open: call open_capture first"}


def test_mcp_tools_answer(llm):
    c, pa, pb = llm
    got = c.call("open_capture", path=pa)
    assert got["file"] == pa and got["flows"] == 4 and got["packets"] > 20 and got["start"].endswith("Z")
    assert {"app": "http", "flows": 1, "bytes": got["protocols"][0]["bytes"]} in got["protocols"] or got["protocols"]
    assert c.call("summary") == got and "login" in got["flags"]

    flows = c.call("flows", filter="find:implant")
    assert flows["total"] == 1
    f = flows["flows"][0]
    assert (f["client"], f["server"], f["server_port"], f["name"], f["app"]) == ("10.0.0.5", "203.0.113.9", 80, "files.example", "http")
    assert f["transport"] == "TCP" and "ja3" not in f and isinstance(f["flags"], list)
    assert [x["id"] for x in c.call("flows", sort="time", ascending=True, limit=2)["flows"]] == [0, 1]
    assert c.call("flows", filter="port:abc") == {"error": "bad port: abc"}

    convs = c.call("conversations", filter="ip:203.0.113.9", sort="port")
    assert convs["total"] == 2 and [x["port"] for x in convs["conversations"]] == [8080, 80]
    assert convs["conversations"][1] == dict(convs["conversations"][1], client="10.0.0.5", server="203.0.113.9", flows=1,
                                             filter="client:10.0.0.5 server:203.0.113.9 dport:80 proto:tcp")
    assert c.call("flows", filter=convs["conversations"][0]["filter"])["total"] == 1

    groups = c.call("group", by="server", sort="flows")
    assert groups["total"] == 3 and groups["groups"][0] == dict(groups["groups"][0], value="203.0.113.9", flows=2, clients=2)
    assert c.call("group") == {"error": "missing argument: 'by'"}
    line = c.call("timeline", filter="port:25", bins=10)
    assert sum(line["all_bytes"]) == got["bytes"] and 0 < sum(line["matching_bytes"]) < got["bytes"]
    assert "matching_bytes" not in c.call("timeline")

    hits = c.call("hits", filter="find:implant")
    assert hits["total"] == 1 and hits["hits"][0]["match"] == "implant" and hits["hits"][0]["flow"] == f["id"] and not hits["more_exist"]
    split = c.call("hits", filter='text:"=%s" port:8080' % SECRET.decode())["hits"][0]
    assert split["continues_from_earlier_packets"] is True
    assert "content term" in c.call("hits", filter="port:80")["error"]
    frame = hits["hits"][0]["frame"]
    packets = c.call("packets", flow=f["id"])
    assert packets["total"] == 7 and packets["packets"][0]["from"] == "client" and "SYN" in packets["packets"][0]["info"]
    assert frame in [p["frame"] for p in packets["packets"]]
    pkt = c.call("packet", frame=frame, max_bytes=20)
    assert pkt["flow"] == f["id"] and len(pkt["hex"]) == 40 and pkt["hex_truncated"] and pkt["layers"][0]["field"] == "Ethernet"
    assert any(l["field"] == "IPv4" and {"field": "TTL", "value": "64"} in l["fields"] for l in pkt["layers"])
    assert c.call("packet", frame=10 ** 9) == {"error": "no such frame"} and c.call("packets", flow=99) == {"error": "no such flow"}

    stream = c.call("stream", flow=f["id"])
    assert [x["from"] for x in stream["chunks"]] == ["client", "server"] and stream["chunks"][0]["text"] == GET.decode().replace("\r", "")
    assert stream["bytes"] == len(GET) + 39 + len(SECRET) and not stream["truncated"] and stream["missing_bytes"] == 0
    assert c.call("stream", flow=f["id"], max_bytes=100)["truncated"]
    assert c.call("stream", flow=1)["chunks"][0]["text"].startswith("\\xde\\xad\\xbe\\xefbeacon")

    items = c.call("items", flow=f["id"])["items"]
    assert [i["kind"] for i in items][:1] == ["http"] and any(i["kind"] == "file" and i["size"] == len(SECRET) and "sha256" in i["fields"] for i in items)
    assert not any("data" in i for i in items)
    found = c.call("find_items", kind="login")
    assert found["complete"] and found["items"][0]["fields"] == {"user": "axel", "password": "hunter2"} and found["items"][0]["server"] == "203.0.113.25"
    assert c.call("find_items", filter="port:80", kind="login")["items"] == []

    # arguments outside what the schema allows are brought back inside it, or refused
    assert len(c.call("flows", limit=10 ** 9)["flows"]) == 4 and len(c.call("flows", limit=-3, offset=-9)["flows"]) == 1
    assert len(c.call("packet", frame=frame, max_bytes=10 ** 9)["hex"]) == 2 * pkt["captured"]
    assert "error" in c.call("flows", limit="many") and "error" in c.call("packets", flow="x") and "error" in c.call("group", by="nothing")
    assert c.rpc("tools/call", {"name": "flows", "arguments": [1]})["error"]["code"] == -32602

    help_ = c.call("filter_help")
    assert "find:" in help_["text"] and "server" in help_["group_by"] and "http" in help_["apps"]


def test_mcp_compares_two_captures(llm):
    c, pa, pb = llm
    assert "two captures" in c.call("shared")["error"] and "compare=true" in c.call("summary", capture="b")["error"]
    assert c.call("open_capture", path=pb, compare=True)["file"] == pb
    assert c.call("summary")["file"] == pa and c.call("summary", capture="b")["file"] == pb
    assert c.call("flows", capture="b", filter="find:implant")["flows"][0]["client"] == "10.9.9.9"
    got = c.call("shared", limit=200)
    assert got["by_kind"]["host"] == {"shared": 1, "in_a": 7, "in_b": 6} and got["total"] == len(got["shared"])
    for row in got["shared"]:
        assert c.call("flows", filter=row["filter"])["total"] and c.call("flows", filter=row["filter"], capture="b")["total"], row
    strings = c.call("shared", kind="string")["shared"]
    assert {"kind": "string", "value": "User-Agent: implant/1.0", "count_a": 1, "count_b": 1, "filter": 'text:"=User-Agent: implant/1.0"'} in strings
    assert "no such file" in c.call("open_capture", path="/nonexistent/x.pcap")["error"]
    assert c.call("summary")["file"] == pa                                        # a failed open leaves what was open


def test_mcp_over_a_pipe(pair):
    lines = [json.dumps(m) for m in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "summary", "arguments": {}}},
        {"jsonrpc": "2.0", "id": "three", "method": "tools/call", "params": {"name": "flows", "arguments": {"filter": 'find:"auth plain"'}}})]
    stdin = io.BytesIO("\n".join(lines + ["", "not json", "[1]", '{"jsonrpc":"2.0","id":4,"method":"ping"}']).encode() + b"\n")
    stdout = io.BytesIO()
    mcp.serve("python", None, pair[0].path, stdin, stdout)
    out = [json.loads(line) for line in stdout.getvalue().split(b"\n") if line]
    assert stdout.getvalue().endswith(b"\n") and [m.get("id") for m in out] == [1, 2, "three", None, None, 4]
    assert out[1]["result"]["structuredContent"]["flows"] == 4                    # the capture named on the command line
    assert out[2]["result"]["structuredContent"]["flows"][0]["server_port"] == 25
    assert out[3]["error"]["code"] == -32700 and out[4]["error"]["code"] == -32600 and out[5]["result"] == {}


def test_every_term_of_the_help_is_a_filter(pair):
    a, _, _ = pair
    terms = ('ip:10.0.0.0/8', 'ip:192.168.1.5', 'client:10.1.1.1', 'server:8.8.8.8', 'ip:10.1.*', 'port:443,80', 'port:8000-8100',
             'dport:443', 'sport:50000', 'port>1023', 'name:google', 'name:=www.google.com', 'name:*.example.com',
             'svc:HTTPS', 'proto:tcp', 'proto:udp', 'proto:icmp', 'cc:SE,DE', 'tls:1.2', 'tls<1.3', 'ja4:t13d1516h2_*',
             'bytes>1MB', 'up>10k', 'down<500', 'pkts>=100', 'dur>10m', 'period>30s', 't>120', 't:10:00-10:05',
             'tun:vxlan', 'tun:gre', 'tun:192.0.2.1', 'tid:5001', 'vlan:10', 'stream:12,15', 'find:"login failed"', 'text:"User-Agent"',
             'text:=Exact', 'hex:"de ad ?? ef"', 'hex:deadbeef', 'hex:"|16 03|GET|0d 0a|"', 'hex:"de [2-4] ef"',
             'bits:"1101xxxx 10101101"', 'b64:secret', 're:"/pass(word)?=\\w+/i"', 'text:"\\r\\n\\r\\n"', 'text:"\\x00\\x01"',
             'is:beacon -is:noise', 'app:tls tls<1.2 is:external', 'find:password app:http', '(port:22 or port:3389) bytes>1MB')
    for term in terms:
        assert term in mcp.FILTER_HELP, term
        a.match(term)
    for word in mcp.FILTER_HELP.split():
        if word.startswith("is:"):
            a.match(word)
    for key in ("ja3", "ja3s", "ja4s", "ja4h", "ja4x", "ja4t", "ja4ts", "ja4ssh", "hassh", "hasshs", "fp", "src", "dst"):
        assert key + ":" in mcp.FILTER_HELP
        a.match(key + ":x" if key not in ("src", "dst") else key + ":10.0.0.1")
