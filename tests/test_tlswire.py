"""TLS decryption in the app: key logs from a file, a drop, the command line and the capture itself; what the
stream tab, the items and the tools then show."""

import io
import json
import os
import ssl
import struct
import threading

import pytest

from py_func import engine, extract, mcp, tlsdec
from py_func.server import App, serve
from tests.synth import CaptureWriter
from tests.test_drop import drop
from tests.test_extract import Conn
from tests.test_server import call, wait_ready
from tests.test_streams import fetch
from tests import test_tlsdec
from tests.test_tlsdec import BIG, H2_CLIENT, H2_SERVER, REQUEST, connect

pki = test_tlsdec.pki                                        # the fixture that makes the certificates

BEFORE = [(1, b"220 mail.example ESMTP\r\n"), (0, b"EHLO laptop\r\n"), (1, b"250-mail.example\r\n250 STARTTLS\r\n"),
          (0, b"STARTTLS\r\n"), (1, b"220 go ahead\r\n")]


def write(w, peer, client, port, t, before=()):
    conn = Conn(w, client, "203.0.113.9", 40000 + port % 1000, port, t=t, mss=1400)
    for side, data in before:
        conn.say(side, data)
    at = [0, 0]
    for side, n in peer.order:
        conn.say(side, bytes(peer.raw[side][at[side]:at[side] + n]))
        at[side] += n
    conn.close()


@pytest.fixture(scope="module")
def world(pki, tmp_path_factory):
    folder = tmp_path_factory.mktemp("tlswire")
    logs = {}
    peers = {}
    for name, kw, port in (("web13", {}, 443), ("web12", {"hi": ssl.TLSVersion.TLSv1_2}, 8443), ("mail", {}, 25),
                           ("nokeys", {}, 9443)):
        logs[name] = str(folder / (name + ".keys"))
        peer = connect(pki, log=logs[name], **kw)
        if name == "mail":
            peer.say(0, b"EHLO again\r\n").say(1, b"250 ok\r\n").say(0, b"AUTH PLAIN AGF4ZWwAaHVudGVyMg==\r\n").say(1, b"235 ok\r\n")
        else:
            peer.talk()
        peers[name] = peer
    path = str(folder / "c.pcap")
    w = CaptureWriter(path)
    write(w, peers["web13"], "10.0.0.5", 443, 1000.0)
    write(w, peers["web12"], "10.0.0.6", 8443, 1100.0)
    write(w, peers["mail"], "10.0.0.7", 25, 1200.0, BEFORE)
    write(w, peers["nokeys"], "10.0.0.8", 9443, 1300.0)
    w.close()
    keylog = str(folder / "sslkeylog.log")                                 # all but the last session
    with open(keylog, "wb") as out:
        out.write(b"# SSL/TLS secrets log file\n")
        for name in ("web13", "web12", "mail"):
            out.write(open(logs[name], "rb").read())
    return path, keylog, folder, peers


@pytest.fixture()
def web(world, tmp_path):
    path, keylog, folder, peers = world
    engine.CACHE = str(tmp_path / "cache")
    app = App("python", None, str(folder))
    server, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = url.split("/#")[0]
    call(base, "open", app.token, post={"path": path})
    wait_ready(app, base)
    yield app, base
    server.shutdown()


def flow(base, token, port):
    return call(base, "flows", token, q="dport:%d" % port)[1]["rows"][0][0]


def kinds(items):
    return [i["kind"] for i in items]


def test_without_keys_tls_stays_closed(web, world):
    app, base = web
    assert call(base, "status", app.token)[1]["summary"]["keys"] == 0
    f = flow(base, app.token, 443)
    st = call(base, "stream", app.token, flow=f)[1]
    assert "tls" not in st and bytes.fromhex(st["chunks"][0][1])[:1] == b"\x16"
    items = call(base, "items", app.token, flow=f)[1]["items"]
    assert set(kinds(items)) == {"tls"} and not any(i["text"] == "decrypted" for i in items)       # TLS 1.3: not even a certificate


def test_a_key_log_opens_the_sessions_it_has_keys_for(web, world):
    app, base = web
    path, keylog, folder, peers = world
    assert {e["name"] for e in call(base, "ls", app.token, dir=str(folder))[1]["entries"]} >= {"c.pcap", "sslkeylog.log"}
    loads = app.loads
    code, res = call(base, "open", app.token, post={"path": keylog})        # opened like a capture: taken as keys
    assert code == 200 and res == {"ok": True, "keys": 3}
    st = call(base, "status", app.token)[1]
    assert st["summary"]["keys"] == 3 and st["summary"]["file"] == path and st["loads"] == loads and st["state"] == "ready"

    for port, version in ((443, "TLS 1.3"), (8443, "TLS 1.2")):
        f = flow(base, app.token, port)
        st = call(base, "stream", app.token, flow=f)[1]
        assert st["tls"]["ok"] and st["tls"]["version"] == version and not st["tls"]["why"]
        said = [(not c[0], bytes.fromhex(c[1])) for c in st["chunks"]]
        assert said[0] == (0, REQUEST) and said[1][1].startswith(b"HTTP/1.1 200 OK") and said[-1] == (1, b"bye")
        assert b"".join(d for s, d in said if s == 1) == b"HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n" + BIG + b"bye"
        raw = call(base, "stream", app.token, flow=f, raw=1)[1]
        assert bytes.fromhex(raw["chunks"][0][1])[:1] == b"\x16" and raw["tls"]["raw"] and not raw["tls"]["ok"]
        assert fetch(base, app.token, "raw", flow=f, side=0)[1] == REQUEST + b"thanks"
        assert fetch(base, app.token, "raw", flow=f, side=0, raw=1)[1][:1] == b"\x16"

        items = call(base, "items", app.token, flow=f)[1]["items"]
        note = next(i for i in items if i["kind"] == "tls" and i["text"] == "decrypted")
        assert version in note["info"] and ["sni", "example.test"] in note["fields"]
        got = next(i for i in items if i["kind"] == "http")
        assert got["text"] == "GET https://example.test/secret.txt" and "200" in got["info"]
        saved = next(i for i in items if i["kind"] == "file")
        assert saved["name"] == "secret.txt" and saved["size"] == len(BIG) and ["url", "https://example.test/secret.txt"] in saved["fields"]
        n = items.index(saved)
        assert fetch(base, app.token, "item", flow=f, n=n)[1] == BIG
        certs = [i for i in items if i["kind"] == "cert"]
        assert len(certs) == 1 and certs[0]["text"] == "example.test"       # also for TLS 1.3, where it travels encrypted

    f = flow(base, app.token, 9443)                                          # keys are there, but not for this one
    st = call(base, "stream", app.token, flow=f)[1]
    assert not st["tls"]["ok"] and st["tls"]["why"] == "no keys for this session" and bytes.fromhex(st["chunks"][0][1])[:1] == b"\x16"
    items = call(base, "items", app.token, flow=f)[1]["items"]
    assert items[-1]["kind"] == "note" and items[-1]["text"] == "not decrypted" and "decrypted" not in [i["text"] for i in items[:-1]]


def test_a_session_that_turns_to_tls(web, world):
    app, base = web
    path, keylog, folder, peers = world
    f = flow(base, app.token, 25)
    before = call(base, "items", app.token, flow=f)[1]["items"]
    assert "login" not in kinds(before)
    assert call(base, "open", app.token, post={"path": keylog})[1]["keys"] == 3
    items = call(base, "items", app.token, flow=f)[1]["items"]                # read again: the cache of items was dropped
    assert items[0]["text"] == "decrypted" and "login" in kinds(items)
    who = next(i for i in items if i["kind"] == "login")
    assert ["user", "axel"] in who["fields"] and ["password", "hunter2"] in who["fields"]
    st = call(base, "stream", app.token, flow=f)[1]
    said = [(not c[0], bytes.fromhex(c[1])) for c in st["chunks"]]
    assert said[:5] == BEFORE and said[5:] == peers["mail"].said and st["tls"]["ok"]


def test_a_dropped_key_log_and_the_command_line(web, world, tmp_path):
    app, base = web
    path, keylog, folder, peers = world
    code, res = drop(base, app.token, "keys.txt", open(keylog, "rb").read())
    assert code == 200 and res == {"ok": True, "keys": 3}
    assert not os.path.isdir(os.path.join(engine.CACHE, engine.DROPS)) or not any(
        os.listdir(os.path.join(engine.CACHE, engine.DROPS, d)) for d in os.listdir(os.path.join(engine.CACHE, engine.DROPS)))
    st = call(base, "status", app.token)[1]
    assert st["state"] == "ready" and st["summary"]["file"] == path and st["summary"]["keys"] == 3
    assert call(base, "stream", app.token, flow=flow(base, app.token, 443))[1]["tls"]["ok"]

    other = App("python", None, str(folder))                                 # --keylog: before any capture is open
    assert other.add_keys(keylog) == 0
    other.open(path)
    other.worker.join(20)
    assert len(other.session.keys) == 3 and other.status()["summary"]["keys"] == 3
    assert not App.is_keylog(path) and App.is_keylog(keylog) and not App.is_keylog(str(tmp_path / "missing"))
    text = tmp_path / "notes.txt"
    text.write_text("CLIENT_RANDOM is a label in key logs, this is not one\n")
    assert not App.is_keylog(str(text))


def test_keys_inside_a_pcapng(world, tmp_path):
    path, keylog, folder, peers = world
    cap = str(tmp_path / "with-keys.pcapng")
    w = CaptureWriter(cap, fmt="pcapng")
    write(w, peers["web13"], "10.0.0.5", 443, 1000.0)
    w.close()
    secrets = open(keylog, "rb").read()
    body = struct.pack("<II", 0x544C534B, len(secrets)) + secrets + bytes(-len(secrets) & 3)
    with open(cap, "ab") as fh:                                              # a decryption secrets block, as Wireshark embeds it
        fh.write(struct.pack("<II", 10, len(body) + 12) + body + struct.pack("<I", len(body) + 12))
    engine.CACHE = str(tmp_path / "cache")
    app = App("python")
    app.open(cap)
    app.worker.join(20)
    s = app.session
    assert s is not None and not app.error and len(s.keys) == 3 and s.meta["packets"] > 10
    got, _ = extract.items(s, s.reader, s.match("port:443")[0])
    assert "decrypted" in [i["text"] for i in got] and any(i["kind"] == "file" and i["data"] == BIG for i in got)


def test_http2_items():
    class Ctx:
        name, server = "", "127.0.0.1"
    items = extract.h2(tlsdec.h2_messages(H2_CLIENT, H2_SERVER), Ctx())
    texts = [(i["kind"], i["text"]) for i in items]
    assert texts[0] == ("http", "GET https://127.0.0.1:55520/index.html") and "200 " in items[0]["info"]
    assert ("file", "index.html") in texts and ("form", "https://127.0.0.1:55520/index.html?form=1") in texts
    assert ("http", "GET https://127.0.0.1:55520/missing") in texts
    form = next(i for i in items if i["kind"] == "form")
    assert form["fields"] == [["name", "axel"], ["word", "hunter2"]]
    page = next(i for i in items if i["kind"] == "file" and i["text"] == "index.html")
    assert page["data"] == b"<html>hello over h2</html>\n" and ["url", "https://127.0.0.1:55520/index.html"] in page["fields"]
    assert ["> user-agent", "pycapmap-test/1.0"] in items[0]["fields"] and ["< :status", "200"] in items[0]["fields"]


def test_mcp_with_a_key_log(world, tmp_path):
    path, keylog, folder, peers = world
    engine.CACHE = str(tmp_path / "cache")
    srv = mcp.Server("python")

    def tool(name, **args):
        out = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})["result"]
        return out["content"][0]["text"] if out["isError"] else out["structuredContent"]

    assert "not a TLS key log" in tool("open_capture", path=path, keylog=path)
    got = tool("open_capture", path=path, keylog=keylog)
    assert got["tls_keys"] == 3 and got["flows"] == 4
    f = tool("flows", filter="dport:443")["flows"][0]["id"]
    st = tool("stream", flow=f, max_bytes=200)
    assert st["tls"] == "decrypted (TLS 1.3)" and st["chunks"][0] == {"from": "client", "bytes": len(REQUEST), "text": REQUEST.decode().replace("\r", "")}
    assert st["bytes"] == 200 and st["truncated"]
    assert tool("stream", flow=tool("flows", filter="dport:9443")["flows"][0]["id"])["tls"] == "not decrypted: no keys for this session"
    found = tool("find_items", kind="file")
    assert sorted(i["text"] for i in found["items"]) == ["secret.txt", "secret.txt"] and all(i["size"] == len(BIG) for i in found["items"])
    out = io.BytesIO()
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "summary", "arguments": {}}})]
    mcp.serve("python", None, path, io.BytesIO("\n".join(lines).encode() + b"\n"), out, keylog=keylog)
    assert json.loads(out.getvalue())["result"]["structuredContent"]["tls_keys"] == 3
