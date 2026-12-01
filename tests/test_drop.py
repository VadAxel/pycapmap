"""A capture dropped on the page: copied to the app, opened, and gone again when it is no longer shown."""

import http.client
import json
import os
import shutil
import socket
import threading
import time

import pytest

from py_func import engine, server
from py_func.server import App, serve
from tests import synth
from tests.test_server import call, wait_ready


@pytest.fixture()
def web(tmp_path):
    engine.CACHE = str(tmp_path / "cache")
    one, two = str(tmp_path / "one.pcap"), str(tmp_path / "two.pcap")
    synth.office_capture(one, packets=600, tail_hosts=5)
    synth.office_capture(two, packets=900, seed=3, tail_hosts=5)
    app = App("python", None, str(tmp_path))
    srv, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield app, url.split("/#")[0], open(one, "rb").read(), open(two, "rb").read(), tmp_path
    srv.shutdown()


def drop(base, token, name, data, slot=None, host=None, length=True):
    port = int(base.rsplit(":", 1)[1])
    con = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    headers = {"Content-Type": "application/octet-stream"}
    if token:
        headers["X-Trawl"] = token
    if host:
        headers["Host"] = host
    path = "/api/upload?name=%s%s" % (name, "&slot=%s" % slot if slot is not None else "")
    if length:
        con.request("POST", path, body=data, headers=headers)
    else:
        con.putrequest("POST", path)
        for k, v in headers.items():
            con.putheader(k, v)
        con.endheaders()
    res = con.getresponse()
    out = res.status, json.loads(res.read() or b"{}")
    con.close()
    return out


def copies():
    base = os.path.join(engine.CACHE, engine.DROPS)
    return sorted(os.path.join(base, d, f) for d in (os.listdir(base) if os.path.isdir(base) else ())
                  for f in os.listdir(os.path.join(base, d)))


def test_a_dropped_capture_is_opened(web):
    app, base, one, two, tmp = web
    assert drop(base, app.token, "my%20capture%20(1).pcap", one) == (200, {"ok": True})
    st = wait_ready(app, base)
    path = st["summary"]["file"]
    assert st["state"] == "ready" and not st["error"] and copies() == [path]
    assert os.path.basename(path) == "my_capture_1_.pcap" and open(path, "rb").read() == one
    assert os.stat(os.path.dirname(path)).st_mode & 0o777 == 0o700 and os.stat(engine.CACHE).st_mode & 0o777 == 0o700
    flows = call(base, "flows", app.token, limit=5)[1]
    assert flows["total"] == st["summary"]["flows"] > 10
    assert call(base, "packets", app.token, flow=flows["rows"][0][0])[1]["total"] > 0

    # a second one to compare with, then another first one: copies that are no longer shown are deleted
    assert drop(base, app.token, "two.pcap", two, slot=1)[0] == 200
    st = wait_ready(app, base)
    other = st["other"]["file"]
    assert st["summary"]["file"] == path and os.path.basename(other) == "two.pcap" and copies() == sorted([path, other])
    assert call(base, "shared", app.token, wait=1)[1]["state"] == "done"
    assert drop(base, app.token, "again.pcap", two)[0] == 200
    st = wait_ready(app, base)
    assert os.path.basename(st["summary"]["file"]) == "again.pcap" and not os.path.exists(path)
    assert copies() == sorted([st["summary"]["file"], other])
    assert call(base, "close", app.token, post={})[0] == 200 and copies() == [st["summary"]["file"]]
    # opening a file by path lets go of the dropped one too
    call(base, "open", app.token, post={"path": str(tmp / "one.pcap")})
    wait_ready(app, base)
    assert copies() == [] and os.path.isfile(str(tmp / "one.pcap"))


def test_names_cannot_leave_the_folder(web):
    app, base, one, two, tmp = web
    for name in ("..%2F..%2Fevil.pcap", "%2Fetc%2Fpasswd", "..", "a%5C..%5Cb.pcapng", ""):
        assert drop(base, app.token, name, one)[0] == 200
        st = wait_ready(app, base)
        path = st["summary"]["file"]
        root = os.path.join(os.path.realpath(engine.CACHE), engine.DROPS)
        assert os.path.dirname(os.path.dirname(os.path.realpath(path))) == root and "/" not in os.path.basename(path)
    assert sorted(os.path.basename(p) for p in copies()) == ["capture.pcap"]          # the last one; the earlier are gone
    assert not os.path.exists(str(tmp / "evil.pcap")) and not os.path.exists(str(tmp.parent / "evil.pcap"))


def test_what_is_refused(web, monkeypatch):
    app, base, one, two, tmp = web
    assert drop(base, None, "x.pcap", one)[0] == 403 and drop(base, "wrong", "x.pcap", one)[0] == 403
    assert drop(base, app.token, "x.pcap", one, host="evil.example")[0] == 403
    assert drop(base, app.token, "x.pcap", b"", length=False)[0] == 411
    assert drop(base, app.token, "x.pcap", b"")[0] == 400
    assert copies() == [] and call(base, "status", app.token)[1]["state"] == "idle"
    assert call(base, "room", app.token, size=len(one)) == (200, {"ok": True})         # what the page asks first
    monkeypatch.setattr(server, "DROP_SPARE", 1 << 62)
    code, res = drop(base, app.token, "x.pcap", one)
    assert code == 400 and "disk space" in res["error"] and copies() == []
    assert call(base, "room", app.token, size=len(one))[0] == 400 and call(base, "room", None, size=1)[0] == 403
    monkeypatch.undo()

    # something that is no capture: said so, and not kept
    assert drop(base, app.token, "notes.pcap", b"this is not a capture at all")[0] == 200
    st = wait_ready(app, base)
    assert st["state"] == "idle" and st["error"] and copies() == []

    # a file that does not arrive whole
    port = int(base.rsplit(":", 1)[1])
    sock = socket.create_connection(("127.0.0.1", port))
    sock.sendall(b"POST /api/upload?name=cut.pcap HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Trawl: %s\r\nContent-Length: %d\r\n\r\n"
                 % (app.token.encode(), len(one)) + one[:100])
    sock.shutdown(socket.SHUT_WR)
    sock.settimeout(5)
    try:
        answer = sock.recv(4096)
    except OSError:
        answer = b""
    sock.close()
    assert b" 200 " not in answer
    for _ in range(100):
        if not copies():
            break
        time.sleep(0.02)
    assert copies() == [] and call(base, "status", app.token)[1]["state"] == "idle"
    assert call(base, "flows", app.token)[0] == 400                                    # still nothing open, still answering


def test_nothing_stays_behind(web):
    app, base, one, two, tmp = web
    drop(base, app.token, "one.pcap", one)
    wait_ready(app, base)
    kept = copies()
    assert len(kept) == 1
    app.close()                                                                         # the app ends
    assert copies() == []

    stale = engine.drop_path("old.pcap")                                               # left by a run that was killed
    fresh = engine.drop_path("new.pcap")
    for p in (stale, fresh):
        open(p, "wb").write(one)
    long_ago = time.time() - engine.DROP_AGE - 60
    os.utime(os.path.dirname(stale), (long_ago, long_ago))
    other = os.path.join(engine.CACHE, engine.DROPS, "not-ours")
    os.makedirs(other)
    engine.prune()
    assert copies() == [fresh] and os.path.isdir(other)
    engine.forget(str(tmp / "one.pcap"))                                               # not a copy of ours: untouched
    assert os.path.isfile(str(tmp / "one.pcap"))
    old_lens, new_lens, odd = (os.path.join(engine.CACHE, n) for n in ("lens-abc12345", "lens-xyz98765", "lens-mine_too"))
    for folder in (old_lens, new_lens, odd):                                            # work folders of a killed lens pass
        os.makedirs(folder)
        open(os.path.join(folder, "flags.u32"), "wb").close()
    open(os.path.join(odd, "notes.txt"), "w").close()                                  # something else lives here: not ours
    os.utime(old_lens, (long_ago, long_ago))
    engine.prune()
    assert not os.path.exists(old_lens) and os.path.isdir(new_lens) and os.path.isdir(odd) and copies() == [fresh]
    engine.clear()
    assert not os.path.exists(fresh) and os.path.isdir(other)                          # only what the app made
    assert not os.path.exists(new_lens) and os.path.isfile(os.path.join(odd, "notes.txt"))
    shutil.rmtree(odd)                                                                 # the cache folder is shared with later tests
