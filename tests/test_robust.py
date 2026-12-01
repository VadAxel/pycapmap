"""Things that went wrong once: the cache, damaged archives, requests nobody should be able to make."""

import gzip
import http.client
import json
import os
import threading
import time

import pytest

from py_func import engine, server
from py_func.server import App, serve
from py_func.store import Store
from tests import synth


@pytest.fixture()
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "CACHE", str(tmp_path / "cache"))
    return str(tmp_path / "cache")


def capture(tmp_path, packets=3000):
    path = str(tmp_path / "office.pcap")
    synth.office_capture(path, packets=packets)
    return path


def test_cache_only_touches_what_it_wrote(tmp_path, cache):
    """TRAWL_CACHE may point at a folder that holds other things."""
    os.makedirs(os.path.join(cache, "my_project"))
    os.makedirs(os.path.join(cache, "0123456789abcdef0123"))                  # looks like ours by name only
    with open(os.path.join(cache, "0123456789abcdef0123", "thesis.docx"), "w") as fh:
        fh.write("x")
    with open(os.path.join(cache, "notes.txt"), "w") as fh:
        fh.write("x")
    old = time.time() - 7200
    for name in os.listdir(cache):
        os.utime(os.path.join(cache, name), (old, old))
    path = capture(tmp_path)
    out, _ = engine.prepare(path, engine="python")
    stale = os.path.join(cache, "f" * 20)
    os.makedirs(stale)                                                         # an unfinished scan from long ago
    os.utime(stale, (old, old))
    engine.prune()
    assert sorted(os.listdir(cache)) == sorted(["my_project", "0123456789abcdef0123", "notes.txt", os.path.basename(out)])
    engine.clear()
    assert sorted(os.listdir(cache)) == ["0123456789abcdef0123", "my_project", "notes.txt"]
    assert os.path.isfile(os.path.join(cache, "0123456789abcdef0123", "thesis.docx"))


def test_a_scan_appears_whole_or_not_at_all(tmp_path, cache):
    path = capture(tmp_path)
    seen = []

    def progress(stage, done, total, packets):
        seen.append(sorted(n for n in os.listdir(cache) if ".tmp-" not in n))

    out, _ = engine.prepare(path, progress, engine="python")
    assert seen and all(names == [] for names in seen)                         # nothing under the final name while it ran
    assert os.listdir(cache) == [os.path.basename(out)] and os.path.isfile(os.path.join(out, "done"))
    with pytest.raises(engine.Cancelled):
        engine.prepare(capture(tmp_path, 3100), cancel=lambda: True, engine="python")
    assert os.listdir(cache) == [os.path.basename(out)]                        # a cancelled scan leaves nothing
    os.remove(os.path.join(out, "flow_pk.u32"))                                # a finished scan that lost a piece
    with pytest.raises(FileNotFoundError):
        Store(out)


def test_damaged_archives_give_what_they_hold(tmp_path, cache):
    path = capture(tmp_path, 20000)
    raw = gzip.compress(open(path, "rb").read(), 1)
    whole = engine_meta(engine.prepare(path, engine="python")[0])
    for name, blob in (("cut.pcap.gz", raw[:int(len(raw) * 0.6)]), ("crc.pcap.gz", raw[:-8] + bytes(8)),
                       ("tail.pcap.gz", raw + b"garbage after the end" * 10)):
        p = str(tmp_path / name)
        with open(p, "wb") as fh:
            fh.write(blob)
        out, plain = engine.prepare(p, engine="python")
        m = engine_meta(out)
        assert m["warnings"][0].startswith("compressed file damaged after"), (name, m["warnings"])
        share = 0.5 if name.startswith("cut") else 0.97
        assert whole["packets"] * share <= m["packets"] <= whole["packets"], (name, m["packets"])
    with open(str(tmp_path / "junk.gz"), "wb") as fh:
        fh.write(b"\x1f\x8b" + b"not gzip at all" * 20)
    with pytest.raises(engine.CaptureError):
        engine.prepare(str(tmp_path / "junk.gz"), engine="python")


def engine_meta(out):
    with open(os.path.join(out, "meta.json")) as fh:
        return json.load(fh)


@pytest.fixture()
def live(tmp_path, cache):
    path = capture(tmp_path, 4000)
    app = App("python", None, str(tmp_path))
    srv, url = serve(app, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    app.open(path)
    for _ in range(400):
        if app.state != "loading":
            break
        time.sleep(0.02)
    assert app.state == "ready" and not app.error
    yield app, srv.server_address[1], path
    srv.shutdown()


def raw(port, method, target, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
    for k, v in (headers or {"Host": "127.0.0.1"}).items():
        conn.putheader(k, v)
    conn.endheaders(body)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r.status, data


def test_requests_from_outside_get_an_answer_and_nothing_else(live):
    app, port, _ = live
    ok = {"Host": "127.0.0.1", "X-Trawl": app.token}
    assert raw(port, "GET", "/api/status", ok)[0] == 200
    assert raw(port, "GET", "/api/status", {"Host": "127.0.0.1", "X-Trawl": "t\xe9st"})[0] == 403
    assert raw(port, "GET", "/api/status", {"Host": "evil.example", "X-Trawl": app.token})[0] == 403
    assert raw(port, "GET", "http://[::1", ok)[0] == 400
    deep = b"[" * 60000
    assert raw(port, "POST", "/api/cancel", {"Host": "127.0.0.1", "Content-Length": str(len(deep))}, deep)[0] == 403
    assert raw(port, "POST", "/api/wide_cancel", dict(ok, **{"Content-Length": str(len(deep))}), deep)[0] == 200
    assert raw(port, "POST", "/api/wide_cancel", dict(ok, **{"Content-Length": "-1"}))[0] == 200     # does not wait for a body
    assert raw(port, "GET", "/api/status", {"Host": "[::1]", "X-Trawl": app.token})[0] == 200
    for q in ("flow:%C2%B2", "flow:" + "9" * 5000, "(" * 400 + "port:1" + ")" * 400, "-%20" * 2000 + "port:1", "t%3E10:00:00:00"):
        assert raw(port, "GET", "/api/flows?q=" + q, ok)[0] == 400, q[:30]
    long_or = "%20or%20".join("port:%d" % p for p in range(300))
    assert raw(port, "GET", "/api/flows?q=" + long_or, ok)[0] == 200
    flow = json.loads(raw(port, "GET", "/api/flows?q=pkts>3&limit=1", ok)[1])["rows"][0][0]
    want = json.loads(raw(port, "GET", "/api/packets?flow=%d&limit=3" % flow, ok)[1])
    for off in (-1, -3, -100000):
        assert json.loads(raw(port, "GET", "/api/packets?flow=%d&offset=%d&limit=3" % (flow, off), ok)[1]) == want
    assert json.loads(raw(port, "GET", "/api/status", ok)[1])["state"] == "ready"


def test_opening_while_loading_and_switching_under_requests(live, tmp_path):
    app, port, path = live
    other = str(tmp_path / "other.pcap")
    synth.office_capture(other, packets=2500, seed=3)
    errors = []
    stop = threading.Event()

    def hammer():
        while not stop.is_set():
            try:
                s = app.session
                rows = app.api("flows", {"limit": "5"})["rows"]
                app.api("packets", {"flow": str(rows[0][0])})
                app.api("stream", {"flow": str(rows[0][0])})
                app.api("items", {"flow": str(rows[0][0])})
                assert s.reader is not None
            except server.FilterError:
                pass
            except Exception as exc:                                           # a 500 for the page
                errors.append(repr(exc))

    threads = [threading.Thread(target=hammer) for _ in range(4)]
    for t in threads:
        t.start()
    loads = app.loads
    for target in (other, path, other, path):
        app.open(target)
        app.open(target)                                                       # a second ask while loading is not lost
        for _ in range(600):
            if app.state != "loading":
                break
            time.sleep(0.01)
        assert app.state == "ready" and app.session.path == target, (app.state, app.error)
    stop.set()
    for t in threads:
        t.join()
    assert not errors, errors[:3]
    assert app.loads > loads


def test_ipv6_listen(cache):
    try:
        srv, url = serve(App("python"), "::1", 0)
    except OSError:
        pytest.skip("no IPv6 loopback here")
    assert url.startswith("http://[::1]:")
    srv.server_close()
