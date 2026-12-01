"""The local app over real HTTP: token, host check, queries, opening files."""

import json
import os
import threading
import time
import urllib.error
import urllib.request

import pytest

from py_func import engine
from py_func.server import App, serve
from tests import synth


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    folder = tmp_path_factory.mktemp("srv")
    engine.CACHE = str(folder / "cache")
    path = str(folder / "office.pcap")
    synth.office_capture(path, packets=4000, tail_hosts=40)
    gz = str(folder / "office.pcap.gz")
    import gzip
    with open(path, "rb") as src, gzip.open(gz, "wb") as dst:
        dst.write(src.read())
    (folder / "junk.pcap").write_bytes(b"not a capture at all")
    a = App("python", None, str(folder))
    server, url = serve(a, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = url.split("/#")[0]
    yield a, base, path, gz, str(folder)
    server.shutdown()


def call(base, name, token, post=None, host=None, **params):
    qs = "&".join("%s=%s" % (k, urllib.request.quote(str(v))) for k, v in params.items())
    req = urllib.request.Request(base + "/api/" + name + ("?" + qs if qs else ""),
                                 data=json.dumps(post).encode() if post is not None else None)
    if token:
        req.add_header("X-Trawl", token)
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait_ready(a, base):
    for _ in range(300):
        st = call(base, "status", a.token)[1]
        if st["state"] != "loading":
            return st
        time.sleep(0.05)
    raise AssertionError("still loading")


def test_static_files_and_headers(app):
    a, base, *_ = app
    with urllib.request.urlopen(base + "/") as r:
        page = r.read().decode()
        assert "Content-Security-Policy" in r.headers and "<script src=\"app.js\">" in page
        assert a.token not in page
    for name in ("app.js", "app.css"):
        assert urllib.request.urlopen(base + "/" + name).status == 200
    assert call(base, "../../../etc/passwd", a.token)[0] in (400, 404)
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(base + "/../server.py")


def test_token_and_host_are_required(app):
    a, base, *_ = app
    assert call(base, "status", None)[0] == 403
    assert call(base, "status", "wrong")[0] == 403
    assert call(base, "status", a.token, host="evil.example")[0] == 403      # DNS rebinding
    assert call(base, "status", a.token)[0] == 200


def test_open_query_and_reopen_from_cache(app):
    a, base, path, gz, folder = app
    assert call(base, "flows", a.token)[0] == 400                            # nothing open yet
    ls = call(base, "ls", a.token, dir=folder)[1]
    assert {e["name"] for e in ls["entries"]} >= {"office.pcap", "office.pcap.gz", "junk.pcap"}
    assert call(base, "open", a.token, post={"path": path})[0] == 200
    st = wait_ready(a, base)
    assert st["state"] == "ready" and st["summary"]["packets"] > 4000 and st["summary"]["engine"] == "python"
    flows = call(base, "flows", a.token, q="-is:noise port:443", limit=5)[1]
    assert flows["total"] > 10 and len(flows["rows"]) == 5 and flows["rows"][0][5] == 443
    assert call(base, "flows", a.token, q="bogus:1")[0] == 400
    assert call(base, "groups", a.token, by="ja4")[1]["rows"]
    assert call(base, "graph", a.token, nodes=10)[1]["nodes"]
    assert call(base, "timeline", a.token, q="port:443", bins=50)[1]["match"]
    assert call(base, "totals", a.token)[1]["packets"] == st["summary"]["packets"]
    fid = flows["rows"][0][0]
    pk = call(base, "packets", a.token, flow=fid)[1]
    assert pk["total"] >= 5
    assert call(base, "packet", a.token, n=pk["rows"][0][0])[1]["tree"][0][0] == "Ethernet"
    assert call(base, "stream", a.token, flow=fid)[1]["bytes"] > 0
    assert call(base, "packet", a.token, n=10 ** 9)[0] == 400 and call(base, "packets", a.token, flow=-1)[0] == 400
    t = time.perf_counter()
    call(base, "open", a.token, post={"path": path})
    assert wait_ready(a, base)["state"] == "ready" and time.perf_counter() - t < 2.0      # cached scan


def test_compressed_and_bad_files(app):
    a, base, path, gz, folder = app
    call(base, "open", a.token, post={"path": gz})
    st = wait_ready(a, base)
    assert st["state"] == "ready" and st["summary"]["file"].endswith(".gz") and not st["error"]
    assert call(base, "packets", a.token, flow=0)[1]["rows"]                  # packets come from the unpacked copy
    call(base, "open", a.token, post={"path": folder + "/junk.pcap"})
    st = wait_ready(a, base)
    assert st["state"] == "ready" and "not a pcap" in st["error"]            # the previous capture stays open
    call(base, "open", a.token, post={"path": folder + "/missing.pcap"})
    assert "no such file" in wait_ready(a, base)["error"]


def test_command_line(tmp_path, capsys):
    from py_func.cli import main
    assert main([str(tmp_path / "missing.pcap")]) == 2
    assert "no such file" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["--version"])


def test_engine_layer_with_the_core_if_built(tmp_path):
    """engine.prepare(): Rust core when present, cache reuse, cancel, clean-up after a bad file."""
    from py_func.engine_py import Cancelled, CaptureError
    from py_func.store import Store
    engine.CACHE = str(tmp_path / "cache")
    path = str(tmp_path / "c.pcap")
    w = synth.office_capture(path, packets=3000)
    seen = []
    out, plain = engine.prepare(path, lambda *a: seen.append(a))
    meta = Store(out).meta
    assert plain == path and meta["packets"] == w.packets and seen and seen[-1][1] == seen[-1][2]
    assert meta["engine"] == ("rust" if engine.core_path() else "python")
    assert engine.prepare(path, lambda *a: pytest.fail("rescanned a cached capture"))[0] == out
    with pytest.raises(Cancelled):
        engine.prepare(str(tmp_path / "c.pcap"), None, lambda: True, "python", 123)      # other settings, same file
    (tmp_path / "junk.pcap").write_bytes(b"junk junk junk junk junk junk")
    with pytest.raises(CaptureError):
        engine.prepare(str(tmp_path / "junk.pcap"))
    assert len(os.listdir(engine.CACHE)) == 1                         # only the good scan is kept
    engine.prune()
    assert len(os.listdir(engine.CACHE)) == 1                         # still valid: kept
    with open(path, "ab") as fh:                                      # the capture changed: its scan is stale
        fh.write(b"\0" * 16)
    engine.prune()
    assert os.listdir(engine.CACHE) == []
    engine.prepare(path)
    os.remove(path)                                                   # the capture is gone
    engine.prune()
    assert os.listdir(engine.CACHE) == []


def test_unexpected_errors_do_not_hang_or_drop(app, monkeypatch):
    a, base, path, gz, folder = app
    from py_func import server
    call(base, "open", a.token, post={"path": path})
    assert wait_ready(a, base)["state"] == "ready"
    monkeypatch.setattr(server, "Store", lambda folder: (_ for _ in ()).throw(KeyError("flows")))
    call(base, "open", a.token, post={"path": gz})
    st = wait_ready(a, base)                                           # not stuck on "loading"
    assert st["state"] == "ready" and "KeyError" in st["error"]
    monkeypatch.undo()
    monkeypatch.setattr(a.session, "totals", lambda q="": (_ for _ in ()).throw(AttributeError("boom")))
    code, body = call(base, "totals", a.token)
    assert code == 500 and "AttributeError: boom" in body["error"]     # a message, not a dropped connection
    assert call(base, "flows", a.token, q="t:ab:cd")[0] == 400


def test_cache_is_private(tmp_path):
    import stat
    engine.CACHE = str(tmp_path / "cache")
    os.makedirs(engine.CACHE, mode=0o755)
    path = str(tmp_path / "c.pcap")
    synth.office_capture(path, packets=600, scan_ports=10, sweep_hosts=10)
    out, _ = engine.prepare(path)
    assert stat.S_IMODE(os.stat(engine.CACHE).st_mode) == 0o700 and stat.S_IMODE(os.stat(out).st_mode) == 0o700
    os.chmod(engine.CACHE, 0o755)                                      # an older cache: fixed on reuse too
    engine.prepare(path)
    assert stat.S_IMODE(os.stat(engine.CACHE).st_mode) == 0o700


def test_items_of_a_session_and_saving_one(app):
    a, base, path, gz, folder = app
    call(base, "open", a.token, post={"path": path})
    wait_ready(a, base)
    flow = call(base, "flows", a.token, q="is:selfsigned", limit=1)[1]["rows"][0][0]
    code, res = call(base, "items", a.token, flow=flow)
    assert code == 200 and not res["lost"]
    kinds = [i["kind"] for i in res["items"]]
    assert kinds[:3] == ["tls", "tls", "cert"]
    cert = res["items"][2]
    assert cert["save"] and cert["name"].endswith(".pem") and "self-signed" in cert["info"] and "data" not in cert
    req = urllib.request.Request("%s/api/item?flow=%d&n=2" % (base, flow), headers={"X-Trawl": a.token})
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read()
        assert r.headers["Content-Type"] == "application/octet-stream"
        assert r.headers["Content-Disposition"] == 'attachment; filename="%s"' % cert["name"]
        assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert body.startswith(b"-----BEGIN CERTIFICATE-----") and len(body) == cert["size"]
    assert call(base, "item", a.token, flow=flow, n=0)[0] == 400              # a hello has nothing to save
    assert call(base, "item", a.token, flow=flow, n=99)[0] == 400
    assert call(base, "items", a.token, flow=10 ** 9)[0] == 400
    assert call(base, "items", None, flow=flow)[0] == 403


def test_items_of_the_whole_filter(app, monkeypatch):
    from py_func import server
    a, base, path, gz, folder = app
    call(base, "open", a.token, post={"path": path})
    wait_ready(a, base)

    def done(**kw):
        for _ in range(400):
            code, res = call(base, "wide", a.token, **kw)
            assert code == 200
            if res["state"] != "run":
                return res
            time.sleep(0.02)
        raise AssertionError("still running")

    res = done(q="is:selfsigned", sort="kind", desc=0)
    assert res["state"] == "done" and res["total"] > 0 and res["rows"][0][0] == "cert"
    flows = {r[3] for r in res["rows"]}
    assert flows <= set(call(base, "flows", a.token, q="is:selfsigned", limit=1000)[1]["rows"][i][0]
                        for i in range(len(flows)))
    assert done(q="is:selfsigned", sort="kind", desc=1)["rows"][0][0] == "tls"       # sorted again, not read again
    assert done(q="app:dns")["flows"] == 0                                            # nothing worth a wide look
    monkeypatch.setattr(server, "WIDE_PACKETS", 10)
    res = call(base, "wide", a.token, q="app:http")[1]
    assert res["state"] == "ask" and res["flows"] > 0 and res["packets"] > 10 and res["rows"] == []
    res = done(q="app:http", go=1)
    assert res["state"] == "done" and any(r[0] == "http" for r in res["rows"])
    assert call(base, "wide_cancel", a.token, post={})[0] == 200
    assert call(base, "wide", a.token, q="((")[0] == 400
