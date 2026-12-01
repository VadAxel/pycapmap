"""The local app: a small HTTP server on 127.0.0.1 that answers the workbench's queries."""

from __future__ import annotations

import bisect
import json
import os
import re
import secrets
import shutil
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import compare, decode, engine, export, extract, tlsdec
from .engine_py import Cancelled, CaptureError
from .search import FilterError, Pending
from .session import open_session
from .store import Store

_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml"}
_CAPTURE = re.compile(r"\.(pcap|pcapng|cap|dmp)\d*(\.|$)|\.(gz|bz2|xz|zst)$", re.I)     # also trace.pcap.1, x.pcap0
_KEYLOG = re.compile(r"key.?log|sslkey|\.keys$", re.I)                                    # names a TLS key log tends to have
_KEYLINE = re.compile(rb"^(CLIENT_RANDOM|(CLIENT|SERVER)_(EARLY_|HANDSHAKE_)?TRAFFIC_SECRET(_\d)?|(EARLY_)?EXPORTER_SECRET)"
                      rb" [0-9a-fA-F]{64} [0-9a-fA-F]{32,}\s*$", re.M)
KEYLOG_BYTES = 256 << 20       # the most of a key log that is read
WIDE_PACKETS = 300_000         # a capture-wide extraction bigger than this asks first
WIDE_FLOWS = 20_000
WIDE_ROWS = 200_000
RAW_BYTES = 1 << 28            # the most of one stream that is put back together for saving
DROP_SPARE = 64 << 20          # disk space that must be left after a dropped capture is copied
_WIDE_SORT = {"kind": 0, "item": 1, "detail": 2, "time": 4, "client": 5, "server": 6}


class File:
    """Bytes the page saves instead of showing."""

    def __init__(self, name, data=b"", chunks=None):
        self.name, self.data, self.chunks = name, data, chunks      # chunks: an iterator, sent as it is made


class Wide:
    """Items of every session that matches a filter, gathered in the background."""

    def __init__(self, app, session, reader, q, ids):
        self.q, self.ids = q, ids
        self.state = "run"
        self.done = 0
        self.rows = []
        self.sorted = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(session, reader), daemon=True)
        self.thread.start()

    def _run(self, session, reader):
        s = session.store
        for i in self.ids:
            if self.stop.is_set() or len(self.rows) >= WIDE_ROWS:
                break
            try:
                items, _ = extract.items(session, reader, i, extract.WIDE_CAP)
            except Exception:                                # one unreadable session must not end the run
                items = []
            a, b = session.ip_text[s.a[i]], session.ip_text[s.b[i]]
            for it in items:
                if it["kind"] != "note":
                    self.rows.append([it["kind"], it["text"], it["info"], i, s.t0[i], a, b,
                                      len(it["data"]) if "data" in it else 0])
            self.done += 1
        self.state = "done"

    def page(self, sort, desc, offset, limit):
        key = (sort, desc)
        rows = self.sorted.get(key)
        if rows is None:
            col = _WIDE_SORT.get(sort, 4)
            rows = sorted(self.rows, key=lambda r: (r[col].lower() if isinstance(r[col], str) else r[col], r[4]),
                          reverse=desc)
            self.sorted = {key: rows}
        return rows[offset:offset + limit]


class App:
    def __init__(self, engine_name="auto", max_flows=None, root=None):
        self.token = secrets.token_urlsafe(18)
        self.engine = engine_name
        self.max_flows = max_flows
        self.root = root                      # default folder of the open dialog
        self.lock = threading.Lock()
        self.state = "idle"
        self.error = ""
        self.progress = {}
        self.slots = [None, None]             # the capture, and the one it is compared with
        self.loads = 0                        # captures opened so far: the page reloads its view when it changes
        self.next = None                      # asked for while another one was loading
        self.cancel = threading.Event()
        self.worker = None
        self.cache = {}                       # flow -> its items, the last few
        self.shared = None
        self.drops = set()                    # captures that were dropped on the page: copies of ours, deleted when done
        self.keylog = b""                     # TLS key log lines given so far: offered to every capture that is opened

    @property
    def session(self):
        return self.slots[0]

    def open(self, path, slot=0):
        path = os.path.abspath(os.path.expanduser(path))
        with self.lock:
            if self.state == "loading":                      # stop that one, this one is next
                self.next = (path, slot)
                self.cancel.set()
                return
            self.state = "loading"
            self.error = ""
            self.progress = {"stage": "read", "done": 0, "total": 0, "packets": 0}
            self.cancel.clear()
        self.worker = threading.Thread(target=self._load, args=(path, slot), daemon=True)
        self.worker.start()

    @staticmethod
    def is_keylog(path):
        """Does the file hold TLS keys (the NSS key log format) rather than packets?"""
        try:
            with open(path, "rb") as fh:
                return bool(_KEYLINE.search(fh.read(1 << 16)))
        except OSError:
            return False

    def add_keys(self, path):
        """Take the TLS keys of a key log file.  -> how many sessions the open capture now has keys for."""
        with open(path, "rb") as fh:
            text = fh.read(KEYLOG_BYTES)
        with self.lock:
            self.keylog += text if text.endswith(b"\n") else text + b"\n"
            self.cache = {}
            for s in self.slots:
                if s is not None:
                    s.keys.add(text)
            return len(self.session.keys) if self.session is not None else 0

    @staticmethod
    def room(size):
        """Is there disk space for a copy of a dropped capture?"""
        engine._private()
        if shutil.disk_usage(engine.CACHE).free < size + DROP_SPARE:
            raise FilterError("not enough disk space for a copy of %d MB; open it by path instead" % (size >> 20))

    def _forget(self, path):
        """Delete the copy of a dropped capture that no slot shows any more."""
        with self.lock:
            if path not in self.drops or any(s is not None and s.path == path for s in self.slots) \
                    or (self.next is not None and self.next[0] == path):
                return
            self.drops.discard(path)
        engine.forget(path)

    def close(self):
        """The app ends: nothing that was dropped on it stays behind."""
        for path in list(self.drops):
            engine.forget(path)
        self.drops.clear()

    def _drop(self, s):
        """Stop what runs in the background for a session that is going away."""
        if s is not None:
            s.searcher.stop()
            if getattr(s, "wide", None) is not None:
                s.wide.stop.set()

    def _load(self, path, slot=0):
        def progress(stage, done, total, packets):
            self.progress = {"stage": stage, "done": done, "total": total, "packets": packets}

        error = ""
        try:
            folder, plain = engine.prepare(path, progress, self.cancel.is_set, self.engine, self.max_flows)
            self.progress = dict(self.progress, stage="index")
            try:
                store = Store(folder)
            except (OSError, ValueError, KeyError):          # a cached scan that lost a piece: scan again
                shutil.rmtree(folder, ignore_errors=True)
                folder, plain = engine.prepare(path, progress, self.cancel.is_set, self.engine, self.max_flows)
                self.progress = dict(self.progress, stage="index")
                store = Store(folder)
            session = open_session(store, path)
            session.reader = decode.PacketReader(plain, store.meta)
            session.capture = plain
            session.wide = None
            session.keys = tlsdec.KeyLog(tlsdec.secrets_of_pcapng(plain))      # keys the capture carries itself
            session.keys.add(self.keylog)
            if self.cancel.is_set():
                raise Cancelled()
            with self.lock:
                # the old session keeps its reader until the last request that uses it is done
                old = self.slots[slot]
                self._drop(old)
                self.cache, self.shared = {}, None
                self.slots[slot] = session
                self.loads += 1
            if old is not None:
                self._forget(old.path)
        except Cancelled:
            pass
        except (CaptureError, OSError) as exc:
            error = str(exc)
        except Exception as exc:                             # never stay on the progress screen
            error = "%s: %s" % (type(exc).__name__, exc)
        self._forget(path)                                   # a dropped copy that did not become the capture on screen
        with self.lock:
            nxt, self.next = self.next, None
            if nxt is None:
                self.state, self.error = ("ready" if self.session else "idle"), error
                return
            self.progress = {"stage": "read", "done": 0, "total": 0, "packets": 0}
            self.cancel.clear()
        self._load(*nxt)

    def status(self):
        out = {"state": self.state, "error": self.error, "progress": self.progress, "loads": self.loads,
               "core": bool(engine.core_path()), "root": self.root or os.path.expanduser("~")}
        if self.session is not None:
            out["summary"] = dict(self.session.summary(), keys=len(self.session.keys))
            out["other"] = dict(self.slots[1].summary(), keys=len(self.slots[1].keys)) if self.slots[1] is not None else None
        return out

    def ls(self, folder):
        folder = os.path.abspath(os.path.expanduser(folder or self.root or "~"))
        if not os.path.isdir(folder):
            folder = os.path.dirname(folder)
        entries = []
        try:
            for name in sorted(os.listdir(folder), key=str.lower):
                if name.startswith("."):
                    continue
                full = os.path.join(folder, name)
                try:
                    if os.path.isdir(full):
                        entries.append({"name": name, "dir": True})
                    elif _CAPTURE.search(name) or _KEYLOG.search(name):
                        entries.append({"name": name, "dir": False, "size": os.path.getsize(full)})
                except OSError:
                    continue
        except OSError as exc:
            return {"dir": folder, "parent": os.path.dirname(folder), "entries": [], "error": str(exc)}
        return {"dir": folder, "parent": os.path.dirname(folder), "entries": entries}

    def api(self, name, a):
        """One query.  ``a`` maps parameter names to strings."""
        def num(key, default):
            try:
                return int(a.get(key, default))
            except ValueError:
                return default

        if name == "status":
            return self.status()
        if name == "ls":
            return self.ls(a.get("dir", ""))
        if name == "open":
            path = os.path.abspath(os.path.expanduser(a.get("path", "")))
            if self.is_keylog(path):                         # not a capture: the keys to the one that is open
                return {"ok": True, "keys": self.add_keys(path)}
            self.open(path, 1 if a.get("slot") == "1" and self.session is not None else 0)
            return {"ok": True}
        if name == "close":                                  # the capture that was opened to compare with
            with self.lock:
                gone = self.slots[1]
                self._drop(gone)
                self.slots[1], self.shared = None, None
                self.loads += 1
            if gone is not None:
                self._forget(gone.path)
            return {"ok": True}
        if name == "cancel":
            with self.lock:
                self.next = None
            self.cancel.set()
            return {"ok": True}
        if name == "room":                                   # asked before a dropped capture is sent
            self.room(num("size", 0))
            return {"ok": True}
        s = self.slots[1 if a.get("cap") == "1" else 0]
        if s is None:
            raise FilterError("no capture open")
        reader = s.reader
        q = a.get("q", "")
        desc = a.get("desc", "1") != "0"
        limit = max(1, min(1000, num("limit", 200)))
        offset = max(0, num("offset", 0))
        if name == "flows":
            with self.lock:
                return s.flows(q, a.get("sort", "bytes"), desc, offset, limit)
        if name == "groups":
            with self.lock:
                return s.groups(q, a.get("by", "server"), a.get("sort", "bytes"), desc, offset, limit)
        if name == "graph":
            with self.lock:
                return s.graph(q, max(1, min(400, num("nodes", 40))))
        if name == "timeline":
            with self.lock:
                return s.timeline(q, max(10, min(2000, num("bins", 600))))
        if name == "totals":
            with self.lock:
                return s.totals(q)
        if name == "packets":
            flow = self._flow(s, num("flow", -1))
            out = decode.packet_rows(s, reader, flow, offset, limit, self._marks(s, q, flow))
            if num("frame", -1) >= 0:                        # where in the flow that frame is
                out["at"] = bisect.bisect_left(s.store.frames(flow), num("frame", -1))
            return out
        if name == "packet":
            n = num("n", -1)
            if not 0 <= n < s.meta["packets"]:
                raise FilterError("no such packet")
            out = decode.packet(s, reader, n)
            out["hits"] = self._marks(s, q, s.store.flow_of(n)).get(n, [])
            return out
        if name == "hits":
            with self.lock:
                got = s.hits(q, offset, limit)
            got["rows"] = decode.hit_rows(s, reader, got["rows"])
            return got
        if name == "shared":
            a_, b_ = self.slots
            if b_ is None:
                return {"state": "none", "total": 0, "rows": []}
            sh = self.shared
            if sh is None or sh.a is not a_ or sh.b is not b_:
                sh = self.shared = compare.Shared(a_, b_)
            sort = a.get("sort", "kind")
            got = sh.page(sort, a.get("desc", "0") != "0", offset, limit, a.get("kind", ""))
            got["state"] = "done"
            return got
        if name == "convs":
            with self.lock:
                return s.conversations(q, a.get("sort", "bytes"), desc, offset, limit)
        if name == "export":
            return self._export(s, a, q, desc)
        if name == "raw":                                    # what one side of a stream sent, as a file
            flow = self._flow(s, num("flow", -1))
            side = 1 if a.get("side") == "1" else 0
            t = extract.read(s, reader, flow, RAW_BYTES)
            if a.get("raw") != "1":                          # as the stream tab shows it: decrypted where the keys fit
                t = extract.clear(s, reader, flow, RAW_BYTES, t)[0]
            return File("stream-%d-%s.bin" % (flow, "server" if side else "client"), bytes(t.data[side]))
        if name == "stream":
            return decode.stream(s, reader, self._flow(s, num("flow", -1)), raw=a.get("raw") == "1")
        if name == "flow":
            return {"row": s.row(self._flow(s, num("id", -1)))}
        if name == "items":
            got, t = self._items(s, self._flow(s, num("flow", -1)))
            return {"items": [{"kind": it["kind"], "text": it["text"], "info": it["info"], "fields": it["fields"],
                               "save": "data" in it or it.get("ref") is not None, "name": it.get("name", ""),
                               "size": len(it["data"]) if "data" in it else 0} for it in got],
                    "bytes": t.bytes, "lost": t.lost, "cut": t.cut}
        if name == "item":
            got, _ = self._items(s, self._flow(s, num("flow", -1)))
            n = num("n", -1)
            if not 0 <= n < len(got) or not ("data" in got[n] or got[n].get("ref") is not None):
                raise FilterError("no such item")
            return File(got[n].get("name") or "item", extract.payload(s, reader, got[n]))
        if name == "wide":
            return self._wide(s, q, a.get("go") == "1", a.get("sort", "time"), desc, offset, limit)
        if name == "wide_cancel":
            if s.wide is not None:
                s.wide.stop.set()
            return {"ok": True}
        raise FilterError("unknown call")

    def _export(self, s, a, q, desc):
        """The packets of the filter as a capture, or the list on screen as CSV or JSON."""
        kind = a.get("kind", "pcap")
        base = re.sub(r"\.(pcapng|pcap|cap|dmp)(\.\w+)?$", "", os.path.basename(s.path), flags=re.I) or "capture"
        if kind == "pcap":
            with self.lock:
                ids = s.match(q, "time", False)
            if not len(ids):
                raise FilterError("nothing to save")
            ext = "pcap" if len(set(s.meta["linktypes"])) <= 1 else "pcapng"
            return File("%s-part.%s" % (base, ext), chunks=export.pcap(s, s.reader, ids))
        if kind not in ("csv", "json"):
            raise FilterError("export: %s" % kind)
        view = a.get("view", "flows")
        if view == "shared":
            sh = self.shared
            if sh is None:
                raise FilterError("nothing to save")
            rows = sh.page(a.get("sort", "kind"), a.get("desc", "0") != "0", 0, 1 << 30, a.get("by", ""))["rows"]
            fields = export.SHARED_FIELDS
        else:
            with self.lock:
                fields, rows = export.table(s, s.reader, view, q, a.get("sort", "bytes"), desc, a.get("by", ""))
        make = export.csv if kind == "csv" else export.as_json
        return File("%s-%s.%s" % (base, view if view != "group" else a.get("by", "group"), kind), chunks=make(fields, rows))

    @staticmethod
    def _marks(s, q, flow):
        """Search hits per frame of a flow; nothing while a search is still running."""
        if not q:
            return {}
        try:
            return s.marks(q, flow)
        except FilterError:
            return {}

    def _items(self, s, flow):
        key = (id(s), flow)
        with self.lock:
            got = self.cache.get(key)
        if got is None:
            got = extract.items(s, s.reader, flow)
            with self.lock:
                if len(self.cache) >= 6:
                    self.cache.pop(next(iter(self.cache)))
                self.cache[key] = got
        return got

    def _wide(self, s, q, go, sort, desc, offset, limit):
        q = " ".join(q.split())
        w = s.wide
        if w is None or w.q != q or (go and w.stop.is_set()):
            with self.lock:
                ids = extract.worth(s, s.match(q, "time", False))
            packets = sum(s.pk[i] for i in ids)
            if not go and (packets > WIDE_PACKETS or len(ids) > WIDE_FLOWS):
                return {"state": "ask", "flows": len(ids), "packets": packets, "total": 0, "rows": []}
            if w is not None:
                w.stop.set()
            w = s.wide = Wide(self, s, s.reader, q, ids)
        if w.state == "run":
            return {"state": "run", "done": w.done, "flows": len(w.ids), "total": 0, "rows": []}
        return {"state": "done", "flows": len(w.ids), "stopped": w.stop.is_set(), "total": len(w.rows),
                "rows": w.page(sort, desc, offset, limit)}

    @staticmethod
    def _flow(s, i):
        if not 0 <= i < s.n:
            raise FilterError("no such flow")
        return i


def make_handler(app, hosts):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype="application/json", name=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if name is not None:                             # never shown, only saved
                self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _stream(self, chunks, name):
            """A file of unknown length, sent piece by piece."""
            try:
                first = next(chunks, b"")                    # an error before the first byte is still a proper answer
            except FilterError as exc:
                return self._send(400, json.dumps({"error": str(exc)}).encode())
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            try:
                piece = first
                while piece:
                    self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                    piece = next(chunks, b"")
                self.wfile.write(b"0\r\n\r\n")
            except (OSError, ValueError, KeyError, IndexError, struct.error):   # cut short: the reader sees a broken file
                self.close_connection = True

        def _handle(self, body=None):
            try:
                url = urlparse(self.path)
            except ValueError:
                return self._send(400, b'{"error":"bad request"}')
            host = (self.headers.get("Host") or "").strip().lower()
            host = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0]
            if hosts and host not in hosts:                       # blocks DNS rebinding
                return self._send(403, b'{"error":"forbidden"}')
            if not url.path.startswith("/api/"):
                name = "index.html" if url.path in ("/", "") else os.path.basename(url.path)
                full = os.path.join(_WEB, name)
                if not os.path.isfile(full):
                    return self._send(404, b"not found", "text/plain")
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), _TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))
            token = (self.headers.get("X-Trawl") or "").encode("latin-1", "replace")
            if not secrets.compare_digest(token, app.token.encode("ascii")):
                return self._send(403, b'{"error":"forbidden"}')
            args = {k: v[0] for k, v in parse_qs(url.query).items()}
            if body:
                try:
                    params = json.loads(body)
                except (ValueError, RecursionError):
                    params = None
                if isinstance(params, dict):
                    args.update({k: str(v) for k, v in params.items()})
            try:
                until = time.time() + 900
                while True:
                    try:
                        got = app.api(url.path[5:], args)
                        break
                    except Pending as exc:                   # a search of the capture is still running
                        if args.get("wait") != "1" or time.time() > until:
                            return self._send(202, json.dumps({"pending": {
                                "what": exc.what, "done": exc.done, "total": exc.total}}).encode())
                        time.sleep(0.2)
                if isinstance(got, File):
                    if got.chunks is not None:
                        return self._stream(got.chunks, extract.clean_name(got.name))
                    return self._send(200, got.data, "application/octet-stream", extract.clean_name(got.name))
                body = json.dumps(got, separators=(",", ":")).encode()
                self._send(200, body)
            except FilterError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
            except Exception as exc:                         # the page shows the message
                self._send(500, json.dumps({"error": "%s: %s" % (type(exc).__name__, exc)}).encode())

        def do_GET(self):
            self._handle()

        def _upload(self):
            """A capture dropped on the page: its bytes are the body.  Kept in the cache folder, then opened."""
            self.close_connection = True                     # whatever goes wrong, the rest of the body is not ours to parse
            try:
                url = urlparse(self.path)
                args = {k: v[0] for k, v in parse_qs(url.query).items()}
                size = int(self.headers.get("Content-Length") or "")
            except ValueError:
                return self._send(411, b'{"error":"no length"}')
            host = (self.headers.get("Host") or "").strip().lower()
            host = host[1:host.index("]")] if host.startswith("[") and "]" in host else host.rsplit(":", 1)[0]
            token = (self.headers.get("X-Trawl") or "").encode("latin-1", "replace")
            def refuse(code, text):
                if 0 < size <= 1 << 20:                      # a small body is read, so that the answer is sure to arrive
                    self.rfile.read(size)
                self._send(code, json.dumps({"error": text}).encode())

            if (hosts and host not in hosts) or not secrets.compare_digest(token, app.token.encode("ascii")):
                return refuse(403, "forbidden")
            if size <= 0:
                return self._send(400, b'{"error":"empty file"}')
            path = None
            try:
                app.room(size)
            except FilterError as exc:
                return refuse(400, str(exc))
            try:
                path = engine.drop_path(extract.clean_name(args.get("name", ""), "capture.pcap"))
                left = size
                with open(path, "wb") as fh:
                    while left:
                        piece = self.rfile.read(min(left, 1 << 20))
                        if not piece:
                            raise OSError("the file did not arrive whole")
                        fh.write(piece)
                        left -= len(piece)
            except OSError as exc:
                if path is not None:
                    engine.forget(path)
                return self._send(400, json.dumps({"error": str(exc)}).encode())
            if app.is_keylog(path):                          # a key log was dropped: its keys, not a capture
                try:
                    known = app.add_keys(path)
                finally:
                    engine.forget(path)
                return self._send(200, json.dumps({"ok": True, "keys": known}).encode())
            with app.lock:
                app.drops.add(path)
            app.open(path, 1 if args.get("slot") == "1" and app.session is not None else 0)
            self._send(200, b'{"ok":true}')

        def do_POST(self):
            if self.path.split("?", 1)[0] == "/api/upload":
                return self._upload()
            try:
                n = max(0, min(int(self.headers.get("Content-Length") or 0), 1 << 16))
            except ValueError:
                n = 0
            self._handle(self.rfile.read(n))

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):     # a page that went away is no news
            super().handle_error(request, client_address)


class Server6(Server):
    address_family = socket.AF_INET6


def serve(app, host="127.0.0.1", port=0):
    """-> (server, url).  Call server.serve_forever()."""
    allowed = {"127.0.0.1", "localhost", "::1"} if host in ("127.0.0.1", "localhost", "::1") else set()
    server = (Server6 if ":" in host else Server)((host, port), make_handler(app, allowed))
    shown = "127.0.0.1" if host == "0.0.0.0" else "::1" if host == "::" else host
    return server, "http://%s:%d/#%s" % ("[%s]" % shown if ":" in shown else shown, server.server_address[1], app.token)
