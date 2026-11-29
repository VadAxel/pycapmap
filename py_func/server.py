"""The local app: a small HTTP server on 127.0.0.1 that answers the workbench's queries."""

from __future__ import annotations

import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import decode, engine
from .engine_py import Cancelled, CaptureError
from .session import FilterError, open_session
from .store import Store

_WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
          ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml"}
_CAPTURE_EXT = (".pcap", ".pcapng", ".cap", ".dmp", ".gz", ".bz2", ".xz", ".zst")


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
        self.session = None
        self.reader = None
        self.cancel = threading.Event()
        self.worker = None

    def open(self, path):
        with self.lock:
            if self.state == "loading":
                return
            self.state = "loading"
            self.error = ""
            self.progress = {"stage": "read", "done": 0, "total": 0, "packets": 0}
            self.cancel.clear()
        self.worker = threading.Thread(target=self._load, args=(os.path.abspath(os.path.expanduser(path)),), daemon=True)
        self.worker.start()

    def _load(self, path):
        def progress(stage, done, total, packets):
            self.progress = {"stage": stage, "done": done, "total": total, "packets": packets}

        try:
            folder, plain = engine.prepare(path, progress, self.cancel.is_set, self.engine, self.max_flows)
            self.progress = dict(self.progress, stage="index")
            store = Store(folder)
            session = open_session(store, path)
            reader = decode.PacketReader(plain, store.meta)
            with self.lock:
                if self.reader is not None:
                    self.reader.close()
                self.session, self.reader, self.state = session, reader, "ready"
        except Cancelled:
            with self.lock:
                self.state = "ready" if self.session else "idle"
        except (CaptureError, OSError) as exc:
            with self.lock:
                self.state, self.error = ("ready" if self.session else "idle"), str(exc)
        except Exception as exc:                             # never stay on the progress screen
            with self.lock:
                self.state, self.error = ("ready" if self.session else "idle"), "%s: %s" % (type(exc).__name__, exc)

    def status(self):
        out = {"state": self.state, "error": self.error, "progress": self.progress,
               "core": bool(engine.core_path()), "root": self.root or os.path.expanduser("~")}
        if self.session is not None:
            out["summary"] = self.session.summary()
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
                    elif name.lower().endswith(_CAPTURE_EXT):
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
            self.open(a.get("path", ""))
            return {"ok": True}
        if name == "cancel":
            self.cancel.set()
            return {"ok": True}
        s = self.session
        if s is None:
            raise FilterError("no capture open")
        q = a.get("q", "")
        desc = a.get("desc", "1") != "0"
        limit = max(1, min(1000, num("limit", 200)))
        if name == "flows":
            with self.lock:
                return s.flows(q, a.get("sort", "bytes"), desc, num("offset", 0), limit)
        if name == "groups":
            with self.lock:
                return s.groups(q, a.get("by", "server"), a.get("sort", "bytes"), desc, num("offset", 0), limit)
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
            return decode.packet_rows(s, self.reader, self._flow(num("flow", -1)), num("offset", 0), limit)
        if name == "packet":
            n = num("n", -1)
            if not 0 <= n < s.meta["packets"]:
                raise FilterError("no such packet")
            return decode.packet(s, self.reader, n)
        if name == "stream":
            return decode.stream(s, self.reader, self._flow(num("flow", -1)))
        if name == "flow":
            return {"row": s.row(self._flow(num("id", -1)))}
        raise FilterError("unknown call")

    def _flow(self, i):
        if not 0 <= i < self.session.n:
            raise FilterError("no such flow")
        return i


def make_handler(app, hosts):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, params):
            url = urlparse(self.path)
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
            if hosts and host not in hosts:                       # blocks DNS rebinding
                return self._send(403, b'{"error":"forbidden"}')
            if not url.path.startswith("/api/"):
                name = "index.html" if url.path in ("/", "") else os.path.basename(url.path)
                full = os.path.join(_WEB, name)
                if not os.path.isfile(full):
                    return self._send(404, b"not found", "text/plain")
                with open(full, "rb") as fh:
                    return self._send(200, fh.read(), _TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))
            if not secrets.compare_digest(self.headers.get("X-Pycapmap", ""), app.token):
                return self._send(403, b'{"error":"forbidden"}')
            args = {k: v[0] for k, v in parse_qs(url.query).items()}
            args.update(params)
            try:
                body = json.dumps(app.api(url.path[5:], args), separators=(",", ":")).encode()
                self._send(200, body)
            except FilterError as exc:
                self._send(400, json.dumps({"error": str(exc)}).encode())
            except Exception as exc:                         # the page shows the message
                self._send(500, json.dumps({"error": "%s: %s" % (type(exc).__name__, exc)}).encode())

        def do_GET(self):
            self._handle({})

        def do_POST(self):
            try:
                n = min(int(self.headers.get("Content-Length") or 0), 1 << 16)
                params = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(params, dict):
                    params = {}
            except ValueError:
                params = {}
            self._handle({k: str(v) for k, v in params.items()})

    return Handler


def serve(app, host="127.0.0.1", port=0):
    """-> (server, url).  Call server.serve_forever()."""
    allowed = {"127.0.0.1", "localhost", "::1"} if host in ("127.0.0.1", "localhost", "::1") else set()
    server = ThreadingHTTPServer((host, port), make_handler(app, allowed))
    server.daemon_threads = True
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    return server, "http://%s:%d/#%s" % (shown, server.server_address[1], app.token)
