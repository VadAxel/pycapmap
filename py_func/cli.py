"""python trawl.py [capture]"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import webbrowser

from . import engine

VERSION = "3.0.0"


def _number(lo, hi):
    def check(text):
        v = int(text)
        if not lo <= v <= hi:
            raise argparse.ArgumentTypeError("%d to %d" % (lo, hi))
        return v
    return check


def _export(args):
    """Scan, filter, write a file: the app without the page."""
    import time

    from . import decode, export
    from .engine_py import CaptureError
    from .search import FilterError, Pending
    from .session import open_session
    from .store import Store
    if not args.pcap:
        sys.stderr.write("trawl: --export needs a capture\n")
        return 2
    kind = os.path.splitext(args.export)[1].lower().lstrip(".")
    if kind not in ("pcap", "pcapng", "csv", "json"):
        sys.stderr.write("trawl: --export writes .pcap, .csv or .json\n")
        return 2
    try:
        folder, plain = engine.prepare(args.pcap, None, None, args.engine, args.max_flows)
        store = Store(folder)
        session = open_session(store, args.pcap)
        session.reader = decode.PacketReader(plain, store.meta)
        session.capture = plain
        while True:                                          # a search term reads the capture first
            try:
                ids = session.match(args.filter, "time", False)
                break
            except Pending:
                time.sleep(0.2)
        if kind in ("pcap", "pcapng"):
            if len(set(session.meta["linktypes"])) > 1 and kind == "pcap":
                sys.stderr.write("trawl: several link types, the file is written as pcapng\n")
            chunks = export.pcap(session, session.reader, ids)
        else:
            fields, rows = export.table(session, session.reader, "flows", args.filter, "time", False)
            chunks = (export.csv if kind == "csv" else export.as_json)(fields, rows)
        with open(args.export, "wb") as fh:
            for piece in chunks:
                fh.write(piece)
    except (CaptureError, FilterError, OSError) as exc:
        sys.stderr.write("trawl: %s\n" % exc)
        return 2
    print("%d streams, %d packets -> %s" % (len(ids), sum(session.pk[i] for i in ids), args.export))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="trawl", description="Read a packet capture as streams: filter, search, extract, compare.")
    p.add_argument("pcap", nargs="?", help="capture to open (pcap, pcapng, .gz/.bz2/.xz)")
    p.add_argument("--port", type=_number(0, 65535), default=0, help="port to listen on (default: any free port)")
    p.add_argument("--host", default="127.0.0.1", help="address to listen on (default: 127.0.0.1)")
    p.add_argument("--no-browser", action="store_true", help="do not open the browser")
    p.add_argument("--engine", choices=("auto", "rust", "python"), default="auto")
    p.add_argument("--max-flows", type=_number(16, 1 << 40), default=None, metavar="N")
    p.add_argument("--dir", default=None, help="folder the open dialog starts in")
    p.add_argument("--mcp", action="store_true", help="serve tools for an LLM client on stdin/stdout (Model Context Protocol)")
    p.add_argument("--keylog", metavar="FILE", help="TLS key log (SSLKEYLOGFILE) to decrypt sessions with")
    p.add_argument("--export", metavar="FILE", help="save what --filter matches and exit: packets (.pcap), or the "
                                                    "streams as .csv or .json")
    p.add_argument("--filter", default="", metavar="Q", help="filter for --export (default: everything)")
    p.add_argument("--build", action="store_true", help="build the Rust core (needs cargo) and exit")
    p.add_argument("--clear-cache", action="store_true", help="delete cached scans (%s) and exit" % engine.CACHE)
    p.add_argument("--version", action="version", version="trawl " + VERSION)
    args = p.parse_args(argv)

    if args.build:
        core = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core")
        return subprocess.call(["cargo", "build", "--release"], cwd=core)
    if args.clear_cache:
        engine.clear()
        return 0
    if args.pcap and not os.path.isfile(args.pcap):
        sys.stderr.write("trawl: no such file: %s\n" % args.pcap)
        return 2
    if args.engine == "rust" and not engine.core_path():
        sys.stderr.write("trawl: Rust core %s; run: python trawl.py --build\n"
                         % ("out of date" if engine.core_stale() else "not built"))
        return 2

    engine.prune()
    if args.export:
        return _export(args)
    if args.keylog and not os.path.isfile(args.keylog):
        sys.stderr.write("trawl: no such file: %s\n" % args.keylog)
        return 2
    if args.mcp:
        from . import mcp
        mcp.serve(args.engine, args.max_flows, args.pcap, keylog=args.keylog)
        return 0
    from .server import App, serve
    app = App(args.engine, args.max_flows, args.dir or (os.path.dirname(os.path.abspath(args.pcap)) if args.pcap else None))
    try:
        server, url = serve(app, args.host, args.port)
    except OSError as exc:
        sys.stderr.write("trawl: cannot listen on %s:%d (%s)\n" % (args.host, args.port, exc))
        return 2
    if args.keylog:
        app.add_keys(args.keylog)
    if args.pcap:
        app.open(args.pcap)
    print(url, flush=True)
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.close()
    return 0
