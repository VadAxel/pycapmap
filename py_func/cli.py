"""python pycapmap.py [capture]"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import webbrowser

from . import engine

VERSION = "3.0.0"


def main(argv=None):
    p = argparse.ArgumentParser(prog="pycapmap", description="Create a nice map from a pcap.")
    p.add_argument("pcap", nargs="?", help="capture to open (pcap, pcapng, .gz/.bz2/.xz)")
    p.add_argument("--port", type=int, default=0, help="port to listen on (default: any free port)")
    p.add_argument("--host", default="127.0.0.1", help="address to listen on (default: 127.0.0.1)")
    p.add_argument("--no-browser", action="store_true", help="do not open the browser")
    p.add_argument("--engine", choices=("auto", "rust", "python"), default="auto")
    p.add_argument("--max-flows", type=int, default=None, metavar="N")
    p.add_argument("--dir", default=None, help="folder the open dialog starts in")
    p.add_argument("--build", action="store_true", help="build the Rust core (needs cargo) and exit")
    p.add_argument("--clear-cache", action="store_true", help="delete cached scans (%s) and exit" % engine.CACHE)
    p.add_argument("--version", action="version", version="pycapmap " + VERSION)
    args = p.parse_args(argv)

    if args.build:
        core = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core")
        return subprocess.call(["cargo", "build", "--release"], cwd=core)
    if args.clear_cache:
        engine.clear()
        return 0
    if args.pcap and not os.path.isfile(args.pcap):
        sys.stderr.write("pycapmap: no such file: %s\n" % args.pcap)
        return 2
    if args.engine == "rust" and not engine.core_path():
        sys.stderr.write("pycapmap: Rust core not built; run: python pycapmap.py --build\n")
        return 2

    engine.prune()
    from .server import App, serve
    app = App(args.engine, args.max_flows, args.dir or (os.path.dirname(os.path.abspath(args.pcap)) if args.pcap else None))
    try:
        server, url = serve(app, args.host, args.port)
    except OSError as exc:
        sys.stderr.write("pycapmap: cannot listen on %s:%d (%s)\n" % (args.host, args.port, exc))
        return 2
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
    return 0
