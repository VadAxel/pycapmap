"""Pick an engine (Rust core if built, else Python), run it, keep the result in the cache folder."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time

from . import engine_py
from .engine_py import Cancelled, CaptureError

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.environ.get("PYCAPMAP_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "pycapmap")
_PACKED = {b"\x1f\x8b": "gzip", b"BZ": "bz2", b"\xfd7": "lzma", b"\x28\xb5": "zstd"}


def core_path():
    """The Rust core binary, or None."""
    exe = "pycapmap-core.exe" if os.name == "nt" else "pycapmap-core"
    for cand in (os.environ.get("PYCAPMAP_CORE"), os.path.join(_ROOT, "core", "target", "release", exe),
                 shutil.which("pycapmap-core")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


CORE_MAX_FLOWS = 4_000_000


def cache_dir(path, max_flows=0):
    st = os.stat(path)
    key = "%s|%d|%d|%d|%d" % (os.path.abspath(path), st.st_size, st.st_mtime_ns, engine_py.VERSION, max_flows)
    return os.path.join(CACHE, hashlib.sha1(key.encode()).hexdigest()[:20])


def _unpack(path, kind, dest, progress, cancel):
    if kind == "gzip":
        import gzip
        src = gzip.open(path, "rb")
    elif kind == "bz2":
        import bz2
        src = bz2.open(path, "rb")
    elif kind == "lzma":
        import lzma
        src = lzma.open(path, "rb")
    else:
        try:
            from compression import zstd
        except ImportError:
            raise CaptureError("zstd needs Python 3.14+; decompress the file first")
        src = zstd.open(path, "rb")
    size = os.path.getsize(path)
    done = 0
    try:
        with src, open(dest, "wb") as out:
            while True:
                if cancel is not None and cancel():
                    raise Cancelled()
                chunk = src.read(1 << 24)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                if progress is not None:
                    progress("unpack", done, size, 0)
    except (OSError, EOFError) as exc:
        if not done:
            raise CaptureError("cannot decompress: %s" % exc)


def prepare(path, progress=None, cancel=None, engine="auto", max_flows=None):
    """Scan ``path`` (or reuse the cached scan).  -> (result folder, path of the plain capture)"""
    if not os.path.isfile(path):
        raise CaptureError("no such file: %s" % path)
    if os.path.getsize(path) == 0:
        raise CaptureError("empty file")
    core = core_path() if engine in ("auto", "rust") else None
    if engine == "rust" and core is None:
        raise CaptureError("Rust core not built (cargo build --release in core/)")
    limit = int(max_flows) if max_flows else (CORE_MAX_FLOWS if core else engine_py.DEFAULT_MAX_FLOWS)
    out = cache_dir(path, limit)
    with open(path, "rb") as fh:
        kind = _PACKED.get(fh.read(2))
    plain = os.path.join(out, "capture") if kind else path
    os.makedirs(CACHE, mode=0o700, exist_ok=True)            # scans hold packet data: owner only
    try:
        os.chmod(CACHE, 0o700)
    except OSError:
        pass
    if os.path.isfile(os.path.join(out, "done")) and os.path.isfile(plain):
        return out, plain
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out, mode=0o700, exist_ok=True)
    try:
        if kind:
            _unpack(path, kind, plain, progress, cancel)
        if core:
            cmd = [core, "scan", plain, out, "--max-flows", str(limit)]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            err = ""
            try:
                for line in proc.stdout:
                    part = line.split()
                    if part and part[0] == "P" and progress is not None:
                        progress("read", int(part[1]), int(part[2]), int(part[3]))
                    elif part and part[0] == "ERR":
                        err = line[4:].strip()
                    if cancel is not None and cancel():
                        proc.kill()
                        raise Cancelled()
            finally:
                proc.stdout.close()
                code = proc.wait()
            if code != 0:
                raise CaptureError(err or "core failed (%d)" % code)
        else:
            engine_py.scan(plain, out, lambda d, t, p: progress and progress("read", d, t, p), cancel, limit)
        st = os.stat(path)
        with open(os.path.join(out, "done"), "w") as fh:
            json.dump({"path": os.path.abspath(path), "size": st.st_size, "mtime": st.st_mtime_ns,
                       "version": engine_py.VERSION}, fh)
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return out, plain


def prune():
    """Drop cached scans whose capture is gone or changed, or that another version wrote."""
    try:
        names = os.listdir(CACHE)
    except OSError:
        return
    for name in names:
        folder = os.path.join(CACHE, name)
        try:
            with open(os.path.join(folder, "done")) as fh:
                stamp = json.load(fh)
            st = os.stat(stamp["path"])
            keep = stamp["version"] == engine_py.VERSION and st.st_size == stamp["size"] and st.st_mtime_ns == stamp["mtime"]
        except (OSError, ValueError, KeyError, TypeError):
            try:                                             # unfinished scans may still be running
                keep = time.time() - os.path.getmtime(folder) < 3600 and not os.path.isfile(os.path.join(folder, "done"))
            except OSError:
                keep = False
        if not keep:
            shutil.rmtree(folder, ignore_errors=True)


def clear():
    shutil.rmtree(CACHE, ignore_errors=True)
