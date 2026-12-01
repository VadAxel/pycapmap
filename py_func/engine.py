"""Pick an engine (Rust core if built, else Python), run it, keep the result in the cache folder."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time

from . import content, engine_py
from .engine_py import Cancelled, CaptureError

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.environ.get("TRAWL_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "trawl")
_PACKED = {b"\x1f\x8b": "gzip", b"BZ": "bz2", b"\xfd7": "lzma", b"\x28\xb5": "zstd"}
_OURS = re.compile(r"[0-9a-f]{20}(\.tmp-[0-9a-z]+)?")          # the only names this module creates in CACHE
_RESULT = re.compile(r"[a-z0-9_]+\.(u8|u16|u32|u64|i64|f64)|ips\.bin|strings\.txt|dns\.tsv|meta\.json|done|capture"
                     r"|s_[0-9a-f]{20}\.(u32|cut|pat)(\.tmp-[0-9a-z]+)?|d_[a-z]+\.(txt|json)")


_LENS = re.compile(r"lens-[a-z0-9_]{6,12}")                  # work folders of the lens pass (session.py)
_LENS_FILES = frozenset(("flags.u32", "label.u32", "kind.u8", "limits.txt", "lensed.u32", "period.f32"))
DROPS = "drop"                                               # captures dropped on the page are copied here
_DROP = re.compile(r"[0-9a-f]{12}")
DROP_AGE = 86400                                             # left behind by a run that ended badly: gone after a day

_versions = {}


def _candidates():
    exe = "trawl-core.exe" if os.name == "nt" else "trawl-core"
    for cand in (os.environ.get("TRAWL_CORE"), os.path.join(_ROOT, "core", "target", "release", exe),
                 shutil.which("trawl-core")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            yield cand


def _version(path):
    """What ``trawl-core version`` prints; -1 for a core too old to know the question."""
    try:
        key = (path, os.stat(path).st_mtime_ns)
    except OSError:
        return -1
    if key not in _versions:
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10).stdout
            _versions[key] = int(out.strip())
        except (OSError, ValueError, subprocess.SubprocessError):
            _versions[key] = -1
    return _versions[key]


def core_path():
    """The Rust core binary that writes what this version reads, or None."""
    for cand in _candidates():
        if _version(cand) == engine_py.VERSION:
            return cand
    return None


def core_stale():
    """True if a core is there but was built from other sources (rebuild it: --build)."""
    return core_path() is None and any(True for _ in _candidates())


CORE_MAX_FLOWS = 4_000_000


def cache_dir(path, max_flows=0):
    st = os.stat(path)
    key = "%s|%d|%d|%d|%d" % (os.path.abspath(path), st.st_size, st.st_mtime_ns, engine_py.VERSION, max_flows)
    return os.path.join(CACHE, hashlib.sha1(key.encode()).hexdigest()[:20])


def _unpack(path, kind, dest, progress, cancel):
    """-> None, or what went wrong part way (what was read before that is kept)."""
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
    with src, open(dest, "wb") as out:
        while True:
            if cancel is not None and cancel():
                raise Cancelled()
            try:
                chunk = src.read(1 << 18)                     # small pieces: an error costs only the last one
            except (OSError, EOFError, ValueError) as exc:
                if not done:
                    raise CaptureError("cannot decompress: %s" % exc)
                return "compressed file damaged after %.1f MB" % (done / 1e6)
            if not chunk:
                return None
            out.write(chunk)
            done += len(chunk)
            if progress is not None:
                progress("unpack", done, size, 0)


def _ours(folder):
    """True if everything in ``folder`` is something a scan writes."""
    try:
        return all(_RESULT.fullmatch(name) for name in os.listdir(folder))
    except OSError:
        return False


def prepare(path, progress=None, cancel=None, engine="auto", max_flows=None):
    """Scan ``path`` (or reuse the cached scan).  -> (result folder, path of the plain capture)"""
    if not os.path.isfile(path):
        raise CaptureError("no such file: %s" % path)
    if os.path.getsize(path) == 0:
        raise CaptureError("empty file")
    core = core_path() if engine in ("auto", "rust") else None
    if engine == "rust" and core is None:
        raise CaptureError("Rust core %s (python trawl.py --build)" % ("out of date" if core_stale() else "not built"))
    limit = max(16, int(max_flows)) if max_flows else (CORE_MAX_FLOWS if core else engine_py.DEFAULT_MAX_FLOWS)
    out = cache_dir(path, limit)
    with open(path, "rb") as fh:
        kind = _PACKED.get(fh.read(2))
    os.makedirs(CACHE, mode=0o700, exist_ok=True)            # scans hold packet data: owner only
    try:
        os.chmod(CACHE, 0o700)
    except OSError:
        pass
    def whole():
        return os.path.isfile(os.path.join(out, "done")) and (not kind or os.path.isfile(os.path.join(out, "capture")))

    if whole():
        return out, os.path.join(out, "capture") if kind else path
    # Work in a folder of our own and move it into place when it is whole: two trawl at once never
    # see each other's half-written scan.
    work = "%s.tmp-%s" % (out, secrets.token_hex(6))
    os.makedirs(work, mode=0o700)
    plain = os.path.join(work, "capture") if kind else path
    try:
        note = _unpack(path, kind, plain, progress, cancel) if kind else None
        if core:
            cmd = [core, "scan", plain, work, "--max-flows", str(limit)]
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
            engine_py.scan(plain, work, lambda d, t, p: progress and progress("read", d, t, p), cancel, limit)
        if note:
            with open(os.path.join(work, "meta.json"), "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            meta["warnings"].insert(0, note)
            with open(os.path.join(work, "meta.json"), "w", encoding="utf-8") as fh:
                json.dump(meta, fh)
        st = os.stat(path)
        with open(os.path.join(work, "done"), "w") as fh:
            json.dump({"path": os.path.abspath(path), "size": st.st_size, "mtime": st.st_mtime_ns,
                       "version": engine_py.VERSION}, fh)
        try:
            os.rename(work, out)
        except OSError:                                      # something is there already
            if whole():
                shutil.rmtree(work, ignore_errors=True)      # another trawl finished the same scan first
            else:
                shutil.rmtree(out, ignore_errors=True)       # a leftover that is not whole
                os.rename(work, out)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return out, os.path.join(out, "capture") if kind else path


def _private():
    os.makedirs(CACHE, mode=0o700, exist_ok=True)            # scans hold packet data: owner only
    try:
        os.chmod(CACHE, 0o700)
    except OSError:
        pass


def drop_path(name):
    """Where a capture that was dropped on the page is kept: its own folder, so it keeps its name."""
    _private()
    folder = os.path.join(CACHE, DROPS, secrets.token_hex(6))
    os.makedirs(folder, mode=0o700)
    return os.path.join(folder, name)


def _drops():
    base = os.path.join(CACHE, DROPS)
    try:
        return [os.path.join(base, name) for name in os.listdir(base) if _DROP.fullmatch(name)]
    except OSError:
        return []


def forget(path):
    """Delete a dropped capture.  Anything that drop_path did not make is left alone."""
    folder = os.path.dirname(os.path.abspath(path))
    if folder in (os.path.abspath(f) for f in _drops()):
        shutil.rmtree(folder, ignore_errors=True)


def _lens_folders():
    """Work folders a lens pass left behind (a process that was killed half way)."""
    try:
        names = os.listdir(CACHE)
    except OSError:
        return []
    out = []
    for name in names:
        folder = os.path.join(CACHE, name)
        try:
            if _LENS.fullmatch(name) and os.path.isdir(folder) and set(os.listdir(folder)) <= _LENS_FILES:
                out.append(folder)
        except OSError:
            pass
    return out


def prune():
    """Drop cached scans whose capture is gone or changed, or that another version wrote."""
    for folder in _lens_folders():
        try:
            if time.time() - os.path.getmtime(folder) > 3600:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass
    for folder in _drops():
        try:
            if time.time() - os.path.getmtime(folder) > DROP_AGE:
                shutil.rmtree(folder, ignore_errors=True)
        except OSError:
            pass
    try:
        names = os.listdir(CACHE)
    except OSError:
        return
    for name in names:
        folder = os.path.join(CACHE, name)
        if not _OURS.fullmatch(name) or not os.path.isdir(folder) or not _ours(folder):
            continue                                         # not ours: CACHE may be a folder with other things
        try:
            with open(os.path.join(folder, "done")) as fh:
                stamp = json.load(fh)
            st = os.stat(stamp["path"])
            keep = "." not in name and stamp["version"] == engine_py.VERSION and st.st_size == stamp["size"] \
                and st.st_mtime_ns == stamp["mtime"]
        except (OSError, ValueError, KeyError, TypeError):
            try:                                             # unfinished scans may still be running
                keep = time.time() - os.path.getmtime(folder) < 3600 and not os.path.isfile(os.path.join(folder, "done"))
            except OSError:
                keep = False
        if not keep:
            shutil.rmtree(folder, ignore_errors=True)


def clear():
    """Delete every cached scan (and nothing else that may live in CACHE)."""
    try:
        names = os.listdir(CACHE)
    except OSError:
        return
    for name in names:
        folder = os.path.join(CACHE, name)
        if _OURS.fullmatch(name) and os.path.isdir(folder) and _ours(folder):
            shutil.rmtree(folder, ignore_errors=True)
    for folder in _drops() + _lens_folders():
        shutil.rmtree(folder, ignore_errors=True)
    try:
        os.rmdir(os.path.join(CACHE, DROPS))
    except OSError:
        pass
    try:
        os.rmdir(CACHE)                                      # only if that left it empty
    except OSError:
        pass


def _core(args, progress, cancel):
    """Run the core with ``args``; hand its P lines to ``progress``.  -> the words of its OK line"""
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    err, ok = "", []
    try:
        for line in proc.stdout:
            part = line.split()
            if part and part[0] == "P" and progress is not None:
                progress(*[int(x) for x in part[1:]])
            elif part and part[0] == "OK":
                ok = part[1:]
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
    return ok


def search(plain, folder, spec, out, progress=None, cancel=None, limit=content.MAX_HITS):
    """Find a pattern.Spec in a scanned capture; the hits land in ``out`` (see content.search)."""
    from . import rxprog
    work = "%s.tmp-%s" % (out, secrets.token_hex(6))
    core = core_path()
    program = None
    if core and spec.regex is not None:
        program = rxprog.compile(spec.regex)                 # None: it uses something the core does not run
        if program is None:
            core = None
    try:
        cut = None
        if core:
            pat = work + ".pat"
            with open(pat, "wb") as fh:
                fh.write((len(spec.alts) + (program is not None)).to_bytes(4, "little"))
                for p, m in spec.alts:
                    fh.write(len(p).to_bytes(4, "little") + p + m)
                if program is not None:                      # after the patterns, like the expressions of content.search
                    fh.write((0x80000000 | len(program)).to_bytes(4, "little") + program)
            try:
                ok = _core([core, "search", plain, folder, pat, work, "--limit", str(limit)], progress, cancel)
                cut = len(ok) > 1 and ok[1] == "1"
            except CaptureError:
                if program is None:
                    raise                                    # (an expression can cost the core too much: then Python)
            finally:
                os.remove(pat)
        if cut is None:
            _, cut = content.search(plain, folder, spec.alts, work, progress, cancel, limit,
                                    [spec.regex] if spec.regex is not None else ())
        if cut:
            with open(out[:-4] + ".cut", "w"):
                pass
        os.replace(work, out)
    except BaseException:
        try:
            os.remove(work)
        except OSError:
            pass
        raise


def digest(plain, folder, progress=None, cancel=None):
    """Write the d_* files of a scanned capture (see content.digest)."""
    core = core_path()
    if core:
        _core([core, "digest", plain, folder], progress, cancel)
    else:
        content.digest(plain, folder, progress, cancel)
