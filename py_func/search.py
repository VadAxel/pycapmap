"""Search terms and the digest of a capture, run in the background and kept beside the scan.

A filter that needs a search which is still running raises Pending; ask again a moment later.
"""

from __future__ import annotations

import json
import os
import threading

from . import content, engine
from .engine_py import Cancelled, CaptureError

SYNC_PACKETS = 300_000         # a capture this small is searched while the request waits


class FilterError(ValueError):
    pass


class Pending(FilterError):
    def __init__(self, what, done, total):
        super().__init__("searching")
        self.what, self.done, self.total = what, done, total


class Hits:
    """Where one search term matched: parallel arrays sorted by frame."""

    def __init__(self, path, flow_of):
        raw = content._array(path, "I")
        self.frame = raw[0::3]
        self.off = raw[1::3]
        self.what = raw[2::3]                 # pattern index << 16 | length, 0x8000: began in earlier packets
        self.cut = os.path.isfile(path[:-4] + ".cut")
        by_flow = {}
        for k, f in enumerate(self.frame):
            by_flow.setdefault(flow_of[f], []).append(k)
        self.by_flow = by_flow
        self.flows = frozenset(by_flow)

    def of_frame(self, flow, frame):
        return [[self.off[k], self.what[k] & 0x7FFF, bool(self.what[k] & 0x8000)]
                for k in self.by_flow.get(flow, ()) if self.frame[k] == frame]


class _Job:
    def __init__(self, what, run):
        self.what = what
        self.done = self.total = 0
        self.error = ""
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(run,), daemon=True)
        self.thread.start()

    def progress(self, done, total, *_):
        self.done, self.total = done, total

    def _run(self, run):
        try:
            run(self)
        except Cancelled:
            self.error = "stopped"
        except (CaptureError, OSError, ValueError) as exc:
            self.error = str(exc) or type(exc).__name__


def _digested(folder):
    """Is the digest there, and written by this version?"""
    try:
        with open(os.path.join(folder, "d_meta.json"), "r", encoding="utf-8") as fh:
            return json.load(fh).get("version", 0) >= content.DIGEST_VERSION
    except (OSError, ValueError, AttributeError):
        return False


class Searcher:
    def __init__(self, session):
        self.session = session
        self.lock = threading.Lock()
        self.found = {}                       # spec key -> Hits
        self.jobs = {}
        self.digesting = None

    def _wait(self, job, block):
        small = self.session.meta["packets"] <= SYNC_PACKETS
        job.thread.join(None if block or small else 0.05)
        if job.thread.is_alive():
            raise Pending(job.what, job.done, job.total)
        if job.error:
            raise FilterError("%s: %s" % (job.what, job.error))

    def hits(self, spec, block=False):
        """-> Hits for a pattern.Spec.  Raises Pending while the capture is still being read."""
        s = self.session
        path = os.path.join(s.store.folder, "s_%s.u32" % spec.key)
        with self.lock:
            got = self.found.get(spec.key)
            if got is not None:
                return got
            job = self.jobs.get(spec.key)
            if job is None and os.path.isfile(path):
                got = self.found[spec.key] = Hits(path, s.store.pkt_flow())
                return got
            if job is None or (job.error and not job.thread.is_alive()):
                def run(j):
                    engine.search(s.capture, s.store.folder, spec, path, j.progress, j.stop.is_set)
                job = self.jobs[spec.key] = _Job(spec.text, run)
        self._wait(job, block)
        with self.lock:
            self.jobs.pop(spec.key, None)
            got = self.found.get(spec.key)
            if got is None:
                got = self.found[spec.key] = Hits(path, s.store.pkt_flow())
            return got

    def digest(self, block=False):
        """Make sure the d_* files exist.  Raises Pending while they are being written."""
        s = self.session
        if _digested(s.store.folder):
            return
        with self.lock:
            job = self.digesting
            if job is None or (job.error and not job.thread.is_alive()):
                def run(j):
                    engine.digest(s.capture, s.store.folder, j.progress, j.stop.is_set)
                job = self.digesting = _Job("comparing", run)
        self._wait(job, block)

    def stop(self):
        with self.lock:
            for job in list(self.jobs.values()) + ([self.digesting] if self.digesting else []):
                job.stop.set()
