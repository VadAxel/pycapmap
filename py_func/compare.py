"""What two captures have in common: hosts, names, fingerprints, and what their packets carry."""

from __future__ import annotations

import os
from collections import Counter

from . import simsig
from .proto import IP_PROTOCOLS, PORT_PROTOCOLS
from .store import FINGERPRINTS

TABLE = ("host", "server", "name") + FINGERPRINTS            # read off the flow table
CONTENT = ("string", "payload", "prefix", "head", "shape")   # read off the digest (content.digest)
KINDS = TABLE + CONTENT + ("similar",)                       # beginnings that are alike, not the same
MAX_ROWS = 200_000


def quote(v):
    """A value as it must be written in a filter term."""
    v = v.replace("\\", "\\\\").replace('"', '\\"').replace(",", "\\,")
    return '"%s"' % v if any(c in v for c in ' ()"\\\t') else v


def facts(s):
    """{kind: {value: flows}} of one session, from its flow table."""
    got = getattr(s, "_facts", None)
    if got is not None:
        return got
    st = s.store
    A, B, BP, P, label = st.a, st.b, st.bp, st.proto, s.label
    host, server, name = {}, {}, {}
    for i in range(s.n):
        a = A[i]
        if not a:
            continue
        b = B[i]
        host[a] = host.get(a, 0) + 1
        if b != a:
            host[b] = host.get(b, 0) + 1
        if P[i] in PORT_PROTOCOLS:
            k = (b, BP[i], P[i])
            server[k] = server.get(k, 0) + 1
        if label[i]:
            name[label[i]] = name.get(label[i], 0) + 1
    out = {"host": {s.ip_text[h]: c for h, c in host.items()},
           "server": {"%s %s/%d" % (s.ip_text[b], IP_PROTOCOLS.get(p, str(p)).lower(), port): c
                      for (b, port, p), c in server.items()},
           "name": {s.labels[k]: c for k, c in name.items()}}
    for col in FINGERPRINTS:
        counts = Counter(getattr(st, col))
        counts.pop(0, None)
        out[col] = {st.strings[k]: c for k, c in counts.items()}
    s._facts = out
    return out


def _term(kind, value):
    if kind == "host":
        return "ip:" + value
    if kind == "server":
        ip, rest = value.split(" ")
        proto, port = rest.split("/")
        return "server:%s dport:%s proto:%s" % (ip, port, proto)
    return "%s:%s" % (kind, quote("=" + value))


class Shared:
    """The list for two sessions.  Needs the digest of both (Pending until they are written)."""

    def __init__(self, a, b, block=False):
        a.searcher.digest(block)
        b.searcher.digest(block)
        self.a, self.b = a, b
        self.score = {}
        rows = []
        fa, fb = facts(a), facts(b)
        for kind in TABLE:
            da, db = fa[kind], fb[kind]
            both = da.keys() & db.keys()
            self.score[kind] = [len(both), len(da), len(db)]
            rows += [[kind, v, da[v], db[v], _term(kind, v)] for v in both]
        for kind in CONTENT:
            da, db = a.store.digest(kind), b.store.digest(kind)
            both = da.keys() & db.keys()
            self.score[kind] = [len(both), len(da), len(db)]
            rows += [[kind, None, da[k][0], db[k][0], None, k, da[k][1:]] for k in both]     # text when shown
        rows += self._similar(a.sims(), b.sims())
        order = {k: n for n, k in enumerate(KINDS)}
        rows.sort(key=lambda r: (order[r[0]], -(r[2] + r[3])))
        self.cut = len(rows) > MAX_ROWS
        self.rows = rows[:MAX_ROWS]
        self.sorted = {}
        self._shapes = None

    def _similar(self, sa, sb):
        """Rows for beginnings of a that are alike some of b without all of those being the same bytes.
        Signatures of a that are alike each other share one row."""
        pairs = simsig.near(sa, sb)
        self.score["similar"] = [len(pairs), len(sa), len(sb)]
        reps = {}
        rows = []
        for sig in sorted((s for s, others in pairs.items() if others != [s]), key=lambda s: (-len(sa[s]), s)):
            got = simsig.near([sig], reps)
            if got:
                reps[got[sig][0]][2] += len(sa[sig])
                continue
            count_b = sum(len(sb[t]) for t in pairs[sig])
            row = ["similar", None, len(sa[sig]), count_b, None, sig, sa[sig][0]]
            reps[sig] = row
            rows.append(row)
        return rows

    def _shape_text(self, key):
        if self._shapes is None:
            self._shapes = {}
            with open(os.path.join(self.a.store.folder, "d_shape.txt"), "r", encoding="ascii") as fh:
                for line in fh:
                    k, _, text = line.rstrip("\n").partition(" ")
                    self._shapes[int(k, 16)] = text
        return self._shapes.get(key, "")

    def _fill(self, r):
        """Text and filter term of a content row, read from the first capture."""
        kind, key = r[0], r[5]
        if kind == "similar":
            from . import extract
            t = extract.read(self.a, self.a.reader, r[6], 4 * simsig.WINDOW)
            raw = bytes((t.data[0] or t.data[1])[:56])
            r[1] = "".join(chr(c) if 32 <= c < 127 else "." for c in raw)
            r[4] = "sim:" + key.hex()
            return
        frame, off, ln = r[6]
        if kind == "shape":
            r[1], r[4] = self._shape_text(key), "shape:%016x" % key
            return
        st = self.a.store
        raw = bytes(self.a.reader.read(st.offsets([frame])[0])[3][off:off + ln])
        if kind == "string":
            text = raw.decode("latin-1")
            r[1] = text
            r[4] = 'text:"=%s"' % text.replace("\\", "\\\\").replace('"', '\\"')
        else:
            shown = "".join(chr(c) if 32 <= c < 127 else "." for c in raw[:32])
            r[1] = "%s  %s%s" % (raw[:24].hex(" "), shown, "  (%d bytes)" % ln if ln > 32 else "")
            r[4] = "hex:" + raw[:32].hex()

    def page(self, sort="kind", desc=False, offset=0, limit=200, kind=""):
        key = (sort, desc, kind)
        rows = self.sorted.get(key)
        if rows is None:
            rows = [r for r in self.rows if not kind or r[0] == kind]
            if sort in ("a", "b"):
                rows.sort(key=lambda r: r[2 if sort == "a" else 3], reverse=desc)
            elif sort == "value":
                rows.sort(key=lambda r: (r[1] or "").lower(), reverse=desc)
            elif desc:
                rows = rows[::-1]
            self.sorted = {key: rows}
        out = []
        for r in rows[offset:offset + limit]:
            if r[1] is None:
                try:
                    self._fill(r)
                except (OSError, IndexError, ValueError):
                    r[1], r[4] = "", ""
            out.append(r[:5])
        return {"total": len(rows), "rows": out, "cut": self.cut,
                "score": {k: v for k, v in self.score.items() if v[1] or v[2]}}
