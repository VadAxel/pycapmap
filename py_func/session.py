"""An opened capture: enrichment, lenses, the filter language and every query the app makes."""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import socket
import time
from array import array

from . import enrich
from .proto import (IP_PROTOCOLS, NOISE_IP_PROTOCOLS, NOISE_PORTS, PORT_PROTOCOLS, classify, service)
from .store import FINGERPRINTS

# flag bits
NOISE, BAD, BADFP, RARE, BEACON, RAREFP, THIN, SCAN, UNANSWERED, EXTERNAL, INTERNAL = (1 << i for i in range(11))
FLAGS = {"noise": NOISE, "bad": BAD, "badfp": BADFP, "rare": RARE, "beacon": BEACON, "rarefp": RAREFP,
         "thin": THIN, "scan": SCAN, "syn": UNANSWERED, "external": EXTERNAL, "internal": INTERNAL}
LENSES = ("rare", "beacon", "rarefp", "thin", "scan", "bad", "badfp")
APPS = ("", "tls", "http", "ssh", "dns")
KINDS = ("", "internal", "external", "special")
TLS = {"1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303, "1.3": 0x0304, "ssl3": 0x0300}
NUMERIC = {"bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "period": "period",
           "port": "bp", "cport": "ap"}
UNITS = {"": 1, "b": 1, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12}
TIME_UNITS = {"": 1, "s": 1, "ms": 1e-3, "m": 60, "min": 60, "h": 3600, "d": 86400}
SORTS = {"time": "t0", "bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "port": "bp",
         "cport": "ap", "period": "period"}
TEXT_SORTS = ("client", "server", "name", "svc", "cc", "tls") + FINGERPRINTS
GROUPS = ("client", "server", "name", "svc", "port", "cc", "proto", "app", "tls") + FINGERPRINTS

SCAN_PORTS = 40
SWEEP_HOSTS = 25
BEACON_MIN = 7             # connections; fewer cannot tell a rhythm from chance
BEACON_JITTER = 0.15       # 4 in 5 gaps must be within this share of the median gap
RARE_FANIN = 2
THIN_SECONDS = 600.0
THIN_RATE = 200.0


class FilterError(ValueError):
    pass


def ip_text(ip):
    if len(ip) == 4:
        return socket.inet_ntoa(ip)
    return socket.inet_ntop(socket.AF_INET6, ip) if len(ip) == 16 else ""


def _number(text, units):
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([a-z]*)", text.lower())
    if not m or m.group(2) not in units:
        raise FilterError("bad number: %s" % text)
    return float(m.group(1)) * units[m.group(2)]


def _tokens(q):
    out = []
    for m in re.finditer(r'\(|\)|(?:[^\s()"]+|"[^"]*")+', q):
        out.append(m.group(0))
    return out


class Session:
    def __init__(self, store, path, geo=None, blocklist=None, badfp=None, notes=()):
        self.store = s = store
        self.path = path
        self.meta = s.meta
        self.notes = list(notes)
        n = self.n = s.n
        strings = s.strings
        names, _ = s.dns()

        # ---- hosts ------------------------------------------------------------------------
        hosts = len(s.ips)
        self.ip_text = [ip_text(ip) for ip in s.ips]
        self.kind = bytearray(hosts)
        self.cc = [""] * hosts
        self.country = [""] * hosts
        self.host_bad = bytearray(hosts)
        self.host_name = [""] * hosts
        self.link_local = bytearray(hosts)
        for h in range(1, hosts):
            ip = s.ips[h]
            k = classify(ip)
            self.kind[h] = 1 if k == "internal" else 2 if k == "external" else 3
            if len(ip) == 16 and ip[0] == 0xFE and ip[1] & 0xC0 == 0x80:
                self.link_local[h] = 1
            if k == "external" and geo is not None:
                iso, name = geo.country(ip)
                if iso:
                    self.cc[h] = iso
                    self.country[h] = name
            if blocklist is not None and ip in blocklist:
                self.host_bad[h] = 1
            known = names.get(ip)
            if known:
                self.host_name[h] = min(known.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))[0]

        # ---- per-flow columns ----------------------------------------------------------------
        A, B, AP, BP, P = s.a, s.b, s.ap, s.bp, s.proto
        self.tot = array("Q", (s.bya[i] + s.byb[i] for i in range(n)))
        self.pk = array("Q", (s.pka[i] + s.pkb[i] for i in range(n)))
        self.dur = array("d", (s.t1[i] - s.t0[i] for i in range(n)))
        self.period = array("f", bytes(4 * n))
        self.flags = array("H", bytes(2 * n))
        self.labels = [""]
        label_ids = {"": 0}
        self.label = array("I", bytes(4 * n))
        self.svcs = [""]
        svc_ids = {"": 0}
        self.svc = array("H", bytes(2 * n))
        self.ccs = [""]
        cc_ids = {"": 0}
        self.fcc = array("H", bytes(2 * n))
        svc_cache = {}
        bad_fp = badfp or {}
        fp_cols = [getattr(s, c) for c in FINGERPRINTS]
        bad_fp_ids = {i for i, text in enumerate(strings) if text and text in bad_fp}
        flags = self.flags
        kind = self.kind
        for i in range(n):
            a, b, p = A[i], B[i], P[i]
            f = 0
            if not a:                                            # non-IP frames
                text = strings[s.l2[i]]
                f = NOISE
            else:
                key = (p, BP[i], AP[i])
                text = svc_cache.get(key)
                if text is None:
                    text = service(p, BP[i]) or service(p, AP[i]) if p in PORT_PROTOCOLS else IP_PROTOCOLS.get(p, "ip/%d" % p)
                    svc_cache[key] = text
                kb = kind[b]
                if kb == 3 or p in NOISE_IP_PROTOCOLS or (p == 17 and (BP[i] in NOISE_PORTS or AP[i] in NOISE_PORTS)) \
                        or (p == 58 and (self.link_local[a] or self.link_local[b] or kb == 3)):
                    f |= NOISE
                if kb == 2:
                    f |= EXTERNAL
                elif kb == 1 and kind[a] == 1:
                    f |= INTERNAL
                if self.host_bad[a] or self.host_bad[b]:
                    f |= BAD
                if p == 6 and s.syn[i] & 1 and not s.fla[i] & 0x10:
                    f |= UNANSWERED
                cc = self.cc[b] or self.cc[a]
                if cc:
                    j = cc_ids.get(cc)
                    if j is None:
                        j = cc_ids[cc] = len(self.ccs)
                        self.ccs.append(cc)
                    self.fcc[i] = j
            j = svc_ids.get(text)
            if j is None:
                j = svc_ids[text] = len(self.svcs)
                self.svcs.append(text)
            self.svc[i] = j
            name = strings[s.name[i]] if s.name[i] else (self.host_name[b] if a else "")   # SNI, Host, DNS query
            if name:
                j = label_ids.get(name)
                if j is None:
                    j = label_ids[name] = len(self.labels)
                    self.labels.append(name)
                self.label[i] = j
            if bad_fp_ids:
                for col in fp_cols:
                    if col[i] in bad_fp_ids:
                        f |= BADFP
                        break
            flags[i] = f
        self.badfp_labels = bad_fp
        self._lenses()
        self.lens_counts = {name: sum(1 for f in flags if f & FLAGS[name]) for name in LENSES + ("noise",)}
        self.t_start = self.meta.get("first_ts") or 0.0
        self.t_end = self.meta.get("last_ts") or self.t_start
        self._window()
        self._orders = {}
        self._matches = {}
        self._memo = {}

    def _window(self):
        """Timeline range that holds the capture; packets stamped far outside it are strays."""
        s = self.store
        keys, pk = s.tl_k, s.tl_pk
        self.tl_lo = self.tl_hi = 0
        if not len(keys):
            return
        lo, hi = keys[0], keys[-1]
        if len(keys) > 2:
            total = sum(pk)
            cum = 0
            q_lo = q_hi = None
            for k, v in zip(keys, pk):
                cum += v
                if q_lo is None and cum >= total * 0.001:
                    q_lo = k
                if cum >= total * 0.999:
                    q_hi = k
                    break
            if (q_hi - q_lo + 1) * 20 < hi - lo + 1:         # the bulk sits in under 5% of the range
                margin = max(1, (q_hi - q_lo + 1) // 2)
                lo = min(k for k in keys if k >= q_lo - margin)
                hi = max(k for k in keys if k <= q_hi + margin)
                strays = sum(v for k, v in zip(keys, pk) if k < lo or k > hi)
                scale = self.meta["tl_scale"]
                self.t_start, self.t_end = lo / scale, (hi + 1) / scale
                self.notes.append("%d packets with timestamps outside the capture window" % strays)
        self.tl_lo, self.tl_hi = lo, hi

    # ---- lenses ---------------------------------------------------------------------------------

    def _lenses(self):
        s, n, flags = self.store, self.n, self.flags
        A, B, BP, P = s.a, s.b, s.bp, s.proto
        clients = set()
        fan_ip, fan_name, per_server = {}, {}, {}
        beacons = {}
        fp_clients = {}
        fails_pair, fails_port = {}, {}
        client_fp = s.ja4
        for i in range(n):
            a = A[i]
            if not a:
                continue
            b = B[i]
            f = flags[i]
            if self.kind[a] == 1:
                clients.add(a)
            if f & EXTERNAL and not f & NOISE:
                fan_ip.setdefault(b, set()).add(a)
                per_server[b] = per_server.get(b, 0) + 1
                lab = self.label[i]
                if lab:
                    fan_name.setdefault(lab, set()).add(a)
            if P[i] in PORT_PROTOCOLS and not f & NOISE:
                beacons.setdefault((a, b, BP[i], P[i]), []).append(i)
            fpid = client_fp[i] or s.ja3[i]
            if fpid:
                fp_clients.setdefault(fpid, set()).add(a)
            if f & UNANSWERED:
                fails_pair.setdefault((a, b), []).append(i)
                fails_port.setdefault((a, BP[i]), []).append(i)
            if self.dur[i] >= THIN_SECONDS and self.pk[i] >= 4 and self.tot[i] / self.dur[i] < THIN_RATE and not f & NOISE:
                flags[i] |= THIN

        crowd = len(clients) >= 5
        for i in range(n):
            f = flags[i]
            if not f & EXTERNAL or f & NOISE:
                continue
            b = B[i]
            lab = self.label[i]
            if crowd:
                rare = len(fan_ip[b]) <= RARE_FANIN and (not lab or len(fan_name[lab]) <= RARE_FANIN)
            else:
                rare = per_server[b] <= RARE_FANIN
            if rare:
                flags[i] |= RARE

        t0 = s.t0
        for ids in beacons.values():
            if len(ids) < BEACON_MIN:
                continue
            starts = sorted(t0[i] for i in ids)
            gaps = sorted(starts[k + 1] - starts[k] for k in range(len(starts) - 1))
            mid = gaps[len(gaps) // 2]
            if mid < 1.0:
                continue
            dev = sorted(abs(g - mid) for g in gaps)[int(0.8 * (len(gaps) - 1) + 0.5)]
            if dev / mid <= BEACON_JITTER:
                for i in ids:
                    flags[i] |= BEACON
                    self.period[i] = mid

        users = {fpid: len(v) for fpid, v in fp_clients.items()}
        if len({a for v in fp_clients.values() for a in v}) >= 3:
            for i in range(n):
                fpid = client_fp[i] or s.ja3[i]
                if fpid and users[fpid] == 1:
                    flags[i] |= RAREFP

        for ids in fails_pair.values():
            if len({BP[i] for i in ids}) >= SCAN_PORTS:
                for i in ids:
                    flags[i] |= SCAN
        for ids in fails_port.values():
            if len({B[i] for i in ids}) >= SWEEP_HOSTS:
                for i in ids:
                    flags[i] |= SCAN

    # ---- filter language ---------------------------------------------------------------------------

    def _ip_ids(self, value):
        parts = [v for v in value.split(",") if v.strip()]
        if len(parts) > 1:
            return frozenset().union(*(self._ip_ids(v) for v in parts))
        value = value.strip()
        try:
            if "/" in value:
                net = ipaddress.ip_network(value, strict=False)
                size = 4 if net.version == 4 else 16
                return frozenset(h for h, ip in enumerate(self.store.ips)
                                 if len(ip) == size and ipaddress.ip_address(ip) in net)
            packed = ipaddress.ip_address(value).packed
            return frozenset(h for h, ip in enumerate(self.store.ips) if ip == packed)
        except ValueError:
            pass
        pat = value.lower()
        if "*" in pat:
            return frozenset(h for h, text in enumerate(self.ip_text) if text and fnmatch.fnmatchcase(text, pat))
        return frozenset(h for h, text in enumerate(self.ip_text) if text and text.startswith(pat))

    @staticmethod
    def _text_ids(table, value):
        parts = [v for v in value.split(",") if v]
        if len(parts) > 1:
            return frozenset().union(*(Session._text_ids(table, v) for v in parts))
        pat = value.lower()
        if pat.startswith("="):
            return frozenset(i for i, text in enumerate(table) if text and text.lower() == pat[1:])
        if "*" in pat:
            return frozenset(i for i, text in enumerate(table) if text and fnmatch.fnmatchcase(text.lower(), pat))
        return frozenset(i for i, text in enumerate(table) if text and pat in text.lower())

    def _ports(self, value):
        out = set()
        for part in value.split(","):
            lo, _, hi = part.partition("-")
            try:
                lo = int(lo)
                hi = int(hi) if hi else lo
            except ValueError:
                raise FilterError("bad port: %s" % part)
            if not 0 <= lo <= hi <= 65535:
                raise FilterError("bad port: %s" % part)
            out.update(range(lo, hi + 1))
        return frozenset(out)

    def _clock(self, text):
        if ":" not in text:
            return self.t_start + _number(text, TIME_UNITS)
        try:
            parts = [float(x) for x in text.split(":")]
        except ValueError:
            raise FilterError("bad time: %s" % text)
        if len(parts) > 3:
            raise FilterError("bad time: %s" % text)
        while len(parts) < 3:
            parts.append(0.0)
        day = time.localtime(self.t_start)
        base = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, 0, 0, 0, 0, 0, -1))
        ts = base + parts[0] * 3600 + parts[1] * 60 + parts[2]
        return ts if ts >= self.t_start - 1 else ts + 86400

    def _term(self, tok, ns):
        def const(v):
            name = "c%d" % len(ns)
            ns[name] = v
            return name

        if tok.startswith('"'):
            tok = tok.strip('"')
        m = re.match(r"([a-z0-9]+)(>=|<=|>|<|=)(.+)$", tok)
        if m and (m.group(1) in NUMERIC or m.group(1) in ("tls", "t", "time")):
            key, op, val = m.groups()
            op = "==" if op == "=" else op
            if key in ("t", "time"):                         # flows alive after / before a moment
                c = const(self._clock(val))
                if op == "==":
                    return "(t0[i] <= %s and t1[i] >= %s)" % (c, c)
                return "(t1[i] >= %s)" % c if op[0] == ">" else "(t0[i] <= %s)" % c
            if key == "tls":
                if val not in TLS:
                    raise FilterError("tls version: %s" % val)
                return "(tlsv[i] and tlsv[i] %s %d)" % (op, TLS[val])
            num = _number(val, TIME_UNITS if key in ("dur", "period") else UNITS)
            return "(%s[i] %s %s)" % (NUMERIC[key], op, const(num))
        key, sep, val = tok.partition(":")
        key = key.lower()
        val = val.strip('"')
        if not sep or not val:
            ips, labels, strs, svcs = self._ip_ids(tok), self._text_ids(self.labels, tok), \
                self._text_ids(self.store.strings, tok), self._text_ids(self.svcs, tok)
            parts = []
            if ips:
                c = const(ips)
                parts.append("a[i] in %s or b[i] in %s" % (c, c))
            if labels:
                parts.append("label[i] in %s" % const(labels))
            if svcs:
                parts.append("svc[i] in %s" % const(svcs))
            if strs:
                c = const(strs)
                parts.append(" or ".join("%s[i] in %s" % (col, c) for col in FINGERPRINTS))
            return "(%s)" % " or ".join(parts) if parts else "False"
        if key in ("ip", "client", "server", "src", "dst"):
            c = const(self._ip_ids(val))
            if key == "ip":
                return "(a[i] in %s or b[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("a" if key in ("client", "src") else "b", c)
        if key in ("port", "cport", "sport", "dport"):
            c = const(self._ports(val))
            if key == "port":
                return "(bp[i] in %s or ap[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("ap" if key == "cport" else "bp", c)
        if key == "proto":
            wanted = {v.lower() for v in val.split(",")}
            nums = frozenset(k for k, name in IP_PROTOCOLS.items() if name.lower() in wanted)
            l2 = frozenset(i for i, text in enumerate(self.store.strings)
                           if text and any(w in text.lower() for w in wanted))
            return "(proto[i] in %s or (not a[i] and l2[i] in %s))" % (const(nums), const(l2))
        if key == "svc":
            return "(svc[i] in %s)" % const(self._text_ids(self.svcs, val))
        if key == "app":
            wanted = val.lower().split(",")
            if not all(v in APPS[1:] for v in wanted):
                raise FilterError("app: %s" % val)
            return "(app[i] in %s)" % const(frozenset(APPS.index(v) for v in wanted))
        if key in ("name", "sni", "host"):
            return "(label[i] in %s)" % const(self._text_ids(self.labels, val))
        if key == "cc":
            wanted = {v.upper() for v in val.split(",")}
            return "(fcc[i] in %s)" % const(frozenset(i for i, c in enumerate(self.ccs) if c in wanted))
        if key in FINGERPRINTS:
            return "(%s[i] in %s)" % (key, const(self._text_ids(self.store.strings, val)))
        if key == "fp":
            c = const(self._text_ids(self.store.strings, val))
            return "(%s)" % " or ".join("%s[i] in %s" % (col, c) for col in FINGERPRINTS)
        if key == "tls":
            wanted = val.split(",")
            if not all(v in TLS for v in wanted):
                raise FilterError("tls version: %s" % val)
            return "(tlsv[i] in %s)" % const(frozenset(TLS[v] for v in wanted))
        if key == "is":
            if val.lower() in FLAGS:
                return "(flags[i] & %d)" % FLAGS[val.lower()]
            if val.lower() in APPS[1:]:
                return "(app[i] == %d)" % APPS.index(val.lower())
            raise FilterError("is: %s" % val)
        if key in ("t", "time"):
            lo, sep, hi = val.partition("-")
            lo_t = self._clock(lo)
            hi_t = self._clock(hi) if sep and hi else lo_t + 1.0
            return "(t1[i] >= %s and t0[i] <= %s)" % (const(lo_t), const(hi_t))
        if key == "flow":
            return "(i in %s)" % const(frozenset(int(v) for v in val.split(",") if v.isdigit()))
        raise FilterError("unknown key: %s" % key)

    def _compile(self, q):
        """Filter text -> Python expression over ``i`` plus its constants."""
        toks = _tokens(q)
        ns = {}
        pos = 0

        def parse_or():
            nonlocal pos
            left = parse_and()
            while pos < len(toks) and toks[pos].lower() == "or":
                pos += 1
                left = "(%s or %s)" % (left, parse_and())
            return left

        def parse_and():
            nonlocal pos
            parts = []
            while pos < len(toks) and toks[pos] != ")" and toks[pos].lower() != "or":
                parts.append(parse_unary())
            if not parts:
                raise FilterError("empty expression")
            return "(%s)" % " and ".join(parts)

        def parse_unary():
            nonlocal pos
            tok = toks[pos]
            if tok == "(":
                pos += 1
                inner = parse_or()
                if pos >= len(toks) or toks[pos] != ")":
                    raise FilterError("missing )")
                pos += 1
                return inner
            if tok.lower() == "not" or tok in ("-", "!"):
                pos += 1
                if pos >= len(toks):
                    raise FilterError("nothing after not")
                return "(not %s)" % parse_unary()
            if tok[0] in "-!" and len(tok) > 1:
                toks[pos] = tok[1:]
                return "(not %s)" % parse_unary()
            pos += 1
            return self._term(tok, ns)

        expr = parse_or()
        if pos < len(toks):
            raise FilterError("unexpected %s" % toks[pos])
        return expr, ns

    def order(self, sort="bytes", desc=True):
        key = (sort, desc)
        got = self._orders.get(key)
        if got is None:
            if sort in SORTS and sort not in ("port", "cport"):
                col = getattr(self, SORTS[sort], None)
                if col is None:
                    col = getattr(self.store, SORTS[sort])
                got = array("I", sorted(range(self.n), key=col.__getitem__, reverse=desc))
            else:
                got = self._text_order(sort, desc)
            self._orders[key] = got
        return got

    def _text_order(self, sort, desc):
        """Order by a text column; flows without a value go last either way, ties stay biggest first."""
        s = self.store
        if sort in ("client", "server"):
            col = s.a if sort == "client" else s.b
            by_addr = sorted(range(1, len(s.ips)), key=lambda h: (len(s.ips[h]), s.ips[h]))
            rank = [-1] * len(s.ips)
            for pos, h in enumerate(by_addr):
                rank[h] = pos
        elif sort in ("tls", "port", "cport"):                # 0 means "none"
            col = s.tlsv if sort == "tls" else s.bp if sort == "port" else s.ap
            rank = {v: (v or -1) for v in set(col)}
        else:
            col, table = {"name": (self.label, self.labels), "svc": (self.svc, self.svcs),
                          "cc": (self.fcc, self.ccs)}.get(sort) or (getattr(s, sort), s.strings)
            rank = [-1] * len(table)
            for pos, j in enumerate(sorted((j for j, t in enumerate(table) if t), key=lambda j: table[j].lower())):
                rank[j] = pos
        base = self.order("bytes", True)
        have = sorted((i for i in base if rank[col[i]] >= 0), key=lambda i: rank[col[i]], reverse=desc)
        return array("I", have + [i for i in base if rank[col[i]] < 0])

    def match(self, q="", sort="bytes", desc=True):
        """Flow ids that pass the filter, in the requested order."""
        if sort not in SORTS and sort not in TEXT_SORTS:
            sort = "bytes"
        q = " ".join(q.split())
        key = (q, sort, desc)
        got = self._matches.get(key)
        if got is not None:
            return got
        order = self.order(sort, desc)
        if not q:
            got = order
        else:
            expr, ns = self._compile(q)
            s = self.store
            ns.update(order=order, a=s.a, b=s.b, ap=s.ap, bp=s.bp, proto=s.proto, app=s.app, tlsv=s.tlsv, l2=s.l2,
                      t0=s.t0, t1=s.t1, bya=s.bya, byb=s.byb, tot=self.tot, pk=self.pk, dur=self.dur,
                      period=self.period, flags=self.flags, label=self.label, svc=self.svc, fcc=self.fcc,
                      **{c: getattr(s, c) for c in FINGERPRINTS})
            ns["__builtins__"] = {}
            got = array("I", eval("[i for i in order if %s]" % expr, ns))   # noqa: S307
        if len(self._matches) > 12:
            self._matches.pop(next(iter(self._matches)))
        self._matches[key] = got
        return got

    # ---- queries ---------------------------------------------------------------------------------------

    def _cached(self, key, make):
        got = self._memo.get(key)
        if got is None:
            if len(self._memo) > 24:
                self._memo.pop(next(iter(self._memo)))
            got = self._memo[key] = make()
        return got

    def row(self, i):
        s = self.store
        st = s.strings
        a, b = s.a[i], s.b[i]
        return [i, s.t0[i], self.ip_text[a], s.ap[i], self.ip_text[b], s.bp[i], self.labels[self.label[i]],
                IP_PROTOCOLS.get(s.proto[i], str(s.proto[i])) if a else "", self.svcs[self.svc[i]],
                self.ccs[self.fcc[i]], s.bya[i], s.byb[i], self.pk[i], self.dur[i],
                s.tlsv[i], st[s.ja4[i]], st[s.ja3[i]], st[s.ja4s[i]], st[s.ja3s[i]], st[s.ja4h[i]], st[s.ja4x[i]],
                st[s.ja4t[i]], st[s.ja4ts[i]], st[s.ja4ssh[i]], self.flags[i], round(self.period[i], 2),
                s.fla[i], s.flb[i], self.kind[a], self.kind[b], APPS[s.app[i]] if s.app[i] < len(APPS) else ""]

    def flows(self, q="", sort="bytes", desc=True, offset=0, limit=200):
        ids = self.match(q, sort, desc)
        return {"total": len(ids), "rows": [self.row(i) for i in ids[offset:offset + limit]]}

    def totals(self, q=""):
        return self._cached(("totals", " ".join(q.split())), lambda: self._totals(q))

    def _totals(self, q):
        ids = self.match(q)
        tot, pk = self.tot, self.pk
        return {"flows": len(ids), "bytes": sum(tot[i] for i in ids), "packets": sum(pk[i] for i in ids)}

    def _group_key(self, by):
        s = self.store
        st = s.strings
        if by == "client":
            return s.a, self.ip_text
        if by == "server":
            return s.b, self.ip_text
        if by == "name":
            return self.label, self.labels
        if by == "svc":
            return self.svc, self.svcs
        if by == "port":
            return s.bp, None
        if by == "cc":
            return self.fcc, self.ccs
        if by == "proto":
            return s.proto, IP_PROTOCOLS
        if by == "app":
            return s.app, APPS
        if by == "tls":
            return s.tlsv, {v: k for k, v in TLS.items()}
        if by in FINGERPRINTS:
            return getattr(s, by), st
        raise FilterError("group: %s" % by)

    def groups(self, q="", by="server", sort="bytes", desc=True, offset=0, limit=200):
        """Matching flows grouped by one column: [value, flows, bytes, packets, clients, first, last]."""
        col, table = self._group_key(by)
        s = self.store
        tot, pk, A = self.tot, self.pk, s.a
        acc = {}
        for i in self.match(q):
            k = col[i]
            g = acc.get(k)
            if g is None:
                acc[k] = [1, tot[i], pk[i], {A[i]}, s.t0[i], s.t1[i]]
            else:
                g[0] += 1
                g[1] += tot[i]
                g[2] += pk[i]
                g[3].add(A[i])
                if s.t0[i] < g[4]:
                    g[4] = s.t0[i]
                if s.t1[i] > g[5]:
                    g[5] = s.t1[i]
        rows = []
        for k, g in acc.items():
            if table is None:
                text = str(k)
            elif isinstance(table, dict):
                text = table.get(k, str(k) if k else "")
            else:
                text = table[k] if k < len(table) else ""
            extra = ""
            if by in ("client", "server") and k:
                extra = self.host_name[k]
            elif by in FINGERPRINTS:
                extra = self.badfp_labels.get(text, "")
            rows.append([text, g[0], g[1], g[2], len(g[3]), g[4], g[5], extra])
        index = {"flows": 1, "bytes": 2, "pkts": 3, "clients": 4, "time": 5}.get(sort, 2)
        if sort == "value":                                  # numbers as numbers, text ignoring case
            rows.sort(key=lambda r: (0, int(r[0]), "") if r[0].isdigit() else (1, 0, r[0].lower()), reverse=desc)
        else:
            rows.sort(key=lambda r: (r[index], r[2]), reverse=desc)
        return {"total": len(rows), "rows": rows[offset:offset + limit], "by": by}

    def graph(self, q="", max_nodes=40):
        """Hosts and links of the matching flows; the tail is folded into one node per kind."""
        return self._cached(("graph", " ".join(q.split()), max_nodes), lambda: self._graph(q, max_nodes))

    def _graph(self, q, max_nodes):
        s = self.store
        A, B, bya, byb = s.a, s.b, s.bya, s.byb
        vol = {}
        pair = {}
        flagged = {}
        for i in self.match(q):
            a = A[i]
            if not a:
                continue
            b = B[i]
            x, y = bya[i], byb[i]
            v = vol.get(a)
            if v is None:
                vol[a] = [x, y]
            else:
                v[0] += x
                v[1] += y
            v = vol.get(b)
            if v is None:
                vol[b] = [y, x]
            else:
                v[0] += y
                v[1] += x
            key = (a, b) if a < b else (b, a)
            p = pair.get(key)
            if p is None:
                p = pair[key] = [0, 0]
            if a < b:
                p[0] += x
                p[1] += y
            else:
                p[0] += y
                p[1] += x
            f = self.flags[i] & (BAD | SCAN | BEACON | RARE | BADFP)
            if f:
                flagged[a] = flagged.get(a, 0) | f
                flagged[b] = flagged.get(b, 0) | (f & ~(SCAN | BEACON))
        ranked = sorted(vol, key=lambda h: vol[h][0] + vol[h][1], reverse=True)
        keep = ranked[:max_nodes]
        chosen = set(keep)
        for h in ranked[max_nodes:]:
            if len(keep) >= max_nodes + 25:
                break
            if self.host_bad[h] or flagged.get(h, 0) & (BAD | BADFP):
                keep.append(h)
                chosen.add(h)
        index = {h: n for n, h in enumerate(keep)}
        nodes = [{"id": self.ip_text[h], "name": self.host_name[h], "kind": KINDS[self.kind[h]], "cc": self.cc[h],
                  "tx": vol[h][0], "rx": vol[h][1], "bad": bool(self.host_bad[h]), "flags": flagged.get(h, 0)}
                 for h in keep]
        other = {}
        counts = {}
        for h in ranked:
            if h not in chosen:
                counts[self.kind[h]] = counts.get(self.kind[h], 0) + 1
        for k, cnt in sorted(counts.items()):
            other[k] = len(nodes)
            nodes.append({"id": "other:" + KINDS[k], "name": "", "kind": KINDS[k], "cc": "", "tx": 0, "rx": 0,
                          "bad": False, "flags": 0, "other": cnt})
        edges = {}
        for (a, b), (ab, ba) in pair.items():
            ia = index[a] if a in index else other[self.kind[a]]
            ib = index[b] if b in index else other[self.kind[b]]
            if ia == ib:
                continue
            if ia > ib:
                ia, ib, ab, ba = ib, ia, ba, ab
            e = edges.get((ia, ib))
            if e is None:
                edges[(ia, ib)] = [ab, ba]
            else:
                e[0] += ab
                e[1] += ba
        for (ia, ib), (ab, ba) in edges.items():
            for n_, tx, rx in ((ia, ab, ba), (ib, ba, ab)):
                if "other" in nodes[n_]:
                    nodes[n_]["tx"] += tx
                    nodes[n_]["rx"] += rx
        out = sorted(([ia, ib, ab, ba] for (ia, ib), (ab, ba) in edges.items()), key=lambda e: -(e[2] + e[3]))
        return {"nodes": nodes, "edges": out[:4000], "hosts": len(vol)}

    def timeline(self, q="", bins=600):
        """All traffic per bin (exact) and, with a filter, the matching flows spread over their lifetime."""
        s = self.store
        if not len(s.tl_k):
            return {"t0": 0, "step": 1, "all": [], "match": None}
        scale = self.meta["tl_scale"]
        lo, hi = self.tl_lo, self.tl_hi
        per = max(1, -(-(hi - lo + 1) // bins))
        nb = (hi - lo) // per + 1
        total = [0] * nb
        for k, v in zip(s.tl_k, s.tl_by):
            if lo <= k <= hi:
                total[(k - lo) // per] += v
        step = per / scale
        start = lo / scale
        match = None
        if q.strip():
            match = [0.0] * nb
            t0, t1, tot = s.t0, s.t1, self.tot
            for i in self.match(q):
                x0 = (t0[i] - start) / step
                x1 = (t1[i] - start) / step
                b0 = min(nb - 1, max(0, int(x0)))
                b1 = min(nb - 1, max(0, int(x1)))
                if b0 == b1:
                    match[b0] += tot[i]
                else:
                    share = tot[i] / (x1 - x0)
                    match[b0] += share * (b0 + 1 - x0)
                    match[b1] += share * (x1 - b1)
                    for b in range(b0 + 1, b1):
                        match[b] += share
        return {"t0": start, "step": step, "all": total, "match": match}

    def summary(self):
        m = self.meta
        hosts = sum(1 for k in self.kind if k)
        return {
            "file": self.path, "format": m["format"], "engine": m["engine"], "packets": m["packets"],
            "bytes": m["bytes"], "flows": self.n, "hosts": hosts, "first": self.t_start, "last": self.t_end,
            "warnings": m["warnings"] + self.notes, "overflow": m.get("overflow_packets", 0),
            "lenses": self.lens_counts,
            "linktypes": m["linktypes"], "groups": list(GROUPS),
        }


def load_badfp(path):
    """database/badfp.txt -> {fingerprint: label}"""
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                part = line.split("#", 1)[0].split(None, 1)
                if part:
                    out[part[0].lower()] = part[1].strip() if len(part) > 1 else ""
    except OSError:
        pass
    return out


def open_session(store, path):
    geo = blocklist = None
    notes = []
    try:
        geo = enrich.GeoIP()
    except Exception as exc:
        notes.append("no country lookup (%s)" % exc)
    try:
        blocklist = enrich.Blocklist()
    except Exception as exc:
        notes.append("no bad-IP check (%s)" % exc)
    return Session(store, path, geo, blocklist, load_badfp(os.path.join(enrich.DATABASE_DIR, "badfp.txt")), notes)
