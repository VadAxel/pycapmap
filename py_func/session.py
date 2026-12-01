"""An opened capture: enrichment, lenses, the filter language and every query the app makes."""

from __future__ import annotations

import ipaddress
import operator
import os
import re
import socket
import threading
import time
from array import array
from collections import Counter

from . import enrich, pattern, simsig
from .proto import (APPS, IP_PROTOCOLS, NOISE_IP_PROTOCOLS, NOISE_PORTS, PORT_PROTOCOLS, classify, shown)
from .search import FilterError, Searcher
from .store import FINGERPRINTS

# flag bits
(NOISE, BAD, BADFP, RARE, BEACON, RAREFP, THIN, SCAN, UNANSWERED, EXTERNAL, INTERNAL, OFFPORT, LOGIN, DAMAGED,
 SELFSIGNED, TUNNEL, DNSTUN, ICMPTUN, UPLOAD, FRAGMENT) = (1 << i for i in range(20))
FLAGS = {"noise": NOISE, "bad": BAD, "badfp": BADFP, "rare": RARE, "beacon": BEACON, "rarefp": RAREFP,
         "thin": THIN, "scan": SCAN, "syn": UNANSWERED, "external": EXTERNAL, "internal": INTERNAL,
         "offport": OFFPORT, "login": LOGIN, "damaged": DAMAGED, "selfsigned": SELFSIGNED, "tunnel": TUNNEL,
         "dnstun": DNSTUN, "icmptun": ICMPTUN, "upload": UPLOAD, "frag": FRAGMENT}
KINDS = ("", "internal", "external", "special")
TLS = {"1.0": 0x0301, "1.1": 0x0302, "1.2": 0x0303, "1.3": 0x0304, "ssl3": 0x0300}
NUMERIC = {"bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "period": "period",
           "port": "bp", "cport": "ap"}
UNITS = {"": 1, "b": 1, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12}
TIME_UNITS = {"": 1, "s": 1, "ms": 1e-3, "m": 60, "min": 60, "h": 3600, "d": 86400}
SORTS = {"time": "t0", "bytes": "tot", "up": "bya", "down": "byb", "pkts": "pk", "dur": "dur", "port": "bp",
         "cport": "ap", "period": "period", "vlan": "vlan", "tid": "tid", "stream": ""}
TEXT_SORTS = ("client", "server", "name", "svc", "cc", "tls", "tun") + FINGERPRINTS
GROUPS = ("client", "server", "name", "svc", "port", "cc", "proto", "app", "tls", "tun", "tid", "vlan") + FINGERPRINTS

SCAN_PORTS = 40
SWEEP_HOSTS = 25
BEACON_MIN = 7             # connections; fewer cannot tell a rhythm from chance
BEACON_JITTER = 0.15       # 4 in 5 gaps must be within this share of the median gap
RARE_FANIN = 2
THIN_SECONDS = 600.0
THIN_RATE = 200.0
UPLOAD_BYTES = 1_000_000   # sent to one outside host, all its streams together ...
UPLOAD_RATIO = 4           # ... and this many times what came back
DNSTUN_NAMES = 20          # different names asked for under one domain ...
DNSTUN_LENGTH = 24         # ... whose part before the domain is this long on average
ICMPTUN_PACKETS = 20
ICMPTUN_SIZE = 300         # mean bytes of a ping packet; an ordinary one is under 100
ICMPTUN_BYTES = 20000
_SECOND_LEVEL = frozenset(("co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go"))
CONV_SORTS = {"client": 0, "server": 1, "port": 2, "svc": 3, "name": 4, "streams": 5, "up": 6, "down": 7, "pkts": 8,
              "time": 9}


def ip_text(ip):
    if len(ip) == 4:
        return socket.inet_ntoa(ip)
    return socket.inet_ntop(socket.AF_INET6, ip) if len(ip) == 16 else ""


def _number(text, units):
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([a-z]*)", text.lower())
    if not m or m.group(2) not in units:
        raise FilterError("bad number: %s" % text)
    return float(m.group(1)) * units[m.group(2)]


_TOKEN = re.compile(r'\s*(\(|\)|(?:[^\s()"]+|"(?:[^"\\]|\\.)*")+)')
KEYS = frozenset(("ip", "client", "server", "src", "dst", "port", "cport", "sport", "dport", "proto", "svc", "app",
                  "name", "sni", "host", "cc", "tls", "t", "time", "flow", "stream", "fp", "is", "tun", "tid", "vlan",
                  "shape", "sim")
                 + FINGERPRINTS + pattern.KINDS)
MAX_TERMS = 4000
MAX_DEPTH = 40


def _tokens(q):
    """Terms and parentheses.  Inside quotes anything goes; \\ escapes a quote, a comma or itself."""
    out = []
    pos = 0
    q = q.rstrip()
    while pos < len(q):
        m = _TOKEN.match(q, pos)
        if not m:
            raise FilterError('missing "')
        out.append(m.group(1))
        pos = m.end()
    if len(out) > MAX_TERMS:
        raise FilterError("too many terms")
    return out


def _norm(q):
    return " ".join(_tokens(q))


def _bare(tok):
    """A term without the quotes that held it together (escapes stay: they still protect commas)."""
    return re.sub(r'\\.|"', lambda m: "" if m.group(0) == '"' else m.group(0), tok)


def _alts(val):
    """The comma-separated alternatives of a value, unescaped."""
    return [re.sub(r"\\(.)", r"\1", part) for part in re.findall(r"(?:[^,\\]|\\.)+", val)]


def _quoted(v):
    """A value as it must be written in a term: escaped, and in quotes when it needs them."""
    v = v.replace("\\", "\\\\").replace('"', '\\"').replace(",", "\\,")
    return '"%s"' % v if any(c in v for c in ' ()"\\\t') else v


def _glob(pat):
    """Matcher for a pattern where * stands for anything.  No regex: its time must not depend on the pattern."""
    parts = pat.split("*")
    first, last = parts[0], parts[-1]
    middle = [p for p in parts[1:-1] if p]
    least = len(first) + len(last)

    def match(text):
        if len(text) < least or not text.startswith(first) or not text.endswith(last):
            return False
        pos, end = len(first), len(text) - len(last)
        for part in middle:
            pos = text.find(part, pos, end)
            if pos < 0:
                return False
            pos += len(part)
        return True
    return match


def _tls_version(text):
    v = TLS.get(text.lower())
    if v is None:                                            # one the table has no name for: 0x7f1c
        if not re.fullmatch(r"0x[0-9a-f]{1,4}", text.lower()):
            raise FilterError("tls version: %s" % text)
        v = int(text, 16)
    return v


class Session:
    def __init__(self, store, path, geo=None, blocklist=None, badfp=None, notes=()):
        self.store = s = store
        self.path = path
        self.reader = None                    # set by whoever opens the capture file for packets
        self.capture = path                   # the file the packets are read from (the unpacked copy of an archive)
        self.searcher = Searcher(self)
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
        self.tot = array("Q", map(operator.add, s.bya, s.byb))
        self.pk = array("Q", map(operator.add, s.pka, s.pkb))
        self.dur = array("d", map(operator.sub, s.t1, s.t0))
        self.period = array("f", bytes(4 * n))
        self.flags = array("I", bytes(4 * n))
        self.labels = [""]
        label_ids = {"": 0}
        self.label = array("I", bytes(4 * n))
        self.svcs = [""]
        svc_ids = {"": 0}
        self.svc = array("I", bytes(4 * n))
        self.ccs = [""]
        cc_ids = {"": 0}
        self.fcc = array("H", bytes(2 * n))
        svc_cache = {}
        mark, tun, app = s.mark, s.tun, s.app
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
                key = (p, BP[i], AP[i], app[i])
                got = svc_cache.get(key)
                if got is None:
                    got = shown(*key) if p in PORT_PROTOCOLS else (IP_PROTOCOLS.get(p, "ip/%d" % p), False)
                    if not got[0]:                           # nothing known about the port: the transport it is
                        got = (IP_PROTOCOLS.get(p, str(p)), False)
                    svc_cache[key] = got
                text = got[0]
                if got[1]:
                    f = OFFPORT
                m = mark[i]
                if m:
                    f |= (DAMAGED if m & 1 else 0) | (LOGIN if m & 2 else 0) | (SELFSIGNED if m & 4 else 0) \
                        | (FRAGMENT if m & 8 else 0)
                if tun[i]:
                    f |= TUNNEL
                kb = kind[b]
                # TCP is never broadcast: 10.1.2.255 can be a host in a /16
                if (kb == 3 and p != 6) or p in NOISE_IP_PROTOCOLS \
                        or (p == 17 and (BP[i] in NOISE_PORTS or AP[i] in NOISE_PORTS)) \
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
        seen = {}
        for f in flags:
            seen[f] = seen.get(f, 0) + 1
        self.lens_counts = {name: sum(c for f, c in seen.items() if f & bit) for name, bit in FLAGS.items()}
        self.hosts = len((set(A) | set(B)) - {0})
        self.names = {c: n for c, n in zip(self.cc, self.country) if c}      # country code -> name
        self.t_start = self.meta.get("first_ts") or 0.0
        self.t_end = self.meta.get("last_ts") or self.t_start
        self._window()
        self._orders = {}
        self._matches = {}
        self._memo = {}
        self._grouped = (None, [])            # the last group list, by what was asked
        self._convs = (None, [])              # the last list of conversations
        self._hits = (None, [], False)        # the last list of packets that matched search terms
        self._shapes = None
        self._sims = None
        self._exact = {}                      # table -> {lower-cased text: ids}
        self._hosts = None                    # packed address -> host id
        self._lock = threading.RLock()        # the caches below are shared by every request thread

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

    lens_core = 20000          # flows from which the lens pass is worth a process of the core

    def _lenses(self):
        """Flags that need the whole capture: the slow part of opening.  The core does it when it is there and
        there are enough flows (core/src/lens.rs gives what _lenses_py gives); dnstun, which needs the names,
        stays here.  Whatever goes wrong with the core, the pass is done here."""
        if self.n >= self.lens_core and self._lenses_core():
            self._dnstun()
        else:
            self._lenses_py()

    def _lenses_core(self):
        """thin, rare, beacon, rare fingerprint, scan, upload and icmptun by the core.  -> it did them"""
        import shutil
        import subprocess
        import sys
        import tempfile
        from . import engine
        whole = dict(SCAN_PORTS=SCAN_PORTS, SWEEP_HOSTS=SWEEP_HOSTS, BEACON_MIN=BEACON_MIN, RARE_FANIN=RARE_FANIN,
                     UPLOAD_BYTES=UPLOAD_BYTES, UPLOAD_RATIO=UPLOAD_RATIO, ICMPTUN_PACKETS=ICMPTUN_PACKETS,
                     ICMPTUN_SIZE=ICMPTUN_SIZE, ICMPTUN_BYTES=ICMPTUN_BYTES)
        real = dict(BEACON_JITTER=BEACON_JITTER, THIN_SECONDS=THIN_SECONDS, THIN_RATE=THIN_RATE)
        bits = dict(NOISE=NOISE, RARE=RARE, BEACON=BEACON, RAREFP=RAREFP, THIN=THIN, SCAN=SCAN, UNANSWERED=UNANSWERED,
                    EXTERNAL=EXTERNAL, UPLOAD=UPLOAD, ICMPTUN=ICMPTUN)
        # the core counts with whole numbers where these are whole numbers, as Python does: of another kind, not there
        if not all(type(v) is int and 0 <= v < 1 << 62 for v in whole.values()) or BEACON_MIN < 2 \
                or not all(type(v) in (int, float) and abs(v) < 1 << 53 for v in real.values()):
            return False
        work = None
        try:
            core = engine.core_path()
            if not core:
                return False
            os.makedirs(engine.CACHE, mode=0o700, exist_ok=True)
            work = tempfile.mkdtemp(prefix="lens-", dir=engine.CACHE)

            def dump(name, arr):
                if sys.byteorder == "big" and arr.itemsize > 1:
                    arr = array(arr.typecode, arr)
                    arr.byteswap()
                with open(os.path.join(work, name), "wb") as fh:
                    fh.write(arr.tobytes() if isinstance(arr, array) else bytes(arr))

            def load(name, code):
                arr = array(code)
                with open(os.path.join(work, name), "rb") as fh:
                    arr.frombytes(fh.read())
                if sys.byteorder == "big":
                    arr.byteswap()
                return arr

            dump("flags.u32", self.flags)
            dump("label.u32", self.label)
            dump("kind.u8", self.kind)
            lines = ["%s %d" % kv for kv in list(whole.items()) + list(bits.items())]
            lines += ["%s %r" % (k, float(v)) for k, v in real.items()]
            lines.append("PORT_PROTOCOLS " + " ".join(str(p) for p in sorted(PORT_PROTOCOLS)))
            with open(os.path.join(work, "limits.txt"), "w", encoding="ascii") as fh:
                fh.write("\n".join(lines) + "\n")
            res = subprocess.run([core, "lenses", self.store.folder, work], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 text=True, timeout=600)
            if res.returncode != 0 or res.stdout.strip().splitlines()[-1:] != ["OK"]:
                return False
            flags, period = load("lensed.u32", "I"), load("period.f32", "f")
            if len(flags) != self.n or len(period) != self.n:
                return False
            self.flags[:] = flags                # (the arrays themselves stay: others hold them)
            self.period[:] = period
            return True
        except Exception:                        # no core, no room, a core that fails: the pass is done here
            return False
        finally:
            if work:
                shutil.rmtree(work, ignore_errors=True)

    def _lenses_py(self):
        """The whole pass here.  Written as passes over id lists."""
        s, n, flags = self.store, self.n, self.flags
        A, B, BP, P = s.a, s.b, s.bp, s.proto
        kind, label = self.kind, self.label
        ip = [i for i in range(n) if A[i]]                    # flows between addresses
        quiet = [i for i in ip if not flags[i] & NOISE]
        ext = [i for i in quiet if flags[i] & EXTERNAL]

        dur, pk, tot = self.dur, self.pk, self.tot
        for i in quiet:
            if dur[i] >= THIN_SECONDS and pk[i] >= 4 and tot[i] / dur[i] < THIN_RATE:
                flags[i] |= THIN

        # rare: few clients talk to the address (and to the name)
        if len({A[i] for i in ip if kind[A[i]] == 1}) >= 5:
            fan_ip = Counter(p >> 32 for p in {(B[i] << 32) | A[i] for i in ext})
            fan_name = Counter(p >> 32 for p in {(label[i] << 32) | A[i] for i in ext if label[i]})
            for i in ext:
                lab = label[i]
                if fan_ip[B[i]] <= RARE_FANIN and (not lab or fan_name[lab] <= RARE_FANIN):
                    flags[i] |= RARE
        else:
            per_server = Counter(B[i] for i in ext)
            for i in ext:
                if per_server[B[i]] <= RARE_FANIN:
                    flags[i] |= RARE

        # beacon: the same client, server and port again and again at a steady pace
        port = [i for i in quiet if P[i] in PORT_PROTOCOLS]
        hosts = len(s.ips)
        keys = [((A[i] * hosts + B[i]) << 24) | (BP[i] << 8) | P[i] for i in port]
        often = {k for k, c in Counter(keys).items() if c >= BEACON_MIN}
        if often:
            t0 = s.t0
            groups = {}
            for i, k in zip(port, keys):
                if k in often:
                    groups.setdefault(k, []).append(i)
            for ids in groups.values():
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

        # rare fingerprint: one client only
        ja4, ja3 = s.ja4, s.ja3
        fps = [ja4[i] or ja3[i] for i in ip]
        pairs = {(f << 32) | A[i] for i, f in zip(ip, fps) if f}
        if len({p & 0xFFFFFFFF for p in pairs}) >= 3:
            users = Counter(p >> 32 for p in pairs)
            for i, f in zip(ip, fps):
                if f and users[f] == 1:
                    flags[i] |= RAREFP

        # scan: many unanswered ports on one host, or one port on many hosts
        fails_pair, fails_port = {}, {}
        for i in ip:
            if flags[i] & UNANSWERED:
                fails_pair.setdefault((A[i], B[i]), []).append(i)
                fails_port.setdefault((A[i], BP[i]), []).append(i)
        for ids in fails_pair.values():
            if len({BP[i] for i in ids}) >= SCAN_PORTS:
                for i in ids:
                    flags[i] |= SCAN
        for ids in fails_port.values():
            if len({B[i] for i in ids}) >= SWEEP_HOSTS:
                for i in ids:
                    flags[i] |= SCAN

        # upload: far more went out to one outside host than came back, over all streams with it
        bya, byb = s.bya, s.byb
        out = {}
        for i in quiet:
            a, b = A[i], B[i]
            if kind[b] == 2 and kind[a] == 1:
                k, up, down = (a, b), bya[i], byb[i]
            elif kind[a] == 2 and kind[b] == 1:               # an outside client that pulls from an inside server
                k, up, down = (b, a), byb[i], bya[i]
            else:
                continue
            g = out.get(k)
            if g is None:
                out[k] = [up, down, [i]]
            else:
                g[0] += up
                g[1] += down
                g[2].append(i)
        for (inside, _), (up, down, ids) in out.items():
            if up >= UPLOAD_BYTES and up >= UPLOAD_RATIO * down:
                for i in ids:
                    if (bya[i] > byb[i]) == (A[i] == inside):
                        flags[i] |= UPLOAD

        self._dnstun()

        # icmptun: ping that carries a lot, or whose answers are not echoes
        pka, pkb = s.pka, s.pkb
        for i in quiet:
            if P[i] in (1, 58) and pk[i] >= ICMPTUN_PACKETS:
                lopsided = False
                if pka[i] >= 5 and pkb[i] >= 5:
                    ma, mb = bya[i] / pka[i], byb[i] / pkb[i]
                    lopsided = abs(ma - mb) > 0.25 * max(ma, mb) and tot[i] >= ICMPTUN_BYTES
                if tot[i] >= ICMPTUN_SIZE * pk[i] or lopsided:
                    flags[i] |= ICMPTUN

    def _dnstun(self):
        """dnstun: many long, different names asked for under one domain."""
        s, flags, label, labels = self.store, self.flags, self.label, self.labels
        A, dns = s.a, bytes((APPS.index("dns"),))
        apps = s.app.tobytes()
        parted = {}                              # label -> (its domain, what stands before it), or () for none
        domains = {}
        i = apps.find(dns)
        while i >= 0:
            lab = label[i]
            if lab and A[i]:
                got = parted.get(lab)
                if got is None:
                    name = labels[lab].lower().rstrip(".")
                    parts = name.split(".")
                    keep = 3 if len(parts[-1]) == 2 and len(parts) > 2 and parts[-2] in _SECOND_LEVEL else 2
                    if len(parts) <= keep or parts[-1] == "arpa":
                        got = ()
                    else:
                        dom = ".".join(parts[-keep:])
                        got = (dom, name[:-len(dom) - 1])
                    parted[lab] = got
                if got:
                    domains.setdefault(got[0], {}).setdefault(got[1], []).append(i)
            i = apps.find(dns, i + 1)
        for subs in domains.values():
            if len(subs) >= DNSTUN_NAMES and sum(map(len, subs)) >= DNSTUN_LENGTH * len(subs):
                for ids in subs.values():
                    for i in ids:
                        flags[i] |= DNSTUN

    # ---- filter language ---------------------------------------------------------------------------

    def _ip_ids(self, value):
        out = set()
        for part in value.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                if "/" in part:
                    net = ipaddress.ip_network(part, strict=False)
                    size = 4 if net.version == 4 else 16
                    out.update(h for h, ip in enumerate(self.store.ips)
                               if len(ip) == size and ipaddress.ip_address(ip) in net)
                else:
                    if self._hosts is None:
                        self._hosts = {ip: h for h, ip in enumerate(self.store.ips) if ip}
                    h = self._hosts.get(ipaddress.ip_address(part).packed)
                    if h is not None:
                        out.add(h)
                continue
            except ValueError:
                pass
            pat = part.lower()
            if "*" in pat:
                glob = _glob(pat)
                out.update(h for h, text in enumerate(self.ip_text) if text and glob(text))
            else:
                out.update(h for h, text in enumerate(self.ip_text) if text and text.startswith(pat))
        return frozenset(out)

    def _text_ids(self, table, value):
        """Ids of the texts that match: ``=x`` exactly, ``a*b`` as a pattern, anything else as a part."""
        out = set()
        for raw in _alts(value):
            pat = raw.lower()
            if pat.startswith("="):
                index = self._exact.get(id(table))
                if index is None:
                    index = self._exact[id(table)] = {}
                    for i, text in enumerate(table):
                        if text:
                            index.setdefault(text.lower(), []).append(i)
                ids = index.get(pat[1:], ())
                same = [i for i in ids if table[i] == raw[1:]]           # as written wins over any case
                out.update(same or ids)
            elif "*" in pat:
                glob = _glob(pat)
                out.update(i for i, text in enumerate(table) if text and glob(text.lower()))
            elif pat:
                out.update(i for i, text in enumerate(table) if text and pat in text.lower())
        return frozenset(out)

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
            if len(parts) > 3:
                raise ValueError
            while len(parts) < 3:
                parts.append(0.0)
            day = time.localtime(self.t_start)
            base = time.mktime((day.tm_year, day.tm_mon, day.tm_mday, 0, 0, 0, 0, 0, -1))
        except (ValueError, OverflowError, OSError):             # also a capture stamped outside what a clock can show
            raise FilterError("bad time: %s" % text)
        ts = base + parts[0] * 3600 + parts[1] * 60 + parts[2]
        return ts if ts >= self.t_start - 1 else ts + 86400

    def _term(self, tok, ns):
        def const(v):
            name = "c%d" % len(ns)
            ns[name] = v
            return name

        tok = _bare(tok)
        if not tok:
            raise FilterError("empty term")
        m = re.match(r"([a-z0-9]+)(>=|<=|>|<|=)(.*)$", tok)
        if m and (m.group(1) in NUMERIC or m.group(1) in ("tls", "t", "time")):
            key, op, val = m.groups()
            if not val:
                raise FilterError("nothing after %s%s" % (key, op))
            op = "==" if op == "=" else op
            if key in ("t", "time"):                         # flows alive after / before a moment
                c = const(self._clock(val))
                if op == "==":
                    return "(t0[i] <= %s and t1[i] >= %s)" % (c, c)
                return "(t1[i] >= %s)" % c if op[0] == ">" else "(t0[i] <= %s)" % c
            if key == "tls":
                return "(tlsv[i] and tlsv[i] %s %d)" % (op, _tls_version(val))
            num = _number(val, TIME_UNITS if key in ("dur", "period") else UNITS)
            return "(%s[i] %s %s)" % (NUMERIC[key], op, const(num))
        key, sep, val = tok.partition(":")
        key = key.lower()
        if sep and key not in KEYS:
            try:                                             # an IPv6 address has colons of its own
                ipaddress.ip_network(tok, strict=False)
            except ValueError:
                raise FilterError("unknown key: %s" % key)
            sep = ""
        if not sep:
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
                parts.append(" or ".join("%s[i] in %s" % (col, c) for col in FINGERPRINTS + ("tun",)))
            return "(%s)" % " or ".join(parts) if parts else "False"
        if not val:
            raise FilterError("nothing after %s:" % key)
        if key in pattern.KINDS:                             # what the packets carry: a search of the capture
            try:
                spec = pattern.parse(key, val)
            except pattern.PatternError as exc:
                raise FilterError(str(exc))
            return "(i in %s)" % const(self.searcher.hits(spec).flows)
        if key == "shape":
            want = set()
            for v in val.split(","):
                if not re.fullmatch(r"[0-9a-fA-F]{1,16}", v):
                    raise FilterError("shape: %s" % v)
                want.add(int(v, 16))
            return "(i in %s)" % const(frozenset(i for i, v in enumerate(self.shapes()) if v in want))
        if key == "sim":                                     # beginnings alike this one
            if not re.fullmatch(r"[0-9a-fA-F]{%d}" % (2 * simsig.BINS), val):
                raise FilterError("sim: %s" % val)
            want = bytes.fromhex(val)
            index = self.sims()
            return "(i in %s)" % const(frozenset(i for sig in simsig.near([want], index).get(want, ()) for i in index[sig]))
        if key in ("ip", "client", "server", "src", "dst"):
            c = const(self._ip_ids(val))
            if key == "ip":
                return "(a[i] in %s or b[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("a" if key in ("client", "src") else "b", c)
        if key == "tun":
            c = const(self._ip_ids(val))
            return "(tun[i] in %s or ta[i] in %s or tb[i] in %s)" % (const(self._text_ids(self.store.strings, val)), c, c)
        if key == "vlan":
            return "(vlan[i] in %s)" % const(self._ports(val))
        if key == "tid":                                     # the number a tunnel carries: VNI, GRE key
            ids = val.split(",")
            if not all(v.isascii() and v.isdigit() and len(v) <= 10 for v in ids):
                raise FilterError("tid: %s" % val)
            return "(tid[i] in %s)" % const(frozenset(int(v) + 1 for v in ids))
        if key in ("port", "cport", "sport", "dport"):
            c = const(self._ports(val))
            if key == "port":
                return "(bp[i] in %s or ap[i] in %s)" % (c, c)
            return "(%s[i] in %s)" % ("ap" if key in ("cport", "sport") else "bp", c)
        if key == "proto":
            wanted = {v.lower() for v in val.split(",") if v}
            nums = frozenset([k for k, name in IP_PROTOCOLS.items() if name.lower() in wanted]
                             + [int(v) for v in wanted if v.isascii() and v.isdigit() and len(v) <= 3])
            l2 = frozenset(i for i, text in enumerate(self.store.strings)
                           if text and any(w in text.lower() for w in wanted))
            return "((a[i] and proto[i] in %s) or (not a[i] and l2[i] in %s))" % (const(nums), const(l2))
        if key == "svc":
            return "(svc[i] in %s)" % const(self._text_ids(self.svcs, val))
        if key == "app":
            wanted = [v for v in val.lower().split(",") if v]
            if not wanted or not all(v in APPS[1:] for v in wanted):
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
            return "(tlsv[i] in %s)" % const(frozenset(_tls_version(v) for v in val.split(",") if v))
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
        ids = val.split(",")                                  # flow, stream: the number of the row
        if not all(v.isascii() and v.isdigit() and len(v) <= 12 for v in ids):
            raise FilterError("%s: %s" % (key, val))
        return "(i in %s)" % const(frozenset(int(v) for v in ids))

    def _compile(self, q):
        """Filter text -> Python expression over ``i`` plus its constants."""
        toks = _tokens(q)
        ns = {}
        pos = 0

        def parse_or(depth):
            nonlocal pos
            parts = [parse_and(depth)]
            while pos < len(toks) and toks[pos].lower() == "or":
                pos += 1
                parts.append(parse_and(depth))
            return parts[0] if len(parts) == 1 else "(%s)" % " or ".join(parts)

        def parse_and(depth):
            nonlocal pos
            parts = []
            while pos < len(toks) and toks[pos] != ")" and toks[pos].lower() != "or":
                parts.append(parse_unary(depth))
            if not parts:
                raise FilterError("empty expression")
            return "(%s)" % " and ".join(parts)

        def parse_unary(depth):
            nonlocal pos
            if depth > MAX_DEPTH:
                raise FilterError("too deeply nested")
            tok = toks[pos]
            if tok == "(":
                pos += 1
                inner = parse_or(depth + 1)
                if pos >= len(toks) or toks[pos] != ")":
                    raise FilterError("missing )")
                pos += 1
                return inner
            if tok.lower() == "not" or tok in ("-", "!"):
                pos += 1
                if pos >= len(toks) or toks[pos] == ")" or toks[pos].lower() == "or":
                    raise FilterError("nothing after not")
                return "(not %s)" % parse_unary(depth + 1)
            if tok[0] in "-!" and len(tok) > 1:
                toks[pos] = tok[1:]
                return "(not %s)" % parse_unary(depth + 1)
            pos += 1
            return self._term(tok, ns)

        expr = parse_or(0)
        if pos < len(toks):
            raise FilterError("unexpected %s" % toks[pos])
        return expr, ns

    # ---- search terms -----------------------------------------------------------------------------------

    def shapes(self):
        """The shape key of every flow (the digest pass writes it)."""
        if self._shapes is None:
            self.searcher.digest()
            self._shapes = self.store.shapes()
        return self._shapes

    def sims(self):
        """{signature: flow ids} for the flows whose beginning has one (the digest pass writes them)."""
        if self._sims is None:
            self.searcher.digest()
            raw, n, index = self.store.sims(), simsig.BINS, {}
            for i in range(len(raw) // n):
                sig = raw[i * n:(i + 1) * n]
                if sig != simsig.NONE:
                    index.setdefault(sig, []).append(i)
            self._sims = index
        return self._sims

    def content_specs(self, q):
        """The search terms of a filter that are not negated."""
        out = []
        depth = 0
        neg_at = None
        negate = False
        for tok in _tokens(q):
            low = tok.lower()
            if tok == "(":
                depth += 1
                if negate and neg_at is None:
                    neg_at = depth
                negate = False
            elif tok == ")":
                if neg_at == depth:
                    neg_at = None
                depth -= 1
            elif low == "not" or tok in ("-", "!"):
                negate = True
            else:
                off = negate or neg_at is not None or (tok[0] in "-!" and len(tok) > 1)
                negate = False
                key, sep, val = _bare(tok).partition(":")
                if not off and sep and val and key.lower() in pattern.KINDS:
                    try:
                        out.append(pattern.parse(key.lower(), val))
                    except pattern.PatternError:
                        pass
        return out

    def hits(self, q="", offset=0, limit=200):
        """Where the filter's search terms matched, within the matching flows:
        [frame, offset, length, began in earlier packets, flow], by frame."""
        key = _norm(q)
        with self._lock:
            if self._hits[0] != key:
                matched = self.match(q)                      # also says what is wrong with the filter
                specs = self.content_specs(q)
                flows = set(matched) if specs else set()
                rows = set()
                cut = False
                for spec in specs:
                    h = self.searcher.hits(spec)
                    cut = cut or h.cut
                    for f in h.flows & flows:
                        for k in h.by_flow[f]:
                            rows.add((h.frame[k], h.off[k], h.what[k] & 0x7FFF, h.what[k] >> 15 & 1, f))
                self._hits = (key, sorted(rows), cut)
            _, rows, cut = self._hits
        return {"total": len(rows), "rows": [list(r) for r in rows[offset:offset + limit]], "cut": cut}

    def marks(self, q, flow):
        """frame -> [[offset, length, began earlier], ...] for the filter's search terms in one flow."""
        out = {}
        for spec in self.content_specs(q):
            h = self.searcher.hits(spec)
            for k in h.by_flow.get(flow, ()):
                out.setdefault(h.frame[k], []).append([h.off[k], h.what[k] & 0x7FFF, bool(h.what[k] & 0x8000)])
        return out

    def order(self, sort="bytes", desc=True):
        key = (sort, desc)
        got = self._orders.get(key)
        if got is None:
            if sort == "stream":
                got = array("I", range(self.n - 1, -1, -1) if desc else range(self.n))
            elif sort in SORTS and sort not in ("port", "cport", "vlan", "tid"):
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
        elif sort in ("tls", "port", "cport", "vlan", "tid"):        # 0 means "none"
            col = {"tls": s.tlsv, "port": s.bp, "cport": s.ap, "vlan": s.vlan, "tid": s.tid}[sort]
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
        q = _norm(q)
        key = (q, sort, desc)
        with self._lock:
            return self._match(q, key, sort, desc)

    def _match(self, q, key, sort, desc):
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
                      tun=s.tun, ta=s.ta, tb=s.tb, vlan=s.vlan, tid=s.tid,
                      t0=s.t0, t1=s.t1, bya=s.bya, byb=s.byb, tot=self.tot, pk=self.pk, dur=self.dur,
                      period=self.period, flags=self.flags, label=self.label, svc=self.svc, fcc=self.fcc,
                      **{c: getattr(s, c) for c in FINGERPRINTS})
            ns["__builtins__"] = {}
            try:
                got = array("I", eval("[i for i in order if %s]" % expr, ns))   # noqa: S307
            except (SyntaxError, RecursionError, MemoryError, OverflowError):
                raise FilterError("filter too complex")
        if len(self._matches) > 12:
            self._matches.pop(next(iter(self._matches)))
        self._matches[key] = got
        return got

    # ---- queries ---------------------------------------------------------------------------------------

    def _cached(self, key, make):
        with self._lock:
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
                s.fla[i], s.flb[i], self.kind[a], self.kind[b], APPS[s.app[i]] if s.app[i] < len(APPS) else "",
                st[s.tun[i]], s.vlan[i], self.ip_text[s.ta[i]], self.ip_text[s.tb[i]], self.cc[a], self.cc[b],
                st[s.hassh[i]], st[s.hasshs[i]], s.tid[i]]

    def flows(self, q="", sort="bytes", desc=True, offset=0, limit=200):
        ids = self.match(q, sort, desc)
        return {"total": len(ids), "rows": [self.row(i) for i in ids[offset:offset + limit]]}

    def totals(self, q=""):
        return self._cached(("totals", _norm(q)), lambda: self._totals(q))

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
            names = {v: k for k, v in TLS.items()}
            return s.tlsv, {v: names.get(v, "0x%04x" % v) for v in set(s.tlsv) if v}
        if by == "tun":
            return s.tun, st
        if by == "vlan":
            return s.vlan, {}
        if by == "tid":
            return s.tid, {v: str(v - 1) for v in set(s.tid) if v}
        if by in FINGERPRINTS:
            return getattr(s, by), st
        raise FilterError("group: %s" % by)

    def groups(self, q="", by="server", sort="bytes", desc=True, offset=0, limit=200):
        """Matching flows grouped by one column: [value, flows, bytes, packets, clients, first, last]."""
        key = (_norm(q), by, sort, desc)
        with self._lock:                                     # the list is asked for page by page: build it once
            if self._grouped[0] != key:
                self._grouped = (key, self._groups(q, by, sort, desc))
            rows = self._grouped[1]
        return {"total": len(rows), "rows": rows[offset:offset + limit], "by": by}

    def _groups(self, q, by, sort, desc):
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
        keys = []
        for k, g in acc.items():
            keys.append(k)
            if table is None:
                text = str(k)
            elif isinstance(table, dict):
                text = table.get(k, str(k) if k else "")
            else:
                text = table[k] if k < len(table) else ""
            extra = cc = ""
            if by in ("client", "server") and k:
                extra, cc = self.host_name[k], self.cc[k]
            elif by == "cc" and k:
                extra, cc = self.names.get(text, ""), text
            elif by in FINGERPRINTS:
                extra = self.badfp_labels.get(text, "")
            rows.append([text, g[0], g[1], g[2], len(g[3]), g[4], g[5], extra, cc])
        index = {"flows": 1, "bytes": 2, "pkts": 3, "clients": 4, "time": 5}.get(sort, 2)
        if sort == "value":                                  # addresses and numbers by value, text ignoring case
            if by in ("client", "server"):
                rank = {k: (len(s.ips[k]), s.ips[k]) for k in keys}
            else:
                rank = {k: (0, int(r[0]), "") if r[0].isascii() and r[0].isdigit() else (1, 0, r[0].lower())
                        for k, r in zip(keys, rows)}
            pairs = sorted((p for p in zip(keys, rows) if p[1][0] != ""), key=lambda p: rank[p[0]], reverse=desc)
            rows = [r for _, r in pairs] + [r for r in rows if r[0] == ""]      # no value: last either way
        else:
            rows.sort(key=lambda r: (r[index], r[2]), reverse=desc)
        return rows

    def conversations(self, q="", sort="bytes", desc=True, offset=0, limit=200):
        """Matching streams folded by who talks to whom on which port:
        [client, server, port, proto, name, streams, up, down, packets, first, last, client cc, server cc, filter]."""
        key = (_norm(q), sort, desc)
        with self._lock:
            if self._convs[0] != key:
                self._convs = (key, self._conversations(q, sort, desc))
            rows = self._convs[1]
        return {"total": len(rows), "rows": rows[offset:offset + limit]}

    def _conversations(self, q, sort, desc):
        s = self.store
        A, B, BP, P, L2 = s.a, s.b, s.bp, s.proto, s.l2
        bya, byb, pk, t0, t1, label, svc = s.bya, s.byb, self.pk, s.t0, s.t1, self.label, self.svc
        hosts = len(s.ips)
        acc = {}
        for i in self.match(q, "time", False):
            a = A[i]
            k = ((a * hosts + B[i]) << 24) | (BP[i] << 8) | P[i] if a else -1 - L2[i]
            g = acc.get(k)
            if g is None:
                acc[k] = [i, 1, bya[i], byb[i], pk[i], t0[i], t1[i], label[i]]
            else:
                g[1] += 1
                g[2] += bya[i]
                g[3] += byb[i]
                g[4] += pk[i]
                if t1[i] > g[6]:
                    g[6] = t1[i]
                if not g[7]:
                    g[7] = label[i]
        rows = []
        text = self.ip_text
        for i, n, up, down, pkts, first, last, lab in acc.values():
            a, b, p = A[i], B[i], P[i]
            name = self.svcs[svc[i]]
            if not a:
                term = "svc:%s" % _quoted("=" + name)
                rows.append(["", "", 0, name, "", n, up, down, pkts, first, last, "", "", term])
                continue
            proto = IP_PROTOCOLS.get(p, str(p))
            term = "client:%s server:%s " % (text[a], text[b]) + ("dport:%d " % BP[i] if p in PORT_PROTOCOLS else "") \
                + "proto:%s" % (proto.lower() if p in IP_PROTOCOLS else p)
            rows.append([text[a], text[b], BP[i] if p in PORT_PROTOCOLS else 0, name or proto, self.labels[lab], n, up, down,
                         pkts, first, last, self.cc[a], self.cc[b], term])
        if sort in ("client", "server"):                     # addresses by value
            col = 0 if sort == "client" else 1
            ips = {text[h]: (len(s.ips[h]), s.ips[h]) for h in range(1, hosts)}
            have = sorted((r for r in rows if r[col]), key=lambda r: ips[r[col]], reverse=desc)
            return have + [r for r in rows if not r[col]]
        if sort in ("name", "svc"):
            col = CONV_SORTS[sort]
            have = sorted((r for r in rows if r[col]), key=lambda r: r[col].lower(), reverse=desc)
            return have + [r for r in rows if not r[col]]
        if sort in CONV_SORTS:
            col = CONV_SORTS[sort]
            rows.sort(key=lambda r: (r[col], r[6] + r[7]), reverse=desc)
        else:                                                # bytes
            rows.sort(key=lambda r: (r[6] + r[7], r[5]), reverse=desc)
        return rows

    def graph(self, q="", max_nodes=40):
        """Hosts and links of the matching flows; the tail is folded into one node per kind."""
        return self._cached(("graph", _norm(q), max_nodes), lambda: self._graph(q, max_nodes))

    def _graph(self, q, max_nodes):
        s = self.store
        A, B, bya, byb, flags = s.a, s.b, s.bya, s.byb, self.flags
        hosts = len(s.ips)
        talks = {}                                           # client * hosts + server -> [bytes up, bytes down, flags]
        for i in self.match(q):
            a = A[i]
            if not a:
                continue
            k = a * hosts + B[i]
            t = talks.get(k)
            if t is None:
                talks[k] = [bya[i], byb[i], flags[i]]
            else:
                t[0] += bya[i]
                t[1] += byb[i]
                t[2] |= flags[i]
        vol = {}
        pair = {}
        flagged = {}
        for k, (x, y, f) in talks.items():
            a, b = divmod(k, hosts)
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
            f &= BAD | SCAN | BEACON | RARE | BADFP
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
        return self._cached(("timeline", _norm(q), bins), lambda: self._timeline(q, bins))

    def _timeline(self, q, bins):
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
        return {
            "file": self.path, "format": m["format"], "engine": m["engine"], "packets": m["packets"],
            "bytes": m["bytes"], "flows": self.n, "hosts": self.hosts, "first": self.t_start, "last": self.t_end,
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
    if store.meta.get("engine") == "python":
        from . import engine
        if engine.core_stale():
            notes.append("Rust core out of date, rebuild with --build")
    return Session(store, path, geo, blocklist, load_badfp(os.path.join(enrich.DATABASE_DIR, "badfp.txt")), notes)
