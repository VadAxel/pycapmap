"""Address enrichment: country lookup and blocklist.

Replaces the old ``dns.py``.  The big differences:

* the GeoIP database and the blocklist are loaded **once** (the old code
  re-opened both for every node, and re-read 244k lines per node);
* the blocklist check is a set lookup, and it actually works (the old loop
  overwrote its own result, so only the last line of the file could match);
* the MaxMind DB reader is built in, so ``geoip2`` is no longer required.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
DATABASE_DIR = os.path.join(_HERE, "..", "database")
DEFAULT_GEO_DB = os.path.join(DATABASE_DIR, "db.mmdb")
DEFAULT_BLOCKLIST = os.path.join(DATABASE_DIR, "badip.txt")


# ---------------------------------------------------------------------------
# MaxMind DB (.mmdb) reader
# ---------------------------------------------------------------------------

class MMDBError(Exception):
    pass


class MMDBReader:
    """Minimal pure-Python reader for MaxMind DB files (GeoLite2, DB-IP, ...)."""

    _MARKER = b"\xab\xcd\xefMaxMind.com"

    def __init__(self, path):
        with open(path, "rb") as fh:
            self._buf = buf = fh.read()
        i = buf.rfind(self._MARKER)
        if i < 0:
            raise MMDBError("%s is not a MaxMind DB file" % path)
        self._data_start = 0
        meta, _ = self._decode(i + len(self._MARKER))
        self.metadata = meta
        self.node_count = meta["node_count"]
        self.record_size = meta["record_size"]
        self.ip_version = meta["ip_version"]
        if self.record_size not in (24, 28, 32):
            raise MMDBError("unsupported record size %r" % self.record_size)
        self._node_bytes = self.record_size // 4
        self._tree_size = self.node_count * self._node_bytes
        self._data_start = self._tree_size + 16
        self._cache = {}
        self._v4_start = 0
        if self.ip_version == 6:                 # IPv4 lives under ::/96
            node = 0
            for _ in range(96):
                if node >= self.node_count:
                    break
                node = self._read_node(node, 0)
            self._v4_start = node

    @property
    def build_time(self):
        return self.metadata.get("build_epoch")

    @property
    def description(self):
        return self.metadata.get("database_type", "")

    def _read_node(self, node, bit):
        buf = self._buf
        rs = self.record_size
        base = node * self._node_bytes
        if rs == 24:
            o = base + 3 * bit
            return (buf[o] << 16) | (buf[o + 1] << 8) | buf[o + 2]
        if rs == 28:
            mid = buf[base + 3]
            if bit:
                return ((mid & 0x0F) << 24) | (buf[base + 4] << 16) | (buf[base + 5] << 8) | buf[base + 6]
            return ((mid & 0xF0) << 20) | (buf[base] << 16) | (buf[base + 1] << 8) | buf[base + 2]
        o = base + 4 * bit
        return (buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]

    def _decode(self, pos):
        """Decode one data field at absolute offset ``pos``."""
        buf = self._buf
        ctrl = buf[pos]
        pos += 1
        kind = ctrl >> 5
        if kind == 1:                            # pointer
            ss = (ctrl >> 3) & 3
            v = ctrl & 7
            if ss == 0:
                ptr = (v << 8) | buf[pos]
            elif ss == 1:
                ptr = 2048 + ((v << 16) | (buf[pos] << 8) | buf[pos + 1])
            elif ss == 2:
                ptr = 526336 + ((v << 24) | (buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2])
            else:
                ptr = (buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]
            value, _ = self._decode(self._data_start + ptr)
            return value, pos + ss + 1
        if kind == 0:
            kind = 7 + buf[pos]
            pos += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[pos]
            pos += 1
        elif size == 30:
            size = 285 + ((buf[pos] << 8) | buf[pos + 1])
            pos += 2
        elif size == 31:
            size = 65821 + ((buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2])
            pos += 3
        if kind == 2:
            return buf[pos:pos + size].decode("utf-8", "replace"), pos + size
        if kind == 7:
            out = {}
            for _ in range(size):
                k, pos = self._decode(pos)
                out[k], pos = self._decode(pos)
            return out, pos
        if kind in (5, 6, 9, 10):
            return int.from_bytes(buf[pos:pos + size], "big"), pos + size
        if kind == 11:
            arr = []
            for _ in range(size):
                item, pos = self._decode(pos)
                arr.append(item)
            return arr, pos
        if kind == 14:
            return bool(size), pos
        if kind == 3:
            return struct.unpack_from(">d", buf, pos)[0], pos + 8
        if kind == 15:
            return struct.unpack_from(">f", buf, pos)[0], pos + 4
        if kind == 8:
            return int.from_bytes(buf[pos:pos + size], "big", signed=True), pos + size
        if kind == 4:
            return buf[pos:pos + size], pos + size
        raise MMDBError("unknown data type %d" % kind)

    def lookup(self, packed):
        """Return the record for a packed IPv4/IPv6 address, or None."""
        nbits = len(packed) * 8
        node = 0
        if nbits == 32:
            node = self._v4_start
        elif self.ip_version == 4:
            return None
        count = self.node_count
        value = int.from_bytes(packed, "big")
        read = self._read_node
        for i in range(nbits - 1, -1, -1):
            if node >= count:
                break
            node = read(node, (value >> i) & 1)
        if node <= count:
            return None
        cached = self._cache.get(node)
        if cached is None:
            try:
                cached, _ = self._decode(node - count + self._tree_size)
            except (IndexError, MMDBError, RecursionError):
                cached = {}
            self._cache[node] = cached
        return cached or None


class GeoIP:
    """Country lookups on top of :class:`MMDBReader`."""

    def __init__(self, path=DEFAULT_GEO_DB):
        self.path = path
        self.reader = MMDBReader(path)
        self._cache = {}

    @property
    def age_days(self):
        built = self.reader.build_time
        return None if not built else max(0.0, (time.time() - built) / 86400.0)

    def country(self, packed):
        """Return ``(iso_code, english_name)`` or ``(None, None)``."""
        hit = self._cache.get(packed)
        if hit is not None:
            return hit
        rec = self.reader.lookup(packed)
        res = (None, None)
        if rec:
            c = rec.get("country") or rec.get("registered_country") or {}
            iso = c.get("iso_code")
            if iso:
                res = (iso, (c.get("names") or {}).get("en") or iso)
        if len(self._cache) < 50_000:
            self._cache[packed] = res
        return res


# ---------------------------------------------------------------------------
# blocklist
# ---------------------------------------------------------------------------

class Blocklist:
    """A set of known-bad addresses (one per line; ``#`` comments allowed)."""

    def __init__(self, path=DEFAULT_BLOCKLIST):
        self.path = path
        self.addresses = set()
        self.networks = []
        self.skipped = 0
        pton = socket.inet_pton
        v4, v6 = socket.AF_INET, socket.AF_INET6
        add = self.addresses.add
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                token = line.split("#", 1)[0].split()
                if not token:
                    continue
                item = token[0]
                try:
                    add(pton(v4, item))
                    continue
                except OSError:
                    pass
                try:
                    if "/" in item:
                        self.networks.append(ipaddress.ip_network(item, strict=False))
                    else:
                        add(pton(v6, item))
                except (OSError, ValueError):
                    self.skipped += 1

    def __len__(self):
        return len(self.addresses) + len(self.networks)

    def __contains__(self, packed):
        if packed in self.addresses:
            return True
        if self.networks:
            addr = ipaddress.ip_address(packed)
            for net in self.networks:
                if addr.version == net.version and addr in net:
                    return True
        return False
