"""Load the files an engine wrote (see engine_py for the layout)."""

from __future__ import annotations

import json
import os
import sys
from array import array

COLUMNS = (
    ("proto", "B"), ("a", "I"), ("b", "I"), ("ap", "H"), ("bp", "H"), ("pka", "Q"), ("pkb", "Q"),
    ("bya", "Q"), ("byb", "Q"), ("t0", "d"), ("t1", "d"), ("fla", "B"), ("flb", "B"), ("syn", "B"),
    ("app", "B"), ("tlsv", "H"), ("name", "I"), ("ja3", "I"), ("ja3s", "I"), ("ja4", "I"), ("ja4s", "I"),
    ("ja4h", "I"), ("ja4x", "I"), ("ja4t", "I"), ("ja4ts", "I"), ("ja4ssh", "I"), ("l2", "I"))
EXT = {"B": "u8", "H": "u16", "I": "u32", "Q": "u64", "d": "f64", "q": "i64"}
FINGERPRINTS = ("ja3", "ja3s", "ja4", "ja4s", "ja4h", "ja4x", "ja4t", "ja4ts", "ja4ssh")


def read_array(path, code):
    arr = array(code)
    with open(path, "rb") as fh:
        arr.frombytes(fh.read())
    if sys.byteorder == "big":
        arr.byteswap()
    return arr


class Store:
    def __init__(self, folder):
        self.folder = folder
        with open(os.path.join(folder, "meta.json"), "r", encoding="utf-8") as fh:
            self.meta = json.load(fh)
        for name, code in COLUMNS:
            setattr(self, name, read_array(os.path.join(folder, "%s.%s" % (name, EXT[code])), code))
        with open(os.path.join(folder, "strings.txt"), "rb") as fh:
            self.strings = fh.read().decode("ascii", "replace").split("\n")
        with open(os.path.join(folder, "ips.bin"), "rb") as fh:
            raw = fh.read()
        self.ips = [raw[i + 1:i + 5] if raw[i] == 4 else raw[i + 1:i + 17] for i in range(0, len(raw), 17)]
        self.ips[0] = b""
        self.flow_ix = read_array(os.path.join(folder, "flow_ix.u64"), "Q")
        self.tl_k = read_array(os.path.join(folder, "tl_k.i64"), "q")
        self.tl_pk = read_array(os.path.join(folder, "tl_pk.u64"), "Q")
        self.tl_by = read_array(os.path.join(folder, "tl_by.u64"), "Q")
        self.n = len(self.proto)

    def frames(self, flow, start=0, count=None):
        """Frame numbers of one flow, read straight from the index file."""
        lo, hi = self.flow_ix[flow], self.flow_ix[flow + 1]
        lo += start
        if count is not None:
            hi = min(hi, lo + count)
        if hi <= lo:
            return array("I")
        with open(os.path.join(self.folder, "flow_pk.u32"), "rb") as fh:
            fh.seek(lo * 4)
            arr = array("I")
            arr.frombytes(fh.read((hi - lo) * 4))
        if sys.byteorder == "big":
            arr.byteswap()
        return arr

    def offsets(self, frames):
        """File offsets for some frame numbers."""
        out = []
        with open(os.path.join(self.folder, "pkt_off.u64"), "rb") as fh:
            for n in frames:
                fh.seek(n * 8)
                out.append(int.from_bytes(fh.read(8), "little"))
        return out

    def dns(self):
        """-> ({packed ip: {name: hits}}, {name: [queries, nxdomain]})"""
        names, queries = {}, {}
        with open(os.path.join(self.folder, "dns.tsv"), "rb") as fh:
            for line in fh.read().decode("ascii", "replace").split("\n"):
                part = line.split("\t")
                if len(part) != 4:
                    continue
                if part[0] == "A":
                    raw = bytes.fromhex(part[1])
                    ip = raw[1:5] if raw[0] == 4 else raw[1:17]
                    names.setdefault(ip, {})[part[2]] = int(part[3])
                else:
                    queries[part[1]] = [int(part[2]), int(part[3])]
        return names, queries
