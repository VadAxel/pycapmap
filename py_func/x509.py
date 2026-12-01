"""Read the fields of an X.509 certificate (DER).  Nothing is verified."""

from __future__ import annotations

import base64
import calendar
import hashlib
import socket

_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
          "2.5.4.5": "serialNumber", "2.5.4.9": "street", "2.5.4.17": "postalCode", "2.5.4.15": "businessCategory",
          "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
          "0.9.2342.19200300.100.1.1": "UID"}
_SIGS = {"1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
         "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
         "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
         "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
         "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
         "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.10040.4.3": "dsa-with-SHA1"}
_KEYS = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
         "1.3.101.110": "X25519", "1.2.840.10040.4.1": "DSA"}
_CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1"}
WEAK = ("md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1", "dsa-with-SHA1")


def tlv(b, p, end):
    """One DER element at p -> (tag, content start, content end) or None."""
    if p + 2 > end:
        return None
    tag = b[p]
    ln = b[p + 1]
    p += 2
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4 or p + k > end:
            return None
        ln = int.from_bytes(b[p:p + k], "big")
        p += k
    if p + ln > end:
        return None
    return tag, p, p + ln


def children(b, p, end):
    out = []
    while p < end:
        e = tlv(b, p, end)
        if e is None:
            break
        out.append(e)
        p = e[2]
    return out


def oid(raw):
    if not raw:
        return ""
    parts = [raw[0] // 40 if raw[0] < 80 else 2, raw[0] % 40 if raw[0] < 80 else raw[0] - 80]
    v = 0
    for c in raw[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def text(b, e):
    raw = bytes(b[e[1]:e[2]])
    if e[0] == 0x1E:                                         # BMPString
        return raw.decode("utf-16-be", "replace")
    return raw.decode("utf-8", "replace")


def name(b, p, end):
    """RDNSequence -> 'CN=example, O=Org'."""
    parts = []
    for rdn in children(b, p, end):
        for atv in children(b, rdn[1], rdn[2]):
            kv = children(b, atv[1], atv[2])
            if len(kv) >= 2 and kv[0][0] == 6:
                key = oid(b[kv[0][1]:kv[0][2]])
                parts.append("%s=%s" % (_NAMES.get(key, key), text(b, kv[1])))
    return ", ".join(reversed(parts))


def when(b, e):
    """UTCTime / GeneralizedTime -> (text, epoch seconds or None)."""
    raw = bytes(b[e[1]:e[2]]).decode("ascii", "replace")
    try:
        if e[0] == 0x17:
            year = int(raw[:2])
            year += 2000 if year < 50 else 1900
            rest = raw[2:]
        else:
            year = int(raw[:4])
            rest = raw[4:]
        t = (year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), int(rest[8:10] or 0))
        return "%04d-%02d-%02d %02d:%02d:%02d" % t, calendar.timegm(t + (0, 0, 0))
    except (ValueError, IndexError):
        return raw, None


def parse(der):
    """-> dict of fields, or None if this is not a certificate."""
    der = bytes(der)
    cert = tlv(der, 0, len(der))
    if cert is None or cert[0] != 0x30:
        return None
    top = children(der, cert[1], cert[2])
    if len(top) < 2 or top[0][0] != 0x30:
        return None
    tbs = children(der, top[0][1], top[0][2])
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    if len(tbs) < 6:
        return None
    serial, sig, issuer, valid, subject, spki = tbs[:6]
    out = {"der": der[:cert[2]], "serial": bytes(der[serial[1]:serial[2]]).hex(),
           "issuer": name(der, issuer[1], issuer[2]), "subject": name(der, subject[1], subject[2]),
           "self_signed": der[issuer[1]:issuer[2]] == der[subject[1]:subject[2]], "san": [], "ca": False}
    alg = children(der, sig[1], sig[2])
    key = oid(der[alg[0][1]:alg[0][2]]) if alg and alg[0][0] == 6 else ""
    out["signature"] = _SIGS.get(key, key)
    dates = children(der, valid[1], valid[2])
    out["not_before"], out["t0"] = when(der, dates[0]) if dates else ("", None)
    out["not_after"], out["t1"] = when(der, dates[1]) if len(dates) > 1 else ("", None)
    pk = children(der, spki[1], spki[2])
    out["key"] = ""
    if len(pk) >= 2:
        ids = children(der, pk[0][1], pk[0][2])
        kind = oid(der[ids[0][1]:ids[0][2]]) if ids and ids[0][0] == 6 else ""
        out["key"] = _KEYS.get(kind, kind)
        if out["key"] == "RSA":
            inner = tlv(der, pk[1][1] + 1, pk[1][2])                    # BIT STRING: skip the unused-bits byte
            ints = children(der, inner[1], inner[2]) if inner else []
            if ints:
                out["key"] = "RSA %d" % ((ints[0][2] - ints[0][1] - (1 if der[ints[0][1]] == 0 else 0)) * 8)
        elif out["key"] == "EC" and len(ids) > 1 and ids[1][0] == 6:
            curve = oid(der[ids[1][1]:ids[1][2]])
            out["key"] = "EC " + _CURVES.get(curve, curve)
    for e in tbs[6:]:
        if e[0] != 0xA3:
            continue
        seq = tlv(der, e[1], e[2])
        for ext in children(der, seq[1], seq[2]) if seq else []:
            part = children(der, ext[1], ext[2])
            if not part or part[0][0] != 6 or part[-1][0] != 4:
                continue
            key = oid(der[part[0][1]:part[0][2]])
            val = part[-1]
            if key == "2.5.29.17":
                names = tlv(der, val[1], val[2])
                for g in children(der, names[1], names[2]) if names else []:
                    raw = bytes(der[g[1]:g[2]])
                    if g[0] in (0x81, 0x82, 0x86):
                        out["san"].append(raw.decode("latin-1"))
                    elif g[0] == 0x87 and len(raw) in (4, 16):
                        out["san"].append(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw))
            elif key == "2.5.29.19":
                bc = tlv(der, val[1], val[2])
                first = children(der, bc[1], bc[2]) if bc else []
                out["ca"] = bool(first and first[0][0] == 1 and der[first[0][1]] != 0)
    out["sha1"] = hashlib.sha1(out["der"]).hexdigest()
    out["sha256"] = hashlib.sha256(out["der"]).hexdigest()
    cn = [p[3:] for p in out["subject"].split(", ") if p.startswith("CN=")]
    out["cn"] = cn[0] if cn else (out["san"][0] if out["san"] else out["subject"])
    return out


def pem(der):
    body = base64.encodebytes(bytes(der)).decode("ascii")
    return ("-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % body).encode("ascii")
