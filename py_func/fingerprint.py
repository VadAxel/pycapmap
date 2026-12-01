"""JA3, JA3S, JA4, JA4S, JA4H, JA4X, JA4T/JA4TS, JA4SSH.

JA3: github.com/salesforce/ja3.  JA4+: github.com/FoxIO-LLC/ja4 (JA4 is BSD,
the rest FoxIO License 1.1).  core/src/fp.rs mirrors this file line for line.
"""

from __future__ import annotations

import hashlib

ZERO12 = "000000000000"
TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
                0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}
HTTP_METHODS = {b"GET": "ge", b"HEAD": "he", b"OPTIONS": "op", b"TRACE": "tr", b"DELETE": "de", b"PUT": "pu",
                b"POST": "po", b"PATCH": "pa", b"CONNECT": "co"}
HTTP_VERSIONS = {b"HTTP/1.0": "10", b"HTTP/1.1": "11", b"HTTP/2.0": "20", b"HTTP/3.0": "30"}
_HOST_OK = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-._")


def md5(text):
    return hashlib.md5(text.encode("latin-1")).hexdigest()


def sha12(data):
    """First 12 hex digits of SHA-256; 12 zeros for nothing."""
    if not data:
        return ZERO12
    if isinstance(data, str):
        data = data.encode("latin-1")
    return hashlib.sha256(data).hexdigest()[:12]


def grease(v):
    return v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF


def hostname(raw):
    """Lower-cased host name, or '' if it has characters a name cannot have."""
    name = bytes(raw).lower().rstrip(b".")
    if not name or len(name) > 253 or not _HOST_OK.issuperset(name):
        return ""
    return name.decode("ascii")


def printable(raw):
    return "".join(chr(c) if 0x21 <= c <= 0x7E else "?" for c in raw)


def alpn_code(alpn):
    if not alpn:
        return "00"
    a, z = alpn[0], alpn[-1]
    if _alnum(a) and _alnum(z):
        return chr(a) + chr(z)
    hx = bytes(alpn).hex()
    return hx[0] + hx[-1]


def _alnum(c):
    return 0x30 <= c <= 0x39 or 0x41 <= c <= 0x5A or 0x61 <= c <= 0x7A


def _u16s(d, start, stop):
    return [(d[i] << 8) | d[i + 1] for i in range(start, stop - 1, 2)]


def client_hello(b, quic=False):
    """ClientHello body -> dict(ja3, ja4, sni, ja3_raw, ja4_raw) or None.  ``quic``: it came in QUIC, not TCP."""
    n = len(b)
    if n < 35:
        return None
    ver = (b[0] << 8) | b[1]
    p = 35 + b[34]
    if p + 2 > n:
        return None
    cl = (b[p] << 8) | b[p + 1]
    p += 2
    if p + cl > n:
        return None
    ciphers = [c for c in _u16s(b, p, p + cl) if not grease(c)]
    p += cl
    if p + 1 > n:
        return None
    p += 1 + b[p]
    exts, curves, pfs, sigs, vers = [], [], [], [], []
    has_sni = False
    sni = ""
    alpn = b""
    if p + 2 <= n:
        end = min(n, p + 2 + ((b[p] << 8) | b[p + 1]))
        p += 2
        while p + 4 <= end:
            t = (b[p] << 8) | b[p + 1]
            ln = (b[p + 2] << 8) | b[p + 3]
            p += 4
            if p + ln > end:
                break
            d = b[p:p + ln]
            p += ln
            if grease(t):
                continue
            exts.append(t)
            if t == 0:
                has_sni = True
                if ln >= 5 and d[2] == 0:
                    sni = hostname(d[5:5 + ((d[3] << 8) | d[4])])
            elif t == 16:
                if ln >= 3:
                    alpn = d[3:3 + d[2]]
            elif t == 10:
                if ln >= 2:
                    curves = [c for c in _u16s(d, 2, min(ln, 2 + ((d[0] << 8) | d[1]))) if not grease(c)]
            elif t == 11:
                if ln >= 1:
                    pfs = list(d[1:1 + d[0]])
            elif t == 13:
                if ln >= 2:
                    sigs = [c for c in _u16s(d, 2, min(ln, 2 + ((d[0] << 8) | d[1]))) if not grease(c)]
            elif t == 43:
                if ln >= 1:
                    vers = [c for c in _u16s(d, 1, min(ln, 1 + d[0])) if not grease(c)]
    ja3_raw = "%d,%s,%s,%s,%s" % (ver, "-".join(map(str, ciphers)), "-".join(map(str, exts)),
                                  "-".join(map(str, curves)), "-".join(map(str, pfs)))
    version = max(vers) if vers else ver
    a = "%s%s%s%02d%02d%s" % ("q" if quic else "t", TLS_VERSIONS.get(version, "00"), "d" if has_sni else "i",
                             min(99, len(ciphers)), min(99, len(exts)), alpn_code(alpn))
    cs = ",".join("%04x" % c for c in sorted(ciphers))
    es = ",".join("%04x" % e for e in sorted(e for e in exts if e != 0 and e != 16))
    if es and sigs:
        es += "_" + ",".join("%04x" % s for s in sigs)
    return {"ja3": md5(ja3_raw), "ja3_raw": ja3_raw, "ja4": "%s_%s_%s" % (a, sha12(cs), sha12(es)),
            "ja4_raw": "%s_%s_%s" % (a, cs, es), "sni": sni}


def server_hello(b, quic=False):
    """ServerHello body -> dict(ja3s, ja4s, version, ja3s_raw, ja4s_raw) or None."""
    n = len(b)
    if n < 35:
        return None
    ver = (b[0] << 8) | b[1]
    p = 35 + b[34]
    if p + 3 > n:
        return None
    cipher = (b[p] << 8) | b[p + 1]
    p += 3
    exts = []
    version = ver
    alpn = b""
    if p + 2 <= n:
        end = min(n, p + 2 + ((b[p] << 8) | b[p + 1]))
        p += 2
        while p + 4 <= end:
            t = (b[p] << 8) | b[p + 1]
            ln = (b[p + 2] << 8) | b[p + 3]
            p += 4
            if p + ln > end:
                break
            d = b[p:p + ln]
            p += ln
            exts.append(t)
            if t == 43 and ln >= 2:
                version = (d[0] << 8) | d[1]
            elif t == 16 and ln >= 3:
                alpn = d[3:3 + d[2]]
    ja3s_raw = "%d,%d,%s" % (ver, cipher, "-".join(map(str, exts)))
    es = ",".join("%04x" % e for e in exts)
    a = "%s%s%02d%s" % ("q" if quic else "t", TLS_VERSIONS.get(version, "00"), min(99, len(exts)), alpn_code(alpn))
    return {"ja3s": md5(ja3s_raw), "ja3s_raw": ja3s_raw, "ja4s": "%s_%04x_%s" % (a, cipher, sha12(es)),
            "ja4s_raw": "%s_%04x_%s" % (a, cipher, es), "version": version}


def _der(b, p, end):
    """One DER element at p -> (tag, content_start, content_end) or None."""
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


def _name_oids(b, p, end):
    out = []
    while p < end:
        rdn = _der(b, p, end)
        if rdn is None:
            break
        q = rdn[1]
        while q < rdn[2]:
            atv = _der(b, q, rdn[2])
            if atv is None:
                break
            oid = _der(b, atv[1], atv[2])
            if oid is not None and oid[0] == 0x06:
                out.append(bytes(b[oid[1]:oid[2]]).hex())
            q = atv[2]
        p = rdn[2]
    return out


def _cert(der):
    """X.509 certificate (DER) -> (the SEQUENCEs of its body, extension OIDs) or None."""
    n = len(der)
    cert = _der(der, 0, n)
    if cert is None or cert[0] != 0x30:
        return None
    tbs = _der(der, cert[1], cert[2])
    if tbs is None or tbs[0] != 0x30:
        return None
    p, end = tbs[1], tbs[2]
    seqs = []
    exts = []
    while p < end:
        e = _der(der, p, end)
        if e is None:
            break
        if e[0] == 0x30:
            seqs.append(e)
        elif e[0] == 0xA3:
            lst = _der(der, e[1], e[2])
            if lst is not None:
                q = lst[1]
                while q < lst[2]:
                    x = _der(der, q, lst[2])
                    if x is None:
                        break
                    oid = _der(der, x[1], x[2])
                    if oid is not None and oid[0] == 0x06:
                        exts.append(bytes(der[oid[1]:oid[2]]).hex())
                    q = x[2]
        p = e[2]
    if len(seqs) < 4:                      # signature, issuer, validity, subject
        return None
    return seqs, exts


def ja4x(der):
    """X.509 certificate (DER) -> JA4X, or '' if it cannot be walked."""
    got = _cert(der)
    if got is None:
        return ""
    seqs, exts = got
    issuer = _name_oids(der, seqs[1][1], seqs[1][2])
    subject = _name_oids(der, seqs[3][1], seqs[3][2])
    return "%s_%s_%s" % (sha12(",".join(issuer)), sha12(",".join(subject)), sha12(",".join(exts)))


def self_issued(der):
    """True if the certificate names itself as its issuer."""
    got = _cert(der)
    if got is None:
        return False
    seqs = got[0]
    return seqs[1][2] > seqs[1][1] and der[seqs[1][1]:seqs[1][2]] == der[seqs[3][1]:seqs[3][2]]


def http_request(head):
    """Request line + headers -> dict(ja4h, host, ja4h_raw) or None."""
    lines = bytes(head).split(b"\r\n")
    req = lines[0].split(b" ")
    if len(req) < 3:
        return None
    names = []
    cookies = []
    cookie = referer = False
    lang = "0000"
    host = ""
    for line in lines[1:]:
        if not line:
            break
        i = line.find(b":")
        if i <= 0:
            continue
        name = line[:i]
        value = line[i + 1:].strip(b" \t")
        up = name.upper()
        if up == b"COOKIE":
            cookie = True
            for piece in value.split(b";"):
                piece = piece.strip(b" \t")
                if piece:
                    cookies.append(piece)
        elif up == b"REFERER":
            referer = True
        else:
            names.append(name)
            if up == b"ACCEPT-LANGUAGE":
                first = value.split(b",")[0].lower().replace(b"-", b"")
                lang = printable((first + b"0000")[:4])
            elif up == b"HOST":
                h = value
                k = h.rfind(b":")
                if k > 0 and not h.startswith(b"["):
                    h = h[:k]
                host = hostname(h)
    a = "%s%s%s%s%02d%s" % (HTTP_METHODS.get(req[0], "un"), HTTP_VERSIONS.get(req[-1], "00"),
                            "c" if cookie else "n", "r" if referer else "n", min(99, len(names)), lang)
    cookies.sort()
    cnames = sorted(c.split(b"=", 1)[0] for c in cookies)
    b_, c_, d_ = b",".join(names), b",".join(cnames), b",".join(cookies)
    return {"ja4h": "%s_%s_%s_%s" % (a, sha12(b_), sha12(c_), sha12(d_)), "host": host,
            "ja4h_raw": "%s_%s_%s_%s" % (a, printable(b_), printable(c_), printable(d_))}


def ja4t(buf, l4, end):
    """TCP header at l4 (a SYN or SYN-ACK) -> JA4T / JA4TS, '' if the window is 0."""
    win = (buf[l4 + 14] << 8) | buf[l4 + 15]
    if win == 0:
        return ""
    stop = min(end, l4 + ((buf[l4 + 12] >> 4) << 2))
    kinds = []
    mss = wscale = 0
    p = l4 + 20
    while p < stop:
        k = buf[p]
        if k == 0:
            break
        kinds.append(k)
        if k == 1:
            p += 1
            continue
        if p + 1 >= stop:
            break
        ln = buf[p + 1]
        if ln < 2 or p + ln > stop:
            break
        if k == 2 and ln == 4:
            mss = (buf[p + 2] << 8) | buf[p + 3]
        elif k == 3 and ln == 3:
            wscale = buf[p + 2]
        p += ln
    return "%d_%s_%s_%s" % (win, "-".join(map(str, kinds)) or "00", "%02d" % mss if mss else "00",
                            str(wscale) if wscale else "00")


def mode(hist):
    """Most common key of {length: count}; smallest wins a tie; 0 for nothing."""
    best = 0
    top = 0
    for k in sorted(hist):
        if hist[k] > top:
            best, top = k, hist[k]
    return best


def ja4ssh(hist_c, hist_s, n_c, n_s, ack_c, ack_s):
    return "c%ds%d_c%ds%d_c%ds%d" % (mode(hist_c), mode(hist_s), n_c, n_s, ack_c, ack_s)
