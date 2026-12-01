"""What a search term means in bytes.

    find:"login failed"        text in any case, also as UTF-16; and as bytes if it reads as hex
    text:"User-Agent"          text in any case, also as UTF-16      text:=Exact   this case only
    hex:de ad be ef            bytes, written almost any way: deadbeef  0xDEADBEEF  de:ad:be:ef  de-ad
                               \\xde\\xad  {0xde, 0xad}  { DE AD ?? EF }  d? ?e  de [2-4] ef  |de ad|GET|0d 0a|
    bits:1101xxxx 10101101     bit by bit, x for either
    b64:secret                 the text as it looks inside base64, at any alignment
    re:/pass(word)?=\\w+/i      a regular expression over the bytes of one packet

A Spec holds the alternatives as (bytes, mask) pairs, or the expression.
"""

from __future__ import annotations

import base64
import hashlib
import re

KINDS = ("find", "text", "hex", "bits", "b64", "re")
MAX = 256
_ESC = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, '"': 34, "'": 39, ",": 44, "|": 124}


class PatternError(ValueError):
    pass


class Spec:
    def __init__(self, text, alts=(), regex=None):
        self.text = text                      # the term as written
        self.alts = list(alts)                # [(bytes, mask), ...]
        self.regex = regex
        seed = regex.pattern + b"/%d" % regex.flags if regex is not None else b"|".join(p + b"&" + m for p, m in self.alts)
        self.key = hashlib.sha1(seed).hexdigest()[:20]


def unescape(text):
    """C-style escapes -> bytes (the rest as UTF-8)."""
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", text[i + 2:i + 4]):
                out.append(int(text[i + 2:i + 4], 16))
                i += 4
                continue
            if nxt in _ESC:
                out.append(_ESC[nxt])
                i += 2
                continue
        out += c.encode("utf-8")
        i += 1
    return bytes(out)


def _nocase(raw):
    """(bytes, mask) that matches the ASCII letters of ``raw`` in either case."""
    pat, mask = bytearray(), bytearray()
    for b in raw:
        if 65 <= b <= 90 or 97 <= b <= 122:
            pat.append(b & 0xDF)
            mask.append(0xDF)
        else:
            pat.append(b)
            mask.append(0xFF)
    return bytes(pat), bytes(mask)


def _text(value, exact=False):
    raw = unescape(value)
    if not raw:
        raise PatternError("nothing to search for")
    if exact:
        return [(raw, b"\xff" * len(raw))]
    out = [_nocase(raw)]
    try:
        wide = raw.decode("utf-8").encode("utf-16-le")
        if len(raw) >= 2:
            out.append(_nocase(wide))
    except UnicodeDecodeError:
        pass
    return out


def _nibbles(text):
    """'de?f' -> (bytes, mask); ? stands for any half byte."""
    if len(text) % 2:
        raise PatternError("half a byte: %s" % text[-9:])
    pat, mask = bytearray(), bytearray()
    for i in range(0, len(text), 2):
        b = m = 0
        for c in text[i:i + 2]:
            b <<= 4
            m <<= 4
            if c != "?":
                b |= int(c, 16)
                m |= 15
        pat.append(b)
        mask.append(m)
    return bytes(pat), bytes(mask)


def _hex(value):
    """Bytes written in hex, in about any notation.  -> [(bytes, mask), ...]"""
    v = value.strip()
    if v.startswith("|") and v.endswith("|") and len(v) > 1:          # |de ad|text|be ef|
        pat, mask = bytearray(), bytearray()
        for i, piece in enumerate(v[1:-1].split("|")):
            if i % 2:
                p, m = _nocase(unescape(piece))
            else:
                p, m = _hex(piece)[0] if piece.strip() else (b"", b"")
            pat += p
            mask += m
        if not pat:
            raise PatternError("nothing to search for")
        return [(bytes(pat), bytes(mask))]
    if (v[:1] == "{" and v[-1:] == "}") or (v[:1] == "[" and v[-1:] == "]" and not re.fullmatch(r"\[[\s\d-]*\]", v)):
        v = v[1:-1]
    alts = [(b"", b"")]
    for piece in re.split(r"(\[\s*\d+\s*(?:-\s*\d+\s*)?\])", v):        # [n] or [n-m]: that many bytes of anything
        jump = re.fullmatch(r"\[\s*(\d+)\s*(?:-\s*(\d+)\s*)?\]", piece)
        if jump:
            lo = int(jump.group(1))
            hi = int(jump.group(2) or lo)
            if not lo <= hi <= 64 or len(alts) * (hi - lo + 1) > 32:
                raise PatternError("jump too wide: %s" % piece)
            alts = [(p + bytes(n), m + bytes(n)) for p, m in alts for n in range(lo, hi + 1)]
            continue
        digits = re.sub(r"0[xX]|\\x|[\s:,;_.\-]", "", piece)
        if not re.fullmatch(r"[0-9a-fA-F?]*", digits):
            raise PatternError("not hex: %s" % piece.strip()[:20])
        p, m = _nibbles(digits)
        alts = [(a + p, b + m) for a, b in alts]
    if not alts[0][0] or not any(alts[0][1]):
        raise PatternError("nothing to search for")
    return alts


def _bits(value):
    v = re.sub(r"0[bB]|[\s_:,]", "", value)
    if not v or len(v) % 8 or not re.fullmatch(r"[01xX?.]+", v):
        raise PatternError("bits come in eights of 0, 1 and x")
    pat, mask = bytearray(), bytearray()
    for i in range(0, len(v), 8):
        b = m = 0
        for c in v[i:i + 8]:
            b <<= 1
            m <<= 1
            if c in "01":
                b |= int(c)
                m |= 1
        pat.append(b)
        mask.append(m)
    if not any(mask):
        raise PatternError("nothing to search for")
    return [(bytes(pat), bytes(mask))]


def _b64(value):
    """The three ways the text can sit inside base64, without the characters its neighbours decide."""
    raw = unescape(value)
    out = []
    for shift, lead in ((0, 0), (1, 2), (2, 3)):
        enc = base64.b64encode(bytes(shift) + raw)
        tail = {0: 0, 1: 3, 2: 2}[(shift + len(raw)) % 3]
        piece = enc[lead:len(enc) - tail]
        if len(piece) >= 4:
            out.append((piece, b"\xff" * len(piece)))
    if not out:
        raise PatternError("too short for base64")
    return out


def _re(value):
    v, flags = value, re.DOTALL
    m = re.fullmatch(r"/(.*)/([a-zA-Z]*)", value, re.S)
    if m:
        v = m.group(1)
        for c in m.group(2).lower():
            if c == "i":
                flags |= re.IGNORECASE
            elif c == "m":
                flags |= re.MULTILINE
            elif c != "s":
                raise PatternError("regex flag: %s" % c)
    try:
        rx = re.compile(v.encode("utf-8"), flags)
    except (re.error, RecursionError, OverflowError) as exc:
        raise PatternError("regex: %s" % exc)
    if rx.match(b""):
        raise PatternError("regex matches nothing at all")
    return rx


def parse(kind, value):
    """-> Spec.  Raises PatternError."""
    text = "%s:%s" % (kind, value)
    if not value:
        raise PatternError("nothing after %s:" % kind)
    if kind == "re" or (kind == "find" and re.fullmatch(r"/.+/[a-zA-Z]*", value, re.S)):
        return Spec(text, regex=_re(value))
    if kind == "text":
        alts = _text(value[1:], True) if value.startswith("=") else _text(value)
    elif kind == "hex":
        alts = _hex(value)
    elif kind == "bits":
        alts = _bits(value)
    elif kind == "b64":
        alts = _b64(value)
    else:                                                    # find: as text, and as bytes if it reads that way
        alts = _text(value[1:], True) if value.startswith("=") else _text(value)
        looks = re.fullmatch(r"\s*(\{.*\}|\|.*\||(?:0[xX]|\\x)?[0-9a-fA-F?]{2}(?:[\s:,;_\-]*(?:0[xX]|\\x)?[0-9a-fA-F?]{2})+)\s*", value, re.S)
        try:
            if re.fullmatch(r"\s*0[bB][01xX?_ ]{8,}\s*", value):
                alts += _bits(value)
            elif looks:
                alts += _hex(value)
        except PatternError:
            pass
    seen = []
    for p, m in alts:
        if not 1 <= len(p) <= MAX:
            raise PatternError("a pattern is 1 to %d bytes" % MAX)
        p = bytes(a & b for a, b in zip(p, m))
        if (p, m) not in seen:
            seen.append((p, m))
    return Spec(text, seen)
