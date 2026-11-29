"""Fingerprints against the published vectors (salesforce/ja3 README, FoxIO JA4 docs and README)."""

import struct

from py_func import fingerprint as fp
from tests import synth


def ext(kind, data=b""):
    return struct.pack("!HH", kind, len(data)) + data


def test_ja3_vectors():
    assert fp.md5("769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0") == "ada70206e40642a3e4461f35503241d5"
    assert fp.md5("769,4-5-10-9-100-98-3-6-19-18-99,,,") == "de350869b8c85de67a350c8d186f11e6"


def test_ja4_documented_example():
    hello = synth.tls_client_hello("example.com", profile=synth.PROFILES[0])       # the doc's cipher/extension lists
    body = hello[9:]
    r = fp.client_hello(body)
    assert r["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert r["ja4_raw"].split("_")[1] == "002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9"
    assert r["ja4_raw"].endswith("_0403,0804,0401,0503,0805,0501,0806,0601")
    assert r["sni"] == "example.com"
    assert r["ja3_raw"].startswith("771,4865-4866-4867-")                         # GREASE left out
    assert fp.sha12("0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01") == "6d807ffa2a79"


def test_ja4_alpn_rule():
    for raw, want in ((b"\xab", "ab"), (b"\x20", "20"), (b"\xab\xcd", "ad"), (b"\x20\x61", "21"), (b"\x30\xab", "3b"),
                      (b"\x61\x20", "60"), (b"\x30\x31\xab\xcd", "3d"), (b"\x30\xab\xcd\x31", "01"), (b"h2", "h2"),
                      (b"http/1.1", "h1"), (b"", "00")):
        assert fp.alpn_code(raw) == want


def test_ja4s_readme_example():
    head = b"\x03\x03" + bytes(32) + b"\x00" + bytes.fromhex("1301") + b"\x00"
    exts = ext(0x2B, bytes.fromhex("0304")) + ext(0x33, bytes(36))
    r = fp.server_hello(head + struct.pack("!H", len(exts)) + exts)
    assert r["ja4s"] == "t130200_1301_a56c5b993250" and r["version"] == 0x0304
    assert r["ja3s_raw"] == "771,4865,43-51"


def test_ja4t_readme_example():
    opts = bytes([2, 4, 0x05, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2])
    seg = struct.pack("!HHIIBBHHH", 50000, 443, 1, 0, 8 << 4, 0x02, 64240, 0, 0) + opts
    assert fp.ja4t(seg, 0, len(seg)) == "64240_2-1-3-1-1-4_1460_8"
    bare = struct.pack("!HHIIBBHHH", 1, 2, 1, 0, 5 << 4, 0x02, 1024, 0, 0)
    assert fp.ja4t(bare, 0, 20) == "1024_00_00_00"
    assert fp.ja4t(struct.pack("!HHIIBBHHH", 1, 2, 1, 0, 5 << 4, 0x02, 0, 0, 0), 0, 20) == ""


def test_ja4h():
    r = fp.http_request(b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: x")
    assert r["ja4h"].startswith("ge11nn020000_") and r["ja4h"].endswith("_000000000000_000000000000")
    r = fp.http_request(b"POST /a HTTP/1.0\r\nHost: a.b:8080\r\nCookie: b=2; a=1\r\nReferer: x\r\nAccept-Language: en-US,en;q=0.9")
    assert r["ja4h_raw"] == "po10cr02enus_Host,Accept-Language_a,b_a=1,b=2" and r["host"] == "a.b"
    assert fp.http_request(b"garbage") is None


def test_ja4ssh_and_mode():
    assert fp.mode({36: 5, 52: 5, 84: 1}) == 36 and fp.mode({}) == 0
    assert fp.ja4ssh({76: 40, 36: 31}, {76: 59}, 71, 59, 0, 70) == "c76s76_c71s59_c0s70"


def test_ja4x_is_three_hashes_over_oids():
    a = fp.ja4x(synth.certificate("a.example"))
    b = fp.ja4x(synth.certificate("another-name.example"))
    c = fp.ja4x(synth.certificate("a.example", self_signed=True))
    assert a == b and a != c                                   # names do not matter, structure does
    assert fp.ja4x(b"\x30\x03\x02\x01\x01") == "" and fp.ja4x(b"") == ""
    issuer, subject, exts = c.split("_")
    assert issuer == subject == fp.sha12("550406,55040a,550403") and exts == fp.sha12("551d13")


def test_truncated_hellos_do_not_crash():
    body = synth.tls_client_hello("example.com", profile=synth.PROFILES[0])[9:]
    for n in range(0, len(body), 7):
        fp.client_hello(body[:n])
        fp.server_hello(body[:n])
        fp.ja4x(body[:n])
