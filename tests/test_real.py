"""Against material made by other programs: OpenSSL handshakes and certificates, ssh-keygen keys, tshark.

Skipped where those programs are missing.
"""

import base64
import hashlib
import os
import shutil
import ssl
import subprocess

import pytest

from py_func import engine_py, extract, x509
from tests.synth import CaptureWriter
from tests.test_extract import Conn, by_kind, opened

TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("no openssl")
    d = tmp_path_factory.mktemp("certs")
    out = {}
    for name, key in (("rsa", ["-newkey", "rsa:2048"]), ("ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])):
        pem, k = str(d / (name + ".pem")), str(d / (name + ".key"))
        r = run("openssl", "req", "-x509", "-utf8", *key, "-nodes", "-keyout", k, "-out", pem, "-days", "30", "-subj",
                "/C=SE/O=Smörgås AB/CN=%s.example.se" % name, "-addext",
                "subjectAltName=DNS:%s.example.se,DNS:*.example.se,IP:192.0.2.7" % name)
        if r.returncode:
            pytest.skip("openssl cannot make the test certificate: %s" % r.stderr[-120:])
        out[name] = (pem, k)
    return out


def handshake(version, pem, key, sni):
    """A real handshake between two in-memory endpoints -> [(side, bytes)] in wire order."""
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(pem, key)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname, cctx.verify_mode = False, ssl.CERT_NONE
    for ctx in (sctx, cctx):
        ctx.maximum_version = version
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    cin, cout, sin, sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    c = cctx.wrap_bio(cin, cout, server_hostname=sni)
    s = sctx.wrap_bio(sin, sout, server_side=True)
    wire = []
    for _ in range(12):
        for obj, side, mine, theirs in ((c, 0, cout, sin), (s, 1, sout, cin)):
            try:
                obj.do_handshake()
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
            data = mine.read()
            if data:
                wire.append((side, data))
                theirs.write(data)
    return wire


def test_certificate_fields(certs):
    for name, (pem, _) in certs.items():
        der = ssl.PEM_cert_to_DER_cert(open(pem).read())
        c = x509.parse(der)
        assert c["subject"] == "CN=%s.example.se, O=Smörgås AB, C=SE" % name and c["self_signed"]
        assert c["san"] == ["%s.example.se" % name, "*.example.se", "192.0.2.7"]
        assert c["key"] == ("RSA 2048" if name == "rsa" else "EC P-256")
        assert c["signature"] == ("sha256WithRSA" if name == "rsa" else "ecdsa-with-SHA256")
        text = run("openssl", "x509", "-in", pem, "-noout", "-serial", "-fingerprint", "-sha256", "-enddate").stdout
        fields = dict(line.split("=", 1) for line in text.strip().splitlines())
        assert c["sha256"] == [v for k, v in fields.items() if "ingerprint" in k][0].replace(":", "").lower()
        assert int(c["serial"], 16) == int(fields["serial"], 16)
        assert c["not_after"][:4] == fields["notAfter"].split()[-2] and x509.pem(der).count(b"\n") > 5


def test_real_handshakes(tmp_path, certs):
    path = str(tmp_path / "tls.pcap")
    w = CaptureWriter(path)
    cases = [(ssl.TLSVersion.TLSv1_2, "rsa", 443), (ssl.TLSVersion.TLSv1_2, "ec", 8443), (ssl.TLSVersion.TLSv1_3, "ec", 443)]
    for i, (version, name, port) in enumerate(cases):
        c = Conn(w, "10.0.0.%d" % (5 + i), "203.0.113.%d" % (50 + i), 40000 + i, port, t=1900000000.0 + i, mss=1400)
        for side, data in handshake(version, *certs[name], "%s.example.se" % name):
            c.say(side, data)
        c.close()
    w.close()
    s, reader = opened(path, tmp_path)
    rows = sorted((s.row(i) for i in range(s.n)), key=lambda r: r[1])
    assert [r[14] for r in rows] == [0x0303, 0x0303, 0x0304] and [r[6] for r in rows] == ["rsa.example.se", "ec.example.se", "ec.example.se"]
    assert [bool(r[24] & 16384) for r in rows] == [True, True, False]              # self-signed; TLS 1.3 hides it
    for r, (version, name, port) in zip(rows, cases):
        items, _ = extract.items(s, reader, r[0])
        got = by_kind(items, "cert")
        if version == ssl.TLSVersion.TLSv1_3:
            assert not got
            continue
        der = ssl.PEM_cert_to_DER_cert(open(certs[name][0]).read())
        assert dict(got[0]["fields"])["sha256"] == hashlib.sha256(der).hexdigest() and got[0]["data"] == x509.pem(der)
        assert "expired" in got[0]["info"]                                           # the capture is dated 2030
    if not os.path.exists(TSHARK):
        return
    fields = ["ip.src", "ip.dst", "tls.handshake.type", "tls.handshake.ja3", "tls.handshake.ja3s", "tls.handshake.ja4"]
    out = run(TSHARK, "-r", path, "-Y", "tls.handshake.type==1 || tls.handshake.type==2", "-T", "fields", "-E",
              "separator=|", *[x for f in fields for x in ("-e", f)]).stdout.strip().splitlines()
    seen = 0
    for line in out:
        src, dst, kinds, ja3, ja3s, ja4 = line.split("|")
        if "1" in kinds.split(","):
            r = [r for r in rows if r[4] == dst][0]
            assert (r[16], r[15]) == (ja3, ja4)
            seen += 1
        if "2" in kinds.split(","):
            assert [r for r in rows if r[4] == src][0][18] == ja3s
            seen += 1
    assert seen == 6


def test_ssh_key_fingerprints(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("no ssh-keygen")
    for kind in ("ed25519", "rsa", "ecdsa"):
        key = str(tmp_path / kind)
        if run("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", key).returncode:
            continue
        line = open(key + ".pub").read().split()
        got = extract.host_key(base64.b64decode(line[1]))
        fields = dict(got["fields"])
        want = run("ssh-keygen", "-lf", key + ".pub").stdout.split()
        assert fields["sha256"] == want[1] and got["data"].split()[1].decode() == line[1]
        assert "MD5:" + fields["md5"] == run("ssh-keygen", "-E", "md5", "-lf", key + ".pub").stdout.split()[1]
        if kind == "rsa":
            assert fields["type"] == "ssh-rsa " + want[0]


def test_tunnels_as_wireshark_sees_them(tmp_path):
    if not os.path.exists(TSHARK):
        pytest.skip("no tshark")
    from tests import test_features as feat
    for name in sorted(feat.TUNNELS):
        path = str(tmp_path / "t.pcap")
        feat.tunnel_capture(path, name)
        out = run(TSHARK, "-r", path, "-T", "fields", "-E", "occurrence=l", "-E", "separator=|", "-e", "ip.src",
                  "-e", "ip.dst", "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "_ws.malformed").stdout.strip().splitlines()
        assert out[0] == "10.1.1.10|10.2.2.20|40000|80|" and out[1] == "10.2.2.20|10.1.1.10|80|40000|", (name, out[:2])
        engine_py.scan(path, str(tmp_path / "o"))
