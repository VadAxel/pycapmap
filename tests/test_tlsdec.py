"""TLS decryption with a key log: the ciphers against published answers, real handshakes made here with the
ssl module (no sockets), sessions written by hand for what ssl cannot be made to do, damage, and tshark."""

import hashlib
import json
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import warnings

import pytest

from py_func import tlsdec
from py_func.tlsdec import KeyLog, decrypt, h2_messages, secrets_of_pcapng

H = bytes.fromhex
OPENSSL = shutil.which("openssl")
TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"
EDITCAP = shutil.which("editcap") or "/Applications/Wireshark.app/Contents/MacOS/editcap"
NO_ETM = 0x00080000                                           # SSL_OP_NO_ENCRYPT_THEN_MAC
REQUEST = b"GET /secret.txt HTTP/1.1\r\nHost: example.test\r\n\r\n"
BIG = bytes(range(256)) * 160                                 # 40960 bytes: three records


# ---- the ciphers ----------------------------------------------------------------------------------------

def test_aes_known_answers():
    plain = H("00112233445566778899aabbccddeeff")             # FIPS-197, appendix C
    for key, want in ((bytes(range(16)), "69c4e0d86a7b0430d8cdb78070b4c55a"),
                      (bytes(range(24)), "dda97ca4864cdfe06eaf70a0ec0d7191"),
                      (bytes(range(32)), "8ea2b7ca516745bfeafc49904b496089")):
        aes = tlsdec._Aes(key)
        assert aes.encrypt(plain).hex() == want and aes.decrypt(H(want)) == plain
    assert tlsdec._SBOX[0x53] == 0xED and tlsdec._SBOX[0] == 0x63 and sorted(tlsdec._SBOX) == list(range(256))
    rnd = random.Random(5)
    for size in (16, 24, 32):
        aes = tlsdec._Aes(bytes(rnd.randrange(256) for _ in range(size)))
        for n in (1, 2, 3, 7, 64, 300):                       # many blocks at once are the single blocks side by side
            data = bytes(rnd.randrange(256) for _ in range(16 * n))
            enc = aes.encrypt(data)
            assert enc == b"".join(aes.encrypt(data[i:i + 16]) for i in range(0, len(data), 16))
            assert aes.decrypt(enc) == data
            iv = bytes(rnd.randrange(256) for _ in range(16))
            chained, prev = b"", iv                           # CBC, built here from single blocks
            for i in range(0, len(data), 16):
                prev = aes.encrypt(tlsdec._xor(data[i:i + 16], prev))
                chained += prev
            assert aes.cbc_decrypt(iv, chained) == data
    with pytest.raises(ValueError):
        tlsdec._Aes(b"short")


def test_gcm_known_answers():
    gcm = tlsdec._Gcm(bytes(16))                              # McGrew & Viega, test cases 1 and 2
    assert gcm.seal(bytes(12), b"", b"").hex() == "58e2fccefa7e3061367f1d57a4e7455a"
    assert gcm.seal(bytes(12), b"", bytes(16)).hex() == "0388dace60b6a392f328c2b971b2fe78" "ab6e47d42cec13bdf53a67b21257bddf"
    rnd = random.Random(6)
    for klen in (16, 32):
        gcm = tlsdec._Gcm(bytes(rnd.randrange(256) for _ in range(klen)))
        for size in (0, 1, 15, 16, 17, 255, 4096, 16384, 70000):
            nonce, aad = bytes(rnd.randrange(256) for _ in range(12)), bytes(rnd.randrange(256) for _ in range(size % 23))
            msg = bytes(rnd.randrange(256) for _ in range(size))
            sealed = gcm.seal(nonce, aad, msg)
            assert len(sealed) == size + 16 and gcm.open(nonce, aad, sealed, True) == msg and gcm.open(nonce, aad, sealed, False) == msg
            for at in {0, size // 2, size + 15}:
                bad = bytearray(sealed)
                bad[at] ^= 0x10
                assert gcm.open(nonce, aad, bytes(bad), True) is None
            assert gcm.open(nonce, aad + b"x", sealed, True) is None
    assert gcm.open(bytes(12), b"", b"too short", True) is None


def test_chacha20_poly1305_known_answers():
    stream = tlsdec._chacha(bytes(range(32)), H("000000090000004a00000000"), 1, 1)      # RFC 8439, 2.3.2
    assert stream.hex() == ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                            "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
    key = H("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")           # 2.5.2
    assert tlsdec._poly1305(key, b"Cryptographic Forum Research Group").hex() == "a8061dc1305136c6c22b8baf0c0127a9"
    msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    sealed = tlsdec._ChaCha(bytes(range(0x80, 0xA0))).seal(H("070000004041424344454647"), H("50515253c0c1c2c3c4c5c6c7"), msg)       # 2.8.2
    assert sealed.hex() == ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                            "3ff4def08e4b7a9de576d26586cec64b6116" "1ae10b594f09e26a7e902ecbd0600691")
    cipher = tlsdec._ChaCha(bytes(range(32)))
    rnd = random.Random(7)
    for size in (0, 1, 63, 64, 65, 1000, 16384, 70000):       # one block, many, and more than a batch
        nonce = bytes(rnd.randrange(256) for _ in range(12))
        msg = bytes(rnd.randrange(256) for _ in range(size))
        sealed = cipher.seal(nonce, b"aad", msg)
        assert cipher.open(nonce, b"aad", sealed, True) == msg and cipher.open(nonce, b"aad", sealed, False) == msg
        assert tlsdec._chacha(cipher.key, nonce, 1, size // 64 + 1) == b"".join(tlsdec._chacha(cipher.key, nonce, 1 + i, 1) for i in range(size // 64 + 1))
        bad = bytearray(sealed)
        bad[-1] ^= 1
        assert cipher.open(nonce, b"aad", bytes(bad), True) is None


def test_key_derivation():
    prk = H("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")           # RFC 5869, test case 1
    okm = tlsdec._hkdf_expand("sha256", prk, H("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert len(tlsdec._expand_label("sha384", bytes(48), b"key", 32)) == 32
    assert len(tlsdec._prf(0x0303, "sha256", b"s" * 48, b"key expansion", b"r" * 64, 104)) == 104
    assert tlsdec._prf(0x0303, "sha256", b"s", b"l", b"x", 80)[:32] == tlsdec._prf(0x0303, "sha256", b"s", b"l", b"x", 32)


# ---- the key log, and the secrets a pcapng carries ------------------------------------------------------------

def test_key_log_lines():
    r1, r2 = "11" * 32, "22" * 32
    text = "\n".join((
        "# SSL/TLS secrets log file, generated by OpenSSL",
        "CLIENT_RANDOM %s %s" % (r1, "aa" * 48),
        "client_handshake_traffic_secret %s %s" % (r2, "bb" * 32),
        "SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s\r" % (r2, "cc" * 32),
        "CLIENT_TRAFFIC_SECRET_0 %s %s" % (r2, "dd" * 48),
        "",
        "CLIENT_RANDOM %s" % r1,                              # too few fields
        "CLIENT_RANDOM zz%s %s" % (r1[2:], "aa" * 48),        # not hex
        "CLIENT_RANDOM %s %s" % (r1[:20], "aa" * 48),         # not a random
        "SOMETHING_ELSE %s %s" % (r1, "aa" * 48),
        "RSA 0123456789abcdef %s" % ("aa" * 48),
        "\x00\xff garbage \x80",
    ))
    keys = KeyLog(text)
    assert len(keys) == 2 and keys.get(H(r1), "CLIENT_RANDOM") == H("aa" * 48)
    assert keys.get(H(r2), "CLIENT_HANDSHAKE_TRAFFIC_SECRET") == H("bb" * 32) and keys.get(H(r2), "SERVER_HANDSHAKE_TRAFFIC_SECRET") == H("cc" * 32)
    assert keys.get(H(r2), "CLIENT_RANDOM") is None and keys.get(b"nothing", "CLIENT_RANDOM") is None
    assert keys.add(text.encode()) == 4 and len(keys) == 2 and KeyLog().add(b"\xff\xfe\x00") == 0
    assert len(KeyLog()) == 0 and KeyLog()                    # an empty log is still a log
    assert keys.add("CLIENT_RANDOM %s %s\n" % ("33" * 32, "ee" * 48)) == 1 and len(keys) == 3


def _block(end, kind, body):
    body += bytes(-len(body) & 3)
    return struct.pack(end + "II", kind, len(body) + 12) + body + struct.pack(end + "I", len(body) + 12)


def _pcapng(end, secrets, packets=2):
    out = _block(end, 0x0A0D0D0A, struct.pack(end + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += _block(end, 1, struct.pack(end + "HHI", 1, 0, 0))
    for i, text in enumerate(secrets):
        out += _block(end, 6, struct.pack(end + "IIIII", 0, 0, i, 4, 4) + b"\x00\x01\x02\x03")
        out += _block(end, 10, struct.pack(end + "II", 0x544C534B, len(text)) + text)
    out += _block(end, 10, struct.pack(end + "II", 0x12345678, 4) + b"skip")                # secrets of another kind
    for i in range(packets):
        out += _block(end, 6, struct.pack(end + "IIIII", 0, 0, i, 4, 4) + b"\x00\x01\x02\x03")
    return out


def test_secrets_of_a_pcapng(tmp_path):
    one = b"CLIENT_RANDOM %s %s\n" % (b"11" * 32, b"aa" * 48)
    two = b"CLIENT_RANDOM %s %s\n" % (b"22" * 32, b"bb" * 48)
    path = str(tmp_path / "c.pcapng")
    for end in "<>":
        with open(path, "wb") as fh:
            fh.write(_pcapng(end, [one, two]))
        got = secrets_of_pcapng(path)
        assert got == one + b"\n" + two and len(KeyLog(got)) == 2
    with open(path, "wb") as fh:                              # a second section, in the other byte order
        fh.write(_pcapng("<", [one]) + _pcapng(">", [two]))
    assert len(KeyLog(secrets_of_pcapng(path))) == 2
    whole = _pcapng("<", [one, two])
    for cut in range(0, len(whole), 7):                       # cut anywhere: what was whole before the cut
        with open(path, "wb") as fh:
            fh.write(whole[:cut])
        assert secrets_of_pcapng(path) in (b"", one, one + b"\n" + two)
    rnd = random.Random(3)
    for _ in range(300):                                      # damage anywhere
        bad = bytearray(whole)
        for _ in range(rnd.randrange(1, 6)):
            bad[rnd.randrange(len(bad))] = rnd.randrange(256)
        with open(path, "wb") as fh:
            fh.write(bad)
        assert isinstance(secrets_of_pcapng(path), bytes)
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + bytes(40))
    assert secrets_of_pcapng(path) == b""                     # a classic pcap has none
    with open(path, "wb") as fh:
        fh.write(_pcapng("<", [], 3))
    assert secrets_of_pcapng(path) == b"" and secrets_of_pcapng(str(tmp_path / "missing")) == b""
    assert secrets_of_pcapng(str(tmp_path)) == b""            # a folder


# ---- real handshakes ----------------------------------------------------------------------------------------

class Peer:
    """A client and a server of the ssl module, wired back to back in memory; what crossed the wire is kept."""

    def __init__(self, server, client, session=None, sni="example.test"):
        self.cin, self.cout, self.sin, self.sout = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = client.wrap_bio(self.cin, self.cout, server_hostname=sni, session=session)
        self.server = server.wrap_bio(self.sin, self.sout, server_side=True)
        self.raw = [bytearray(), bytearray()]
        self.order = []                                       # (side, raw bytes) as they crossed
        self.said = []                                        # (side, plaintext) as it was said

    def pump(self):
        for side, src, dst in ((0, self.cout, self.sin), (1, self.sout, self.cin)):
            data = src.read()
            if data:
                dst.write(data)
                self.raw[side] += data
                self.order.append((side, len(data)))

    def handshake(self):
        done = [False, False]
        for _ in range(30):
            for i, end in enumerate((self.client, self.server)):
                if not done[i]:
                    try:
                        end.do_handshake()
                        done[i] = True
                    except ssl.SSLWantReadError:
                        pass
            self.pump()
            if all(done):
                return self
        raise AssertionError("no handshake")

    def say(self, side, data):
        writer, reader = (self.client, self.server) if side == 0 else (self.server, self.client)
        writer.write(data)
        self.pump()
        got = bytearray()
        while True:
            try:
                got += reader.read(1 << 16)
            except ssl.SSLWantReadError:
                break
        self.pump()
        assert bytes(got) == data
        if self.said and self.said[-1][0] == side:
            self.said[-1] = (side, self.said[-1][1] + data)
        else:
            self.said.append((side, data))
        return self

    def talk(self):
        return self.say(0, REQUEST).say(1, b"HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n" + BIG).say(0, b"thanks").say(1, b"bye")

    def streams(self):
        return bytes(self.raw[0]), bytes(self.raw[1])


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    if OPENSSL is None:
        pytest.skip("no openssl command to make a certificate with")
    folder = tmp_path_factory.mktemp("pki")
    out = {"folder": str(folder), "log": str(folder / "keys.log")}
    for name, args in (("rsa", ["-newkey", "rsa:2048"]), ("ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])):
        key, crt = str(folder / (name + ".key")), str(folder / (name + ".crt"))
        got = subprocess.run([OPENSSL, "req", "-x509", "-nodes", "-keyout", key, "-out", crt, "-subj", "/CN=example.test", "-days", "2"] + args,
                             capture_output=True)
        if got.returncode:
            pytest.skip("openssl cannot make a certificate here")
        out[name] = (crt, key)
    dh = str(folder / "dh.pem")
    got = subprocess.run([OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048", "-out", dh], capture_output=True)
    out["dh"] = dh if got.returncode == 0 else None
    return out


def contexts(pki, cert="rsa", ciphers=None, lo=None, hi=None, server_options=0, curve=None, dh=False, log=None):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")                       # the old versions are asked for on purpose
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(*pki[cert])
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        client.keylog_filename = log or pki["log"]
        try:
            for ctx in (server, client):
                if lo:
                    ctx.minimum_version = lo
                if hi:
                    ctx.maximum_version = hi
                if ciphers:
                    ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
            server.options |= server_options
            if curve:
                server.set_ecdh_curve(curve)
            if dh:
                if not pki["dh"]:
                    pytest.skip("no DH parameters")
                server.load_dh_params(pki["dh"])
        except (ssl.SSLError, ValueError) as exc:
            pytest.skip("not offered by the local OpenSSL: %s" % exc)
    return server, client


def connect(pki, **kw):
    session = kw.pop("session", None)
    pair = kw.pop("pair", None) or contexts(pki, **kw)
    try:
        return Peer(pair[0], pair[1], session).handshake()
    except ssl.SSLError as exc:
        pytest.skip("not possible with the local OpenSSL: %s" % exc)


def check(peer, keys, version, **kw):
    """Decrypt what the peers exchanged and compare it with what they said."""
    c2s, s2c = peer.streams()
    r = decrypt(c2s, s2c, keys, peer.order, **kw)
    assert r.ok and not r.why, r
    assert r.chunks == peer.said
    assert r.data == (b"".join(d for s, d in peer.said if s == 0), b"".join(d for s, d in peer.said if s == 1))
    assert r.version == version and r.sni == "example.test" and r.prefix == (b"", b"") and not r.cut
    name = peer.client.cipher()[0]
    assert r.suite_name == name or tlsdec.SUITES[r.suite][2] == peer.client.cipher()[2] // 8      # OpenSSL has its own names before 1.3
    return r


def test_tls13(pki):
    peer = connect(pki).talk()
    assert peer.client.version() == "TLSv1.3"
    keys = KeyLog.load(pki["log"])
    r = check(peer, keys, 0x0304)
    assert r.records >= 8 and r.suite >> 8 == 0x13 and not r.resumed
    with open(pki["rsa"][0]) as fh:
        assert r.certs == [ssl.PEM_cert_to_DER_cert(fh.read())]                           # seen only because it was decrypted
    assert check(peer, keys, 0x0304, full=True).records == r.records
    c2s, s2c = peer.streams()
    assert decrypt(bytearray(c2s), memoryview(s2c), open(pki["log"]).read(), peer.order).chunks == peer.said       # other types of the same
    assert decrypt(c2s, s2c, keys).chunks == [(0, r.data[0]), (1, r.data[1])]            # no order: the client's first
    assert decrypt(c2s, s2c, keys, [(s, bytes(n)) for s, n in peer.order]).chunks == peer.said                    # chunks instead of counts


def _child(cert, key, out):
    """One handshake under the OpenSSL configuration of the environment, written to a file (see below)."""
    pki = {"rsa": (cert, key), "log": out + ".log", "dh": None}
    peer = Peer(*contexts(pki)).handshake().talk()
    with open(out, "w") as fh:
        json.dump({"raw": [bytes(r).hex() for r in peer.raw], "order": peer.order, "said": [[s, d.hex()] for s, d in peer.said],
                   "cipher": peer.client.cipher()[0]}, fh)


@pytest.mark.parametrize("suite", ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"])
def test_tls13_suites(pki, tmp_path, suite):
    """ssl has no way to pick a TLS 1.3 suite; an OpenSSL configuration file does, in a process of its own."""
    conf = tmp_path / "openssl.cnf"
    conf.write_text("openssl_conf = init\n[init]\nssl_conf = sslc\n[sslc]\nsystem_default = sd\n[sd]\nCiphersuites = %s\n" % suite)
    out = str(tmp_path / "out.json")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    got = subprocess.run([sys.executable, os.path.abspath(__file__), pki["rsa"][0], pki["rsa"][1], out], cwd=root,
                         env=dict(os.environ, OPENSSL_CONF=str(conf), PYTHONPATH=root), capture_output=True, text=True)
    if got.returncode or not os.path.isfile(out):
        pytest.skip("no handshake under that configuration: %s" % got.stderr[-200:])
    with open(out) as fh:
        rec = json.load(fh)
    if rec["cipher"] != suite:
        pytest.skip("the local OpenSSL ignored the configuration")
    said = [(s, H(d)) for s, d in rec["said"]]
    r = decrypt(H(rec["raw"][0]), H(rec["raw"][1]), KeyLog.load(out + ".log"), rec["order"], full=True)
    assert r.ok and not r.why and r.chunks == said and r.suite_name == suite and r.version == 0x0304 and len(r.certs) == 1


TLS12 = [  # OpenSSL's name, the suite, the certificate, Diffie-Hellman parameters needed
    ("ECDHE-RSA-AES128-GCM-SHA256", 0xC02F, "rsa", False), ("ECDHE-RSA-AES256-GCM-SHA384", 0xC030, "rsa", False),
    ("ECDHE-RSA-CHACHA20-POLY1305", 0xCCA8, "rsa", False), ("AES128-GCM-SHA256", 0x009C, "rsa", False), ("AES256-GCM-SHA384", 0x009D, "rsa", False),
    ("DHE-RSA-AES128-GCM-SHA256", 0x009E, "rsa", True), ("DHE-RSA-AES256-GCM-SHA384", 0x009F, "rsa", True),
    ("DHE-RSA-CHACHA20-POLY1305", 0xCCAA, "rsa", True),
    ("ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02B, "ec", False), ("ECDHE-ECDSA-AES256-GCM-SHA384", 0xC02C, "ec", False),
    ("ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA9, "ec", False),
    ("AES128-SHA", 0x002F, "rsa", False), ("AES256-SHA", 0x0035, "rsa", False), ("AES128-SHA256", 0x003C, "rsa", False), ("AES256-SHA256", 0x003D, "rsa", False),
    ("DHE-RSA-AES128-SHA", 0x0033, "rsa", True), ("DHE-RSA-AES256-SHA", 0x0039, "rsa", True),
    ("DHE-RSA-AES128-SHA256", 0x0067, "rsa", True), ("DHE-RSA-AES256-SHA256", 0x006B, "rsa", True),
    ("ECDHE-RSA-AES128-SHA", 0xC013, "rsa", False), ("ECDHE-RSA-AES256-SHA", 0xC014, "rsa", False),
    ("ECDHE-RSA-AES128-SHA256", 0xC027, "rsa", False), ("ECDHE-RSA-AES256-SHA384", 0xC028, "rsa", False),
    ("ECDHE-ECDSA-AES128-SHA", 0xC009, "ec", False), ("ECDHE-ECDSA-AES256-SHA", 0xC00A, "ec", False),
    ("ECDHE-ECDSA-AES128-SHA256", 0xC023, "ec", False), ("ECDHE-ECDSA-AES256-SHA384", 0xC024, "ec", False),
]


def test_every_suite_is_in_a_test():
    assert {s for _, s, _, _ in TLS12} | {0x1301, 0x1302, 0x1303} == set(tlsdec.SUITES)


@pytest.mark.parametrize("name,suite,cert,dh", TLS12, ids=[t[0] for t in TLS12])
def test_tls12_suites(pki, name, suite, cert, dh):
    peer = connect(pki, cert=cert, ciphers=name, hi=ssl.TLSVersion.TLSv1_2, dh=dh).talk()
    keys = KeyLog.load(pki["log"])
    r = check(peer, keys, 0x0303)
    assert r.suite == suite and r.records == 8 and len(r.certs) == 1 and not r.resumed          # two Finished, six of data
    assert check(peer, keys, 0x0303, full=True).chunks == r.chunks
    if tlsdec.SUITES[suite][1] == "cbc":                      # OpenSSL talking to itself agrees on encrypt-then-MAC
        assert b"\x00\x16\x00\x00" in peer.streams()[1][:200]


@pytest.mark.parametrize("name", ["AES128-SHA", "ECDHE-RSA-AES256-SHA384", "AES256-SHA256"])
def test_cbc_with_the_mac_inside(pki, name):
    peer = connect(pki, ciphers=name, hi=ssl.TLSVersion.TLSv1_2, server_options=NO_ETM).talk()
    assert b"\x00\x16\x00\x00" not in peer.streams()[1][:200]                             # no encrypt-then-MAC this time
    check(peer, KeyLog.load(pki["log"]), 0x0303)


@pytest.mark.parametrize("version,number,options", [(ssl.TLSVersion.TLSv1_1, 0x0302, 0), (ssl.TLSVersion.TLSv1_1, 0x0302, NO_ETM),
                                                    (ssl.TLSVersion.TLSv1, 0x0301, 0), (ssl.TLSVersion.TLSv1, 0x0301, NO_ETM)])
def test_older_versions(pki, version, number, options):
    """MD5 + SHA-1 key derivation, and in TLS 1.0 the IV that carries over from record to record."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for name in ("AES128-SHA", "ECDHE-RSA-AES256-SHA"):
            peer = connect(pki, ciphers=name, lo=version, hi=version, server_options=options).talk()
            r = check(peer, KeyLog.load(pki["log"]), number)
            assert r.version_name == {0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}[number]


def test_hello_retry(pki):
    peer = connect(pki, curve="secp384r1").talk()             # a group the client sent no key for
    c2s, s2c = peer.streams()
    if tlsdec._HRR not in s2c:
        pytest.skip("the local OpenSSL did not ask for a retry")
    assert len(tlsdec._plain_hellos(tlsdec._Side(0, c2s, 0), 1)) == 2
    check(peer, KeyLog.load(pki["log"]), 0x0304)


@pytest.mark.parametrize("kind", ["ticket", "session id", "psk"])
def test_resumption(pki, tmp_path, kind):
    log = str(tmp_path / "keys.log")
    kw = {"psk": {}, "ticket": {"hi": ssl.TLSVersion.TLSv1_2}, "session id": {"hi": ssl.TLSVersion.TLSv1_2, "server_options": ssl.OP_NO_TICKET}}[kind]
    pair = contexts(pki, log=log, **kw)
    first = connect(pki, pair=pair).say(0, b"first question").say(1, b"first answer")
    with open(log) as fh:
        lines = fh.read().splitlines()
    second = connect(pki, pair=pair, session=first.client.session).say(0, b"second question").say(1, b"second answer")
    if not second.client.session_reused:
        pytest.skip("the session was not resumed")
    version = 0x0304 if kind == "psk" else 0x0303
    keys = KeyLog.load(log)
    r1, r2 = check(first, keys, version), check(second, keys, version)
    assert not r1.resumed and r2.resumed and len(r1.certs) == 1 and r2.certs == []
    # without the resumed session's own line
    keys = KeyLog("\n".join(lines))
    r = decrypt(*second.streams(), keys, second.order)
    assert not r.ok and r.why == "no keys for this session" and r.chunks == [] and r.version == version and r.sni == "example.test"
    check(first, keys, version)
    r = decrypt(*second.streams(), keys, second.order)
    if kind == "psk":
        assert not r.ok and r.why == "no keys for this session"                           # TLS 1.3 has new secrets every time
    else:
        assert r.ok and r.chunks == second.said and r.resumed                              # TLS 1.2 goes on with the master secret seen before


def test_wrong_keys_no_keys_and_no_tls(pki):
    for kw in ({}, {"hi": ssl.TLSVersion.TLSv1_2}, {"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "AES128-SHA"},
               {"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "ECDHE-RSA-CHACHA20-POLY1305"}):
        peer = connect(pki, **kw).talk()
        c2s, s2c = peer.streams()
        with open(pki["log"]) as fh:
            text = fh.read()
        r = decrypt(c2s, s2c, KeyLog(), peer.order)
        assert not r.ok and r.why == "no keys for this session" and r.chunks == [] and r.data == (b"", b"") and r.records == 0
        assert r.sni == "example.test" and r.suite_name and r.version in (0x0303, 0x0304)
        rnd = tlsdec._hello(tlsdec._plain_hellos(tlsdec._Side(0, c2s, 0), 1)[0], False)[1].hex()
        other = "\n".join(" ".join(p[:2] + [p[2][:-2] + ("00" if p[2][-2:] != "00" else "01")]) for p in (line.split() for line in text.splitlines())
                          if len(p) == 3 and p[1] == rnd)
        assert len(KeyLog(other)) == 1
        r = decrypt(c2s, s2c, KeyLog(other), peer.order)
        assert not r.ok and r.why == "keys do not fit" and r.chunks == [] and r.records == 0
    for c2s, s2c, why in ((b"", b"", "no TLS handshake in this stream"), (b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n", "no TLS handshake in this stream"),
                          (peer.streams()[0], b"", "no answer from the server"), (peer.streams()[0], b"\x15\x03\x03\x00\x02\x02\x28", "no answer from the server"),
                          (b"", peer.streams()[1], "no TLS handshake in this stream")):
        r = decrypt(c2s, s2c, KeyLog.load(pki["log"]))
        assert not r.ok and r.why == why and r.chunks == []
    assert not decrypt(c2s, s2c, None).ok and not decrypt(c2s, s2c, b"").ok and not decrypt(None, None, None).ok


def test_a_suite_that_is_not_supported(pki):
    peer = connect(pki, ciphers="CAMELLIA256-SHA", hi=ssl.TLSVersion.TLSv1_2).talk()
    r = decrypt(*peer.streams(), KeyLog.load(pki["log"]), peer.order)
    assert not r.ok and r.why == "suite 0x0084 not supported" and r.suite == 0x0084 and r.sni == "example.test"


@pytest.mark.parametrize("kw", [{}, {"hi": ssl.TLSVersion.TLSv1_2}, {"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "AES256-SHA256"}], ids=["1.3", "1.2 gcm", "1.2 cbc"])
def test_streams_cut_short(pki, kw):
    peer = connect(pki, **kw).talk()
    keys = KeyLog.load(pki["log"])
    c2s, s2c = peer.streams()
    whole = decrypt(c2s, s2c, keys, peer.order)
    assert whole.chunks == peer.said
    for cut in list(range(0, len(s2c), 211)) + [len(s2c) - 1]:                            # the capture ended in the middle
        r = decrypt(c2s, s2c[:cut], keys, peer.order)
        assert whole.data[1].startswith(r.data[1]) and (r.ok or not r.data[1])
        assert r.data[0] in (whole.data[0], b"")
    for cut in list(range(0, len(c2s), 37)) + [len(c2s) - 1]:
        r = decrypt(c2s[:cut], s2c, keys, peer.order)
        assert whole.data[0].startswith(r.data[0]) and r.data[1] in (whole.data[1], b"")
    last = decrypt(c2s, s2c[:len(s2c) - 1], keys, peer.order)
    assert last.ok and last.data[0] == whole.data[0] and whole.data[1].startswith(last.data[1]) and last.data[1] != whole.data[1]


def test_damage_inside(pki):
    for kw, sure in (({}, False), ({"hi": ssl.TLSVersion.TLSv1_2}, False), ({"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "ECDHE-RSA-CHACHA20-POLY1305"}, False),
                     ({"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "AES128-SHA"}, True)):
        peer = connect(pki, **kw).talk()
        keys = KeyLog.load(pki["log"])
        c2s, s2c = peer.streams()
        recs = tlsdec._records(s2c, 0)[0]
        big = [i for i, r in enumerate(recs) if r[3] - r[2] > 16000]
        assert len(big) >= 2
        _, _, a, b = recs[big[1]]                             # the second of the large records
        bad = bytearray(s2c)
        bad[(a + b) // 2] ^= 0x01
        whole = decrypt(c2s, s2c, keys, peer.order).data[1]
        r = decrypt(c2s, bytes(bad), keys, peer.order, full=True)
        assert r.ok and r.why == "stream damaged at record %d (server)" % (big[1] + 1) and whole.startswith(r.data[1]) and 16000 < len(r.data[1]) < len(whole)
        r = decrypt(c2s, bytes(bad), keys, peer.order)
        if sure:                                              # CBC: every MAC is checked
            assert r.why == "stream damaged at record %d (server)" % (big[1] + 1) and whole.startswith(r.data[1])
        else:                                                 # a stream cipher: one byte differs, and that is not noticed
            assert not r.why and len(r.data[1]) == len(whole) and sum(x != y for x, y in zip(r.data[1], whole)) == 1
        # a record header that is no record header
        bad = bytearray(s2c)
        bad[recs[big[1]][2] - 5] = 0x99
        r = decrypt(c2s, bytes(bad), keys, peer.order)
        assert r.ok and r.why.startswith("stream damaged after record") and whole.startswith(r.data[1])


def test_limit(pki):
    peer = connect(pki).say(0, REQUEST)
    for _ in range(6):
        peer.say(1, BIG)
    c2s, s2c = peer.streams()
    keys = KeyLog.load(pki["log"])
    r = decrypt(c2s, s2c, keys, peer.order, limit=50000)
    assert r.ok and r.cut and r.why == "stopped at 50000 bytes" and 50000 < len(r.data[1]) <= 50000 + 16384 and (6 * BIG).startswith(r.data[1])
    assert r.data[0] == REQUEST
    assert not decrypt(c2s, s2c, keys, peer.order).cut


def test_starttls(pki):
    """A mail session that turns to TLS: what was said before it is the prefix, the rest is decrypted."""
    for kw in ({}, {"hi": ssl.TLSVersion.TLSv1_2}):
        peer = connect(pki, **kw).say(0, b"EHLO again\r\n").say(1, b"250 ok\r\n").say(0, b"AUTH PLAIN AGF4ZWwAaHVudGVyMg==\r\n").say(1, b"235 ok\r\n")
        before = [(1, b"220 mail.example ESMTP\r\n"), (0, b"EHLO laptop\r\n"), (1, b"250-mail.example\r\n250 STARTTLS\r\n"), (0, b"STARTTLS\r\n"),
                  (1, b"220 go ahead\r\n")]
        c2s = b"".join(d for s, d in before if s == 0) + peer.streams()[0]
        s2c = b"".join(d for s, d in before if s == 1) + peer.streams()[1]
        order = [(s, len(d)) for s, d in before] + peer.order
        r = decrypt(c2s, s2c, KeyLog.load(pki["log"]), order)
        assert r.ok and not r.why and r.chunks == peer.said
        assert r.prefix == (b"EHLO laptop\r\nSTARTTLS\r\n", b"220 mail.example ESMTP\r\n250-mail.example\r\n250 STARTTLS\r\n220 go ahead\r\n")
        # bytes that look like the start of a record, or of a hello, before the real one
        fake = b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + bytes(32) + b"\x40" + bytes(8)
        for junk in (b"\x16\x03\x01 not a hello \x16\x03", fake, fake + b"\x16\x03\x03\x00"):
            r = decrypt(junk + c2s, b"\x16\x03\x03\x00\x30\x02\x00\x00\x2c\x03\x03" + bytes(32) + b"\x99" + bytes(8) + s2c, KeyLog.load(pki["log"]))
            assert r.ok and r.data == (b"".join(d for s, d in peer.said if s == 0), b"".join(d for s, d in peer.said if s == 1))
            assert r.prefix[0].startswith(junk) and len(r.prefix[1]) == len(s2c) - len(peer.streams()[1]) + 52


# ---- sessions written by hand ---------------------------------------------------------------------------------

class Fake13:
    """TLS 1.3 as a capture would hold it, with secrets picked here and records sealed by the module's own
    ciphers (which the tests above hold against published answers and against OpenSSL).  For what the ssl
    module cannot be made to do: key updates, 0-RTT data, padding, a log with lines missing."""

    def __init__(self, suite=0x1301, early=False, seed=1):
        rnd = random.Random(seed)
        self.suite = suite
        self.size = hashlib.new(tlsdec.SUITES[suite][4]).digest_size
        self.random = bytes(rnd.randrange(256) for _ in range(32))
        self.secrets = {label: bytes(rnd.randrange(256) for _ in range(self.size)) for label in (
            "CLIENT_EARLY_TRAFFIC_SECRET", "CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")}
        self.keys = {}
        self.raw = [bytearray(), bytearray()]
        self.order = []
        ext = struct.pack(">HHHBH", 0, 17, 15, 0, 12) + b"example.test" + (struct.pack(">HH", 42, 0) if early else b"")
        hello = b"\x03\x03" + self.random + b"\x20" + bytes(32) + struct.pack(">HHH", 4, suite, 0x00FF) + b"\x01\x00" + struct.pack(">H", len(ext)) + ext
        self.plain(0, 22, b"\x01" + len(hello).to_bytes(3, "big") + hello)
        ext = struct.pack(">HHH", 43, 2, 0x0304)
        hello = b"\x03\x03" + bytes(rnd.randrange(256) for _ in range(32)) + b"\x20" + bytes(32) + struct.pack(">HB", suite, 0) + struct.pack(">H", len(ext)) + ext
        self.plain(1, 22, b"\x02" + len(hello).to_bytes(3, "big") + hello)
        self.plain(1, 20, b"\x01")                            # as real servers send it

    def plain(self, side, kind, body):
        self.raw[side] += bytes((kind, 3, 3)) + struct.pack(">H", len(body)) + body
        self.order.append((side, len(body) + 5))

    def key(self, side, label):
        k = self.keys.get((side, label))
        if k is None:
            k = self.keys[(side, label)] = tlsdec._Key13("x", self.suite, self.secrets[label])
        return k

    def seal(self, side, label, kind, body, pad=0):
        k = label if isinstance(label, tlsdec._Key13) else self.key(side, label)
        plain = body + bytes((kind,)) + bytes(pad)
        head = bytes((23, 3, 3)) + struct.pack(">H", len(plain) + 16)
        self.raw[side] += head + k.aead.seal((k.iv ^ k.seq).to_bytes(12, "big"), head, plain)
        k.seq += 1
        self.order.append((side, len(plain) + 21))

    @staticmethod
    def message(kind, body):
        return bytes((kind,)) + len(body).to_bytes(3, "big") + body

    def server_flight(self, early=False, cert=b"\x30\x03\x02\x01\x05", split=0):
        ee = (struct.pack(">HH", 42, 0) if early else b"") + struct.pack(">HHHB", 16, 5, 3, 2) + b"h2"
        chain = len(cert).to_bytes(3, "big") + cert + b"\x00\x00"
        flight = self.message(8, struct.pack(">H", len(ee)) + ee) + self.message(11, b"\x00" + len(chain).to_bytes(3, "big") + chain) \
            + self.message(15, bytes(8)) + self.message(20, bytes(self.size))
        if split:                                             # messages that do not end where records do
            for i in range(0, len(flight), split):
                self.seal(1, "SERVER_HANDSHAKE_TRAFFIC_SECRET", 22, flight[i:i + split])
        else:
            self.seal(1, "SERVER_HANDSHAKE_TRAFFIC_SECRET", 22, flight)

    def client_finished(self):
        self.plain(0, 20, b"\x01")
        self.seal(0, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 22, self.message(20, bytes(self.size)))

    def log(self, without=()):
        return KeyLog("\n".join("%s %s %s" % (label, self.random.hex(), secret.hex()) for label, secret in self.secrets.items() if label not in without))

    def run(self, keys=None, **kw):
        return decrypt(bytes(self.raw[0]), bytes(self.raw[1]), keys or self.log(), self.order, **kw)


@pytest.mark.parametrize("suite", [0x1301, 0x1302, 0x1303])
def test_key_updates_and_padding(suite):
    f = Fake13(suite)
    f.server_flight(split=23)
    f.client_finished()
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b"question one", pad=40)
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 22, f.message(4, bytes(30)))                     # a session ticket
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"answer one")
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"")                                         # nothing but padding
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 22, f.message(24, b"\x01"), pad=3)               # KeyUpdate
    s1 = f.key(1, "SERVER_TRAFFIC_SECRET_0").next()
    f.seal(1, s1, 23, b"answer two")
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 22, f.message(24, b"\x00"))
    c1 = f.key(0, "CLIENT_TRAFFIC_SECRET_0").next()
    f.seal(0, c1, 23, b"question two")
    f.seal(0, c1, 22, f.message(24, b"\x00"))
    c2 = c1.next()
    f.seal(0, c2, 23, BIG[:16000])
    f.seal(1, s1, 21, b"\x01\x00")                                                        # close_notify
    r = f.run()
    assert r.ok and not r.why, r
    assert r.chunks == [(0, b"question one"), (1, b"answer oneanswer two"), (0, b"question two" + BIG[:16000])]
    assert r.certs == [b"\x30\x03\x02\x01\x05"] and r.alpn == "h2" and r.sni == "example.test" and r.suite == suite
    assert r.records == len(tlsdec._records(bytes(f.raw[0]), 0)[0]) + len(tlsdec._records(bytes(f.raw[1]), 0)[0]) - 4      # all but hellos and CCS
    assert f.run(full=True).chunks == r.chunks


def test_early_data():
    for accepted in (True, False):
        f = Fake13(early=True)
        f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 23, b"GET /early HTTP/1.1\r\n\r\n")
        f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 23, b"more of it")
        f.server_flight(early=accepted)
        if accepted:
            f.plain(0, 20, b"\x01")
            f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 22, f.message(5, b""))               # EndOfEarlyData
            f.seal(0, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 22, f.message(20, bytes(32)))
        else:
            f.client_finished()
        f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b"GET /later HTTP/1.1\r\n\r\n")
        f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"HTTP/1.1 200 OK\r\n\r\n")
        r = f.run()
        assert r.ok and not r.why, r
        assert r.data == (b"GET /early HTTP/1.1\r\n\r\nmore of itGET /later HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n") and r.early == 33
        assert r.chunks == [(0, r.data[0]), (1, r.data[1])]
        # the log has no early secret: those records are passed over, the rest is read
        r = f.run(f.log(without=("CLIENT_EARLY_TRAFFIC_SECRET",)))
        assert r.ok and r.data == (b"GET /later HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n") and r.early == 0
        if accepted:
            assert r.why == "" and r.records == 4
    # sent under the other suite with the same hash (the server then never takes it): still read
    f = Fake13(0x1301, early=True)
    other = tlsdec._Key13("x", 0x1303, f.secrets["CLIENT_EARLY_TRAFFIC_SECRET"])
    f.seal(0, other, 23, b"early, in another cipher")
    f.seal(0, other, 23, b" and more")
    f.server_flight()
    f.client_finished()
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b" then the rest")
    r = f.run()
    assert r.ok and not r.why and r.data[0] == b"early, in another cipher and more then the rest" and r.early == 33


def test_a_log_with_lines_missing():
    def session():
        f = Fake13(0x1303)
        f.server_flight()
        f.client_finished()
        f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b"question")
        f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"answer")
        return f

    f = session()
    r = f.run(f.log(without=("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET")))
    assert r.ok and r.data == (b"question", b"answer") and r.certs == [] and r.records == 2           # the handshake stays closed
    r = f.run(f.log(without=("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")))
    assert r.ok and r.data == (b"", b"") and len(r.certs) == 1 and r.why == "no keys for the rest of this session"
    r = f.run(f.log(without=("SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0")))
    assert r.ok and r.data == (b"question", b"") and r.why == "no keys for what the server sent"
    r = f.run(KeyLog("CLIENT_TRAFFIC_SECRET_0 %s %s" % (f.random.hex(), "00" * 16)))                    # a secret of the wrong size
    assert not r.ok and r.why == "no keys for this session"
    other = session()
    other.secrets["SERVER_TRAFFIC_SECRET_0"] = bytes(32)                                                 # the handshake fits, the rest does not
    r = f.run(other.log())
    assert r.ok and r.data == (b"question", b"") and r.why == "stream damaged at record 4 (server)"
    f = session()
    f.plain(1, 21, b"\x02\x28")                                                                          # an alert in the clear ends it
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"never read")
    assert f.run().data == (b"question", b"answer")


def test_tls13_suite_and_version_must_agree():
    f = Fake13()
    raw = bytes(f.raw[1]).replace(struct.pack(">HHH", 43, 2, 0x0304), struct.pack(">HHH", 43, 2, 0x0303))
    r = decrypt(bytes(f.raw[0]), raw, f.log())
    assert not r.ok and r.why == "suite 0x1301 not supported"
    raw = bytes(f.raw[1]).replace(struct.pack(">HHH", 43, 2, 0x0304), struct.pack(">HHH", 43, 2, 0x0305))
    assert not decrypt(bytes(f.raw[0]), raw, f.log()).ok


# ---- damage of every kind -----------------------------------------------------------------------------------

def test_decrypt_never_raises(pki):
    rnd = random.Random(11)
    cases = []
    for kw in ({}, {"hi": ssl.TLSVersion.TLSv1_2}, {"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "AES128-SHA"},
               {"hi": ssl.TLSVersion.TLSv1_2, "ciphers": "ECDHE-RSA-CHACHA20-POLY1305"}):
        peer = connect(pki, **kw).say(0, REQUEST).say(1, b"HTTP/1.1 200 OK\r\n\r\n" + BIG[:700]).say(0, b"x")
        cases.append((peer.streams(), peer.order, KeyLog.load(pki["log"])))
    f = Fake13(early=True)
    f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 23, b"early")
    f.server_flight(early=True, split=50)
    f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 22, f.message(5, b""))
    f.seal(0, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 22, f.message(20, bytes(32)))
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 22, f.message(24, b"\x00"))
    f.seal(1, f.key(1, "SERVER_TRAFFIC_SECRET_0").next(), 23, b"after the update")
    cases.append(((bytes(f.raw[0]), bytes(f.raw[1])), f.order, f.log()))
    ran = good = 0
    for (c2s, s2c), order, keys in cases:
        whole = tlsdec._decrypt(c2s, s2c, keys, order, 8 << 20, False)
        assert whole.ok
        for _ in range(700):
            streams = [bytearray(c2s), bytearray(s2c)]
            for _ in range(rnd.randrange(1, 4)):
                s = streams[rnd.randrange(2)]
                how = rnd.randrange(6)
                at = rnd.randrange(len(s)) if s else 0
                if how == 0 and s:
                    s[at] = rnd.randrange(256)
                elif how == 1 and s:
                    s[at] ^= 1 << rnd.randrange(8)
                elif how == 2:
                    del s[at:]
                elif how == 3:
                    del s[at:at + rnd.randrange(1, 40)]
                elif how == 4:
                    s[at:at] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 20)))
                else:
                    s[at:at + 2] = rnd.choice((b"\xff\xff", b"\x00\x00", b"\x40\x00"))
            r = tlsdec._decrypt(bytes(streams[0]), bytes(streams[1]), keys, order, 8 << 20, rnd.random() < 0.5)       # the inner one: nothing is caught
            assert isinstance(r.why, str) and isinstance(r.chunks, list) and len(r.data) == 2 and (r.ok or r.why)
            assert sum(len(d) for _, d in r.chunks) == len(r.data[0]) + len(r.data[1])
            ran += 1
            good += r.ok
    assert ran == 3500 and 0 < good < ran
    for _ in range(300):                                      # and plain noise
        a, b = (bytes(rnd.randrange(256) for _ in range(rnd.randrange(300))) for _ in range(2))
        assert not tlsdec._decrypt(b"\x16\x03\x01" + a, b"\x16\x03\x03" + b, cases[0][2], None, 8 << 20, False).ok
    assert not decrypt(c2s, s2c, keys, order=[(7, 3), None, (0, "x"), 5]).why        # an order that makes no sense is no reason to fail


# ---- through a capture, and against tshark --------------------------------------------------------------------

def capture(peer, path, port=443):
    from tests.synth import CaptureWriter
    from tests.test_extract import Conn
    w = CaptureWriter(str(path))
    conn = Conn(w, "10.0.0.5", "203.0.113.9", 40000, port, mss=1400)
    at = [0, 0]
    for side, n in peer.order:
        conn.say(side, bytes(peer.raw[side][at[side]:at[side] + n]))
        at[side] += n
    conn.close()
    w.close()


def test_through_a_capture(pki, tmp_path):
    from py_func import extract
    from tests.test_extract import opened
    for kw in ({}, {"hi": ssl.TLSVersion.TLSv1_2}):
        peer = connect(pki, **kw).talk()
        path = tmp_path / ("c%d.pcap" % len(kw))
        capture(peer, path)
        s, reader = opened(path, tmp_path / ("o%d" % len(kw)))
        flows = s.match("port:443")
        assert len(flows) == 1
        t = extract.read(s, reader, flows[0])
        r = decrypt(t.data[0], t.data[1], KeyLog.load(pki["log"]), [(side, len(chunk)) for side, chunk in t.chunks])
        assert r.ok and not r.why and r.chunks == peer.said and r.sni == "example.test"
        assert decrypt(t.data[0], t.data[1], KeyLog.load(pki["log"]), t.chunks).chunks == peer.said           # the chunks themselves do as well


def _tshark(path, log):
    got = subprocess.run([TSHARK, "-r", str(path), "-o", "tls.keylog_file:%s" % log, "-q", "-z", "follow,tls,raw,0"], capture_output=True, text=True)
    out = [bytearray(), bytearray()]
    first = 0                                                 # which of us tshark calls node 0
    for line in got.stdout.splitlines():
        text = line.strip()
        if line.startswith("Node 0:"):
            first = 0 if text.endswith("10.0.0.5:40000") else 1
        elif text and len(text) % 2 == 0 and all(c in "0123456789abcdef" for c in text):
            out[1 - first if line.startswith("\t") else first] += H(text)
    return bytes(out[0]), bytes(out[1])


@pytest.mark.skipif(not os.path.exists(TSHARK), reason="no tshark")
def test_tshark_reads_the_same(pki, tmp_path):
    cases = [("1.3", connect(pki).talk(), KeyLog.load(pki["log"]), pki["log"])]
    for name in ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305", "AES256-SHA256"):
        cases.append((name, connect(pki, ciphers=name, hi=ssl.TLSVersion.TLSv1_2).talk(), KeyLog.load(pki["log"]), pki["log"]))
    f = Fake13(0x1303)                                        # written by hand: tshark must make the same of it
    f.server_flight(split=40)
    f.client_finished()
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b"question one", pad=9)
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"answer one")
    f.seal(1, "SERVER_TRAFFIC_SECRET_0", 22, f.message(24, b"\x00"))
    f.seal(1, f.key(1, "SERVER_TRAFFIC_SECRET_0").next(), 23, b"answer after the key update")
    f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 22, f.message(24, b"\x00"))
    f.seal(0, f.key(0, "CLIENT_TRAFFIC_SECRET_0").next(), 23, b"question after the key update")
    log = tmp_path / "fake.log"
    log.write_text("\n".join("%s %s %s" % (label, f.random.hex(), secret.hex()) for label, secret in f.secrets.items()) + "\n")
    cases.append(("by hand", f, f.log(), str(log)))
    for accepted in (True, False):                            # 0-RTT data, taken by the server or not
        f = Fake13(0x1301, early=True, seed=2 + accepted)
        f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 23, b"GET /early HTTP/1.1\r\n\r\n")
        f.server_flight(early=accepted)
        if accepted:
            f.plain(0, 20, b"\x01")
            f.seal(0, "CLIENT_EARLY_TRAFFIC_SECRET", 22, f.message(5, b""))
            f.seal(0, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", 22, f.message(20, bytes(32)))
        else:
            f.client_finished()
        f.seal(0, "CLIENT_TRAFFIC_SECRET_0", 23, b"GET /later HTTP/1.1\r\n\r\n")
        f.seal(1, "SERVER_TRAFFIC_SECRET_0", 23, b"HTTP/1.1 200 OK\r\n\r\n")
        log = tmp_path / ("early%d.log" % accepted)
        log.write_text("\n".join("%s %s %s" % (label, f.random.hex(), secret.hex()) for label, secret in f.secrets.items()) + "\n")
        cases.append(("early data", f, f.log(), str(log)))
    for i, (name, peer, keys, log) in enumerate(cases):
        path = tmp_path / ("t%d.pcap" % i)
        capture(peer, path)
        ours = decrypt(bytes(peer.raw[0]), bytes(peer.raw[1]), keys, peer.order)
        theirs = _tshark(path, log)
        if not theirs[0] and not theirs[1]:
            pytest.skip("tshark decrypted nothing: no TLS support in this build?")
        assert ours.ok and ours.data == theirs, name


# ---- HTTP/2 in the plaintext ------------------------------------------------------------------------------------

def test_hpack_tables_and_the_examples_of_the_rfc():
    lengths = tlsdec._HUFF_LENGTHS
    assert sorted(sym for _, syms in lengths for sym in syms) == list(range(257))
    assert sum(len(syms) * 2 ** (30 - bits) for bits, syms in lengths) == 2 ** 30         # a complete code
    code = {sym: (bits, value) for (bits, value), sym in tlsdec._HUFF.items()}
    for sym, want in ((ord("0"), (5, 0)), (ord("a"), (5, 3)), (ord(" "), (6, 0x14)), (ord(":"), (7, 0x5C)), (ord("&"), (8, 0xF8)), (ord("!"), (10, 0x3F8)),
                      (0, (13, 0x1FF8)), (ord("\\"), (19, 0x7FFF0)), (128, (20, 0xFFFE6)), (1, (23, 0x7FFFD8)), (255, (26, 0x3FFFFEE)),
                      (249, (28, 0xFFFFFFE)), (10, (30, 0x3FFFFFFC)), (256, (30, 0x3FFFFFFF))):
        assert code[sym] == want
    assert len(tlsdec._STATIC) == 61 and tlsdec._STATIC[1] == (":method", "GET") and tlsdec._STATIC[60] == ("www-authenticate", "")
    for raw, text in (("f1e3c2e5f23a6ba0ab90f4ff", b"www.example.com"), ("a8eb10649cbf", b"no-cache"), ("25a849e95ba97d7f", b"custom-key"),
                      ("25a849e95bb8e8b4bf", b"custom-value"), ("6402", b"302"), ("aec3771a4b", b"private"),
                      ("d07abe941054d444a8200595040b8166e082a62d1bff", b"Mon, 21 Oct 2013 20:13:21 GMT"),
                      ("9d29ad171863c78f0b97c8e9ae82ae43d3", b"https://www.example.com")):
        assert tlsdec._unhuff(H(raw)) == text
    get = [(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "www.example.com")]
    for blocks in (("828684410f7777772e6578616d706c652e636f6d", "828684be58086e6f2d6361636865",                 # RFC 7541, C.3: plain strings
                    "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
                   ("828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf",                             # C.4: the same, Huffman coded
                    "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf")):
        hp = tlsdec._Hpack()
        assert hp.decode(H(blocks[0])) == get
        assert hp.decode(H(blocks[1])) == get + [("cache-control", "no-cache")]
        assert hp.decode(H(blocks[2])) == [(":method", "GET"), (":scheme", "https"), (":path", "/index.html"), (":authority", "www.example.com"),
                                           ("custom-key", "custom-value")]
        assert hp.table == [("custom-key", "custom-value"), ("cache-control", "no-cache"), (":authority", "www.example.com")] and hp.size == 164
    hp = tlsdec._Hpack()                                      # C.6: a table of 256 bytes, entries pushed out
    hp.limit = 256
    first = [(":status", "302"), ("cache-control", "private"), ("date", "Mon, 21 Oct 2013 20:13:21 GMT"), ("location", "https://www.example.com")]
    assert hp.decode(H("488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3")) == first
    assert hp.decode(H("4883640effc1c0bf")) == [(":status", "307")] + first[1:] and hp.size == 222
    for bad in ("ff", "40", "be", "7f", "00ff", "0085ffffffffff", "3fffffffffffffffffff"):
        with pytest.raises((ValueError, IndexError)):
            tlsdec._Hpack().decode(H(bad))


H2_CLIENT = H(  # what curl 8.12 sent to nghttpd 1.57 inside TLS: a GET, a POST with a body, a GET of what is not there
    "505249202a20485454502f322e300d0a0d0a534d0d0a0d0a000012040000000000000300000064000400010000000200000000000004080000000000"
    "3e7f00010000350105000000018287418b089d5c0b8170dc6db6c40f857a8cafd1075d23ad649509602b8353032a2f2a609041a48071902267ed44ce"
    "5a4b0483b3af0000000401000000000000340104000000038387c1048e60d5485f2bce9a68ff253d94c01fc0bf0f0d0232325f981d75d0620d263d4c"
    "795bc78f0b4a7b295adb282d443c85930000160001000000036e616d653d6178656c26776f72643d68756e7465723200004a0105000000058287c204"
    "8662932106aa6fc1c04085f2b507aa6fb5efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7efdfbf7ef"
    "dfbf7efdfbf7efdfbf7f000011070000000000000000000000000073687574646f776e00")
H2_SERVER = H(
    "000006040000000000000300000064000000040100000000000053010400000001887690aa69d29ae452a9a74a6b13015db757075889a47e561cc581"
    "97000f6196df697e940054be52282009c502ddc65bb800a98b46ff0f0d0232376c96df697e940054be52282009c502ddc65bb800a98b46ff00001b00"
    "01000000013c68746d6c3e68656c6c6f206f7665722068323c2f68746d6c3e0a00000a01040000000388c1c0bf0f0d023237be00001b000100000003"
    "3c68746d6c3e68656c6c6f206f7665722068323c2f68746d6c3e0a00001d0104000000058dc1bf5f92497ca589d34d1f6a1271d882a60e1bf0acf70f"
    "0d033134380000940001000000053c68746d6c3e3c686561643e3c7469746c653e343034204e6f7420466f756e643c2f7469746c653e3c2f68656164"
    "3e3c626f64793e3c68313e343034204e6f7420466f756e643c2f68313e3c68723e3c616464726573733e6e676874747064206e6768747470322f312e"
    "35372e3020617420706f72742035353531373c2f616464726573733e3c2f626f64793e3c2f68746d6c3e")


def test_http2_as_real_peers_spoke_it():
    one, two, three = h2_messages(H2_CLIENT, H2_SERVER)
    assert (one["stream"], one["method"], one["scheme"], one["authority"], one["path"], one["status"]) == (1, "GET", "https", "127.0.0.1:55520", "/index.html", 200)
    assert one["request_headers"] == [(":method", "GET"), (":scheme", "https"), (":authority", "127.0.0.1:55520"), (":path", "/index.html"),
                                      ("user-agent", "pycapmap-test/1.0"), ("accept", "*/*"), ("cookie", "sid=abc123; theme=dark")]
    assert one["response_headers"] == [(":status", "200"), ("server", "nghttpd nghttp2/1.57.0"), ("cache-control", "max-age=3600"),
                                       ("date", "Tue, 01 Dec 2026 15:35:01 GMT"), ("content-length", "27"), ("last-modified", "Tue, 01 Dec 2026 15:35:01 GMT")]
    assert one["request_body"] == b"" and one["response_body"] == b"<html>hello over h2</html>\n"
    assert (two["stream"], two["method"], two["path"], two["status"], two["request_body"]) == (3, "POST", "/index.html?form=1", 200, b"name=axel&word=hunter2")
    assert ("content-type", "application/x-www-form-urlencoded") in two["request_headers"] and two["response_headers"] == one["response_headers"]
    assert (three["stream"], three["method"], three["path"], three["status"]) == (5, "GET", "/missing", 404)
    assert ("x-long", "v" * 60) in three["request_headers"] and three["response_body"].startswith(b"<html><head><title>404 Not Found")
    assert len(three["response_body"]) == 148 and ("content-length", "148") in three["response_headers"]
    # cut anywhere, damaged anywhere: what could be read, and never an exception
    for cut in range(0, len(H2_SERVER), 9):
        got = h2_messages(H2_CLIENT, H2_SERVER[:cut])
        assert [m["path"] for m in got] == ["/index.html", "/index.html?form=1", "/missing"] and all(m["status"] in (0, 200, 404) for m in got)
    for cut in range(0, len(H2_CLIENT), 9):
        assert len(h2_messages(H2_CLIENT[:cut], H2_SERVER)) <= 3
    rnd = random.Random(4)
    for _ in range(1500):
        streams = [bytearray(H2_CLIENT), bytearray(H2_SERVER)]
        for _ in range(rnd.randrange(1, 4)):
            s = streams[rnd.randrange(2)]
            at = rnd.randrange(24 if s is streams[0] else 0, len(s))
            if rnd.random() < 0.7:
                s[at] = rnd.randrange(256)
            else:
                del s[at:at + rnd.randrange(1, 30)]
        assert isinstance(h2_messages(bytes(streams[0]), bytes(streams[1])), list)
    assert h2_messages(b"GET / HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\n") == [] and h2_messages(b"", b"") == [] and h2_messages(H2_CLIENT[:10], b"") == []


def _frame(kind, flags, sid, body):
    return len(body).to_bytes(3, "big") + bytes((kind, flags)) + sid.to_bytes(4, "big") + body


def _field(name, value):
    return b"\x00" + bytes((len(name),)) + name + bytes((len(value),)) + value


def test_http2_frames_of_every_kind():
    block = _field(b":method", b"PUT") + _field(b":scheme", b"https") + _field(b":authority", b"example.test") + _field(b":path", b"/upload") + _field(b"x-a", b"1")
    c2s = tlsdec._H2_PREFACE + _frame(4, 0, 0, b"")
    c2s += _frame(1, 0x28, 1, b"\x03" + b"\x80\x00\x00\x00\xff" + block[:20] + b"\x00\x00\x00")       # padded, with a priority, to be continued
    c2s += _frame(9, 0, 1, block[20:40]) + _frame(9, 0x04, 1, block[40:])
    c2s += _frame(0, 0x08, 1, b"\x02" + b"first " + b"\x00\x00") + _frame(6, 0, 0, bytes(8)) + _frame(0, 0x01, 1, b"second")
    s2c = _frame(4, 0, 0, b"") + _frame(4, 1, 0, b"")
    s2c += _frame(1, 0x04, 1, _field(b":status", b"103") + _field(b"link", b"</style.css>"))                 # an early hint, then the answer
    s2c += _frame(5, 0x04, 1, (2).to_bytes(4, "big") + _field(b":method", b"GET") + _field(b":path", b"/pushed") + _field(b":authority", b"example.test"))
    s2c += _frame(1, 0x04, 1, _field(b":status", b"201") + _field(b"content-type", b"text/plain"))
    s2c += _frame(0, 0, 1, b"stored") + _frame(8, 0, 0, bytes(4))
    s2c += _frame(1, 0x05, 1, _field(b"x-checksum", b"abc"))                                                  # trailers
    s2c += _frame(1, 0x04, 2, b"\x88") + _frame(0, 0x01, 2, b"pushed body")
    s2c += _frame(3, 0, 5, bytes(4)) + _frame(7, 0, 0, bytes(8))
    one, two = h2_messages(c2s, s2c)
    assert (one["method"], one["scheme"], one["authority"], one["path"], one["status"]) == ("PUT", "https", "example.test", "/upload", 201)
    assert one["request_headers"][-1] == ("x-a", "1") and one["request_body"] == b"first second" and one["response_body"] == b"stored"
    assert one["response_headers"] == [(":status", "201"), ("content-type", "text/plain"), ("x-checksum", "abc")]
    assert (two["stream"], two["method"], two["path"], two["status"], two["response_body"]) == (2, "GET", "/pushed", 200, b"pushed body")
    assert h2_messages(c2s, s2c, limit=10)[0]["response_body"] == b""                       # bodies stop at the limit
    assert h2_messages(c2s[:len(tlsdec._H2_PREFACE) + 9 + 40], s2c)[0]["method"] == ""        # the request's headers never came whole


class Relay:
    """A TCP relay on the loopback that keeps what passed through it."""

    def __init__(self, target):
        self.target = target
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.conns = []
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                near, _ = self.sock.accept()
                far = socket.create_connection(("127.0.0.1", self.target), timeout=5)
            except OSError:
                return
            log = []
            self.conns.append(log)
            for side, a, b in ((0, near, far), (1, far, near)):
                threading.Thread(target=self._pipe, args=(side, a, b, log), daemon=True).start()

    def _pipe(self, side, a, b, log):
        a.settimeout(20)
        while True:
            try:
                data = a.recv(65536)
            except OSError:
                data = b""
            if not data:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                return
            with self.lock:
                log.append((side, data))
            try:
                b.sendall(data)
            except OSError:
                return


@pytest.mark.skipif(not (shutil.which("nghttpd") and shutil.which("curl")), reason="no HTTP/2 server and client on this machine")
def test_http2_between_curl_and_nghttpd(pki, tmp_path):
    """The whole way with real peers: curl to nghttpd over the loopback, the TLS of it decrypted, the HTTP/2 in it read."""
    root = tmp_path / "www"
    root.mkdir()
    (root / "index.html").write_text("<html>hello over h2</html>\n")
    (root / "big.bin").write_bytes(BIG)
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
    except OSError:
        pytest.skip("no loopback sockets here")
    port = probe.getsockname()[1]
    probe.close()
    log = str(tmp_path / "keys.log")
    server = subprocess.Popen([shutil.which("nghttpd"), "-d", str(root), str(port), pki["rsa"][1], pki["rsa"][0]],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            pytest.skip("nghttpd did not start")
        relay = Relay(port)
        base = "https://127.0.0.1:%d" % relay.port
        common = ["-sk", "--max-time", "20", "--http2", "-A", "pycapmap-test/1.0", "-o", os.devnull]
        got = subprocess.run([shutil.which("curl")] + common + [base + "/index.html", "--next"] + common + ["-d", "name=axel&word=hunter2", base + "/big.bin",
                             "--next"] + common + ["-H", "X-Note: caf\u00e9", base + "/missing"],
                             env=dict(os.environ, SSLKEYLOGFILE=log), capture_output=True, timeout=60)
        time.sleep(0.2)
    finally:
        server.kill()
        server.wait()
    if got.returncode or not os.path.isfile(log) or not relay.conns:
        pytest.skip("curl could not do it: %s" % got.stderr[-200:])
    with relay.lock:
        conn = list(relay.conns[0])
    c2s, s2c = b"".join(d for s, d in conn if s == 0), b"".join(d for s, d in conn if s == 1)
    r = decrypt(c2s, s2c, KeyLog.load(log), conn)
    if r.alpn != "h2":
        pytest.skip("this curl speaks no HTTP/2")
    assert r.ok and not r.why and r.data[0].startswith(tlsdec._H2_PREFACE) and len(r.certs) == 1
    one, two, three = h2_messages(*r.data)
    assert (one["method"], one["path"], one["status"], one["response_body"]) == ("GET", "/index.html", 200, b"<html>hello over h2</html>\n")
    assert (two["method"], two["path"], two["status"], two["request_body"], two["response_body"]) == ("POST", "/big.bin", 200, b"name=axel&word=hunter2", BIG)
    assert (three["path"], three["status"]) == ("/missing", 404) and ("x-note", "caf\u00e9") in three["request_headers"]
    assert all(("user-agent", "pycapmap-test/1.0") in m["request_headers"] and m["authority"] == "127.0.0.1:%d" % relay.port for m in (one, two, three))


if __name__ == "__main__":
    _child(*sys.argv[1:4])
