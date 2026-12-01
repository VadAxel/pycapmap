"""What is pulled out of sessions: files, certificates, keys, logins, mail."""

import base64
import gzip
import hashlib
import io
import math
import os
import shutil
import struct
import subprocess
import urllib.parse
import wave

import pytest

from py_func import decode, engine_py, extract, x509
from py_func.session import Session
from py_func.store import Store
from tests import synth
from tests.synth import CaptureWriter, eth, ip4, ipv4, tcp, udp


class Conn:
    """Writes one TCP conversation, in segments, optionally shuffled, repeated or with a hole."""

    def __init__(self, w, client, server, cport, sport, t=1000.0, mss=700):
        self.w, self.c, self.s, self.cp, self.sp, self.t, self.mss = w, ip4(client), ip4(server), cport, sport, t, mss
        self.seq = [1000, 5000]
        self._pkt(0, 0x02)
        self._pkt(1, 0x12)
        self._pkt(0, 0x10)

    def _frame(self, side, flags, data, seq):
        if side == 0:
            return eth(ipv4(self.c, self.s, 6, tcp(self.cp, self.sp, flags, data, seq=seq)))
        return eth(ipv4(self.s, self.c, 6, tcp(self.sp, self.cp, flags, data, seq=seq)))

    def _pkt(self, side, flags, data=b""):
        self.t += 0.001
        self.w.write(self.t, self._frame(side, flags, data, self.seq[side]))
        self.seq[side] += len(data) + (1 if flags & 3 else 0)

    def say(self, side, data, order=None, drop=None, twice=False):
        """Send ``data``.  ``order`` permutes the segments, ``drop`` loses one, ``twice`` repeats each."""
        segs = [(self.seq[side] + i, data[i:i + self.mss]) for i in range(0, len(data), self.mss)]
        self.seq[side] += len(data)
        if order:
            segs = [segs[i] for i in order if i < len(segs)] + segs[len(order):]
        for k, (seq, body) in enumerate(segs):
            if drop is not None and (seq - (self.seq[side] - len(data))) // self.mss == drop:
                continue
            for _ in range(2 if twice else 1):
                self.t += 0.001
                self.w.write(self.t, self._frame(side, 0x18, body, seq))

    def c2s(self, data, **kw):
        self.say(0, data, **kw)

    def s2c(self, data, **kw):
        self.say(1, data, **kw)

    def close(self):
        self._pkt(0, 0x11)
        self._pkt(1, 0x11)


def opened(path, tmp):
    out = os.path.join(str(tmp), "out")
    engine_py.scan(str(path), out)
    store = Store(out)
    s = Session(store, str(path))
    return s, decode.PacketReader(str(path), store.meta)


def got(s, reader, where):
    """Items of the flow whose server port (or 'ip:port') is ``where``."""
    ids = s.match("port:%s" % where if str(where).isdigit() else where)
    assert len(ids) == 1, (where, len(ids))
    return extract.items(s, reader, ids[0])


def by_kind(items, kind):
    return [i for i in items if i["kind"] == kind]


BODY = bytes(range(256)) * 40                                             # 10240 bytes that do not compress to nothing
EXE = b"MZ\x90\x00" + bytes(3000)


def test_http(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 80)
    c.c2s(b"GET /files/report.pdf?x=1 HTTP/1.1\r\nHost: files.example\r\nUser-Agent: curl/8\r\n"
          b"Authorization: Basic YXhlbDpodW50ZXIy\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY,
          order=[2, 0, 1], twice=True)                                    # out of order and retransmitted
    packed = gzip.compress(b"<html>hello</html>" * 50)
    chunks = b"".join(b"%x\r\n%s\r\n" % (len(packed[i:i + 100]), packed[i:i + 100]) for i in range(0, len(packed), 100))
    c.c2s(b"GET /page HTTP/1.1\r\nHost: files.example\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
          + chunks + b"0\r\n\r\n")
    c.c2s(b"POST /login HTTP/1.1\r\nHost: files.example\r\nContent-Type: application/x-www-form-urlencoded\r\n"
          b"Content-Length: 29\r\n\r\nusername=axel&password=s3cret")
    c.s2c(b"HTTP/1.1 302 Found\r\nLocation: /home\r\nContent-Length: 0\r\n\r\n")
    c.c2s(b"HEAD /big HTTP/1.1\r\nHost: files.example\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n")
    c.c2s(b"GET /tool HTTP/1.1\r\nHost: files.example\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"up date.exe\"\r\n"
          b"Content-Type: image/png\r\nContent-Length: %d\r\n\r\n" % len(EXE) + EXE)
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 80)
    assert not talk.lost and not talk.cut
    reqs = by_kind(items, "http")
    assert [i["text"] for i in reqs] == [
        "GET http://files.example/files/report.pdf?x=1", "GET http://files.example/page",
        "POST http://files.example/login", "HEAD http://files.example/big", "GET http://files.example/tool"]
    assert reqs[0]["info"] == "200 application/pdf 10.2 kB" and reqs[3]["info"] == "200"
    assert ["> User-Agent", "curl/8"] in reqs[0]["fields"] and ["< Location", "/home"] in reqs[2]["fields"]
    files = by_kind(items, "file")
    assert [f["name"] for f in files] == ["report.pdf", "page", "up_date.exe"]
    assert files[0]["data"] == BODY and files[1]["data"] == b"<html>hello</html>" * 50 and files[2]["data"] == EXE
    assert "exe" in files[2]["info"] and ["sha256", hashlib.sha256(EXE).hexdigest()] in files[2]["fields"]
    assert [i["text"] for i in by_kind(items, "login")] == ["axel / hunter2", "axel / s3cret"]
    assert by_kind(items, "form")[0]["fields"] == [["username", "axel"], ["password", "s3cret"]]


def test_a_hole_in_the_stream_is_reported(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 80)
    c.c2s(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n")
    c.s2c(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY, drop=3)
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 80)
    assert talk.lost == 700 and by_kind(items, "note")[0]["text"] == "700 B missing from the capture"
    assert ["complete", "no"] in by_kind(items, "file")[0]["fields"]


def test_tls_certificates(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    for n, cert in ((1, synth.certificate("shop.example")), (2, synth.certificate("router.lan", self_signed=True))):
        c = Conn(w, "10.0.0.%d" % n, "203.0.113.%d" % n, 40000, 443, t=1700000000.0 + n)
        c.c2s(synth.tls_client_hello("shop.example"))
        c.s2c(synth.tls_server_flight(tls13=False, cipher=0xC02F, alpn=b"h2", cert=cert))
        c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, "server:203.0.113.1")
    cert = by_kind(items, "cert")[0]
    assert cert["text"] == "shop.example" and "Synth CA R3" in cert["info"] and cert["name"] == "shop.example.pem"
    assert cert["data"].startswith(b"-----BEGIN CERTIFICATE-----")
    der = base64.b64decode(b"".join(cert["data"].split(b"\n")[1:-2]))
    assert x509.parse(der)["subject"] == "CN=shop.example, O=trawl, C=SE"
    assert ["sha256", hashlib.sha256(der).hexdigest()] in cert["fields"]
    hello = by_kind(items, "tls")
    assert hello[0]["text"] == "client hello shop.example" and hello[1]["text"] == "server hello TLS 1.2"
    assert hello[1]["info"] == "ECDHE_RSA_AES128_GCM_SHA256" and ["alpn", "h2"] in hello[1]["fields"]
    items, _ = got(s, reader, "server:203.0.113.2")
    assert "self-signed" in by_kind(items, "cert")[0]["info"]


def _ssh_packet(payload):
    pad = 8 - (5 + len(payload)) % 8
    pad += 8 if pad < 4 else 0
    return struct.pack("!IB", 1 + len(payload) + pad, pad) + payload + bytes(pad)


def _string(b):
    return struct.pack("!I", len(b)) + b


def test_ssh_host_key_and_hassh(tmp_path):
    lists_c = [b"curve25519-sha256,diffie-hellman-group14-sha256", b"ssh-ed25519,rsa-sha2-512",
               b"chacha20-poly1305@openssh.com,aes256-ctr", b"chacha20-poly1305@openssh.com,aes256-ctr",
               b"hmac-sha2-256", b"hmac-sha2-256", b"none,zlib", b"none,zlib", b"", b""]
    lists_s = [b"curve25519-sha256", b"ssh-ed25519", b"aes256-ctr", b"aes256-ctr", b"hmac-sha2-256",
               b"hmac-sha2-256", b"none", b"none", b"", b""]

    def kexinit(lists):
        return _ssh_packet(b"\x14" + bytes(16) + b"".join(_string(x) for x in lists) + bytes(5))

    blob = _string(b"ssh-ed25519") + _string(bytes(range(32)))
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 22)
    c.c2s(b"SSH-2.0-OpenSSH_9.6\r\n" + kexinit(lists_c))
    c.s2c(b"SSH-2.0-dropbear_2022.83\r\n" + kexinit(lists_s))
    c.c2s(_ssh_packet(b"\x1e" + _string(bytes(32))))
    c.s2c(_ssh_packet(b"\x1f" + _string(blob) + _string(bytes(32)) + _string(bytes(83))) + _ssh_packet(b"\x15"))
    c.s2c(os.urandom(200))                                                # encrypted from here on
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 22)
    ssh = by_kind(items, "ssh")
    assert ssh[0]["text"] == "client SSH-2.0-OpenSSH_9.6" and ssh[1]["text"] == "server SSH-2.0-dropbear_2022.83"
    want = hashlib.md5(b";".join(lists_c[i] for i in (0, 2, 4, 6))).hexdigest()
    assert ["hassh", want] in ssh[0]["fields"]
    # the scan knows it too: a column, a filter and a group
    flow = s.match("port:22")[0]
    assert s.row(flow)[37] == want and s.match("hassh:=" + want) == s.match("port:22") and len(s.match("fp:" + want)) == 1
    assert [r[0] for r in s.groups("", "hassh")["rows"] if r[0]] == [want] and s.row(flow)[38] == s.store.strings[s.store.hasshs[flow]] != ""
    assert ssh[2]["text"] == "agreed aes256-ctr" and ["kex", "curve25519-sha256"] in ssh[2]["fields"]
    key = by_kind(items, "key")[0]
    fp_ = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert key["text"] == "ssh-ed25519 " + fp_
    assert key["data"] == b"ssh-ed25519 " + base64.b64encode(blob) + b"\n"


def test_ftp_session_and_its_data_connection(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 21)
    c.s2c(b"220 ProFTPD ready\r\n")
    c.c2s(b"USER axel\r\n")
    c.s2c(b"331 Password required\r\n")
    c.c2s(b"PASS hunter2\r\n")
    c.s2c(b"230 Logged in\r\n")
    c.c2s(b"CWD /pub\r\n")
    c.s2c(b"250 ok\r\n")
    c.c2s(b"PASV\r\n")
    c.s2c(b"227 Entering Passive Mode (203,0,113,9,195,80)\r\n")           # port 50000
    c.c2s(b"RETR tool.bin\r\n")
    c.s2c(b"150 Opening\r\n")
    d = Conn(w, "10.0.0.5", "203.0.113.9", 40001, 50000, t=c.t + 0.1)
    d.s2c(EXE)
    d.close()
    c.t = d.t + 0.1
    c.s2c(b"226 Transfer complete\r\n")
    c.c2s(b"PORT 10,0,0,5,156,64\r\n")                                     # active: 10.0.0.5:40000 is taken, use 40000+
    c.s2c(b"200 ok\r\n")
    c.c2s(b"STOR notes.txt\r\n")
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 21)
    assert by_kind(items, "login")[0]["text"] == "axel / hunter2"
    files = by_kind(items, "file")
    assert [(f["text"], f["info"]) for f in files] == [("tool.bin", "download"), ("notes.txt", "upload, data not captured")]
    assert extract.payload(s, reader, files[0]) == EXE and extract.payload(s, reader, files[1]) == b""
    assert by_kind(items, "ftp")[0]["text"] == "220 ProFTPD ready"


MAIL = (b"From: Axel <axel@example.se>\r\nTo: bob@example.org\r\nSubject: =?utf-8?b?UsOka3Ntw7ZyZ8Olcw==?=\r\n"
        b"Date: Mon, 1 Dec 2025 10:00:00 +0100\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nhej\r\n"
        b"..leading dot\r\n--XX\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"invoice.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + base64.encodebytes(EXE).replace(b"\n", b"\r\n") + b"--XX--\r\n")


def test_mail_over_smtp_and_pop3(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.25", 40000, 25)
    c.s2c(b"220 mx.example ESMTP\r\n")
    c.c2s(b"EHLO laptop\r\n")
    c.s2c(b"250 ok\r\n")
    c.c2s(b"AUTH LOGIN\r\n")
    c.s2c(b"334 VXNlcm5hbWU6\r\n")
    c.c2s(base64.b64encode(b"axel") + b"\r\n")
    c.s2c(b"334 UGFzc3dvcmQ6\r\n")
    c.c2s(base64.b64encode(b"hunter2") + b"\r\n")
    c.s2c(b"235 ok\r\n")
    c.c2s(b"MAIL FROM:<axel@example.se>\r\nRCPT TO:<bob@example.org>\r\nDATA\r\n")
    c.s2c(b"354 go\r\n")
    c.c2s(MAIL + b".\r\nQUIT\r\n")
    c.close()
    p = Conn(w, "10.0.0.6", "203.0.113.110", 40000, 110, t=2000.0)
    p.s2c(b"+OK ready\r\n")
    for cmd, reply in ((b"USER bob\r\n", b"+OK\r\n"), (b"PASS pw\r\n", b"+OK\r\n"), (b"LIST\r\n", b"+OK\r\n1 100\r\n.\r\n"),
                       (b"RETR 1\r\n", b"+OK 100 octets\r\n" + MAIL + b".\r\n"), (b"QUIT\r\n", b"+OK bye\r\n")):
        p.c2s(cmd)
        p.s2c(reply)
    p.close()
    i = Conn(w, "10.0.0.7", "203.0.113.143", 40000, 143, t=3000.0)
    i.s2c(b"* OK IMAP4rev1\r\n")
    i.c2s(b'a1 LOGIN "carol" "p w"\r\n')
    i.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    for port, creds in ((25, "axel / hunter2"), (110, "bob / pw")):
        items, _ = got(s, reader, port)
        assert by_kind(items, "login")[0]["text"] == creds
        mail = by_kind(items, "mail")[0]
        assert mail["text"] == "Räksmörgås" and mail["info"] == "Axel <axel@example.se> → bob@example.org"
        assert ["text", "hej\n.leading dot"] in mail["fields"]
        att = by_kind(items, "file")[0]
        assert att["name"] == "invoice.exe" and att["data"] == EXE and "exe" in att["info"]
    assert ["envelope to", "<bob@example.org>"] in by_kind(got(s, reader, 25)[0], "mail")[0]["fields"]
    assert by_kind(got(s, reader, 143)[0], "login")[0]["text"] == "carol / p w"
    assert all(len(s.match("is:login port:%d" % port)) == 1 for port in (25, 110, 143))


def test_telnet_login(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.23", 40000, 23)
    c.s2c(b"\xff\xfd\x18\xff\xfd\x20")
    c.c2s(b"\xff\xfb\x18\xff\xfb\x20")
    c.s2c(b"Ubuntu 22.04\r\nrouter login: ")
    for ch in b"root":
        c.c2s(bytes([ch]))
        c.s2c(bytes([ch]))
    c.c2s(b"\r\n")
    c.s2c(b"\r\nPassword: ")
    for ch in b"toor":
        c.c2s(bytes([ch]))
    c.c2s(b"\r\n")
    c.s2c(b"\r\nWelcome\r\n$ ")
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 23)
    assert by_kind(items, "login")[0]["text"] == "root / toor"


def _ntlm3(domain, user, host):
    parts = [b"", b"", domain.encode("utf-16-le"), user.encode("utf-16-le"), host.encode("utf-16-le")]
    off = 64
    fields = b""
    for p in parts:
        fields += struct.pack("<HHI", len(p), len(p), off)
        off += len(p)
    return b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + bytes(8) + struct.pack("<I", 1) + b"".join(parts)


def _smb2(cmd, body, nxt=0):
    return b"\xfeSMB" + struct.pack("<HHIHHII", 64, 0, 0, cmd, 0, 0, nxt) + bytes(40) + body


def _nbss(msg):
    return b"\x00" + struct.pack("!I", len(msg))[1:] + msg


def test_windows_names(tmp_path):
    share = r"\\fs01\finance".encode("utf-16-le")
    name = r"budget\2026.xlsx".encode("utf-16-le")
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "10.0.0.20", 40000, 445)
    c.c2s(_nbss(_smb2(0, struct.pack("<HH", 36, 2) + bytes(32) + struct.pack("<HH", 0x0302, 0x0311))))
    c.c2s(_nbss(_smb2(1, bytes(24) + _ntlm3("CORP", "axel", "LAPTOP7"))))
    c.c2s(_nbss(_smb2(3, struct.pack("<HHHH", 9, 0, 72, len(share)) + share)))
    c.c2s(_nbss(_smb2(5, bytes(44) + struct.pack("<HH", 120, len(name)) + bytes(8) + name)))
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 445)
    assert by_kind(items, "ntlm")[0]["text"] == "CORP\\axel" and by_kind(items, "ntlm")[0]["info"] == "from LAPTOP7"
    assert [(i["text"], i["info"]) for i in by_kind(items, "smb")] == [
        ("dialects 3.0.2 3.1.1", "negotiate"), ("\\\\fs01\\finance", "share"), ("budget\\2026.xlsx", "open")]


def test_small_readers(tmp_path):
    from tests import test_features as feat
    path = tmp_path / "talks.pcap"
    feat.talks_capture(path)
    s, reader = opened(path, tmp_path)

    def texts(q):
        return [(i["kind"], i["text"]) for i in extract.items(s, reader, s.match(q)[0])[0]]

    assert texts("app:ldap is:login") == [("login", "cn=admin,dc=example,dc=com / secret")]
    assert texts("app:redis") == [("login", "? / secret")]
    assert texts("app:mqtt") == [("mqtt", "client id"), ("login", "u / p")]
    assert texts("app:mysql") == [("sql", "mysql ?")]
    assert texts("app:postgres") == [("sql", "postgres axel")]
    assert texts("app:rdp port:3389") == [("rdp", "user axel")]
    assert texts("app:irc") == [("irc", "nick axel")]
    assert texts("app:snmp") == [("snmp", "community public")]
    assert texts("app:stratum") == []
    assert texts("app:tftp") == [("tftp", "read boot.cfg")]
    assert texts("app:nbns") == [("name", "FILESERVER <20>")]
    assert texts("app:dhcp") == [("dhcp", "REQUEST laptop-7 10.1.1.77")]
    assert texts("app:sip proto:udp")[0] == ("sip", "INVITE sip:bob@example SIP/2.0")
    assert texts("app:http port:8080")[1] == ("login", "a / b")
    assert texts("app:imap") == [("login", "axel / secret")]
    for i in range(s.n):                                                  # nothing in there may raise
        extract.items(s, reader, i)


def test_dns_answers(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    w.write(1.0, eth(ipv4(ip4("10.0.0.5"), ip4("10.0.0.1"), 17, udp(40000, 53, synth.dns_query("www.example.com")))))
    w.write(1.1, eth(ipv4(ip4("10.0.0.1"), ip4("10.0.0.5"), 17, udp(53, 40000, synth.dns_response(
        "www.example.com", [ip4("93.184.216.34")], cname="edge.example.net")))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 53)
    assert [i["text"] for i in items] == ["www.example.com CNAME edge.example.net", "edge.example.net A 93.184.216.34"]


def test_garbage_never_raises(tmp_path):
    import random
    rnd = random.Random(3)
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    starts = [b"GET / HTTP/1.1\r\n", b"\x16\x03\x01\x02\x00\x01\x00", b"SSH-2.0-x\r\n", b"220 ftp\r\n", b"+OK\r\n",
              b"* OK\r\n", b"\xff\xfb\x01", b"\x00\x00\x00\x40\xfeSMB", b"\x10\x20\x00\x04MQTT", b"*2\r\n$4\r\nAUTH\r\n",
              b"\x05\x01\x00", b"\x30\x20\x02\x01\x01\x60", b"EHLO x\r\n", b"\x13BitTorrent protocol",
              b"\x00\x00\x00\x60\xffSMB\xa2", b"\x81\x00\x00\x44", b"\x00\x00\x01\x00\xfeSMB\x40\x00\x00\x00\x00\x00\x00\x00\x08\x00",
              b"* OK\r\n* 1 FETCH (BODY[] {99999}\r\n", b"* OK\r\n* 2 FETCH (BODY[]<7> {3}\r\nabc BODY[TEXT] {2}\r\n",
              b"INVITE sip:a@b SIP/2.0\r\nCall-ID: x\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nc=IN IP4 203.0.113.9\r\n"
              b"m=audio 1000 RTP/AVP 0\r\n", b"SIP/2.0 200 OK\r\nCall-ID: x\r\nCSeq: 1 INVITE\r\nl: 99\r\n\r\n"]
    for k in range(40):                                                   # ... and what the SDP above points at
        w.write(900.0 + k, eth(ipv4(ip4("10.0.9.9"), ip4("203.0.113.9"), 17,
                                    udp(1000, 1000, bytes([0x80 | rnd.randrange(64)]) + bytes(rnd.randrange(256) for _ in range(rnd.randrange(60)))))))
    for n in range(140):
        c = Conn(w, "10.0.%d.5" % (n // 200), "203.0.113.9", 20000 + n, 1000 + n, t=1000.0 + n)
        first = starts[n % len(starts)]
        for k in range(4):
            c.say(k % 2, (first if k < 2 else b"") + bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 900))))
        c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    assert s.n == 141
    for i in range(s.n):
        items, _ = extract.items(s, reader, i)
        assert not [x for x in items if x["text"].startswith("could not read")], (i, items)
        for it in items:
            if "data" in it or it.get("ref") is not None:
                extract.payload(s, reader, it)


def test_overlapping_retransmissions_lose_nothing(tmp_path):
    """Segments that arrive early, late and with other boundaries than the first time."""
    data = bytes(range(256)) * 8
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "203.0.113.9", 40000, 9999)
    base = c.seq[0]
    for lo, hi in ((0, 50), (100, 200), (300, 400), (50, 150), (150, 320), (250, 900), (400, 2048), (0, 2048)):
        c.t += 0.001
        w.write(c.t, c._frame(0, 0x18, data[lo:hi], base + lo))
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    t = extract.read(s, reader, 0)
    assert t.data[0] == data and t.lost == 0


# ---- SMB: the files that were read and written ---------------------------------------------------------------

def _pad8(b):
    return b + bytes(-len(b) % 8)


class Smb:
    """An SMB2 client and server on a Conn.  The plain calls send one request and its answer;
    ``req``/``resp`` build single messages for the cases where the order is the point."""

    def __init__(self, c, sess=0x0000400000000021):
        self.c, self.sess, self.mid, self.n = c, sess, 0, 0

    def msg(self, cmd, body, mid, tree=0, response=False, status=0, related=False, later=False):
        flags = (1 if response else 0) | (4 if related else 0) | (2 if later else 0)
        return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, status, cmd, 1, flags, 0, mid, 0xFEFF, tree, self.sess) + bytes(16) + body

    @staticmethod
    def frame(*msgs):
        """One NetBIOS message; several SMB2 messages become a compound."""
        out = b""
        for k, m in enumerate(msgs):
            if k < len(msgs) - 1:
                m = _pad8(m)
                m = m[:20] + struct.pack("<I", len(m)) + m[24:]
            out += m
        return b"\x00" + struct.pack("!I", len(out))[1:] + out

    def next(self):
        self.mid += 1
        return self.mid

    # bodies
    @staticmethod
    def create_req(name):
        raw = name.encode("utf-16-le")
        return struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0x120089, 0, 7, 1, 0x40, 120, len(raw), 0, 0) + (raw or b"\x00")

    @staticmethod
    def create_resp(fid, size, attrs=0x20):
        return struct.pack("<HBBI", 89, 0, 0, 1) + bytes(32) + struct.pack("<QQII", (size + 4095) & ~4095, size, attrs, 0) + fid + bytes(8)

    @staticmethod
    def read_req(fid, off, ln):
        return struct.pack("<HBBIQ", 49, 80, 0, ln, off) + fid + struct.pack("<IIIHH", 0, 0, 0, 0, 0) + b"\x00"

    @staticmethod
    def read_resp(data):
        return struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data

    @staticmethod
    def write_req(fid, off, data):
        return struct.pack("<HHIQ", 49, 112, len(data), off) + fid + struct.pack("<IIHHI", 0, 0, 0, 0, 0) + data

    @staticmethod
    def write_resp(n):
        return struct.pack("<HHIIHH", 17, 0, n, 0, 0, 0)

    @staticmethod
    def close_req(fid, flags=0):
        return struct.pack("<HHI", 24, flags, 0) + fid

    @staticmethod
    def close_resp(size=None):
        return struct.pack("<HHI", 60, 0 if size is None else 1, 0) + bytes(32) + struct.pack("<QQI", size or 0, size or 0, 0x20 if size is not None else 0)

    # whole exchanges
    def both(self, cmd, req, resp, tree=0, status=0, **kw):
        mid = self.next()
        self.c.c2s(self.frame(self.msg(cmd, req, mid, tree)))
        self.c.s2c(self.frame(self.msg(cmd, resp, mid, tree, True, status)), **kw)
        return mid

    def start(self, user="axel"):
        self.both(0, struct.pack("<HHHHI", 36, 2, 1, 0, 0x7F) + bytes(16) + bytes(8) + struct.pack("<HH", 0x0302, 0x0311),
                  struct.pack("<HHHH", 65, 1, 0x0302, 0) + bytes(16) + struct.pack("<IIII", 7, 1 << 20, 1 << 20, 1 << 20) + bytes(16)
                  + struct.pack("<HHI", 128, 0, 0))
        blob = _ntlm3("CORP", user, "LAPTOP7")
        self.both(1, struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 88, len(blob), 0) + blob, struct.pack("<HHHH", 9, 0, 72, 0))
        return self

    def tree(self, path, kind=1):
        self.n += 1
        raw = path.encode("utf-16-le")
        self.both(3, struct.pack("<HHHH", 9, 0, 72, len(raw)) + raw, struct.pack("<HBBIII", 16, kind, 0, 0, 0, 0x1F01FF), tree=self.n)
        return self.n

    def fid(self):
        self.n += 1
        return struct.pack("<QQ", 0x100000000 + self.n, 0x200000000 + self.n)

    def open(self, tid, name, size, fid=None, attrs=0x20):
        fid = fid or self.fid()
        self.both(5, self.create_req(name), self.create_resp(fid, size, attrs), tree=tid)
        return fid

    def read(self, tid, fid, off, data, **kw):
        return self.both(8, self.read_req(fid, off, len(data)), self.read_resp(data), tree=tid, **kw)

    def write(self, tid, fid, off, data, **kw):
        mid = self.next()
        self.c.c2s(self.frame(self.msg(9, self.write_req(fid, off, data), mid, tid)), **kw)
        self.c.s2c(self.frame(self.msg(9, self.write_resp(len(data)), mid, tid, True)))

    def close(self, tid, fid, size=None):
        self.both(6, self.close_req(fid, 0 if size is None else 1), self.close_resp(size), tree=tid)

    def fetch(self, tid, name, data, step=4096, **kw):
        """Open, read from start to end, close."""
        fid = self.open(tid, name, len(data))
        for off in range(0, len(data), step):
            self.read(tid, fid, off, data[off:off + step], **kw)
        self.close(tid, fid)
        return fid


def smb_capture(path):
    """One SMB2 session with about everything a file transfer can look like."""
    w = CaptureWriter(str(path))
    c = Conn(w, "10.0.0.5", "10.0.0.20", 40000, 445, mss=1400)
    s = Smb(c).start()
    ipc = s.tree(r"\\fs01\IPC$", 2)
    pipe = s.open(ipc, "srvsvc", 0)
    s.write(ipc, pipe, 0, b"\x05\x00\x0b\x03" + bytes(60))             # DCE/RPC on a pipe is no file
    s.read(ipc, pipe, 0, b"\x05\x00\x0c\x03" + bytes(60))
    s.close(ipc, pipe)
    t = s.tree(r"\\fs01\finance")
    s.fetch(t, r"budget\2026.xlsx", BODY)                               # read front to back
    up = s.open(t, r"tools\up date.exe", 0)                             # written in pieces
    for off in range(0, len(EXE), 1024):
        s.write(t, up, off, EXE[off:off + 1024])
    s.close(t, up, len(EXE))
    a, b = s.open(t, "a.bin", len(BODY)), s.open(t, "b.bin", 6000)      # two at once, answers out of turn
    other = bytes(reversed(BODY[:6000]))
    m1, m2, m3 = s.next(), s.next(), s.next()
    c.c2s(s.frame(s.msg(8, s.read_req(a, 0, 5000), m1, t)) + s.frame(s.msg(8, s.read_req(b, 0, 6000), m2, t))
          + s.frame(s.msg(8, s.read_req(a, 5000, 5240), m3, t)))
    c.s2c(s.frame(s.msg(8, s.read_resp(BODY[5000:]), m3, t, True)) + s.frame(s.msg(8, s.read_resp(other), m2, t, True)))
    c.s2c(s.frame(s.msg(8, s.read_resp(BODY[:5000]), m1, t, True)))
    s.close(t, a)
    s.close(t, b)
    lap = s.open(t, "overlap.dat", len(BODY))                           # ranges that overlap, one read twice
    for lo, hi in ((0, 3000), (2000, 6000), (5000, 10240), (0, 100)):
        s.read(t, lap, lo, BODY[lo:hi])
    s.close(t, lap)
    ff = b"\xff" * 16                                                   # open + read + close in one message
    m1, m2, m3 = s.next(), s.next(), s.next()
    got = s.fid()
    c.c2s(s.frame(s.msg(5, s.create_req("one.txt"), m1, t), s.msg(8, s.read_req(ff, 0, 4096), m2, t, related=True),
                  s.msg(6, s.close_req(ff), m3, t, related=True)))
    c.s2c(s.frame(s.msg(5, s.create_resp(got, 11), m1, t, True), s.msg(8, s.read_resp(b"hello world"), m2, t, True),
                  s.msg(6, s.close_resp(), m3, t, True)))
    again = s.open(t, "second.txt", 5, fid=got)                         # the server hands out the same id again
    s.read(t, again, 0, b"again")
    s.close(t, again)
    s.fetch(t, "shuffled.bin", BODY, step=8192, order=[3, 1, 0, 2], twice=True)
    part = s.open(t, "big.iso", 1 << 30)                                # only the start of it is looked at
    s.read(t, part, 0, BODY[:4096])
    s.close(t, part)
    gone = s.open(t, "nothing.txt", 10)
    s.both(8, s.read_req(gone, 10, 100), struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00", tree=t, status=0xC0000011)     # end of file
    s.close(t, gone)
    s.both(8, s.read_req(b"\x77" * 16, 64, 5), s.read_resp(b"early"), tree=t)                    # opened before the capture
    slow = s.open(t, "slow.txt", 4)                                     # "wait", and then the answer
    mid = s.next()
    c.c2s(s.frame(s.msg(8, s.read_req(slow, 0, 4), mid, t)))
    c.s2c(s.frame(s.msg(8, struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00", mid, t, True, 0x103, later=True)))
    c.s2c(s.frame(s.msg(8, s.read_resp(b"late"), mid, t, True, later=True)))
    s.close(t, slow)
    c.close()
    w.close()


def smb_files(items):
    return {(i["text"], i["info"].split()[0]): i for i in by_kind(items, "file")}


def test_smb_files(tmp_path):
    smb_capture(tmp_path / "c.pcap")
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 445)
    assert not talk.lost and by_kind(items, "ntlm")[0]["text"] == "CORP\\axel"
    assert ("\\\\fs01\\finance", "share") in [(i["text"], i["info"]) for i in by_kind(items, "smb")]
    files = smb_files(items)
    assert sorted(k[0] for k in files) == sorted([
        "budget\\2026.xlsx", "tools\\up date.exe", "a.bin", "b.bin", "overlap.dat", "one.txt", "second.txt", "shuffled.bin",
        "big.iso", "handle-7777777777777777", "slow.txt"])
    whole = {"budget\\2026.xlsx": BODY, "a.bin": BODY, "b.bin": bytes(reversed(BODY[:6000])), "overlap.dat": BODY,
             "one.txt": b"hello world", "second.txt": b"again", "shuffled.bin": BODY, "slow.txt": b"late"}
    for name, data in whole.items():
        f = files[(name, "download")]
        assert f["data"] == data and ["complete", "no"] not in f["fields"], name
        assert ["share", "\\\\fs01\\finance"] in f["fields"] and ["direction", "read from the server"] in f["fields"]
    up = files[("tools\\up date.exe", "upload")]
    assert up["data"] == EXE and up["name"] == "up_date.exe" and "exe" in up["info"] and ["complete", "no"] not in up["fields"]
    assert ["direction", "written to the server"] in up["fields"] and ["size on the server", str(len(EXE))] in up["fields"]
    big = files[("big.iso", "download")]
    assert big["data"] == BODY[:4096] and ["complete", "no"] in big["fields"]
    assert ["missing", "1.1 GB: 4096-1073741823"] in big["fields"] and ["size on the server", str(1 << 30)] in big["fields"]
    assert ["bytes seen", "4096"] in big["fields"]
    early = files[("handle-7777777777777777", "download")]
    assert early["data"] == bytes(64) + b"early" and ["missing", "64 B: 0-63"] in early["fields"]
    assert not [k for k in files if "srvsvc" in k[0] or "nothing" in k[0]]
    assert ["sha256", hashlib.sha256(BODY).hexdigest()] in files[("shuffled.bin", "download")]["fields"]


def test_smb_with_a_hole_and_a_cut_capture(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "10.0.0.20", 40000, 445, mss=1000)
    s = Smb(c).start()
    t = s.tree(r"\\fs01\finance")
    f = s.open(t, "holed.bin", len(BODY))
    s.read(t, f, 0, BODY[:5000])
    s.read(t, f, 5000, BODY[5000:], drop=2)                             # a segment of this answer is lost
    s.close(t, f)
    s.fetch(t, "after.bin", BODY)                                       # ... and the session is still in step
    g = s.open(t, "cut.bin", len(BODY))
    mid = s.next()
    c.c2s(s.frame(s.msg(8, s.read_req(g, 0, len(BODY)), mid, t)))
    answer = s.frame(s.msg(8, s.read_resp(BODY), mid, t, True))
    c.s2c(answer[:3000])                                                # the capture stops here
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 445)
    files = smb_files(items)
    assert talk.lost == 1000 and talk.gaps[1] and by_kind(items, "note")[0]["text"] == "1.0 kB missing from the capture"
    holed = files[("holed.bin", "download")]
    lo = 5000 + 2000 - 4 - 64 - 16                                      # where the third segment of that answer starts in the file
    assert len(holed["data"]) == len(BODY) and ["complete", "no"] in holed["fields"]
    assert ["missing", "1.0 kB: %d-%d" % (lo, lo + 999)] in holed["fields"] and ["bytes seen", str(len(BODY) - 1000)] in holed["fields"]
    assert holed["data"] == BODY[:lo] + bytes(1000) + BODY[lo + 1000:]
    assert files[("after.bin", "download")]["data"] == BODY and ["complete", "no"] not in files[("after.bin", "download")]["fields"]
    cut = files[("cut.bin", "download")]
    assert cut["data"] == BODY[:3000 - 4 - 64 - 16] and ["complete", "no"] in cut["fields"]
    assert ["missing", "%s: %d-%d" % (extract.size(len(BODY) - len(cut["data"])), len(cut["data"]), len(BODY) - 1)] in cut["fields"]


def test_smb_that_cannot_be_read(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.5", "10.0.0.20", 40000, 445)
    s = Smb(c).start()
    for k in range(6):                                                  # SMB3 encryption: a transform header, then noise
        blob = b"\xfdSMB" + os.urandom(16) + os.urandom(16) + struct.pack("<IHHQ", 300, 0, 1, s.sess) + os.urandom(300)
        c.say(k % 2, b"\x00" + struct.pack("!I", len(blob))[1:] + blob)
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 445)
    assert [(i["text"], i["info"]) for i in by_kind(items, "note")] == [("encrypted SMB3 session", "6 messages that cannot be read")]
    assert not by_kind(items, "file") and by_kind(items, "ntlm")


def _smb1(cmd, words, data=b"", tid=0, mid=0, response=False, status=0):
    assert len(words) % 2 == 0
    return (b"\xffSMB" + bytes([cmd]) + struct.pack("<IBH", status, 0x98 if response else 0x18, 0xC801) + bytes(12)
            + struct.pack("<HHHH", tid, 0xFEFF, 0x0800, mid) + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data)


def smb1_capture(path):
    """The old dialect: a share, a file read in two requests and one written, over NetBIOS on port 139."""
    w = CaptureWriter(str(path))
    c = Conn(w, "10.0.0.5", "10.0.0.21", 40000, 139, mss=1400)
    andx = b"\xff\x00\x00\x00"
    c.c2s(b"\x81\x00\x00\x44" + bytes(68))                              # NetBIOS session request
    c.s2c(b"\x82\x00\x00\x00")

    def both(cmd, words, data, rwords, rdata, tid, **kw):
        both.mid += 1
        c.c2s(_nbss(_smb1(cmd, words, data, tid, both.mid)))
        c.s2c(_nbss(_smb1(cmd, rwords, rdata, tid, both.mid, True)), **kw)
    both.mid = 0

    both(0x72, b"", b"\x02NT LM 0.12\x00\x02SMB 2.002\x00", struct.pack("<H", 0) + bytes(32), b"", 0)
    share = r"\\nas\public".encode("utf-16-le") + b"\x00\x00"
    both(0x75, andx + struct.pack("<HH", 0, 1), b"\x00" + share + b"?????\x00", andx + struct.pack("<H", 1), b"A:\x00N\x00T\x00F\x00S\x00\x00\x00", 7)

    def create(name, fid, size):
        raw = name.encode("utf-16-le")
        both(0xA2, andx + struct.pack("<BHIIIQIIIIIB", 0, len(raw), 0x16, 0, 0x20089, 0, 0, 7, 1, 0x40, 2, 3), b"\x00" + raw + b"\x00\x00",
             andx + struct.pack("<BHI", 0, fid, 1) + bytes(32) + struct.pack("<IQQHHB", 0x20, size, size, 0, 0, 0), b"", 7)

    create(r"\docs\old report.doc", 0x4001, len(BODY))
    for off in range(0, len(BODY), 6000):
        part = BODY[off:off + 6000]
        both(0x2E, andx + struct.pack("<HIHHIHI", 0x4001, off, 6000, 6000, 0, 0, 0), b"",
             andx + struct.pack("<HHHHHH", 0, 0, 0, len(part), 60, 0) + bytes(8), b"\x00" + part, 7,
             order=[1, 0] if off else None)
    both(0x04, struct.pack("<HI", 0x4001, 0xFFFFFFFF), b"", b"", b"", 7)
    create(r"\incoming\drop.exe", 0x4002, 0)
    for off in range(0, len(EXE), 2000):
        part = EXE[off:off + 2000]
        both(0x2F, andx + struct.pack("<HIIHHHHHI", 0x4002, off, 0, 0, 0, 0, len(part), 64, 0), b"\x00" + part,
             andx + struct.pack("<HHHH", len(part), 0, 0, 0), b"", 7)
    both(0x04, struct.pack("<HI", 0x4002, 0xFFFFFFFF), b"", b"", b"", 7)
    c.close()
    w.close()


def test_smb1_files(tmp_path):
    smb1_capture(tmp_path / "c.pcap")
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 139)
    assert not talk.lost
    assert [(i["text"], i["info"]) for i in by_kind(items, "smb")] == [
        ("dialects NT LM 0.12, SMB 2.002", "negotiate"), ("\\\\nas\\public", "share"), ("\\docs\\old report.doc", "open"),
        ("\\incoming\\drop.exe", "open")]
    files = smb_files(items)
    doc = files[("\\docs\\old report.doc", "download")]
    assert doc["data"] == BODY and doc["name"] == "old_report.doc" and ["share", "\\\\nas\\public"] in doc["fields"]
    assert ["complete", "no"] not in doc["fields"]
    exe = files[("\\incoming\\drop.exe", "upload")]
    assert exe["data"] == EXE and "exe" in exe["info"] and len(files) == 2


# ---- IMAP: messages fetched and uploaded -----------------------------------------------------------------------

LETTER = MAIL.replace(b"\r\n..", b"\r\n.")                                 # as it lies in a mailbox: no dot stuffing


def note(subject, text, sender="carol@example.org"):
    return (b"From: " + sender.encode() + b"\r\nTo: axel@example.se\r\nSubject: " + subject.encode() + b"\r\n"
            b"Date: Tue, 2 Dec 2025 09:00:00 +0100\r\n\r\n" + text)


def imap_capture(path, **kw):
    w = CaptureWriter(str(path))
    c = Conn(w, "10.0.0.7", "203.0.113.143", 40000, 143, mss=900)
    c.s2c(b"* OK [CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN] ready\r\n")
    c.c2s(b"a1 LOGIN {4}\r\n")                                            # name and password as literals
    c.s2c(b"+ go on\r\n")
    c.c2s(b"axel {7}\r\n")
    c.s2c(b"+ go on\r\n")
    c.c2s(b"p w\"x\\y\r\n")
    c.s2c(b"a1 OK logged in\r\n")
    c.c2s(b"a2 SELECT INBOX\r\n")
    c.s2c(b"* 7 EXISTS\r\n* OK [UIDVALIDITY 3857529045] UIDs valid\r\na2 OK [READ-WRITE] done\r\n")
    c.c2s(b"a3 UID FETCH 101 (FLAGS BODY.PEEK[])\r\n")
    c.s2c(b"* 1 FETCH (UID 101 FLAGS (\\Seen) BODY[] {%d}\r\n" % len(LETTER) + LETTER + b")\r\na3 OK done\r\n", **kw)
    two, three = note("second", b"line one\r\n{12}\r\nnot a literal\r\n"), note("third", b"\x00\xff8-bit \xe5\xe4\xf6\r\n.\r\n..\r\n")
    c.c2s(b"a4 FETCH 2:3 RFC822\r\n")
    c.s2c(b"* 2 FETCH (RFC822 {%d}\r\n" % len(two) + two + b")\r\n* 3 FETCH (RFC822 {%d}\r\n" % len(three) + three
          + b" FLAGS (\\Seen))\r\na4 OK done\r\n")
    four = note("fourth", b"body of four\r\n")
    head, _, text = four.partition(b"\r\n\r\n")
    head += b"\r\n\r\n"
    c.c2s(b"a5 FETCH 4 (BODY[HEADER] BODY[TEXT])\r\n")
    c.s2c(b"* 4 FETCH (BODY[HEADER] {%d}\r\n" % len(head) + head + b" BODY[TEXT] {%d}\r\n" % len(text) + text + b")\r\na5 OK\r\n")
    five = note("fifth", bytes(range(32, 127)) * 60 + b"\r\n")
    c.c2s(b"a6 FETCH 5 BODY[]<0.4096>\r\n")
    c.s2c(b"* 5 FETCH (BODY[]<0> {4096}\r\n" + five[:4096] + b")\r\na6 OK\r\n")
    c.c2s(b"a7 FETCH 5 BODY[]<4096.4096>\r\n")
    c.s2c(b"* 5 FETCH (BODY[]<4096> {%d}\r\n" % (len(five) - 4096) + five[4096:] + b")\r\na7 OK\r\n", order=[1, 0])
    fields = b"From: dave@example.org\r\nSubject: sixth, only listed\r\n\r\n"
    c.c2s(b"a8 FETCH 6 (UID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])\r\n")
    c.s2c(b"* 6 FETCH (UID 106 BODY[HEADER.FIELDS (FROM SUBJECT)] {%d}\r\n" % len(fields) + fields + b")\r\na8 OK\r\n")
    c.c2s(b"a9 FETCH 7 BODY[2]\r\n")
    c.s2c(b"* 7 FETCH (BODY[2] {5}\r\nTVqQA)\r\na9 OK\r\n")
    sent = note("sent by me", b"uploaded\r\n", "axel@example.se")
    c.c2s(b"a10 APPEND \"Sent Items\" (\\Seen) {%d}\r\n" % len(sent))
    c.s2c(b"+ Ready\r\n")
    c.c2s(sent + b"\r\n")
    c.s2c(b"a10 OK [APPENDUID 1 9] done\r\n")
    draft = note("a draft", b"x LOGIN evil trap\r\n", "axel@example.se")
    c.c2s(b"a11 APPEND Drafts {%d+}\r\n" % len(draft) + draft + b"\r\n")   # LITERAL+: no waiting for the server
    c.s2c(b"a11 OK done\r\n")
    c.c2s(b"a12 LOGOUT\r\n")
    c.s2c(b"* BYE\r\na12 OK\r\n")
    c.close()
    return w, (two, three, four, five, sent, draft)


def test_imap_messages(tmp_path):
    w, (two, three, four, five, sent, draft) = imap_capture(tmp_path / "c.pcap")
    p = Conn(w, "10.0.0.8", "203.0.113.143", 40001, 143, t=2000.0)        # the SASL ways to log in
    p.s2c(b"* OK ready\r\n")
    p.c2s(b"b1 AUTHENTICATE PLAIN\r\n")
    p.s2c(b"+ \r\n")
    p.c2s(base64.b64encode(b"\x00bob\x00hunter2") + b"\r\n")
    p.s2c(b"b1 NO try again\r\n")
    p.c2s(b"b2 authenticate login\r\n")
    p.s2c(b"+ VXNlcm5hbWU6\r\n")
    p.c2s(base64.b64encode(b"bob") + b"\r\n")
    p.s2c(b"+ UGFzc3dvcmQ6\r\n")
    p.c2s(base64.b64encode(b"s3cret") + b"\r\n")
    p.s2c(b"b2 OK\r\n")
    p.c2s(b"b3 AUTHENTICATE PLAIN " + base64.b64encode(b"\x00eve\x00pw") + b"\r\n")
    p.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, "client:10.0.0.7")
    assert not talk.lost
    assert [i["text"] for i in by_kind(items, "login")] == ["axel / p w\"x\\y"]
    mails = by_kind(items, "mail")
    assert [m["text"] for m in mails] == ["sent by me", "a draft", "Räksmörgås", "second", "third", "fourth", "fifth",
                                          "sixth, only listed"]
    assert [m["data"] for m in mails] == [sent, draft, LETTER, two, three, four, five,
                                          b"From: dave@example.org\r\nSubject: sixth, only listed\r\n\r\n"]
    by = {m["text"]: m["fields"] for m in mails}
    assert ["imap", "message 1, uid 101"] in by["Räksmörgås"] and ["text", "hej\n.leading dot"] in by["Räksmörgås"]
    assert ["imap", "uploaded to Sent Items"] in by["sent by me"] and ["imap", "uploaded to Drafts"] in by["a draft"]
    assert ["fetched", "headers only"] in by["sixth, only listed"] and ["imap", "message 6, uid 106"] in by["sixth, only listed"]
    assert not any(["complete", "no"] in f for f in by.values())
    files = by_kind(items, "file")
    assert [(f["name"], f["data"]) for f in files] == [("invoice.exe", EXE), ("message-7-part-2", b"TVqQA")]
    assert [i["text"] for i in by_kind(got(s, reader, "client:10.0.0.8")[0], "login")] == ["bob / hunter2", "bob / s3cret", "eve / pw"]


def test_imap_with_a_hole(tmp_path):
    w, (two, three, *_) = imap_capture(tmp_path / "c.pcap", drop=2)
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, talk = got(s, reader, 143)
    assert talk.lost == 900
    mails = {m["text"]: m for m in by_kind(items, "mail")}
    first = [m for m in by_kind(items, "mail") if ["imap", "message 1, uid 101"] in m["fields"]][0]
    assert ["complete", "no"] in first["fields"] and len(first["data"]) == len(LETTER) and first["data"].count(b"\x00") >= 900
    assert mails["second"]["data"] == two and mails["third"]["data"] == three          # the stream stays in step
    assert ["complete", "no"] not in mails["second"]["fields"] and len(mails) == 8


# ---- SIP: calls, their audio, registrations ----------------------------------------------------------------------

ULAW = extract._G711[0]
ALAW = extract._G711[8]


def tone(hz, n, table=ULAW, start=0):
    """``n`` samples of a tone as G.711 bytes (the code whose value is nearest)."""
    back = {}
    out = bytearray()
    for k in range(start, start + n):
        v = int(8000 * math.sin(2 * math.pi * hz * k / 8000))
        if v not in back:
            back[v] = min(range(256), key=lambda b: abs(table[b] - v))
        out.append(back[v])
    return bytes(out)


def rtp(seq, ts, ssrc, payload, pt=0, mark=False):
    return struct.pack("!BBHII", 0x80, pt | (0x80 if mark else 0), seq & 0xFFFF, ts & 0xFFFFFFFF, ssrc) + payload


def sip_msg(first, call, cseq, frm="alice", to="bob", body=b"", extra=(), tag=True):
    heads = ["Via: SIP/2.0/UDP 10.0.0.5:5060;branch=z9hG4bK%s" % call[:6], "Max-Forwards: 70",
             'From: "Alice" <sip:%s@example.com>;tag=1928301774' % frm,
             "To: <sip:%s@example.com>%s" % (to, ";tag=a6c85cf" if tag else ""), "Call-ID: %s" % call, "CSeq: %s" % cseq]
    heads += list(extra)
    if body:
        heads.append("Content-Type: application/sdp")
    heads.append("Content-Length: %d" % len(body))
    return ("%s\r\n%s\r\n\r\n" % (first, "\r\n".join(heads))).encode() + body


def offer(ip, port, pts="0 8 101", extra=""):
    return ("v=0\r\no=- 1 1 IN IP4 %s\r\ns=call\r\nc=IN IP4 %s\r\nt=0 0\r\nm=audio %d RTP/AVP %s\r\n"
            "a=rtpmap:101 telephone-event/8000\r\n%sa=sendrecv\r\n" % (ip, ip, port, pts, extra)).encode()


A, B = "10.0.0.5", "10.0.0.9"


def sip_capture(path):
    """A phone and its exchange: a registration with a challenge, an answered call with audio both ways
    (packets lost, repeated and out of order), a busy one, a cancelled one, one in another codec, a ping."""
    w = CaptureWriter(str(path))
    clock = [1764580000.0]

    def send(src, dst, sp, dp, data, dt=0.01):
        clock[0] += dt
        w.write(clock[0], eth(ipv4(ip4(src), ip4(dst), 17, udp(sp, dp, data))))

    def up(data, dt=0.01):
        send(A, B, 5060, 5060, data, dt)

    def down(data, dt=0.01):
        send(B, A, 5060, 5060, data, dt)

    ua, srv = "User-Agent: Zoiper 5.6", "Server: Asterisk PBX 20"
    up(sip_msg("REGISTER sip:example.com SIP/2.0", "reg-1@10.0.0.5", "1 REGISTER", to="alice", tag=False,
               extra=(ua, "Contact: <sip:alice@10.0.0.5:5060>", "Expires: 3600")))
    down(sip_msg("SIP/2.0 401 Unauthorized", "reg-1@10.0.0.5", "1 REGISTER", to="alice",
                 extra=(srv, 'WWW-Authenticate: Digest realm="example.com", nonce="4f1c2a9d", algorithm=MD5')))
    up(sip_msg("REGISTER sip:example.com SIP/2.0", "reg-1@10.0.0.5", "2 REGISTER", to="alice", tag=False, extra=(
        ua, "Contact: <sip:alice@10.0.0.5:5060>", "Expires: 3600",
        'Authorization: Digest username="alice", realm="example.com", nonce="4f1c2a9d", uri="sip:example.com", '
        'response="6629fae49393a05397450978507c4ef1", algorithm=MD5')))
    down(sip_msg("SIP/2.0 200 OK", "reg-1@10.0.0.5", "2 REGISTER", to="alice", extra=(srv, "Expires: 1800")))

    call = "call-1@10.0.0.5"                                             # answered, talked, ended by the callee
    up(sip_msg("INVITE sip:bob@example.com SIP/2.0", call, "1 INVITE", tag=False, body=offer(A, 40000), extra=(ua,)), 1.0)
    down(sip_msg("SIP/2.0 100 Trying", call, "1 INVITE", tag=False))
    down(sip_msg("SIP/2.0 180 Ringing", call, "1 INVITE", extra=(srv,)), 0.5)
    down(sip_msg("SIP/2.0 200 OK", call, "1 INVITE", body=offer(B, 50000, "0 101"), extra=(srv,)), 2.0)
    up(sip_msg("ACK sip:bob@10.0.0.9 SIP/2.0", call, "1 ACK"))
    said, heard = tone(440, 160 * 50), tone(880, 160 * 50)               # one second each way, 20 ms a packet
    start = clock[0]
    lost, late = {7, 8, 30}, 20
    for k in range(50):
        clock[0] = start + 0.02 * k
        if k not in lost and k != late:
            send(A, B, 40000, 50000, rtp(1000 + k, 5000 + 160 * k, 0x11112222, said[160 * k:160 * k + 160], mark=k == 0), 0.001)
        if k == late + 2:                                                # one arrives two packets late
            send(A, B, 40000, 50000, rtp(1000 + late, 5000 + 160 * late, 0x11112222, said[160 * late:160 * late + 160]), 0.001)
        seq = 65530 + k                                                  # the other way the numbers wrap around
        send(B, A, 50000, 40000, rtp(seq, 900000 + 160 * k, 0x33334444, heard[160 * k:160 * k + 160], mark=k == 0), 0.002)
        if k == 10:                                                      # ... and one is sent twice
            send(B, A, 50000, 40000, rtp(seq, 900000 + 160 * k, 0x33334444, heard[160 * k:160 * k + 160]), 0.001)
    send(B, A, 50001, 40001, bytes([0x80, 200, 0, 6]) + bytes(24), 0.001)  # RTCP next door is no audio
    clock[0] = start + 1.0
    down(sip_msg("BYE sip:alice@10.0.0.5 SIP/2.0", call, "1 BYE", frm="bob", to="alice", extra=(srv,)), 0.2)
    up(sip_msg("SIP/2.0 200 OK", call, "1 BYE", frm="bob", to="alice"))

    busy = "call-2@10.0.0.5"
    up(sip_msg("INVITE sip:carol@example.com SIP/2.0", busy, "1 INVITE", to="carol", tag=False, body=offer(A, 40002), extra=(ua,)), 1.0)
    down(sip_msg("SIP/2.0 486 Busy Here", busy, "1 INVITE", to="carol", extra=(srv,)), 0.3)
    up(sip_msg("ACK sip:carol@example.com SIP/2.0", busy, "1 ACK", to="carol"))

    gone = "call-3@10.0.0.5"
    up(sip_msg("INVITE sip:dave@example.com SIP/2.0", gone, "1 INVITE", to="dave", tag=False, body=offer(A, 40004), extra=(ua,)), 1.0)
    down(sip_msg("SIP/2.0 180 Ringing", gone, "1 INVITE", to="dave"), 0.4)
    up(sip_msg("CANCEL sip:dave@example.com SIP/2.0", gone, "1 CANCEL", to="dave", tag=False), 3.0)
    down(sip_msg("SIP/2.0 200 OK", gone, "1 CANCEL", to="dave"))
    down(sip_msg("SIP/2.0 487 Request Terminated", gone, "1 INVITE", to="dave"))
    up(sip_msg("ACK sip:dave@example.com SIP/2.0", gone, "1 ACK", to="dave"))

    other = "call-4@10.0.0.5"                                            # A-law one way, then a codec that is not decoded
    up(sip_msg("INVITE sip:erin@example.com SIP/2.0", other, "1 INVITE", to="erin", tag=False, extra=(ua,),
               body=offer(A, 40006, "8 18", "a=rtpmap:18 G729/8000\r\n")), 1.0)
    down(sip_msg("SIP/2.0 200 OK", other, "1 INVITE", to="erin", body=offer(B, 50006, "18", "a=rtpmap:18 G729/8000\r\n")), 0.5)
    up(sip_msg("ACK sip:erin@10.0.0.9 SIP/2.0", other, "1 ACK", to="erin"))
    alaw = tone(600, 160 * 10, ALAW)
    for k in range(10):
        send(A, B, 40006, 50006, rtp(k, 160 * k, 0x55556666, alaw[160 * k:160 * k + 160], pt=8), 0.02)
        send(B, A, 50006, 40006, rtp(k, 160 * k, 0x77778888, bytes([k]) * 20, pt=18), 0.001)
    up(sip_msg("BYE sip:erin@10.0.0.9 SIP/2.0", other, "2 BYE", to="erin"), 0.1)
    down(sip_msg("SIP/2.0 200 OK", other, "2 BYE", to="erin"))

    up(sip_msg("OPTIONS sip:example.com SIP/2.0", "ping-1@10.0.0.5", "1 OPTIONS", to="alice", tag=False), 1.0)
    down(sip_msg("SIP/2.0 200 OK", "ping-1@10.0.0.5", "1 OPTIONS", to="alice"))
    return w, said, heard, alaw, lost


def frames_of(data):
    with wave.open(io.BytesIO(data)) as f:
        return f.getnchannels(), f.getframerate(), f.getsampwidth(), struct.unpack("<%dh" % (f.getnframes() * f.getnchannels()),
                                                                               f.readframes(f.getnframes()))


def test_sip_calls_and_audio(tmp_path):
    w, said, heard, alaw, lost = sip_capture(tmp_path / "c.pcap")
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, "app:sip")
    calls = by_kind(items, "call")
    assert [(c["text"], c["info"]) for c in calls] == [
        ("alice@example.com → bob@example.com", "answered 1.2 s PCMU"), ("alice@example.com → carol@example.com", "486 Busy Here"),
        ("alice@example.com → dave@example.com", "cancelled"), ("alice@example.com → erin@example.com", "answered 0.3 s PCMA")]
    f = dict(calls[0]["fields"])
    assert f["call id"] == "call-1@10.0.0.5" and f["caller agent"] == "Zoiper 5.6" and f["callee agent"] == "Asterisk PBX 20"
    assert f["invited"].startswith("2025-12-01 09:06:") and f["ringing"] == "+0.510 s" and f["answered"] == "+2.510 s"
    assert f["ended"] == "+3.720 s by the callee" and f["talk time"] == "1.2 s"
    assert f["caller media"] == "audio 10.0.0.5:40000 PCMU PCMA telephone-event" and f["callee media"] == "audio 10.0.0.9:50000 PCMU telephone-event"
    flow = s.match("port:40000 port:50000")[0]
    lines = [v for k, v in calls[0]["fields"] if k == "rtp flow %d" % flow]
    assert lines[0].startswith("10.0.0.5:40000 PCMU 47 packets, ssrc 0x11112222, 3 lost, 1.0 s")
    assert lines[1].startswith("10.0.0.9:50000 PCMU 51 packets, ssrc 0x33334444, 0 lost, 1 repeated, 1.0 s")
    f = dict(calls[2]["fields"])
    assert f["cancelled"] == "+3.400 s" and f["ringing"] == "+0.400 s" and "answered" not in f
    assert f["refused"] == "+3.420 s 487 Request Terminated"                        # what the cancel led to
    assert dict(calls[1]["fields"])["refused"] == "+0.300 s 486 Busy Here"

    audio = by_kind(items, "audio")
    assert [(a["text"], a["info"], a["name"]) for a in audio] == [
        ("audio alice@example.com → bob@example.com", "WAV, caller left, callee right", "call-alice.wav"),
        ("audio alice@example.com → erin@example.com", "WAV, one side only", "call-alice.wav")]
    assert "data" not in audio[0] and audio[0]["ref"] == flow                       # made when it is asked for
    chans, rate, width, pcm = frames_of(extract.payload(s, reader, audio[0]))
    lead = 16                                                                       # the answer started 2 ms after the caller
    assert (chans, rate, width) == (2, 8000, 2) and len(pcm) == 2 * (8000 + lead)
    left, right = pcm[0::2], pcm[1::2]
    for k in range(50):
        want = (0,) * 160 if k in lost else tuple(ULAW[b] for b in said[160 * k:160 * k + 160])     # lost is silence, late is in place
        assert left[160 * k:160 * k + 160] == want, k
    assert right[:lead] == (0,) * lead and right[lead:] == tuple(ULAW[b] for b in heard)
    chans, rate, _, pcm = frames_of(extract.payload(s, reader, audio[1]))
    assert chans == 1 and tuple(pcm) == tuple(ALAW[b] for b in alaw)               # the G.729 side is left out

    assert [(i["text"], i["info"]) for i in by_kind(items, "sip")] == [
        ("REGISTER alice@example.com", "200 OK · Zoiper 5.6"), ("OPTIONS sip:example.com SIP/2.0", "200 OK")]
    reg = dict(by_kind(items, "sip")[0]["fields"])
    assert reg["expires"] == "1800" and reg["server"] == "Asterisk PBX 20" and reg["contact"] == "<sip:alice@10.0.0.5:5060>"
    creds = by_kind(items, "login")
    assert [(c["text"], c["info"]) for c in creds] == [("alice / digest 6629fae49393a05397450978507c4ef1", "SIP REGISTER example.com")]
    assert ["nonce", "4f1c2a9d"] in creds[0]["fields"] and ["uri", "sip:example.com"] in creds[0]["fields"]
    for i in range(s.n):                                                            # the audio flows themselves hold nothing
        assert not [x for x in extract.items(s, reader, i)[0] if x["kind"] == "note"]


def test_sip_over_tcp_and_in_pieces(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, A, B, 40100, 5060, mss=300)
    call = "tcp-call@10.0.0.5"
    c.c2s(sip_msg("INVITE sip:bob@example.com SIP/2.0", call, "1 INVITE", tag=False, body=offer(A, 41000)), order=[1, 0, 2])
    c.s2c(sip_msg("SIP/2.0 100 Trying", call, "1 INVITE", tag=False) + sip_msg("SIP/2.0 180 Ringing", call, "1 INVITE"))
    c.s2c(sip_msg("SIP/2.0 200 OK", call, "1 INVITE", body=offer(B, 51000, "0")))
    c.c2s(sip_msg("ACK sip:bob@10.0.0.9 SIP/2.0", call, "1 ACK") + b"\r\n\r\n"         # a keep-alive in between
          + sip_msg("BYE sip:bob@10.0.0.9 SIP/2.0", call, "2 BYE"))
    c.s2c(sip_msg("SIP/2.0 200 OK", call, "2 BYE"))
    c.close()
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 5060)
    calls = by_kind(items, "call")
    assert [(x["text"], x["info"]) for x in calls] == [("alice@example.com → bob@example.com", "answered 0.0 s")]
    f = dict(calls[0]["fields"])
    assert f["ended"].endswith("by the caller") and f["callee media"] == "audio 10.0.0.9:51000 PCMU"
    assert not by_kind(items, "audio") and not by_kind(items, "sip")


# ---- the same captures, as tshark reads them ----------------------------------------------------------------------

TSHARK = shutil.which("tshark") or "/Applications/Wireshark.app/Contents/MacOS/tshark"


def tshark(*args):
    if not os.path.isfile(TSHARK):
        pytest.skip("no tshark")
    r = subprocess.run([TSHARK, "-o", "tcp.reassemble_out_of_order:TRUE", *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-300:]
    return r.stdout


def exported(path, kind, folder):
    """What tshark's export of objects wrote: {name as tshark gives it: bytes}"""
    os.makedirs(str(folder))
    tshark("-r", str(path), "-q", "--export-objects", "%s,%s" % (kind, folder))
    return {urllib.parse.unquote(name): open(os.path.join(str(folder), name), "rb").read() for name in os.listdir(str(folder))}


def test_smb_files_are_the_ones_tshark_exports(tmp_path):
    for build, port, expect in ((smb_capture, 445, 8), (smb1_capture, 139, 2)):
        path = tmp_path / ("%d.pcap" % port)
        build(path)
        theirs = exported(path, "smb", tmp_path / ("out%d" % port))
        s, reader = opened(path, tmp_path / str(port))
        mine = {i["text"].lstrip("\\"): i["data"] for i in by_kind(got(s, reader, port)[0], "file")}
        same = 0
        for name, data in theirs.items():
            name = name.lstrip("\\")
            if name.startswith("File_Id_") or name == "srvsvc":            # ids it could not name; a pipe, which is no file
                continue
            assert mine[name] == data, name
            same += 1
        assert same == expect
        assert set(mine) - {n.lstrip("\\") for n in theirs} <= {"one.txt", "second.txt", "handle-7777777777777777"}


def test_imap_messages_are_the_ones_tshark_exports(tmp_path):
    w, (two, three, four, five, sent, draft) = imap_capture(tmp_path / "c.pcap")
    w.close()
    theirs = exported(tmp_path / "c.pcap", "imf", tmp_path / "out")
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    mine = {m["text"]: m["data"] for m in by_kind(got(s, reader, 143)[0], "mail")}
    same = 0
    for name, data in theirs.items():
        subject = name[:-4]
        if subject == "=?utf-8?b?UsOka3Ntw7ZyZ8Olcw==?=":
            subject = "Räksmörgås"
        if subject in ("second", "third", "sixth, only listed", "Räksmörgås"):
            assert mine[subject] == data, subject
            same += 1
    assert same == 4
    assert four.startswith(theirs["fourth.eml"]) and mine["fourth"] == four    # it has the header; the text was a second literal
    assert theirs["fifth.eml"] == five[:4096] and mine["fifth"] == five        # it keeps the pieces of a partial fetch apart


def test_calls_and_rtp_as_tshark_counts_them(tmp_path):
    w = sip_capture(tmp_path / "c.pcap")[0]
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, "app:sip")
    mine = {}
    for call in by_kind(items, "call"):
        for k, v in call["fields"]:
            if k.startswith("rtp flow"):
                part = v.replace(",", "").split()
                again = int(part[part.index("repeated") - 1]) if "repeated" in part else 0
                mine[part[part.index("ssrc") + 1]] = (int(part[2]), int(part[part.index("lost") - 1]) - again)
    theirs = {}
    for line in tshark("-r", str(tmp_path / "c.pcap"), "-q", "-z", "rtp,streams").splitlines():
        part = line.split()
        if len(part) > 9 and part[6].startswith("0x"):
            theirs["0x%08x" % int(part[6], 16)] = (int(part[8]), int(part[9]))
    assert mine == theirs and len(mine) == 4
    stat = tshark("-r", str(tmp_path / "c.pcap"), "-q", "-z", "sip,stat")
    count = {line.split(":")[0].strip(): int(line.split(":")[1].split()[0]) for line in stat.splitlines() if "Packets" in line}
    assert count["INVITE"] == len(by_kind(items, "call")) == 4 and count["SIP 486 Busy Here"] == 1
    assert count["REGISTER"] == 2 and len([i for i in by_kind(items, "sip") if i["text"].startswith("REGISTER")]) == 1


def test_cut_short_imap_and_sip(tmp_path):
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    c = Conn(w, "10.0.0.7", "203.0.113.143", 40000, 143)
    c.s2c(b"* OK ready\r\n")
    c.c2s(b"a1 FETCH 1 BODY[]\r\n")
    c.s2c((b"* 1 FETCH (BODY[] {%d}\r\n" % len(LETTER) + LETTER)[:1500])     # the capture ends inside the message
    w.write(5000.0, eth(ipv4(ip4(A), ip4(B), 17, udp(5060, 5060, sip_msg(
        "INVITE sip:bob@example.com SIP/2.0", "lonely@10.0.0.5", "1 INVITE", tag=False, body=offer(A, 40000))))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    mail = by_kind(got(s, reader, 143)[0], "mail")[0]
    assert mail["text"] == "Räksmörgås" and ["complete", "no"] in mail["fields"] and LETTER.startswith(mail["data"])
    call = by_kind(got(s, reader, 5060)[0], "call")[0]
    assert call["info"] == "no answer seen" and not by_kind(got(s, reader, 5060)[0], "audio")
    assert {"smb", "netbios", "imap", "sip"} <= extract.WIDE


def test_audio_of_a_call_that_starts_a_new_stream(tmp_path):
    """After a hold the phone numbers its packets afresh; the audio goes on where the clock says."""
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    t0 = 1764580000.0
    call = "hold@10.0.0.5"
    w.write(t0, eth(ipv4(ip4(A), ip4(B), 17, udp(5060, 5060, sip_msg("INVITE sip:bob@example.com SIP/2.0", call, "1 INVITE", tag=False,
                                                                        body=offer(A, 42000))))))
    w.write(t0 + 0.1, eth(ipv4(ip4(B), ip4(A), 17, udp(5060, 5060, sip_msg("SIP/2.0 200 OK", call, "1 INVITE", body=offer(B, 52000, "0"))))))
    one, two = tone(300, 800), tone(500, 800)
    order = [1, 0, 2, 3, 4]                                              # the first packet sent arrives second
    for n, k in enumerate(order):
        w.write(t0 + 1.0 + 0.02 * n, eth(ipv4(ip4(A), ip4(B), 17, udp(42000, 52000, rtp(k, 7000 + 160 * k, 0xAAAA0001, one[160 * k:160 * k + 160])))))
    for k in range(5):                                                   # half a second later: another source id, other numbers
        w.write(t0 + 1.5 + 0.02 * k, eth(ipv4(ip4(A), ip4(B), 17, udp(42000, 52000, rtp(900 + k, 160 * k, 0xAAAA0002, two[160 * k:160 * k + 160])))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 5060)
    audio = by_kind(items, "audio")[0]
    assert audio["info"] == "WAV, one side only" and len([f for f in by_kind(items, "call")[0]["fields"] if f[0].startswith("rtp flow")]) == 2
    chans, rate, _, pcm = frames_of(extract.payload(s, reader, audio))
    assert chans == 1 and rate == 8000 and len(pcm) == 4000 + 800
    assert pcm[:800] == tuple(ULAW[b] for b in one) and pcm[800:4000] == (0,) * 3200 and pcm[4000:] == tuple(ULAW[b] for b in two)


def test_audio_is_found_behind_a_nat(tmp_path):
    """The phone names its private address; on the wire the packets come from somewhere else."""
    w = CaptureWriter(str(tmp_path / "c.pcap"))
    t0 = 1764580000.0
    call = "nat@192.168.1.50"
    w.write(t0, eth(ipv4(ip4("198.51.100.7"), ip4(B), 17, udp(5060, 5060, sip_msg(
        "INVITE sip:bob@example.com SIP/2.0", call, "1 INVITE", tag=False, body=offer("192.168.1.50", 42000))))))
    w.write(t0 + 0.1, eth(ipv4(ip4(B), ip4("198.51.100.7"), 17, udp(5060, 5060, sip_msg(
        "SIP/2.0 200 OK", call, "1 INVITE", body=offer("10.99.0.9", 52000, "8"))))))
    said = tone(300, 480, ALAW)
    for k in range(3):
        w.write(t0 + 1.0 + 0.02 * k, eth(ipv4(ip4("198.51.100.7"), ip4(B), 17, udp(42000, 52000, rtp(k, 160 * k, 7, said[160 * k:160 * k + 160], pt=8)))))
    w.write(t0 + 2.0, eth(ipv4(ip4("203.0.113.77"), ip4("203.0.113.78"), 17, udp(42000, 9, rtp(0, 0, 9, said[:160], pt=8)))))   # not it
    w.write(t0 + 2.0, eth(ipv4(ip4("203.0.113.79"), ip4("203.0.113.80"), 6, tcp(42000, 52000, 0x18, b"\x80\x08" + bytes(170)))))
    w.close()
    s, reader = opened(tmp_path / "c.pcap", tmp_path)
    items, _ = got(s, reader, 5060)
    call = by_kind(items, "call")[0]
    lines = [f for f in call["fields"] if f[0].startswith("rtp flow")]
    assert len(lines) == 1 and lines[0][1].startswith("198.51.100.7:42000 PCMA 3 packets, ssrc 0x00000007, 0 lost")
    assert tuple(frames_of(extract.payload(s, reader, by_kind(items, "audio")[0]))[3]) == tuple(ALAW[b] for b in said)
    assert extract.sdp(b"v=0\r\nc=IN IP4 192.0.2.1\r\nm=audio 4000 RTP/SAVP 0\r\nm=video 0 RTP/AVP 96\r\nc=IN IP6 2001:db8::1\r\n"
                       b"a=rtpmap:96 H264/90000\r\n") == [("audio", "192.0.2.1", 4000, ["SRTP", "PCMU"]), ("video", "2001:db8::1", 0, ["H264"])]


def test_fragmented_datagrams_are_put_together(tmp_path):
    """A datagram that crossed in IP fragments is read whole, whatever order its pieces came in."""
    import struct as st
    from tests.synth import ip6, ipv6
    a, b = ip4("10.0.0.5"), ip4("10.0.0.9")
    first = b"".join(b"%04d " % i for i in range(700))                     # 3500 bytes: three fragments
    second = b"<" + bytes(range(256)) * 9 + b">"
    answer = b"short answer"

    def pieces(src, dst, sport, dport, payload, ident, size=1480):
        whole = udp(sport, dport, payload)
        out = []
        for off in range(0, len(whole), size):
            more = 0x2000 if off + size < len(whole) else 0
            out.append(eth(ipv4(src, dst, 17, whole[off:off + size], frag=more | (off >> 3), ident=ident)))
        return out

    path = str(tmp_path / "f.pcap")
    w = CaptureWriter(path)
    one = pieces(a, b, 40000, 9999, first, 7)
    two = pieces(a, b, 40000, 9999, second, 8)
    assert len(one) == 3 and len(two) == 2
    for k, frame in enumerate(one):                                         # in order
        w.write(1.0 + k * 0.001, frame)
    w.write(2.0, eth(ipv4(b, a, 17, udp(9999, 40000, answer))))            # not fragmented
    w.write(3.0, two[1])                                                    # the last piece first
    w.write(3.001, two[0])
    lost = pieces(a, b, 40000, 9999, b"never complete " * 200, 9)
    w.write(4.0, lost[0])                                                   # its second piece is not in the capture
    # the same over IPv6: a fragment header in front of each piece
    whole = udp(40001, 9999, first)
    c, d = ip6("fd00::5"), ip6("fd00::9")
    for k, off in enumerate(range(0, len(whole), 1448)):
        more = 1 if off + 1448 < len(whole) else 0
        head = st.pack(">BBHI", 17, 0, off | more, 0xABCD0001)
        w.write(5.0 + k * 0.001, eth(ipv6(c, d, 44, head + whole[off:off + 1448]), ethertype=0x86DD))
    w.close()
    s, reader = opened(path, tmp_path)
    assert s.n == 2 and sorted(s.pk) == [3, 7]                              # every fragment is in its stream
    t = extract.read(s, reader, s.match("ip:10.0.0.5")[0])
    assert [(side, bytes(body)) for side, body in t.chunks] == [(0, first), (1, answer), (0, second)]
    assert t.bytes == len(first) + len(answer) + len(second)
    t6 = extract.read(s, reader, s.match("ip:fd00::5")[0])
    assert [(side, bytes(body)) for side, body in t6.chunks] == [(0, first)]
    assert len(s.match("is:frag")) == 2
