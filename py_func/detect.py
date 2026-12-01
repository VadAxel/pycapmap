"""Name the application protocol from the first payload of each direction, whatever the port.

``tcp`` and ``udp`` get the first bytes of the payload (``b``, at most HEAD of them), its full
length ``n`` and both ports.  They return an index into proto.APPS, plus LOGIN if the payload
carries a cleartext password.  core/src/detect.rs mirrors this file line for line.
"""

from __future__ import annotations

HEAD = 320
LOGIN = 0x100

(NONE, TLS, HTTP, SSH, DNS, SMTP, FTP, POP3, IMAP, TELNET, SMB, RDP, MYSQL, POSTGRES, MSSQL, LDAP, KERBEROS,
 DCERPC, VNC, REDIS, MQTT, IRC, RTSP, SIP, SOCKS, BITTORRENT, RSYNC, GIT, XMPP, AMQP, MONGODB, X11, SUNRPC,
 BGP, TNS, PPTP, STRATUM, NETBIOS, MDNS, LLMNR, NBNS, NTP, DHCP, SNMP, QUIC, STUN, DTLS, WIREGUARD, OPENVPN,
 IKE, TFTP, SYSLOG, SSDP, RADIUS, NETFLOW) = range(55)

_SMTP_PORTS = (25, 465, 587, 2525)
_FTP_PORTS = (21, 2121)
_LDAP_OPS = (0x42, 0x4A, 0x60, 0x61, 0x63, 0x64, 0x65, 0x66, 0x68, 0x77, 0x78)
_KRB = (0x6A, 0x6B, 0x6C, 0x6D, 0x7E)
_NETFLOW_PORTS = (2055, 4739, 6343, 9995, 9996)


def _u16(b, p):
    return (b[p] << 8) | b[p + 1]


def _u32(b, p):
    return (b[p] << 24) | (b[p + 1] << 16) | (b[p + 2] << 8) | b[p + 3]


def _u32le(b, p):
    return b[p] | (b[p + 1] << 8) | (b[p + 2] << 16) | (b[p + 3] << 24)


def _line(b):
    """The first line, without its line end."""
    i = b.find(b"\n")
    if i < 0:
        return b
    return b[:i - 1] if i > 0 and b[i - 1] == 13 else b[:i]


def _ber(b, m):
    """Outer BER element at 0 -> (header length, content length) or (0, 0)."""
    if m < 2:
        return 0, 0
    k = b[1]
    if k < 0x80:
        return 2, k
    if k == 0x81 and m >= 3:
        return 3, b[2]
    if k == 0x82 and m >= 4:
        return 4, _u16(b, 2)
    if k == 0x84 and m >= 6:
        return 6, _u32(b, 2)
    return 0, 0


def _request_line(b):
    """RTSP, SIP or HTTP if the first line is a request or status line of one of them."""
    line = _line(b)
    if line.startswith(b"HTTP/1.") or line.startswith(b"PRI * HTTP/2"):
        return HTTP
    if line.startswith(b"RTSP/1."):
        return RTSP
    if line.startswith(b"SIP/2.0 "):
        return SIP
    if len(line) < 12 or not 65 <= line[0] <= 90:
        return NONE
    if line.endswith(b" HTTP/1.1") or line.endswith(b" HTTP/1.0"):
        return HTTP
    if line.endswith(b" RTSP/1.0"):
        return RTSP
    if line.endswith(b" SIP/2.0"):
        return SIP
    return NONE


def tcp(b, n, sp, dp):
    m = len(b)
    if m < 3:
        return NONE
    c = b[0]

    # ---- text ---------------------------------------------------------------------------------
    if b.startswith(b"220 ") or b.startswith(b"220-"):
        line = _line(b).lower()
        if b"ftp" in line:
            return FTP
        if b"smtp" in line:
            return SMTP
        if sp in _FTP_PORTS or dp in _FTP_PORTS:
            return FTP
        if sp in _SMTP_PORTS or dp in _SMTP_PORTS:
            return SMTP
        return NONE
    if b.startswith(b"+OK"):
        return POP3
    if b.startswith(b"* OK") or b.startswith(b"* PREAUTH") or b.startswith(b"* BYE"):
        return IMAP
    if 65 <= c <= 90 or 97 <= c <= 122:
        up = b[:16].upper()
        if up.startswith(b"EHLO ") or up.startswith(b"HELO ") or up.startswith(b"LHLO "):
            return SMTP
        if up.startswith(b"USER "):
            line = _line(b)
            if b" * :" in line or b" 0 :" in line:
                return IRC
            return POP3 if sp == 110 or dp == 110 else FTP
        if up.startswith(b"AUTH TLS") or up.startswith(b"AUTH SSL") or up.startswith(b"FEAT\r") \
                or up.startswith(b"SYST\r"):
            return FTP
        if up.startswith(b"CAPA\r"):
            return POP3
        if up.startswith(b"NICK ") or up.startswith(b"CAP LS") or up.startswith(b"CAP REQ"):
            return IRC
        if b.startswith(b"RFB 0"):
            return VNC
        if b.startswith(b"AMQP") and m >= 8 and b[4] <= 3:
            return AMQP
        got = _request_line(b)
        if got:
            return got
        if c == 0x6C and m >= 12 and b[1] == 0 and b[2] == 11 and b[3] == 0:
            return X11
        if c == 0x42 and m >= 12 and b[1] == 0 and b[2] == 0 and b[3] == 11:
            return X11
    if b.startswith(b"@RSYNCD:"):
        return RSYNC
    if b.startswith(b"\x13BitTorrent protocol"):
        return BITTORRENT
    if c == 0x3C and (b.startswith(b"<?xml") or b.startswith(b"<stream:stream")) \
            and (b"jabber" in b or b"stream:stream" in b):
        return XMPP
    if m >= 8 and b[4:8] == b"git-" and all(48 <= x <= 57 or 97 <= x <= 102 for x in b[:4]):
        return GIT
    if c == 0x2A and 49 <= b[1] <= 57 and b"\r\n$" in b[:8]:
        return REDIS | (LOGIN if b"\r\nAUTH\r\n" in b[:40].upper() else 0)
    if c == 0x7B and (b'"mining.' in b or (b'"method"' in b and b'"login"' in b)):
        return STRATUM

    # ---- binary -------------------------------------------------------------------------------
    if c == 0xFF and 0xFB <= b[1] <= 0xFE and b[2] < 0x40:
        return TELNET
    if 0x14 <= c <= 0x17 and m >= 5 and b[1] == 3 and b[2] <= 4 and 0 < _u16(b, 3) <= 0x4800:
        return TLS
    if m >= 8 and c == 0 and (b[4:8] == b"\xffSMB" or b[4:8] == b"\xfeSMB"):
        return SMB
    if c == 0x81 and n == 72 and b[1] == 0:
        return NETBIOS
    if c == 3 and m >= 11 and b[1] == 0 and _u16(b, 2) == n and b[5] == 0xE0 and b[4] == n - 5:
        if b"Cookie: mstshash=" in b or sp == 3389 or dp == 3389 \
                or (19 <= n <= m and b[n - 8] == 1 and b[n - 6] == 8 and b[n - 5] == 0):
            return RDP
        return NONE
    if m >= 7 and b[3] == 0 and b[4] == 10 and 48 <= b[5] <= 57 and (b[0] | (b[1] << 8) | (b[2] << 16)) == n - 4:
        return MYSQL
    if m >= 8 and _u32(b, 0) == n and (b[4:8] == b"\x00\x03\x00\x00" or b[4:8] == b"\x04\xd2\x16\x2f"
                                       or b[4:8] == b"\x04\xd2\x16\x30"):
        return POSTGRES
    if c == 0x12 and m >= 8 and b[1] == 1 and _u16(b, 2) == n and b[4] == 0 and b[5] == 0:
        return MSSQL
    if c == 0x30:
        h, ln = _ber(b, m)
        if h and h + ln == n and m >= h + 3 and b[h] == 2 and 1 <= b[h + 1] <= 4:
            q = h + 2 + b[h + 1]
            if q < m and b[q] in _LDAP_OPS:
                return LDAP | (LOGIN if b[q] == 0x60 and _simple_bind(b, m, q) else 0)
    if m >= 6 and b[4] in _KRB and _u32(b, 0) == n - 4:
        h, ln = _ber(b[4:], m - 4)
        if h and h + ln == n - 4 and m > 4 + h and b[4 + h] == 0x30:
            return KERBEROS
    if c == 5 and m >= 16 and b[1] <= 1 and b[2] in (0, 2, 11, 12, 14, 15) and b[4] == 0x10 and b[5] == 0 \
            and b[6] == 0 and b[7] == 0 and 16 <= (b[8] | (b[9] << 8)) <= n:
        return DCERPC
    if c == 5 and n == m and n == 2 + b[1] and 1 <= b[1] <= 4 and all(x <= 2 for x in b[2:n]):
        return SOCKS
    if c == 4 and b[1] == 1 and 9 <= n <= 64 and n == m and b[n - 1] == 0 \
            and all(0x20 <= x <= 0x7E for x in b[8:n - 1]):
        return SOCKS
    if c == 0x10:
        q = 3 if b[1] & 0x80 else 2
        if m >= q + 10 and b[q] == 0 and b[q + 1] == 4 and b[q + 2:q + 6] == b"MQTT":
            return MQTT | (LOGIN if b[q + 7] & 0x40 else 0)
        if m >= q + 12 and b[q] == 0 and b[q + 1] == 6 and b[q + 2:q + 8] == b"MQIsdp":
            return MQTT | (LOGIN if b[q + 9] & 0x40 else 0)
    if m >= 16 and _u32le(b, 0) == n and _u32le(b, 12) in (1, 2004, 2010, 2011, 2012, 2013):
        return MONGODB
    if m >= 28 and c & 0x80 and (_u32(b, 0) & 0x7FFFFFFF) == n - 4 and _u32(b, 8) == 0 and _u32(b, 12) == 2 \
            and 100000 <= _u32(b, 16) <= 100400:
        return SUNRPC
    if m >= 19 and b[:16] == b"\xff" * 16 and 1 <= b[18] <= 5 and 19 <= _u16(b, 16) <= 4096:
        return BGP
    if m >= 10 and _u16(b, 0) == n and b[2] == 0 and b[3] == 0 and b[4] == 1 \
            and (b"(DESCRIPTION" in b or b"(CONNECT_DATA" in b):
        return TNS
    if m >= 12 and _u16(b, 0) == n and _u32(b, 4) == 0x1A2B3C4D:
        return PPTP
    if n >= 16 and _u16(b, 0) == n - 2 and b[2] in (0x38, 0x40, 0x50):
        return OPENVPN
    return NONE


def _simple_bind(b, m, q):
    """LDAP bindRequest at q with a name and a simple (cleartext) password."""
    q += 1
    if q >= m:
        return False
    k = b[q]
    q += 1 if k < 0x80 else 1 + (k & 0x7F)
    if q + 5 > m or b[q] != 2 or b[q + 1] != 1 or b[q + 3] != 4 or b[q + 4] >= 0x80:
        return False
    dn = b[q + 4]
    q += 5 + dn
    return dn > 0 and q + 2 <= m and b[q] == 0x80 and b[q + 1] > 0


def udp(b, n, sp, dp):
    m = len(b)
    if m < 4:
        return NONE
    c = b[0]
    if n >= 240 and m >= 240 and (c == 1 or c == 2) and b[1] == 1 and b[2] == 6 and b[236:240] == b"\x63\x82\x53\x63":
        return DHCP
    if m >= 8 and n >= 20 and c & 0xC0 == 0 and _u32(b, 4) == 0x2112A442 and _u16(b, 2) == n - 20:
        return STUN
    if c & 0xC0 == 0xC0 and m >= 6 and b[5] <= 20:
        v = _u32(b, 1)
        if v == 1 or v == 0x6B3343CF or v >> 8 == 0xFF0000 or v & 0xFFFFFF00 == 0x51303000 or v & 0xFFFFFFF0 == 0xFACEB000:
            return QUIC
    if m >= 13 and c & 0x09 == 0x09 and c & 0x80 == 0 and b[9] == 0x51 and b[10] == 0x30 and 48 <= b[11] <= 57 \
            and 48 <= b[12] <= 57:
        return QUIC
    if 20 <= c <= 25 and m >= 13 and b[1] == 0xFE and (b[2] == 0xFF or b[2] == 0xFD or b[2] == 0xFC):
        return DTLS
    if b[1] == 0 and b[2] == 0 and b[3] == 0 and (
            (c == 1 and n == 148) or (c == 2 and n == 92) or (c == 3 and n == 64)
            or (c == 4 and n >= 32 and n % 16 == 0 and m >= 16 and b[12:16] == b"\x00\x00\x00\x00")):
        return WIREGUARD
    if (n == 48 or ((sp == 123 or dp == 123) and n >= 48)) and 1 <= (c >> 3) & 7 <= 4 and 1 <= c & 7 <= 5 \
            and (sp == 123 or dp == 123 or (b[1] <= 16 and b[2] <= 17 and (b[3] == 0 or b[3] >= 0xE0))):
        return NTP                                           # away from its port: stratum, poll and precision too
    if c == 0x30:
        h, ln = _ber(b, m)
        if h and h + ln == n and m >= h + 4 and b[h] == 2 and b[h + 1] == 1 and b[h + 2] in (0, 1, 3) \
                and (b[h + 3] == 4 or b[h + 3] == 0x30):
            return SNMP
    if 65 <= c <= 90:
        if b.startswith(b"M-SEARCH ") or b.startswith(b"NOTIFY * ") or b.startswith(b"HTTP/1.1 "):
            return SSDP
        if _request_line(b) == SIP:
            return SIP
    if c == 0x3C and m >= 5 and 48 <= b[1] <= 57 and (b[2] == 0x3E or (48 <= b[2] <= 57 and (
            b[3] == 0x3E or (48 <= b[3] <= 57 and b[4] == 0x3E)))):
        return SYSLOG
    if c == 0x64 and (b.startswith(b"d1:ad2:id20:") or b.startswith(b"d1:rd2:id20:") or b.startswith(b"d2:ip")
                      or (b.startswith(b"d1:") and b"1:y1:" in b)):
        return BITTORRENT
    if n >= 28 and m >= 28:
        o = 4 if (sp == 4500 or dp == 4500) and _u32(b, 0) == 0 and m >= 32 else 0
        if (b[o + 17] == 0x10 or b[o + 17] == 0x20) and _u32(b, o + 24) == n - o:
            return IKE
    if c in (0x38, 0x40, 0x50) and (n in (14, 26, 42, 54, 66, 86, 98) or sp == 1194 or dp == 1194):
        return OPENVPN
    if c == 0 and (b[1] == 1 or b[1] == 2) and 6 <= n <= m and b[n - 1] == 0:
        low = b[:n].lower()
        if low.endswith(b"\x00octet\x00") or low.endswith(b"\x00netascii\x00") or b"\x00octet\x00" in low:
            return TFTP
    if n >= 20 and c in (1, 2, 3, 4, 5, 11, 12, 13) and _u16(b, 2) == n and n <= 4096:
        return RADIUS
    if c in _KRB:
        h, ln = _ber(b, m)
        if h and h + ln == n and n >= 20 and m > h and b[h] == 0x30:
            return KERBEROS
    if c == 0 and n >= 20:
        if b[1] == 5 and 1 <= _u16(b, 2) <= 30 and n == 24 + 48 * _u16(b, 2):
            return NETFLOW
        if b[1] == 10 and _u16(b, 2) == n:
            return NETFLOW
        if b[1] == 9 and _u16(b, 2) >= 1 and (sp in _NETFLOW_PORTS or dp in _NETFLOW_PORTS):
            return NETFLOW
    if n >= 24 and m >= 16 and _u32(b, 4) == 0 and _u32(b, 8) == 2 and 100000 <= _u32(b, 12) <= 100400:
        return SUNRPC
    return NONE
