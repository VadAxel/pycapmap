"""Protocol tables shared by the engine and the session."""

from __future__ import annotations

IP_PROTOCOLS = {
    1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 33: "DCCP", 41: "IPv6-in-IPv4",
    46: "RSVP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 59: "IPv6 no-next",
    88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 115: "L2TP", 132: "SCTP", 136: "UDP-Lite",
}
PORT_PROTOCOLS = frozenset((6, 17, 33, 132, 136))

# server port -> service name; (ip_proto, port) entries win over plain ports
SERVICES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 37: "Time", 43: "WHOIS",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 79: "Finger", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 111: "RPC portmap", 113: "Ident", 119: "NNTP", 123: "NTP", 135: "MS-RPC",
    137: "NetBIOS name", 138: "NetBIOS datagram", 139: "NetBIOS session", 143: "IMAP",
    161: "SNMP", 162: "SNMP trap", 179: "BGP", 389: "LDAP", 427: "SLP", 443: "HTTPS",
    445: "SMB", 464: "Kerberos", 465: "SMTPS", 500: "IKE", 512: "rexec", 513: "rlogin",
    514: "Syslog", 515: "LPD", 520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 548: "AFP",
    554: "RTSP", 587: "SMTP submission", 631: "IPP", 636: "LDAPS", 853: "DNS over TLS",
    873: "rsync", 989: "FTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1194: "OpenVPN", 1433: "MS SQL", 1521: "Oracle DB", 1701: "L2TP", 1723: "PPTP",
    1812: "RADIUS", 1813: "RADIUS", 1883: "MQTT", 1900: "SSDP", 2049: "NFS", 2375: "Docker API",
    2376: "Docker API", 3128: "HTTP proxy", 3268: "LDAP GC", 3306: "MySQL", 3389: "RDP",
    3478: "STUN", 3702: "WS-Discovery", 4500: "IPsec NAT-T", 4789: "VXLAN", 5060: "SIP",
    5061: "SIP TLS", 5222: "XMPP", 5228: "Google push", 5353: "mDNS", 5355: "LLMNR",
    5432: "PostgreSQL", 5683: "CoAP", 5900: "VNC", 5938: "TeamViewer", 5985: "WinRM",
    5986: "WinRM", 6379: "Redis", 6443: "Kubernetes API", 6667: "IRC", 6697: "IRC TLS",
    6881: "BitTorrent", 8000: "HTTP alt", 8008: "HTTP alt", 8080: "HTTP alt",
    8088: "HTTP alt", 8443: "HTTPS alt", 8883: "MQTT TLS", 8888: "HTTP alt",
    9000: "HTTP alt", 9090: "HTTP alt", 9100: "Raw printing", 9200: "Elasticsearch",
    9418: "Git", 11211: "memcached", 17500: "Dropbox LAN sync", 27017: "MongoDB",
    51820: "WireGuard", 57621: "Spotify Connect",
    (17, 443): "QUIC", (17, 80): "QUIC", (6, 514): "rsh", (17, 3389): "RDP", (17, 1194): "OpenVPN",
}
SERVER_PORTS = frozenset(k for k in SERVICES if isinstance(k, int))

# discovery / housekeeping chatter that the noise switch hides (UDP only: a TCP probe of these ports is not noise)
NOISE_PORTS = frozenset((67, 68, 137, 138, 546, 547, 1900, 3702, 5353, 5355, 17500, 57621))
NOISE_IP_PROTOCOLS = frozenset((2, 103, 112))          # IGMP, PIM, VRRP
CLEARTEXT = frozenset(("Telnet", "FTP", "TFTP", "POP3", "IMAP", "rlogin", "rsh", "rexec", "SNMP", "VNC", "LDAP"))

ETHERTYPES = {
    0x0806: "ARP", 0x8035: "RARP", 0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE discovery",
    0x88E5: "MACsec", 0x88F7: "PTP", 0x8809: "LACP", 0x88A2: "ATA over Ethernet", 0x8899: "Realtek RRCP",
    0x9000: "Loopback test", 0x88B5: "Local experimental", 0x88E1: "HomePlug AV", 0x893A: "IEEE 1905",
    0x2000: "CDP",
}
LINKTYPES = {
    0: "BSD loopback", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP", 101: "Raw IP", 105: "802.11",
    108: "OpenBSD loopback", 113: "Linux cooked", 127: "802.11 radiotap", 228: "Raw IPv4",
    229: "Raw IPv6", 276: "Linux cooked v2",
}
TCP_FLAGS = ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"))


def service(proto, port):
    return SERVICES.get((proto, port)) or SERVICES.get(port) or ""


def classify(ip):
    """'internal', 'external' or 'special' for a packed 4- or 16-byte address."""
    if len(ip) == 4:
        a = ip[0]
        if a == 10 or a == 127 or (a == 192 and ip[1] == 168) or (a == 172 and 16 <= ip[1] <= 31) \
                or (a == 169 and ip[1] == 254) or (a == 100 and 64 <= ip[1] <= 127):
            return "special" if ip[3] == 255 else "internal"
        return "special" if a >= 224 or a == 0 else "external"
    a = ip[0]
    if a == 0xFF or ip == b"\x00" * 16:
        return "special"
    if (a == 0xFE and ip[1] & 0xC0 == 0x80) or a & 0xFE == 0xFC or ip == b"\x00" * 15 + b"\x01":
        return "internal"
    return "external"
