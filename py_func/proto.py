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
    102: "S7comm", 110: "POP3", 111: "RPC portmap", 113: "Ident", 119: "NNTP", 123: "NTP", 135: "MS-RPC",
    137: "NetBIOS name", 138: "NetBIOS datagram", 139: "NetBIOS session", 143: "IMAP",
    161: "SNMP", 162: "SNMP trap", 179: "BGP", 389: "LDAP", 427: "SLP", 443: "HTTPS",
    445: "SMB", 464: "Kerberos", 465: "SMTPS", 500: "IKE", 502: "Modbus", 512: "rexec", 513: "rlogin",
    514: "Syslog", 515: "LPD", 520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 548: "AFP",
    554: "RTSP", 587: "SMTP submission", 631: "IPP", 636: "LDAPS", 853: "DNS over TLS",
    873: "rsync", 989: "FTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1194: "OpenVPN", 1433: "MS SQL", 1521: "Oracle DB", 1645: "RADIUS", 1646: "RADIUS", 1701: "L2TP",
    1723: "PPTP", 1812: "RADIUS", 1813: "RADIUS", 1883: "MQTT", 1900: "SSDP", 1935: "RTMP", 2049: "NFS",
    2123: "GTP-C", 2152: "GTP-U", 2181: "ZooKeeper", 2375: "Docker API", 2376: "Docker API", 2404: "IEC 104",
    3128: "HTTP proxy", 3260: "iSCSI", 3268: "LDAP GC", 3306: "MySQL", 3389: "RDP",
    3478: "STUN", 3544: "Teredo", 3702: "WS-Discovery", 4500: "IPsec NAT-T", 4789: "VXLAN", 5060: "SIP",
    5061: "SIP TLS", 5222: "XMPP", 5228: "Google push", 5246: "CAPWAP", 5247: "CAPWAP", 5353: "mDNS",
    5355: "LLMNR", 5432: "PostgreSQL", 5672: "AMQP", 5683: "CoAP", 5900: "VNC", 5938: "TeamViewer",
    5985: "WinRM", 5986: "WinRM", 6081: "Geneve", 6379: "Redis", 6443: "Kubernetes API", 6667: "IRC",
    6697: "IRC TLS", 6881: "BitTorrent", 8000: "HTTP alt", 8008: "HTTP alt", 8080: "HTTP alt",
    8088: "HTTP alt", 8443: "HTTPS alt", 8883: "MQTT TLS", 8888: "HTTP alt",
    9000: "HTTP alt", 9042: "Cassandra", 9050: "Tor SOCKS", 9090: "HTTP alt", 9092: "Kafka",
    9100: "Raw printing", 9200: "Elasticsearch", 9418: "Git", 11211: "memcached", 17500: "Dropbox LAN sync",
    20000: "DNP3", 27017: "MongoDB", 44818: "EtherNet/IP", 47808: "BACnet",
    51820: "WireGuard", 57621: "Spotify Connect",
    (17, 443): "QUIC", (17, 80): "QUIC", (6, 514): "rsh", (17, 3389): "RDP", (17, 1194): "OpenVPN",
}
SERVER_PORTS = frozenset(k for k in SERVICES if isinstance(k, int))

# discovery / housekeeping chatter that the noise switch hides (UDP only: a TCP probe of these ports is not noise)
NOISE_PORTS = frozenset((67, 68, 137, 138, 546, 547, 1900, 3702, 5353, 5355, 17500, 57621))
NOISE_IP_PROTOCOLS = frozenset((2, 103, 112))          # IGMP, PIM, VRRP

# what detect.py can name (the index is what the engines store), how it is shown, and where it belongs
APPS = ("", "tls", "http", "ssh", "dns", "smtp", "ftp", "pop3", "imap", "telnet", "smb", "rdp", "mysql",
        "postgres", "mssql", "ldap", "kerberos", "dcerpc", "vnc", "redis", "mqtt", "irc", "rtsp", "sip", "socks",
        "bittorrent", "rsync", "git", "xmpp", "amqp", "mongodb", "x11", "sunrpc", "bgp", "tns", "pptp", "stratum",
        "netbios", "mdns", "llmnr", "nbns", "ntp", "dhcp", "snmp", "quic", "stun", "dtls", "wireguard", "openvpn",
        "ike", "tftp", "syslog", "ssdp", "radius", "netflow")
APP_NAMES = {
    "tls": "TLS", "http": "HTTP", "ssh": "SSH", "dns": "DNS", "smtp": "SMTP", "ftp": "FTP", "pop3": "POP3",
    "imap": "IMAP", "telnet": "Telnet", "smb": "SMB", "rdp": "RDP", "mysql": "MySQL", "postgres": "PostgreSQL",
    "mssql": "MS SQL", "ldap": "LDAP", "kerberos": "Kerberos", "dcerpc": "MS-RPC", "vnc": "VNC", "redis": "Redis",
    "mqtt": "MQTT", "irc": "IRC", "rtsp": "RTSP", "sip": "SIP", "socks": "SOCKS", "bittorrent": "BitTorrent",
    "rsync": "rsync", "git": "Git", "xmpp": "XMPP", "amqp": "AMQP", "mongodb": "MongoDB", "x11": "X11",
    "sunrpc": "SunRPC", "bgp": "BGP", "tns": "Oracle DB", "pptp": "PPTP", "stratum": "Stratum",
    "netbios": "NetBIOS session", "mdns": "mDNS", "llmnr": "LLMNR", "nbns": "NetBIOS name", "ntp": "NTP",
    "dhcp": "DHCP", "snmp": "SNMP", "quic": "QUIC", "stun": "STUN", "dtls": "DTLS", "wireguard": "WireGuard",
    "openvpn": "OpenVPN", "ike": "IKE", "tftp": "TFTP", "syslog": "Syslog", "ssdp": "SSDP", "radius": "RADIUS",
    "netflow": "NetFlow",
}
# ports a protocol is at home on; one seen elsewhere is "offport".  Protocols without an entry have no home.
HOME = {name: frozenset(ports) for name, ports in {
    "tls": (443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 2376, 3269, 5061, 5223, 5671, 5986, 6443, 6697,
            8443, 8883, 9443),
    "http": (80, 81, 591, 631, 2375, 3000, 3128, 5000, 5985, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9200),
    "ssh": (22, 2222), "dns": (53,), "smtp": (25, 587, 2525), "ftp": (21, 2121), "pop3": (110,), "imap": (143,),
    "telnet": (23, 2323), "smb": (139, 445), "rdp": (3389,), "mysql": (3306,), "postgres": (5432,),
    "mssql": (1433,), "ldap": (389, 3268), "kerberos": (88, 464), "vnc": tuple(range(5900, 5910)),
    "redis": (6379,), "mqtt": (1883,), "irc": tuple(range(6660, 6670)) + (7000,), "rtsp": (554, 8554),
    "sip": (5060, 5061), "socks": (1080, 9050), "rsync": (873,), "git": (9418,), "xmpp": (5222, 5269),
    "amqp": (5672,), "mongodb": (27017, 27018, 27019), "x11": tuple(range(6000, 6010)), "bgp": (179,),
    "tns": (1521,), "pptp": (1723,), "netbios": (139,), "mdns": (5353,), "llmnr": (5355,), "nbns": (137,),
    "ntp": (123,), "dhcp": (67, 68), "snmp": (161, 162), "quic": (443, 8443), "stun": (3478, 5349, 19302),
    "wireguard": (51820,), "openvpn": (1194,), "ike": (500, 4500), "tftp": (69,), "syslog": (514,),
    "ssdp": (1900,), "radius": (1645, 1646, 1812, 1813),
}.items()}

ETHERTYPES = {
    0x0806: "ARP", 0x8035: "RARP", 0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE discovery",
    0x88E5: "MACsec", 0x88F7: "PTP", 0x8809: "LACP", 0x88A2: "ATA over Ethernet", 0x8899: "Realtek RRCP",
    0x9000: "Loopback test", 0x88B5: "Local experimental", 0x88E1: "HomePlug AV", 0x893A: "IEEE 1905",
    0x2000: "CDP", 0x8100: "VLAN", 0x8847: "MPLS", 0x8864: "PPPoE", 0x88E7: "PBB", 0x6558: "Ethernet in GRE",
    0x88BE: "ERSPAN", 0x22EB: "ERSPAN", 0x880B: "PPP",
}
LINKTYPES = {
    0: "BSD loopback", 1: "Ethernet", 12: "Raw IP", 14: "Raw IP", 101: "Raw IP", 105: "802.11",
    108: "OpenBSD loopback", 113: "Linux cooked", 127: "802.11 radiotap", 228: "Raw IPv4",
    229: "Raw IPv6", 276: "Linux cooked v2",
}
TCP_FLAGS = ((0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"))


def service(proto, port):
    return SERVICES.get((proto, port)) or SERVICES.get(port) or ""


def shown(proto, port, cport, app):
    """-> (name for the proto column, offport).  The port's name unless the payload says otherwise."""
    name = service(proto, port) or service(proto, cport)
    if not app:
        return name, False
    home = HOME.get(APPS[app])
    if home is None:
        return APP_NAMES[APPS[app]], False
    if port in home or cport in home:
        return name or APP_NAMES[APPS[app]], False
    return APP_NAMES[APPS[app]], True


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
