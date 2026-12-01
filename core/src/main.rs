//! trawl-core: one pass over a capture, flat arrays out.
//!
//! This is a port of py_func/engine_py.py and must write the same files byte
//! for byte (tests/test_engines.py compares them).  When a rule changes,
//! change both.

mod content;
mod detect;
mod fp;
mod hash;
mod lens;
mod quic;
mod rx;

use hash::Fx;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const VERSION: u32 = 6;
const CHUNK: usize = 1 << 24;
const MAX_PACKET: u64 = 1 << 18;
const MAX_BLOCK: u64 = 1 << 28;
const MAX_NAMED_IPS: usize = 200_000;
const MAX_DNS_NAMES: usize = 100_000;
const TIMELINE_MAX: usize = 100_000;
const STREAM_CAP: usize = 32768;
const HTTP_CAP: usize = 8192;
const MAX_STREAMS: usize = 65536;
const SSH_WINDOW: u64 = 200;
const DEFAULT_MAX_FLOWS: usize = 4_000_000;
const TL_LIMIT: i64 = 1 << 62;
const IDLE: f64 = 120.0; // seconds of silence after which the same addresses and ports are a new flow
const TUNNEL_DEPTH: usize = 8;
const LOGIN_WINDOW: u8 = 24; // payload packets of a mail or FTP session that are checked for a password
const RESYNC_SPAN: u64 = 1 << 26; // how far past a damaged spot the next good record is looked for
const RESYNC_STEP: usize = 1 << 20;
const RESYNC_BLOCK: usize = 1 << 19;
const RESYNC_RECORD: usize = 1 << 20; // a record bigger than this is not a place to resume at
const MAX_WIRE: u64 = 1 << 24; // a wire length beyond this is damage, not a packet
const DAMAGED: u8 = 1; // mark bits
const LOGIN: u8 = 2;
const SELFSIGNED: u8 = 4;
const FRAGMENTED: u8 = 8;
const QUIC_PACKETS: u8 = 16; // datagrams of a QUIC flow that are looked at for its hellos
const MAX_QUIC: usize = 4096; // QUIC flows whose hellos are being put together at one time; then start over
const FRAG_MAX: usize = 1 << 16; // datagrams whose first fragment is remembered; then start over
const FRAG_WAIT: usize = 4096; // fragments that wait for the first one of their datagram
const FRAG_TIME: f64 = 60.0; // seconds a datagram's fragments may lie apart
const WAITING: u32 = 0xFFFF_FFFF; // in pkt_flow: not known yet
const STEP: usize = 1 << 20; // bytes fetched from the file at a time
const MEMO_MAX: usize = 1 << 16; // remembered handshake shapes; beyond this they are simply recomputed

const SERVER_PORTS: [u16; 128] = [
    20, 21, 22, 23, 25, 37, 43, 53, 67, 68, 69, 79, 80, 88, 102, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143,
    161, 162, 179, 389, 427, 443, 445, 464, 465, 500, 502, 512, 513, 514, 515, 520, 546, 547, 548, 554, 587, 631,
    636, 853, 873, 989, 990, 993, 995, 1080, 1194, 1433, 1521, 1645, 1646, 1701, 1723, 1812, 1813, 1883, 1900,
    1935, 2049, 2123, 2152, 2181, 2375, 2376, 2404, 3128, 3260, 3268, 3306, 3389, 3478, 3544, 3702, 4500, 4789,
    5060, 5061, 5222, 5228, 5246, 5247, 5353, 5355, 5432, 5672, 5683, 5900, 5938, 5985, 5986, 6081, 6379, 6443,
    6667, 6697, 6881, 8000, 8008, 8080, 8088, 8443, 8883, 8888, 9000, 9042, 9050, 9090, 9092, 9100, 9200, 9418,
    11211, 17500, 20000, 27017, 44818, 47808, 51820, 57621,
];

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

#[inline]
fn be16(b: &[u8], i: usize) -> usize {
    ((b[i] as usize) << 8) | b[i + 1] as usize
}

#[inline]
fn port_protocol(p: u8) -> bool {
    p == 6 || p == 17 || p == 33 || p == 132 || p == 136
}

/// Name of a frame that carries no IP packet we can use.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Label {
    S(&'static str),
    LinkType(u32),
    EtherType(u16),
}

impl Label {
    fn text(&self) -> String {
        match self {
            Label::S(s) => (*s).to_string(),
            Label::LinkType(lt) => format!("Link type {}", lt),
            Label::EtherType(et) => format!("EtherType 0x{:04x}", et),
        }
    }
}

fn ethertype_label(et: usize) -> Label {
    Label::S(match et {
        0x0806 => "ARP",
        0x8035 => "RARP",
        0x88CC => "LLDP",
        0x888E => "EAPOL",
        0x8863 => "PPPoE discovery",
        0x88E5 => "MACsec",
        0x88F7 => "PTP",
        0x8809 => "LACP",
        0x88A2 => "ATA over Ethernet",
        0x8899 => "Realtek RRCP",
        0x9000 => "Loopback test",
        0x88B5 => "Local experimental",
        0x88E1 => "HomePlug AV",
        0x893A => "IEEE 1905",
        0x2000 => "CDP",
        0x8100 => "VLAN",
        0x8847 => "MPLS",
        0x8864 => "PPPoE",
        0x88E7 => "PBB",
        0x6558 => "Ethernet in GRE",
        0x88BE | 0x22EB => "ERSPAN",
        0x880B => "PPP",
        _ if et < 0x0600 => "LLC",
        _ => return Label::EtherType(et as u16),
    })
}

struct Ip {
    proto: u8,
    fam: u8,
    src: [u8; 16],
    dst: [u8; 16],
    sport: [u8; 2],
    dport: [u8; 2],
    l4: usize,
    pend: usize,
    tcp: bool,
    ports: bool, // the ports were read from the packet
    vlan: u16,
    bad: bool,
    outer: bool, // it came through a tunnel between osrc and odst
    osrc: [u8; 17],
    odst: [u8; 17],
    tid: u32,    // id + 1 of the innermost tunnel that has one both directions share
    frag: bool,  // it is a fragment
    later: bool, // ... and not the first one of its datagram
    fat: usize,  // where the IP header of the fragment is
    fext: usize, // ... and its IPv6 fragment header (0: it is IPv4)
}

/// What names a fragmented datagram: family, addresses, protocol, id (IPv4 ones are shorter; zeros follow).
type Fk = [u8; 38];

fn frag_key(buf: &[u8], h: &Ip) -> Fk {
    let mut fk = [0u8; 38];
    let p = h.fat;
    if h.fext == 0 {
        fk[0] = 4;
        fk[1..9].copy_from_slice(&buf[p + 12..p + 20]);
        fk[9] = buf[p + 9];
        fk[10..12].copy_from_slice(&buf[p + 4..p + 6]);
    } else {
        fk[0] = 6;
        fk[1..33].copy_from_slice(&buf[p + 8..p + 40]);
        fk[33] = buf[h.fext];
        fk[34..38].copy_from_slice(&buf[h.fext + 4..h.fext + 8]);
    }
    fk
}

enum Hit {
    L2(Label),
    Ip(Ip),
}

const TRUNCATED: Hit = Hit::L2(Label::S("Truncated frame"));

/// One layer of what a packet was wrapped in.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    S(&'static str),
    N(&'static str, u32),
    Gtp(u32),
    L2tp(usize, usize),
}

fn tun_text(parts: &[Part]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        let _ = match part {
            Part::S(s) => out.write_str(s),
            Part::N(s, v) => write!(out, "{} {}", s, v),
            Part::Gtp(v) => write!(out, "gtp {:08x}", v),
            Part::L2tp(t, s) => write!(out, "l2tp {}.{}", t, s),
        };
    }
    out
}

/// What a tunnel header leads to: (ethertype, offset, name of the layer).
type Inner = Option<(usize, usize, Option<Part>)>;

/// 802.11 frame at w -> (ethertype, payload offset) or a label.
fn wlan(buf: &[u8], w: usize, end: usize) -> Result<(usize, usize), Label> {
    if end < w + 24 {
        return Err(Label::S("802.11 control"));
    }
    let fc0 = buf[w];
    let fc1 = buf[w + 1];
    if (fc0 >> 2) & 3 != 2 {
        return Err(Label::S("802.11 management"));
    }
    let sub = fc0 >> 4;
    if sub & 4 != 0 {
        return Err(Label::S("802.11 null data"));
    }
    if fc1 & 0x40 != 0 {
        return Err(Label::S("802.11 encrypted"));
    }
    let mut hl = 24;
    if fc1 & 3 == 3 {
        hl += 6;
    }
    if sub & 8 != 0 {
        hl += 2;
        if fc1 & 0x80 != 0 {
            hl += 4;
        }
    }
    let q = w + hl;
    if end < q + 8 || buf[q..q + 3] != [0xAA, 0xAA, 0x03] {
        return Err(Label::S("802.11 data"));
    }
    Ok((be16(buf, q + 6), q + 8))
}

fn eth_inner(buf: &[u8], q: usize, end: usize, part: Part) -> Inner {
    if end < q + 14 {
        return None;
    }
    Some((be16(buf, q + 12), q + 14, Some(part)))
}

fn ppp_inner(buf: &[u8], mut q: usize, end: usize, part: Part) -> Inner {
    if end >= q + 2 && buf[q] == 0xFF && buf[q + 1] == 0x03 {
        q += 2;
    }
    if end < q + 1 {
        return None;
    }
    let mut pp = buf[q] as usize;
    if pp & 1 != 0 {
        q += 1; // compressed protocol field
    } else {
        if end < q + 2 {
            return None;
        }
        pp = (pp << 8) | buf[q + 1] as usize;
        q += 2;
    }
    if pp == 0x21 {
        return Some((0x0800, q, Some(part)));
    }
    if pp == 0x57 {
        return Some((0x86DD, q, Some(part)));
    }
    None
}

/// IP protocol that carries frames.
fn ip_tunnel(proto: u8, fam: u8, buf: &[u8], l4: usize, end: usize) -> Inner {
    if proto == 4 {
        return Some((0x0800, l4, Some(Part::S(if fam == 4 { "ipip" } else { "4in6" }))));
    }
    if proto == 41 {
        return Some((0x86DD, l4, Some(Part::S(if fam == 4 { "6in4" } else { "6in6" }))));
    }
    if proto == 97 {
        if end < l4 + 2 || buf[l4] >> 4 != 3 {
            return None;
        }
        return eth_inner(buf, l4 + 2, end, Part::S("etherip"));
    }
    if proto == 137 {
        return if end >= l4 + 4 { Some((0x8847, l4, None)) } else { None };
    }
    if end < l4 + 4 {
        return None; // GRE
    }
    let g0 = buf[l4];
    let g1 = buf[l4 + 1];
    let gp = be16(buf, l4 + 2);
    if g1 & 7 == 0 {
        if g0 & 0x40 != 0 {
            return None;
        }
        let mut q = l4 + 4;
        if g0 & 0x80 != 0 {
            q += 4;
        }
        let mut part = Part::S("gre");
        if g0 & 0x20 != 0 {
            if end < q + 4 {
                return None;
            }
            part = Part::N("gre", u32::from_be_bytes([buf[q], buf[q + 1], buf[q + 2], buf[q + 3]]));
            q += 4;
        }
        if g0 & 0x10 != 0 {
            q += 4;
        }
        if gp == 0x0800 || gp == 0x86DD || gp == 0x8847 || gp == 0x8848 {
            return Some((gp, q, Some(part)));
        }
        if gp == 0x6558 {
            return eth_inner(buf, q, end, part);
        }
        if gp == 0x88BE {
            part = Part::S("erspan");
            if g0 & 0x10 != 0 {
                if end < q + 8 {
                    return None;
                }
                part = Part::N("erspan", (be16(buf, q + 2) & 0x3FF) as u32);
                q += 8;
            }
            return eth_inner(buf, q, end, part);
        }
        if gp == 0x22EB {
            if end < q + 12 {
                return None;
            }
            part = Part::N("erspan", (be16(buf, q + 2) & 0x3FF) as u32);
            return eth_inner(buf, q + if buf[q + 11] & 1 != 0 { 20 } else { 12 }, end, part);
        }
        if gp == 0x880B {
            return ppp_inner(buf, q, end, part);
        }
        return None;
    }
    if g1 & 7 == 1 && gp == 0x880B && g0 & 0x20 != 0 && g0 & 0x10 != 0 {
        return ppp_inner(buf, l4 + if g1 & 0x80 != 0 { 16 } else { 12 }, end, Part::S("pptp")); // PPTP
    }
    None
}

/// UDP payload at u on a tunnel port (`to`: it is the destination port).
fn udp_tunnel(k: u8, to: bool, buf: &[u8], u: usize, end: usize) -> Inner {
    let m = end - u;
    if k <= 3 {
        if !to || m < 8 {
            return None;
        }
        let vni = ((buf[u + 4] as u32) << 16) | ((buf[u + 5] as u32) << 8) | buf[u + 6] as u32;
        if k == 1 {
            // VXLAN
            return if buf[u] & 0x08 != 0 { eth_inner(buf, u + 8, end, Part::N("vxlan", vni)) } else { None };
        }
        if k == 2 {
            // VXLAN-GPE
            if buf[u] & 0x08 == 0 {
                return None;
            }
            return match buf[u + 3] {
                1 => Some((0x0800, u + 8, Some(Part::N("vxlan", vni)))),
                2 => Some((0x86DD, u + 8, Some(Part::N("vxlan", vni)))),
                3 => eth_inner(buf, u + 8, end, Part::N("vxlan", vni)),
                _ => None,
            };
        }
        if buf[u] >> 6 != 0 {
            return None; // Geneve
        }
        let q = u + 8 + (((buf[u] & 0x3F) as usize) << 2);
        let gp = be16(buf, u + 2);
        if gp == 0x6558 {
            return eth_inner(buf, q, end, Part::N("geneve", vni));
        }
        return if gp == 0x0800 || gp == 0x86DD { Some((gp, q, Some(Part::N("geneve", vni)))) } else { None };
    }
    if k == 4 {
        // GTP-U, a G-PDU
        if m < 8 {
            return None;
        }
        let f = buf[u];
        if f >> 5 != 1 || f & 0x10 == 0 || buf[u + 1] != 0xFF {
            return None;
        }
        let mut q = u + 8;
        if f & 7 != 0 {
            q += 4;
            if f & 4 != 0 {
                if q > end {
                    return None;
                }
                let mut nxt = buf[q - 1];
                while nxt != 0 {
                    if end < q + 4 {
                        return None;
                    }
                    let ln = (buf[q] as usize) << 2;
                    if ln == 0 || q + ln > end {
                        return None;
                    }
                    nxt = buf[q + ln - 1];
                    q += ln;
                }
            }
        }
        if q >= end {
            return None;
        }
        let v = buf[q] >> 4;
        if v != 4 && v != 6 {
            return None;
        }
        let teid = u32::from_be_bytes([buf[u + 4], buf[u + 5], buf[u + 6], buf[u + 7]]);
        return Some((if v == 4 { 0x0800 } else { 0x86DD }, q, Some(Part::Gtp(teid))));
    }
    if k == 5 {
        // Teredo: optional authentication and origin
        let mut q = u;
        for _ in 0..2 {
            if end < q + 4 || buf[q] != 0 {
                break;
            }
            if buf[q + 1] == 1 {
                q += 13 + buf[q + 2] as usize + buf[q + 3] as usize;
            } else if buf[q + 1] == 0 {
                q += 8;
            } else {
                break;
            }
        }
        return Some((0x86DD, q, Some(Part::S("teredo"))));
    }
    if k == 6 {
        // L2TPv2 data
        if m < 6 {
            return None;
        }
        let f = be16(buf, u);
        if f & 0x8000 != 0 || f & 0x000F != 2 {
            return None;
        }
        let mut q = u + 2;
        if f & 0x4000 != 0 {
            q += 2;
        }
        if end < q + 4 {
            return None;
        }
        let part = Part::L2tp(be16(buf, q), be16(buf, q + 2));
        q += 4;
        if f & 0x0800 != 0 {
            q += 4;
        }
        if f & 0x0200 != 0 {
            if end < q + 2 {
                return None;
            }
            q += 2 + be16(buf, q);
        }
        return ppp_inner(buf, q, end, part);
    }
    if k == 7 {
        // MPLS over UDP
        return if to && m >= 4 { Some((0x8847, u, None)) } else { None };
    }
    if m < 8 || buf[u] != 0 || buf[u + 3] & 0x80 != 0 {
        return None; // CAPWAP data, not DTLS, not a fragment
    }
    let q = u + (((buf[u + 1] >> 3) as usize) << 2);
    if buf[u + 2] & 1 != 0 {
        // native frame: only 802.11 is known
        if (buf[u + 2] >> 1) & 0x1F != 1 {
            return None;
        }
        return match wlan(buf, q, end) {
            Ok((et, p)) => Some((et, p, Some(Part::S("capwap")))),
            Err(_) => None,
        };
    }
    eth_inner(buf, q, end, Part::S("capwap"))
}

#[inline]
fn udp_tun_kind(port: usize) -> u8 {
    match port {
        4789 | 8472 => 1,
        4790 => 2,
        6081 => 3,
        2152 => 4,
        3544 => 5,
        1701 => 6,
        6635 => 7,
        5247 => 8,
        _ => 0,
    }
}

/// Link and network layers.  Every read is checked against `end`.  Tunnels are opened, so the
/// flow is the innermost one; the layers around it are left in `parts`.
fn dissect(buf: &[u8], off: usize, end: usize, lt: u32, mut snap: bool, parts: &mut Vec<Part>) -> Hit {
    parts.clear();
    let n = end - off;
    let mut et: usize;
    let mut p: usize;
    if lt == 1 {
        if n < 14 {
            return TRUNCATED;
        }
        et = be16(buf, off + 12);
        p = off + 14;
    } else if lt == 113 {
        if n < 16 {
            return TRUNCATED;
        }
        et = be16(buf, off + 14);
        p = off + 16;
    } else if lt == 276 {
        if n < 20 {
            return TRUNCATED;
        }
        et = be16(buf, off);
        p = off + 20;
    } else if lt == 12 || lt == 14 || lt == 101 || lt == 228 || lt == 229 {
        if n < 1 {
            return TRUNCATED;
        }
        let v = buf[off] >> 4;
        et = if v == 4 { 0x0800 } else if v == 6 { 0x86DD } else { 0 };
        p = off;
    } else if lt == 0 || lt == 108 {
        if n < 5 {
            return TRUNCATED;
        }
        let v = buf[off + 4] >> 4;
        et = if v == 4 { 0x0800 } else if v == 6 { 0x86DD } else { 0 };
        p = off + 4;
    } else if lt == 127 || lt == 105 {
        let mut w = off;
        if lt == 127 {
            if n < 4 {
                return TRUNCATED;
            }
            w = off + (buf[off + 2] as usize | ((buf[off + 3] as usize) << 8));
        }
        match wlan(buf, w, end) {
            Ok((e, q)) => {
                et = e;
                p = q;
            }
            Err(label) => return Hit::L2(label),
        }
    } else {
        return Hit::L2(Label::LinkType(lt));
    }

    let mut vlan: u16 = 0;
    let mut bad = false;
    let mut outer = false;
    let mut osrc = [0u8; 17];
    let mut odst = [0u8; 17];
    let mut depth = 0usize;
    let mut tid = 0u32;
    let mut frag = false;
    let mut later = false;
    let (mut fat, mut fext) = (0usize, 0usize);
    let mut proto: u8;
    let mut fam: u8;
    let mut pend: usize;
    let mut l4: usize;
    let mut first: bool;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    loop {
        while et != 0x0800 && et != 0x86DD {
            if et == 0x8100 || et == 0x88A8 || et == 0x9100 || et == 0x9200 {
                if end < p + 4 {
                    return TRUNCATED;
                }
                if vlan == 0 {
                    vlan = (be16(buf, p) & 0x0FFF) as u16;
                }
                et = be16(buf, p + 2);
                p += 4;
            } else if et == 0x8864 {
                if end < p + 8 {
                    return TRUNCATED;
                }
                let ppp = be16(buf, p + 6);
                p += 8;
                if ppp == 0x0021 {
                    et = 0x0800;
                } else if ppp == 0x0057 {
                    et = 0x86DD;
                } else {
                    return Hit::L2(Label::S("PPP control"));
                }
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("pppoe"));
                }
            } else if et == 0x8847 || et == 0x8848 {
                loop {
                    if end < p + 4 {
                        return TRUNCATED;
                    }
                    let bottom = buf[p + 2] & 1;
                    p += 4;
                    if bottom != 0 {
                        break;
                    }
                }
                let v = if p < end { buf[p] >> 4 } else { 0 };
                if v == 4 {
                    et = 0x0800;
                } else if v == 6 {
                    et = 0x86DD;
                } else {
                    return Hit::L2(Label::S("MPLS"));
                }
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("mpls"));
                }
            } else if et == 0x88E7 {
                // provider backbone: I-TAG, then the customer frame
                if end < p + 18 {
                    return TRUNCATED;
                }
                et = be16(buf, p + 16);
                p += 18;
                if parts.len() < TUNNEL_DEPTH {
                    parts.push(Part::S("pbb")); // the name stops growing, the walk goes on
                }
            } else {
                return Hit::L2(ethertype_label(et));
            }
        }

        let mf: bool;
        if et == 0x0800 {
            if end < p + 20 {
                return Hit::L2(Label::S("IPv4 truncated"));
            }
            let ihl = ((buf[p] & 15) as usize) << 2;
            if buf[p] >> 4 != 4 || ihl < 20 {
                return Hit::L2(Label::S("IPv4 malformed"));
            }
            proto = buf[p + 9];
            let tot = be16(buf, p + 2);
            if tot >= ihl && p + tot <= end {
                pend = p + tot;
            } else {
                pend = end;
                if tot != 0 && (tot < ihl || !snap) {
                    bad = true; // 0 is what segmentation offload leaves
                }
            }
            mf = buf[p + 6] & 0x20 != 0;
            first = ((((buf[p + 6] & 0x1F) as usize) << 8) | buf[p + 7] as usize) == 0;
            if (mf || !first) && !frag {
                // a fragment: addresses, protocol and id name its datagram
                frag = true;
                fat = p;
                later = !first;
            }
            l4 = p + ihl;
            src = [0u8; 16];
            dst = [0u8; 16];
            src[..4].copy_from_slice(&buf[p + 12..p + 16]);
            dst[..4].copy_from_slice(&buf[p + 16..p + 20]);
            fam = 4;
            if proto == 51 && first && end >= l4 + 12 {
                // authentication header
                let next = buf[l4];
                l4 += (buf[l4 + 1] as usize + 2) << 2;
                proto = next;
            }
        } else {
            if end < p + 40 {
                return Hit::L2(Label::S("IPv6 truncated"));
            }
            if buf[p] >> 4 != 6 {
                return Hit::L2(Label::S("IPv6 malformed"));
            }
            proto = buf[p + 6];
            let plen = be16(buf, p + 4);
            if plen != 0 && p + 40 + plen <= end {
                pend = p + 40 + plen;
            } else {
                pend = end;
                if plen != 0 && !snap {
                    bad = true;
                }
            }
            src.copy_from_slice(&buf[p + 8..p + 24]);
            dst.copy_from_slice(&buf[p + 24..p + 40]);
            l4 = p + 40;
            first = true;
            let mut more = false;
            for _ in 0..12 {
                if proto == 0 || proto == 43 || proto == 60 || proto == 135 || proto == 139 || proto == 140 {
                    if end < l4 + 8 {
                        break;
                    }
                    let next = buf[l4];
                    l4 += (buf[l4 + 1] as usize + 1) << 3;
                    proto = next;
                } else if proto == 44 {
                    if end < l4 + 8 {
                        break;
                    }
                    let fo = be16(buf, l4 + 2);
                    if fo >> 3 != 0 {
                        first = false;
                    }
                    if fo & 1 != 0 {
                        more = true;
                    }
                    if (fo >> 3 != 0 || fo & 1 != 0) && !frag {
                        frag = true;
                        fat = p;
                        fext = l4;
                        later = fo >> 3 != 0;
                    }
                    proto = buf[l4];
                    l4 += 8;
                } else if proto == 51 {
                    if end < l4 + 8 {
                        break;
                    }
                    let next = buf[l4];
                    l4 += (buf[l4 + 1] as usize + 2) << 2;
                    proto = next;
                } else {
                    break;
                }
            }
            mf = more;
            fam = 6;
        }
        if l4 > pend {
            pend = end;
        }

        // ---- something inside?
        if proto == 6 || !first {
            break;
        }
        let got: Inner;
        if proto == 17 {
            if end < l4 + 8 {
                break;
            }
            let ul = be16(buf, l4 + 4);
            if ul != 0 && (ul < 8 || (l4 + ul > pend && !snap && !mf)) {
                bad = true;
            }
            let mut k = udp_tun_kind(be16(buf, l4 + 2));
            let mut to = true;
            if k == 0 {
                k = udp_tun_kind(be16(buf, l4));
                to = false;
                if k == 0 {
                    break;
                }
            }
            if depth >= TUNNEL_DEPTH {
                break;
            }
            got = udp_tunnel(k, to, buf, l4 + 8, end);
        } else if proto == 4 || proto == 41 || proto == 47 || proto == 97 || proto == 137 {
            if depth >= TUNNEL_DEPTH {
                break;
            }
            got = ip_tunnel(proto, fam, buf, l4, end);
        } else {
            break;
        }
        let Some((et2, p2, part)) = got else { break };
        if mf {
            snap = true; // the first fragment of more: what is inside is cut short
        }
        if et2 == 0x0800 {
            // an inner header has to look like one
            if end < p2 + 20 || buf[p2] >> 4 != 4 || buf[p2] & 15 < 5 {
                break;
            }
            let tot = be16(buf, p2 + 2);
            if tot != 0 && !snap && (tot < 20 || tot > end - p2) {
                break;
            }
        } else if et2 == 0x86DD {
            if end < p2 + 40 || buf[p2] >> 4 != 6 {
                break;
            }
            if !snap && be16(buf, p2 + 4) > end - p2 - 40 {
                break;
            }
        }
        if !outer {
            outer = true;
            osrc[0] = fam;
            osrc[1..].copy_from_slice(&src);
            odst[0] = fam;
            odst[1..].copy_from_slice(&dst);
        }
        if let Some(part) = part {
            if let Part::N(kind, id) = part {
                if kind == "vxlan" || kind == "geneve" || kind == "gre" {
                    tid = id.saturating_add(1); // an id both directions share: part of the flow's key
                }
            }
            parts.push(part);
        }
        et = et2;
        p = p2;
        depth += 1;
    }

    let (mut sport, mut dport) = ([0u8; 2], [0u8; 2]);
    let ports = first && port_protocol(proto) && end >= l4 + 4;
    if ports {
        sport.copy_from_slice(&buf[l4..l4 + 2]);
        dport.copy_from_slice(&buf[l4 + 2..l4 + 4]);
    }
    let tcp = proto == 6 && first && end >= l4 + 20;
    Hit::Ip(Ip { proto, fam, src, dst, sport, dport, l4, pend, tcp, ports, vlan, bad, outer, osrc, odst, tid, frag, later, fat, fext })
}

/// Decoded DNS name, its labels joined by '.', into `out` -> position after the name.
fn dns_name(buf: &[u8], mut pos: usize, base: usize, end: usize, out: &mut Vec<u8>) -> Option<usize> {
    out.clear();
    let mut labels = 0;
    let mut nxt: Option<usize> = None;
    let (mut jumps, mut total) = (0, 0usize);
    loop {
        if pos >= end {
            return None;
        }
        let ln = buf[pos] as usize;
        if ln == 0 {
            pos += 1;
            break;
        }
        if ln & 0xC0 == 0xC0 {
            if pos + 1 >= end {
                return None;
            }
            if nxt.is_none() {
                nxt = Some(pos + 2);
            }
            pos = base + (((ln & 0x3F) << 8) | buf[pos + 1] as usize);
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        if ln & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if pos + ln > end {
            return None;
        }
        total += ln + 1;
        if total > 255 {
            return None;
        }
        if labels > 0 {
            out.push(b'.');
        }
        out.extend_from_slice(&buf[pos..pos + ln]);
        labels += 1;
        pos += ln;
    }
    Some(nxt.unwrap_or(pos))
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    if data.len() < needle.len() {
        return None;
    }
    (0..=data.len() - needle.len()).find(|&i| &data[i..i + needle.len()] == needle)
}

fn has(data: &[u8], needle: &[u8]) -> bool {
    find(data, needle).is_some()
}

/// A line of `data` starts with `start` (lower case), whatever its own case.  Not the first line.
fn line_starts(data: &[u8], start: &[u8]) -> bool {
    let mut from = 0;
    while let Some(i) = data[from..].iter().position(|&c| c == b'\n') {
        let at = from + i + 1;
        if data.len() >= at + start.len() && data[at..at + start.len()].eq_ignore_ascii_case(start) {
            return true;
        }
        from = at;
    }
    false
}

fn http_start(p: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] =
        [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
    METHODS.iter().any(|m| p.starts_with(m))
}

/// One flow.  What every packet touches comes first, so it sits in one cache line.
#[repr(C)]
struct Rec {
    pk: [u64; 2],
    by: [u64; 2],
    t0: f64,
    t1: f64,
    fl: [u8; 2],
    w: [u8; 2],
    syn: u8,
    first: u8,
    app: u8,
    proto: u8,
    mark: u8,
    log: u8,
    l2: bool,
    qn: u8, // datagrams of a QUIC flow still to be looked at
    plo: u16,
    phi: u16,
    tlsv: u16,
    vlan: u16,
    ip: [u32; 2],
    name: u32,
    ja3: u32,
    ja3s: u32,
    ja4: u32,
    ja4s: u32,
    ja4h: u32,
    ja4x: u32,
    ja4t: u32,
    ja4ts: u32,
    label: u32,
    tun: u32,
    ta: u32,
    tb: u32,
    tid: u32,
    ack: [u64; 2],
}

struct Stream {
    next: u32,
    data: Vec<u8>,
    kind: u8,
}

#[derive(Default)]
struct Ssh {
    hist: [Vec<(u32, u32)>; 2], // (payload length, packets), at most SSH_WINDOW packets in all
    n: [u64; 2],
    ack: [u64; 2],
    frozen: bool,
    kex: [Kex; 2],
}

/// MD5 of the name lists of a key exchange message, as a client's and as a server's.
type Kex = Option<Box<([u8; 16], [u8; 16])>>;

/// A fragment that came before the first one of its datagram.
struct Waiting {
    frame: usize,
    wlen: u64,
    ts: f64,
    ip: Ip,
    parts: Vec<Part>,
}

/// SSH bytes of one direction so far, from the banner on or from after it; true when the key
/// exchange was read or cannot be.
/// HASSH is the MD5 of four of its name lists; which four depends on who sent it, known at the end.
fn kexinit(s: &mut Ssh, d: usize, data: &[u8], banner: bool) -> bool {
    let n = data.len();
    let mut p = 0;
    if banner {
        let Some(at) = data.iter().position(|&c| c == b'\n') else { return n > 512 }; // the banner is one short line
        p = at + 1;
    }
    for _ in 0..4 {
        // ignore and debug messages may come first
        if n - p < 6 {
            return false;
        }
        let ln = u32::from_be_bytes([data[p], data[p + 1], data[p + 2], data[p + 3]]) as usize;
        if !(2..=35000).contains(&ln) {
            return true;
        }
        if n - p < 4 + ln {
            return false;
        }
        let kind = data[p + 5];
        let stop = (p + 4 + ln).saturating_sub(data[p + 4] as usize);
        if kind == 20 {
            let mut q = p + 22; // after the cookie
            let mut lists: [&[u8]; 8] = [&[]; 8];
            for list in lists.iter_mut() {
                if q + 4 > stop {
                    return true;
                }
                let k = u32::from_be_bytes([data[q], data[q + 1], data[q + 2], data[q + 3]]) as usize;
                q += 4;
                if q + k > stop {
                    return true;
                }
                *list = &data[q..q + k];
                q += k;
            }
            let join = |which: [usize; 4]| {
                let mut text = Vec::new();
                for (i, w) in which.iter().enumerate() {
                    if i > 0 {
                        text.push(b';');
                    }
                    text.extend_from_slice(lists[*w]);
                }
                hash::md5(&text)
            };
            s.kex[d] = Some(Box::new((join([0, 2, 4, 6]), join([0, 3, 5, 7]))));
            return true;
        }
        if kind != 2 && kind != 3 && kind != 4 {
            return true;
        }
        p += 4 + ln;
    }
    true
}

struct Scanner {
    max_flows: usize,
    flows: FxMap<[u8; 42], u32>,
    l2: HashMap<Label, u32>,
    recs: Vec<Rec>,
    labels: Vec<String>,
    ips: FxMap<[u8; 17], u32>,
    ip_list: Vec<[u8; 17]>,
    strings: FxMap<String, u32>,
    string_list: Vec<String>,
    memo_ch: FxMap<Vec<u8>, (u32, u32)>,
    memo_sh: FxMap<Vec<u8>, (u32, u32)>,
    memo_x: FxMap<Vec<u8>, (u32, bool)>,
    memo_t: FxMap<[u8; 43], u32>,
    memo_h: Vec<(Vec<u8>, String)>,
    scratch: Vec<u8>,
    parts: Vec<Part>,
    last_parts: Vec<Part>,
    last_tun: u32,
    last_ends: ([u8; 17], [u8; 17]),
    last_end_ids: (u32, u32),
    last_t: [u8; 43],
    last_t_id: u32,
    hs: Vec<u8>,
    qname: Vec<u8>,
    owner: Vec<u8>,
    text: String,
    damaged: u64,
    skipped: u64,
    path: String,
    aux: Option<File>,
    pkt_off: BufWriter<File>,
    pkt_flow: Vec<u32>,
    timeline: FxMap<i64, [u64; 2]>,
    tl_scale: f64,
    tl_key: i64,
    tl_cur: [u64; 2],
    tl_valid: bool,
    streams: FxMap<u64, Stream>,
    ssh: FxMap<u32, Ssh>,
    quics: FxMap<u32, Box<quic::Hello>>, // flow -> the hellos of its Initial packets, as far as they are known
    frags: FxMap<Fk, (u32, u8, f64)>, // datagram -> (flow, direction, time) of its first fragment
    wait: FxMap<Fk, (u64, Vec<Waiting>)>, // datagram -> its fragments that came before the first
    wait_order: VecDeque<(Fk, u64)>, // the datagrams of `wait`, oldest first (and some that left it)
    wait_serial: u64,
    waiting: usize,
    names: FxMap<[u8; 17], Vec<(String, u64)>>,
    queries: FxMap<String, u64>,
    nx: FxMap<String, u64>,
    overflow_packets: u64,
    warnings: Vec<String>,
    truncated: bool,
    linktypes: Vec<u32>,
    sections: Vec<(u64, bool)>,
    ifaces: Vec<(usize, u32, f64, f64)>,
    interfaces: Vec<String>,
    format: &'static str,
    snaplen: u32,
    app: Option<String>,
    os: Option<String>,
    hw: Option<String>,
    pcap: Option<(bool, bool, usize)>,
    bytes: u64,
    first_ts: Option<f64>,
    last_ts: Option<f64>,
    last_key: [u8; 42],
    last_fid: u32,
    last_valid: bool,
    size: u64,
}

impl Scanner {
    fn new(max_flows: usize, pkt_off: File, size: u64, path: &str) -> Scanner {
        let mut strings: FxMap<String, u32> = FxMap::default();
        strings.insert(String::new(), 0);
        Scanner {
            max_flows,
            flows: FxMap::default(),
            l2: HashMap::new(),
            recs: Vec::new(),
            labels: Vec::new(),
            ips: FxMap::default(),
            ip_list: vec![[0u8; 17]],
            strings,
            string_list: vec![String::new()],
            memo_ch: FxMap::default(),
            memo_sh: FxMap::default(),
            memo_x: FxMap::default(),
            memo_t: FxMap::default(),
            memo_h: Vec::new(),
            scratch: Vec::new(),
            parts: Vec::new(),
            last_parts: Vec::new(),
            last_tun: 0,
            last_ends: ([0u8; 17], [0u8; 17]), // family 0: no address is like it
            last_end_ids: (0, 0),
            last_t: [0xFF; 43], // an options length no header has
            last_t_id: 0,
            hs: Vec::new(),
            qname: Vec::new(),
            owner: Vec::new(),
            text: String::new(),
            damaged: 0,
            skipped: 0,
            path: path.to_string(),
            aux: None,
            pkt_off: BufWriter::with_capacity(1 << 20, pkt_off),
            pkt_flow: Vec::new(),
            timeline: FxMap::default(),
            tl_scale: 1000.0,
            tl_key: 0,
            tl_cur: [0, 0],
            tl_valid: false,
            streams: FxMap::default(),
            ssh: FxMap::default(),
            quics: FxMap::default(),
            frags: FxMap::default(),
            wait: FxMap::default(),
            wait_order: VecDeque::new(),
            wait_serial: 0,
            waiting: 0,
            names: FxMap::default(),
            queries: FxMap::default(),
            nx: FxMap::default(),
            overflow_packets: 0,
            warnings: Vec::new(),
            truncated: false,
            linktypes: Vec::new(),
            sections: Vec::new(),
            ifaces: Vec::new(),
            interfaces: Vec::new(),
            format: "",
            snaplen: 0,
            app: None,
            os: None,
            hw: None,
            pcap: None,
            bytes: 0,
            first_ts: None,
            last_ts: None,
            last_key: [0u8; 42],
            last_fid: 0,
            last_valid: false,
            size,
        }
    }

    fn sid(&mut self, s: &str) -> u32 {
        if let Some(i) = self.strings.get(s) {
            return *i;
        }
        let i = self.string_list.len() as u32;
        self.strings.insert(s.to_string(), i);
        self.string_list.push(s.to_string());
        i
    }

    fn ipid(&mut self, key: [u8; 17]) -> u32 {
        if let Some(i) = self.ips.get(&key) {
            return *i;
        }
        let i = self.ip_list.len() as u32;
        self.ips.insert(key, i);
        self.ip_list.push(key);
        i
    }

    fn new_rec(&mut self, ts: f64, d: u8) -> u32 {
        let fid = self.recs.len() as u32;
        self.recs.push(Rec {
            pk: [0; 2],
            by: [0; 2],
            t0: ts,
            t1: ts,
            fl: [0; 2],
            w: [0; 2],
            syn: 0,
            first: d,
            app: 0,
            proto: 0,
            mark: 0,
            log: 0,
            l2: false,
            qn: 0,
            plo: 0,
            phi: 0,
            tlsv: 0,
            vlan: 0,
            ip: [0; 2],
            name: 0,
            ja3: 0,
            ja3s: 0,
            ja4: 0,
            ja4s: 0,
            ja4h: 0,
            ja4x: 0,
            ja4t: 0,
            ja4ts: 0,
            label: 0,
            tun: 0,
            ta: 0,
            tb: 0,
            tid: 0,
            ack: [0; 2],
        });
        fid
    }

    /// What a new flow's first packet was wrapped in.
    fn tag(&mut self, fid: u32, h: &Ip, parts: &[Part]) {
        if h.vlan == 0 && parts.is_empty() && !h.outer {
            return;
        }
        // flows that follow each other tend to come through the same tunnel
        let tun = if parts.is_empty() {
            0
        } else if self.last_parts.as_slice() == parts {
            self.last_tun
        } else {
            let id = self.sid(&tun_text(parts));
            self.last_parts.clear();
            self.last_parts.extend_from_slice(parts);
            self.last_tun = id;
            id
        };
        let (ta, tb) = if !h.outer {
            (0, 0)
        } else if self.last_ends == (h.osrc, h.odst) {
            self.last_end_ids
        } else {
            let ids = (self.ipid(h.osrc), self.ipid(h.odst));
            self.last_ends = (h.osrc, h.odst);
            self.last_end_ids = ids;
            ids
        };
        let r = &mut self.recs[fid as usize];
        r.vlan = h.vlan;
        r.tun = tun;
        r.ta = ta;
        r.tb = tb;
        r.tid = h.tid;
    }

    /// The flow key: protocol, family, the lower address and port, the higher, the tunnel id.
    /// -> (key, the packet goes from the higher to the lower)
    fn key(h: &Ip) -> ([u8; 42], usize) {
        let mut key = [0u8; 42];
        key[0] = h.proto;
        key[1] = h.fam;
        let d = if (h.src, h.sport) <= (h.dst, h.dport) {
            key[2..18].copy_from_slice(&h.src);
            key[18..20].copy_from_slice(&h.sport);
            key[20..36].copy_from_slice(&h.dst);
            key[36..38].copy_from_slice(&h.dport);
            0
        } else {
            key[2..18].copy_from_slice(&h.dst);
            key[18..20].copy_from_slice(&h.dport);
            key[20..36].copy_from_slice(&h.src);
            key[36..38].copy_from_slice(&h.sport);
            1
        };
        key[38..].copy_from_slice(&h.tid.to_be_bytes()); // the same addresses in another tunnel are other hosts
        (key, d)
    }

    /// A flow for the addresses and ports of `h`, which is known not to have one.
    fn open(&mut self, key: [u8; 42], h: &Ip, parts: &[Part], ts: f64, d: usize) -> u32 {
        let mut a = [0u8; 17];
        a[0] = h.fam;
        a[1..].copy_from_slice(&h.src);
        let ia = self.ipid(a);
        a[1..].copy_from_slice(&h.dst);
        let ic = self.ipid(a);
        let fid = self.new_rec(ts, d as u8);
        let r = &mut self.recs[fid as usize];
        r.ip = if d == 1 { [ic, ia] } else { [ia, ic] };
        r.proto = h.proto;
        r.plo = ((key[18] as u16) << 8) | key[19] as u16;
        r.phi = ((key[36] as u16) << 8) | key[37] as u16;
        self.tag(fid, h, parts);
        self.flows.insert(key, fid);
        fid
    }

    /// The first fragment of this datagram is not coming: its other fragments are a flow without ports.
    fn give_up(&mut self, fk: &Fk) {
        let Some((_, w)) = self.wait.remove(fk) else { return };
        self.waiting -= w.len();
        for item in w {
            let h = &item.ip;
            let (key, mut d) = Scanner::key(h); // such a fragment has no ports
            let fid = match self.flows.get(&key) {
                Some(fid) => *fid,
                None if self.recs.len() >= self.max_flows => {
                    self.overflow_packets += 1;
                    d = 0;
                    self.l2_flow(Label::S("flow limit"), item.ts)
                }
                None => self.open(key, h, &item.parts, item.ts, d),
            };
            let r = &mut self.recs[fid as usize];
            r.pk[d] += 1;
            r.by[d] += item.wlen;
            if item.ts < r.t0 {
                r.t0 = item.ts;
            }
            if item.ts > r.t1 {
                r.t1 = item.ts;
            }
            r.mark |= if h.bad { FRAGMENTED | DAMAGED } else { FRAGMENTED };
            self.pkt_flow[item.frame] = fid;
        }
    }

    fn l2_flow(&mut self, label: Label, ts: f64) -> u32 {
        if let Some(fid) = self.l2.get(&label) {
            return *fid;
        }
        let fid = self.new_rec(ts, 0);
        let r = &mut self.recs[fid as usize];
        r.l2 = true;
        r.label = self.labels.len() as u32;
        self.labels.push(label.text());
        self.l2.insert(label, fid);
        fid
    }

    fn add_name(&mut self, ip: [u8; 17], name: String) {
        match self.names.get_mut(&ip) {
            None => {
                if self.names.len() < MAX_NAMED_IPS {
                    self.names.insert(ip, vec![(name, 1)]);
                }
            }
            Some(d) => {
                if let Some(e) = d.iter_mut().find(|e| e.0 == name) {
                    e.1 += 1;
                } else if d.len() < 8 {
                    d.push((name, 1));
                }
            }
        }
    }

    // -- timeline ---------------------------------------------------------------------------

    fn tl_flush(&mut self) {
        if self.tl_valid {
            let e = self.timeline.get_mut(&self.tl_key).expect("timeline bucket");
            e[0] += self.tl_cur[0];
            e[1] += self.tl_cur[1];
            self.tl_cur = [0, 0];
        }
    }

    #[inline]
    fn tl_add(&mut self, ts: f64, wlen: u64) {
        let x = (ts * self.tl_scale).floor();
        let k = if x > TL_LIMIT as f64 {
            TL_LIMIT
        } else if x < -(TL_LIMIT as f64) {
            -TL_LIMIT
        } else {
            x as i64
        };
        if self.tl_valid && k == self.tl_key {
            self.tl_cur[0] += 1;
            self.tl_cur[1] += wlen;
            return;
        }
        self.tl_flush();
        self.tl_key = k;
        if !self.timeline.contains_key(&k) {
            self.timeline.insert(k, [0, 0]);
            if self.timeline.len() > TIMELINE_MAX {
                self.coarsen();
                self.tl_key = k.div_euclid(10);
            }
        }
        self.tl_cur = [1, wlen];
        self.tl_valid = true;
    }

    fn coarsen(&mut self) {
        let old = std::mem::take(&mut self.timeline);
        for (k, v) in old {
            let e = self.timeline.entry(k.div_euclid(10)).or_insert([0, 0]);
            e[0] += v[0];
            e[1] += v[1];
        }
        self.tl_scale /= 10.0;
    }

    // -- one packet ---------------------------------------------------------------------------

    fn packet(&mut self, buf: &[u8], off: usize, end: usize, wlen: u64, ts: f64, lt: u32, file_off: u64) -> io::Result<()> {
        self.tl_add(ts, wlen);
        self.bytes += wlen;
        if self.first_ts.map_or(true, |v| ts < v) {
            self.first_ts = Some(ts);
        }
        if self.last_ts.map_or(true, |v| ts > v) {
            self.last_ts = Some(ts);
        }
        let snap = ((end - off) as u64) < wlen;
        let mut d = 0usize;
        let mut ip: Option<Ip> = None;
        let mut parts = std::mem::take(&mut self.parts);
        let hit = dissect(buf, off, end, lt, snap, &mut parts);
        let fid = match hit {
            Hit::L2(label) => self.l2_flow(label, ts),
            Hit::Ip(h) if h.later => {
                // A fragment that is not the first of its datagram has no ports: it goes where the first went.
                let fk = frag_key(buf, &h);
                match self.frags.get(&fk) {
                    Some(&(fid, dir, t)) if ts - t >= -FRAG_TIME && ts - t <= FRAG_TIME => {
                        d = dir as usize;
                        self.recs[fid as usize].mark |= if h.bad { FRAGMENTED | DAMAGED } else { FRAGMENTED };
                        fid
                    }
                    _ => {
                        // the first has not come yet: wait for it
                        if self.waiting >= FRAG_WAIT {
                            while let Some((fk, serial)) = self.wait_order.pop_front() {
                                if self.wait.get(&fk).map_or(false, |e| e.0 == serial) {
                                    self.give_up(&fk);
                                    break;
                                }
                            }
                        }
                        let item = Waiting { frame: self.pkt_flow.len(), wlen, ts, ip: h, parts: parts.clone() };
                        match self.wait.get_mut(&fk) {
                            Some(e) => e.1.push(item),
                            None => {
                                self.wait_serial += 1;
                                self.wait.insert(fk, (self.wait_serial, vec![item]));
                                if self.wait_order.len() > 2 * self.wait.len() + 1024 {
                                    let wait = &self.wait;
                                    self.wait_order.retain(|(fk, serial)| wait.get(fk).map_or(false, |e| e.0 == *serial));
                                }
                                self.wait_order.push_back((fk, self.wait_serial));
                            }
                        }
                        self.waiting += 1;
                        self.parts = parts;
                        self.pkt_off.write_all(&file_off.to_le_bytes())?;
                        self.pkt_flow.push(WAITING);
                        return Ok(());
                    }
                }
            }
            Hit::Ip(h) => {
                let (key, dir) = Scanner::key(&h);
                d = dir;
                let found = if self.last_valid && key == self.last_key {
                    Some(self.last_fid)
                } else {
                    self.flows.get(&key).copied()
                };
                let mut known = true;
                let fid = match found {
                    Some(mut fid) => {
                        // The same addresses and ports again: still the same conversation?  TCP
                        // starts a new one with a SYN once the old one was closed (FIN/RST) or
                        // went quiet; everything else after IDLE seconds of silence.
                        let r = &self.recs[fid as usize];
                        let again = if h.tcp {
                            let f = buf[h.l4 + 13];
                            f & 0x12 == 0x02 && ((r.fl[0] | r.fl[1]) & 0x05 != 0 || ts - r.t1 > IDLE)
                        } else {
                            ts - r.t1 > IDLE
                        };
                        if again && self.recs.len() < self.max_flows {
                            let (ip, proto, plo, phi) = (r.ip, r.proto, r.plo, r.phi);
                            fid = self.new_rec(ts, d as u8);
                            let n = &mut self.recs[fid as usize];
                            n.ip = ip;
                            n.proto = proto;
                            n.plo = plo;
                            n.phi = phi;
                            self.tag(fid, &h, &parts);
                            self.flows.insert(key, fid);
                        }
                        if h.bad {
                            self.recs[fid as usize].mark |= DAMAGED;
                        }
                        fid
                    }
                    None if self.recs.len() >= self.max_flows => {
                        self.overflow_packets += 1;
                        d = 0;
                        known = false;
                        self.l2_flow(Label::S("flow limit"), ts)
                    }
                    None => {
                        let fid = self.open(key, &h, &parts, ts, d);
                        if h.bad {
                            self.recs[fid as usize].mark |= DAMAGED;
                        }
                        fid
                    }
                };
                if h.frag {
                    // the first fragment: the others go where it went
                    self.recs[fid as usize].mark |= FRAGMENTED;
                    if self.frags.len() >= FRAG_MAX {
                        self.frags.clear();
                    }
                    let fk = frag_key(buf, &h);
                    self.frags.insert(fk, (fid, d as u8, ts));
                    if self.waiting != 0 {
                        if let Some((_, w)) = self.wait.remove(&fk) {
                            // ... and so do those that came before it
                            self.waiting -= w.len();
                            let r = &mut self.recs[fid as usize];
                            for item in w {
                                r.pk[d] += 1;
                                r.by[d] += item.wlen;
                                if item.ts < r.t0 {
                                    r.t0 = item.ts;
                                }
                                if item.ts > r.t1 {
                                    r.t1 = item.ts;
                                }
                                if item.ip.bad {
                                    r.mark |= DAMAGED;
                                }
                                self.pkt_flow[item.frame] = fid;
                            }
                        }
                    }
                }
                if known {
                    self.last_key = key;
                    self.last_fid = fid;
                    self.last_valid = true;
                    ip = Some(h);
                }
                fid
            }
        };
        self.parts = parts;
        let fi = fid as usize;
        {
            let r = &mut self.recs[fi];
            r.pk[d] += 1;
            r.by[d] += wlen;
            if ts < r.t0 {
                r.t0 = ts;
            }
            if ts > r.t1 {
                r.t1 = ts;
            }
        }
        self.pkt_off.write_all(&file_off.to_le_bytes())?;
        self.pkt_flow.push(fid);
        let Some(h) = ip else { return Ok(()) };
        let l4 = h.l4;
        if h.tcp {
            let flags = buf[l4 + 13];
            self.recs[fi].fl[d] |= flags;
            if flags & 0x02 != 0 {
                if flags & 0x10 == 0 {
                    self.recs[fi].syn |= 1 << d;
                    if self.recs[fi].ja4t == 0 {
                        self.recs[fi].ja4t = self.ja4t(buf, l4, end);
                    }
                } else if self.recs[fi].ja4ts == 0 {
                    self.recs[fi].ja4ts = self.ja4t(buf, l4, end);
                }
            }
            let pay = l4 + (((buf[l4 + 12] >> 4) as usize) << 2);
            let n = if pay >= l4 + 20 && pay <= h.pend {
                h.pend - pay
            } else {
                if pay < l4 + 20 || !snap {
                    self.recs[fi].mark |= DAMAGED;
                }
                0
            };
            if n > 0 {
                if self.recs[fi].w[d] != 2 {
                    let seq = u32::from_be_bytes([buf[l4 + 4], buf[l4 + 5], buf[l4 + 6], buf[l4 + 7]]);
                    let sp = ((h.sport[0] as usize) << 8) | h.sport[1] as usize;
                    let dp = ((h.dport[0] as usize) << 8) | h.dport[1] as usize;
                    self.payload(fi, d, buf, pay, h.pend, seq, sp, dp);
                }
                if self.recs[fi].log != 0 {
                    self.login(fi, buf, pay, h.pend);
                }
            } else {
                let r = &mut self.recs[fi];
                if flags == 0x10 && r.app != 3 && r.w[0] == 0 && r.w[1] == 0 {
                    r.ack[d] += 1;
                }
            }
            if self.recs[fi].app == 3 {
                if let Some(s) = self.ssh.get_mut(&fid) {
                    if !s.frozen {
                        if n > 0 {
                            match s.hist[d].iter_mut().find(|e| e.0 == n as u32) {
                                Some(e) => e.1 += 1,
                                None => s.hist[d].push((n as u32, 1)),
                            }
                            s.n[d] += 1;
                            if s.n[0] + s.n[1] >= SSH_WINDOW {
                                s.frozen = true;
                            }
                        } else if flags == 0x10 {
                            s.ack[d] += 1;
                        }
                    }
                }
            }
        } else if h.proto == 17 && end >= l4 + 8 && h.ports {
            let sp = ((h.sport[0] as usize) << 8) | h.sport[1] as usize;
            let dp = ((h.dport[0] as usize) << 8) | h.dport[1] as usize;
            let u = l4 + 8;
            if sp == 53 || dp == 53 {
                self.dns(fi, buf, u, h.pend, 0);
            } else if sp == 5353 || dp == 5353 {
                self.dns(fi, buf, u, h.pend, 1);
            } else if sp == 5355 || dp == 5355 {
                self.dns(fi, buf, u, h.pend, 2);
            } else if (sp == 67 || sp == 68) && (dp == 67 || dp == 68) {
                self.dhcp(fi, buf, u, h.pend);
            } else if self.recs[fi].w[d] == 0 {
                self.recs[fi].w[d] = 2;
                if sp == 137 || dp == 137 {
                    self.nbns(fi, buf, u, h.pend);
                } else if self.recs[fi].app == 0 && h.pend > u {
                    self.recs[fi].app = detect::udp(&buf[u..h.pend.min(u + detect::HEAD)], h.pend - u, sp, dp) as u8;
                    if self.recs[fi].app == detect::QUIC as u8 {
                        self.recs[fi].qn = QUIC_PACKETS;
                    }
                }
            }
            if self.recs[fi].qn != 0 {
                self.quic(fi, d, &buf[u..h.pend.max(u)]);
            }
        }
        Ok(())
    }

    /// A datagram of a QUIC flow: its Initial packets can be opened, and the hellos in them say who it is.
    fn quic(&mut self, fi: usize, d: usize, data: &[u8]) {
        self.recs[fi].qn -= 1;
        let fid = fi as u32;
        if !self.quics.contains_key(&fid) {
            if self.quics.len() >= MAX_QUIC {
                self.quics.clear();
            }
            self.quics.insert(fid, Box::new(quic::Hello::new()));
        }
        let q = self.quics.get_mut(&fid).expect("hello");
        let got = q.datagram(d, data);
        let done = q.done();
        for (who, body) in got {
            if who == 0 {
                if let Some(h) = fp::client_hello(&body) {
                    let (ja3, ja4) = self.hello_ids(&h, true);
                    let name = if h.sni.is_empty() { 0 } else { self.sid(&h.sni) };
                    let r = &mut self.recs[fi];
                    r.ja3 = ja3;
                    r.ja4 = ja4;
                    if name != 0 {
                        r.name = name;
                    }
                    r.tlsv = 0x0304;
                }
            } else if let Some(h) = fp::server_hello(&body) {
                let (ja3s, ja4s) = self.server_ids(&h, true);
                let r = &mut self.recs[fi];
                r.ja3s = ja3s;
                r.ja4s = ja4s;
                r.tlsv = 0x0304;
            }
        }
        if done {
            self.recs[fi].qn = 0;
        }
        if self.recs[fi].qn == 0 {
            self.quics.remove(&fid);
        }
    }

    /// String ids of (JA3, JA4) of a ClientHello; hellos of one shape are worked out once.
    fn hello_ids(&mut self, h: &fp::ClientHello, quic: bool) -> (u32, u32) {
        let mut key = std::mem::take(&mut self.scratch);
        h.key(quic, &mut key);
        let ids = match self.memo_ch.get(&key) {
            Some(ids) => *ids,
            None => {
                let (a, b) = h.prints(quic);
                let ids = (self.sid(&a), self.sid(&b));
                if self.memo_ch.len() < MEMO_MAX {
                    self.memo_ch.insert(key.clone(), ids);
                }
                ids
            }
        };
        self.scratch = key;
        ids
    }

    /// String ids of (JA3S, JA4S) of a ServerHello.
    fn server_ids(&mut self, h: &fp::ServerHello, quic: bool) -> (u32, u32) {
        let mut key = std::mem::take(&mut self.scratch);
        h.key(quic, &mut key);
        let ids = match self.memo_sh.get(&key) {
            Some(ids) => *ids,
            None => {
                let (a, b) = h.prints(quic);
                let ids = (self.sid(&a), self.sid(&b));
                if self.memo_sh.len() < MEMO_MAX {
                    self.memo_sh.insert(key.clone(), ids);
                }
                ids
            }
        };
        self.scratch = key;
        ids
    }

    /// String id of the JA4T / JA4TS of the TCP header at l4 (0 if there is none).
    /// The result depends only on the window and the option bytes, so it is remembered.
    fn ja4t(&mut self, buf: &[u8], l4: usize, end: usize) -> u32 {
        let stop = end.min(l4 + (((buf[l4 + 12] >> 4) as usize) << 2));
        let opts = if stop > l4 + 20 { &buf[l4 + 20..stop] } else { &buf[0..0] };
        let mut key = [0u8; 43];
        key[0] = opts.len() as u8;
        key[1] = buf[l4 + 14];
        key[2] = buf[l4 + 15];
        key[3..3 + opts.len()].copy_from_slice(opts);
        if key == self.last_t {
            return self.last_t_id;
        }
        let id = match self.memo_t.get(&key) {
            Some(id) => *id,
            None => {
                let t = fp::ja4t(buf, l4, end);
                let id = if t.is_empty() { 0 } else { self.sid(&t) };
                if self.memo_t.len() < MEMO_MAX {
                    self.memo_t.insert(key, id);
                }
                id
            }
        };
        self.last_t = key;
        self.last_t_id = id;
        id
    }

    // -- content ---------------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn payload(&mut self, fi: usize, d: usize, buf: &[u8], pay: usize, pend: usize, seq: u32, sp: usize, dp: usize) {
        let n = pend - pay;
        let sk = ((fi as u64) << 1) | d as u64;
        if self.recs[fi].w[d] == 0 {
            let c = buf[pay];
            let kind = if c == 0x16 && n >= 6 && buf[pay + 1] == 3 && (buf[pay + 5] == 1 || buf[pay + 5] == 2) {
                1
            } else if (65..=90).contains(&c) && http_start(&buf[pay..pend.min(pay + 8)]) {
                2
            } else {
                self.recs[fi].w[d] = 2;
                if n >= 4 && &buf[pay..pay + 4] == b"SSH-" {
                    let r = &mut self.recs[fi];
                    r.app = 3;
                    let ack = r.ack;
                    let s = self.ssh.entry(fi as u32).or_insert_with(|| Ssh { ack, ..Default::default() });
                    let data = &buf[pay..pend];
                    if data.iter().position(|&c| c == b'\n') == Some(n - 1) {
                        self.recs[fi].w[d] = 3; // the banner and no more: the key exchange comes next
                        return;
                    }
                    // ... or follows at once, or the banner is not whole
                    if !kexinit(s, d, data, true) && n <= STREAM_CAP {
                        if self.streams.len() >= MAX_STREAMS {
                            self.streams.clear(); // full of what never ended: start over
                        }
                        self.streams.insert(sk, Stream { next: seq.wrapping_add(n as u32), data: data.to_vec(), kind: 3 });
                        self.recs[fi].w[d] = 1;
                    }
                    return;
                }
                if (sp == 53 || dp == 53) && n >= 14 && (((c as usize) << 8) | buf[pay + 1] as usize) == n - 2 {
                    self.dns(fi, buf, pay + 2, pend, 0); // DNS over TCP
                    if self.recs[fi].app != 0 {
                        return; // (if not, it only looked like it)
                    }
                }
                let a = detect::tcp(&buf[pay..pend.min(pay + detect::HEAD)], n, sp, dp);
                if a != 0 {
                    let r = &mut self.recs[fi];
                    if a & detect::LOGIN != 0 {
                        r.mark |= LOGIN;
                    }
                    let a = (a & 0xFF) as u8;
                    // a mail or FTP greeting can be either until the client speaks
                    if r.app == 0 || ((a == 5 || a == 6) && (r.app == 5 || r.app == 6)) {
                        r.app = a;
                        if (5..=8).contains(&a) {
                            r.log = LOGIN_WINDOW;
                        }
                    }
                }
                return;
            };
            if self.streams.len() >= MAX_STREAMS {
                self.streams.clear();
            }
            // most of the time the first segment says it all: look at it where it lies
            let data = &buf[pay..pend];
            let done = if kind == 1 { self.tls(fi, data) } else { self.http(fi, data) };
            if done || n > STREAM_CAP {
                self.recs[fi].w[d] = 2;
            } else {
                self.streams.insert(sk, Stream { next: seq.wrapping_add(n as u32), data: data.to_vec(), kind });
                self.recs[fi].w[d] = 1;
            }
            return;
        } else if self.recs[fi].w[d] == 3 {
            // an SSH banner went before
            let data = &buf[pay..pend];
            if data.starts_with(b"SSH-") {
                return; // ... and comes again
            }
            self.recs[fi].w[d] = 2;
            if !kexinit(self.ssh.get_mut(&(fi as u32)).expect("ssh"), d, data, false) && n <= STREAM_CAP {
                if self.streams.len() >= MAX_STREAMS {
                    self.streams.clear();
                }
                self.streams.insert(sk, Stream { next: seq.wrapping_add(n as u32), data: data.to_vec(), kind: 4 });
                self.recs[fi].w[d] = 1;
            }
            return;
        } else {
            match self.streams.get_mut(&sk) {
                None => {
                    self.recs[fi].w[d] = 2;
                    return;
                }
                Some(st) => {
                    let diff = seq.wrapping_sub(st.next);
                    if diff == 0 {
                        st.data.extend_from_slice(&buf[pay..pend]);
                        st.next = seq.wrapping_add(n as u32);
                    } else if diff >= 0x8000_0000 {
                        return; // retransmission
                    } else {
                        self.streams.remove(&sk); // hole: give up
                        self.recs[fi].w[d] = 2;
                        return;
                    }
                }
            }
        }
        let st = self.streams.remove(&sk).expect("stream");
        let done = if st.kind >= 3 {
            kexinit(self.ssh.get_mut(&(fi as u32)).expect("ssh"), d, &st.data, st.kind == 3)
        } else if st.kind == 1 {
            self.tls(fi, &st.data)
        } else {
            self.http(fi, &st.data)
        };
        if done || st.data.len() > STREAM_CAP {
            self.recs[fi].w[d] = 2;
        } else {
            self.streams.insert(sk, st);
        }
    }

    /// Feed the bytes seen so far; true when nothing more is wanted.
    fn tls(&mut self, fi: usize, data: &[u8]) -> bool {
        let mut hs = std::mem::take(&mut self.hs);
        let done = self.tls_walk(fi, data, &mut hs);
        self.hs = hs;
        done
    }

    fn tls_walk(&mut self, fi: usize, data: &[u8], hs: &mut Vec<u8>) -> bool {
        hs.clear();
        let n = data.len();
        let mut p = 0;
        let mut more = true;
        while n - p >= 5 {
            if data[p] != 22 || data[p + 1] != 3 {
                more = false;
                break;
            }
            let rl = be16(data, p + 3);
            if rl > 16640 {
                more = false;
                break;
            }
            if n - p - 5 < rl {
                hs.extend_from_slice(&data[p + 5..n]);
                break;
            }
            hs.extend_from_slice(&data[p + 5..p + 5 + rl]);
            p += 5 + rl;
        }
        let hs: &[u8] = hs;
        let mut q = 0;
        let m = hs.len();
        while q + 4 <= m {
            let t = hs[q];
            let ln = ((hs[q + 1] as usize) << 16) | ((hs[q + 2] as usize) << 8) | hs[q + 3] as usize;
            if q + 4 + ln > m {
                break;
            }
            let body = &hs[q + 4..q + 4 + ln];
            q += 4 + ln;
            if t == 1 {
                if let Some(h) = fp::client_hello(body) {
                    let (ja3, ja4) = self.hello_ids(&h, false);
                    let name = if h.sni.is_empty() { 0 } else { self.sid(&h.sni) };
                    let r = &mut self.recs[fi];
                    r.ja3 = ja3;
                    r.ja4 = ja4;
                    if name != 0 {
                        r.name = name;
                    }
                    r.app = 1;
                }
                return true;
            }
            if t == 2 {
                let Some(h) = fp::server_hello(body) else { return true };
                let (ja3s, ja4s) = self.server_ids(&h, false);
                let r = &mut self.recs[fi];
                r.ja3s = ja3s;
                r.ja4s = ja4s;
                r.tlsv = h.version;
                r.app = 1;
                if h.version == 0x0304 {
                    return true;
                }
            } else if t == 11 {
                if ln >= 6 {
                    let cl = ((body[3] as usize) << 16) | ((body[4] as usize) << 8) | body[5] as usize;
                    if cl != 0 && 6 + cl <= ln {
                        let der = &body[6..6 + cl];
                        let (id, own) = match self.memo_x.get(der) {
                            Some(got) => *got,
                            None => {
                                let (x, own) = fp::ja4x(der);
                                let id = if x.is_empty() { 0 } else { self.sid(&x) };
                                if self.memo_x.len() < 4096 && der.len() <= 16384 {
                                    self.memo_x.insert(der.to_vec(), (id, own));
                                }
                                (id, own)
                            }
                        };
                        if id != 0 {
                            self.recs[fi].ja4x = id;
                        }
                        if own {
                            self.recs[fi].mark |= SELFSIGNED;
                        }
                    }
                }
                return true;
            } else if t == 14 {
                return true;
            }
        }
        !more
    }

    fn http(&mut self, fi: usize, data: &[u8]) -> bool {
        let Some(i) = find(data, b"\r\n\r\n") else { return data.len() > HTTP_CAP };
        let e = find(data, b"\r\n").unwrap_or(i);
        let rtsp = e >= 9 && &data[e - 9..e] == b" RTSP/1.0";
        if rtsp || (e >= 8 && &data[e - 8..e] == b" SIP/2.0") {
            if self.recs[fi].app == 0 {
                self.recs[fi].app = if rtsp { detect::RTSP } else { detect::SIP } as u8;
            }
            return true;
        }
        if let Some(h) = fp::http_request(&data[..i], &mut self.memo_h) {
            let id = self.sid(&h.ja4h);
            self.recs[fi].ja4h = id;
            if !h.host.is_empty() && self.recs[fi].name == 0 {
                self.recs[fi].name = self.sid(&h.host);
            }
            if self.recs[fi].app == 0 {
                self.recs[fi].app = 2;
            }
            if line_starts(&data[..i], b"authorization: basic ") || line_starts(&data[..i], b"proxy-authorization: basic ") {
                self.recs[fi].mark |= LOGIN;
            }
        }
        true
    }

    /// A password sent in the clear by a mail or FTP client.
    fn login(&mut self, fi: usize, buf: &[u8], pay: usize, pend: usize) {
        let r = &mut self.recs[fi];
        r.log -= 1;
        let head = buf[pay..pend.min(pay + 64)].to_ascii_uppercase();
        let hit = if r.app == 6 || r.app == 7 {
            head.starts_with(b"PASS ")
        } else if r.app == 5 {
            head.starts_with(b"AUTH PLAIN") || head.starts_with(b"AUTH LOGIN")
        } else if r.app == 8 {
            has(&head, b" LOGIN ") || has(&head, b" AUTHENTICATE PLAIN") || has(&head, b" AUTHENTICATE LOGIN")
        } else {
            r.log = 0; // it became something else, TLS for one
            return;
        };
        if hit {
            r.mark |= LOGIN;
            r.log = 0;
        }
    }

    /// mode 0: DNS, 1: mDNS, 2: LLMNR.
    fn dns(&mut self, fi: usize, buf: &[u8], p: usize, end: usize, mode: u8) {
        let mut qname = std::mem::take(&mut self.qname);
        let mut owner = std::mem::take(&mut self.owner);
        let mut text = std::mem::take(&mut self.text);
        self.dns_walk(fi, buf, p, end, mode, &mut qname, &mut owner, &mut text);
        self.qname = qname;
        self.owner = owner;
        self.text = text;
    }

    #[allow(clippy::too_many_arguments)]
    fn dns_walk(
        &mut self,
        fi: usize,
        buf: &[u8],
        p: usize,
        end: usize,
        mode: u8,
        qname: &mut Vec<u8>, // the first question, lower case; empty for none
        owner: &mut Vec<u8>,
        text: &mut String,
    ) {
        let mdns = mode == 1;
        if end < p + 12 {
            return;
        }
        let flags = be16(buf, p + 2);
        let qd = be16(buf, p + 4);
        let mut an = be16(buf, p + 6);
        if flags & 0x7800 != 0 || qd > 16 {
            return;
        }
        if mdns {
            an += be16(buf, p + 8) + be16(buf, p + 10);
        }
        let mut pos = p + 12;
        qname.clear();
        for i in 0..qd {
            let Some(next) = dns_name(buf, pos, p, end, owner) else { return };
            pos = next;
            if pos + 4 > end {
                return;
            }
            pos += 4;
            if i == 0 && !owner.is_empty() {
                qname.extend(owner.iter().map(|c| c.to_ascii_lowercase()));
            }
        }
        self.recs[fi].app = if mode == 0 {
            4
        } else if mdns {
            detect::MDNS as u8
        } else {
            detect::LLMNR as u8
        };
        text.clear();
        text.extend(qname.iter().map(|&c| if (0x21..=0x7E).contains(&c) { c as char } else { '?' }));
        if !text.is_empty() && self.recs[fi].name == 0 {
            self.recs[fi].name = self.sid(text);
        }
        if flags & 0x8000 == 0 {
            if !text.is_empty() && mode == 0 {
                if let Some(v) = self.queries.get_mut(text.as_str()) {
                    *v += 1;
                } else if self.queries.len() < MAX_DNS_NAMES {
                    self.queries.insert(text.clone(), 1);
                }
            }
            return;
        }
        if flags & 0x000F == 3 && !text.is_empty() && mode == 0 {
            if let Some(v) = self.nx.get_mut(text.as_str()) {
                *v += 1;
            } else if self.nx.len() < MAX_DNS_NAMES {
                self.nx.insert(text.clone(), 1);
            }
            return;
        }
        if an > 64 {
            an = 64;
        }
        for _ in 0..an {
            let Some(next) = dns_name(buf, pos, p, end, owner) else { return };
            pos = next;
            if pos + 10 > end {
                return;
            }
            let rtype = be16(buf, pos);
            let rdlen = be16(buf, pos + 8);
            pos += 10;
            if pos + rdlen > end {
                return;
            }
            if (rtype == 1 && rdlen == 4) || (rtype == 28 && rdlen == 16) {
                let label: &[u8] = if mdns || qname.is_empty() { owner } else { qname };
                let name = if label.is_empty() { String::new() } else { fp::hostname(label) };
                if !name.is_empty() {
                    let mut key = [0u8; 17];
                    key[0] = if rdlen == 4 { 4 } else { 6 };
                    key[1..1 + rdlen].copy_from_slice(&buf[pos..pos + rdlen]);
                    self.add_name(key, name);
                }
            }
            pos += rdlen;
        }
    }

    /// NetBIOS name service: the name asked for becomes the flow's name.
    fn nbns(&mut self, fi: usize, buf: &[u8], p: usize, end: usize) {
        self.recs[fi].app = detect::NBNS as u8;
        if self.recs[fi].name != 0 || end < p + 12 + 34 || buf[p + 12] != 32 || be16(buf, p + 4) == 0 {
            return;
        }
        let mut raw = [0u8; 15];
        let q = p + 13;
        for (i, out) in raw.iter_mut().enumerate() {
            let hi = buf[q + 2 * i].wrapping_sub(0x41);
            let lo = buf[q + 2 * i + 1].wrapping_sub(0x41);
            if hi > 15 || lo > 15 {
                return;
            }
            *out = (hi << 4) | lo;
        }
        let mut len = 15;
        while len > 0 && (raw[len - 1] == b' ' || raw[len - 1] == 0) {
            len -= 1;
        }
        if len > 0 {
            self.recs[fi].name = self.sid(&fp::printable(&raw[..len]));
        }
    }

    /// The host name a DHCP client gives is a name for its address.
    fn dhcp(&mut self, fi: usize, buf: &[u8], p: usize, end: usize) {
        if end < p + 240 || buf[p + 236..p + 240] != [0x63, 0x82, 0x53, 0x63] {
            return;
        }
        self.recs[fi].app = detect::DHCP as u8;
        let mut ip = [buf[p + 12], buf[p + 13], buf[p + 14], buf[p + 15]]; // the address the client already has
        let mut name: &[u8] = &[];
        let mut q = p + 240;
        while q + 2 <= end {
            let code = buf[q];
            if code == 255 {
                break;
            }
            if code == 0 {
                q += 1;
                continue;
            }
            let ln = buf[q + 1] as usize;
            q += 2;
            if q + ln > end {
                break;
            }
            if code == 12 {
                name = &buf[q..q + ln];
            } else if code == 50 && ln == 4 {
                ip.copy_from_slice(&buf[q..q + 4]); // or the one it asks for
            }
            q += ln;
        }
        if buf[p] == 1 && !name.is_empty() && ip != [0, 0, 0, 0] {
            let host = fp::hostname(rstrip0(name));
            if !host.is_empty() {
                let mut key = [0u8; 17];
                key[0] = 4;
                key[1..5].copy_from_slice(&ip);
                self.add_name(key, host);
            }
        }
    }

    // -- files -------------------------------------------------------------------------------------

    fn tick(&self, done: u64) {
        let out = io::stdout();
        let mut lock = out.lock();
        let _ = writeln!(lock, "P {} {} {}", done, self.size, self.pkt_flow.len());
        let _ = lock.flush();
    }

    /// Classic pcap.  `n`, `base` and `pos` follow the Python reader's 16 MiB buffers exactly
    /// (they decide where a damaged record is noticed); the bytes come through `win`.
    fn read_pcap(&mut self, win: &mut Window, head: &[u8]) -> io::Result<()> {
        let magic = &head[..4];
        let le = magic == [0xd4, 0xc3, 0xb2, 0xa1] || magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0x34, 0xcd, 0xb2, 0xa1];
        let nanos = magic == [0x4d, 0x3c, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0x3c, 0x4d];
        let hdr: u64 = if magic == [0x34, 0xcd, 0xb2, 0xa1] || magic == [0xa1, 0xb2, 0xcd, 0x34] { 24 } else { 16 };
        let snaplen = rd32(head, 16, le);
        let mut lt = rd32(head, 20, le) & 0x0FFF_FFFF;
        if lt > 0xFFFF {
            lt &= 0xFFFF;
        }
        self.format = "pcap";
        self.snaplen = snaplen;
        self.pcap = Some((le, nanos, hdr as usize));
        self.linktypes.push(lt);
        let scale = if nanos { 1e-9 } else { 1e-6 };
        let max_incl = (if (snaplen as u64) < (1 << 28) { snaplen as u64 } else { 0 }).max(MAX_PACKET);
        let size = self.size;
        let mut base: u64 = 24;
        let mut n: u64 = (CHUNK as u64).min(size - 24);
        let mut pos: u64 = 0;
        loop {
            let mut bad = false;
            while pos + hdr <= n {
                let h = win.get(base + pos, base + pos + 16)?;
                let sec = rd32(h, 0, le);
                let frac = rd32(h, 4, le);
                let incl = rd32(h, 8, le) as u64;
                let wlen = rd32(h, 12, le) as u64;
                let end = pos + hdr + incl;
                if end > n {
                    bad = incl > max_incl;
                    break;
                }
                if wlen > MAX_WIRE || (incl == 0 && sec == 0 && wlen == 0) {
                    bad = true; // misread header, or zero fill
                    break;
                }
                let ts = sec as f64 + frac as f64 * scale;
                let rec = win.get(base + pos, base + end)?;
                self.packet(rec, hdr as usize, rec.len(), wlen.max(incl), ts, lt, base + pos)?;
                pos = end;
            }
            if bad {
                let at = base + pos;
                let Some(found) = self.resync_pcap(at, le, hdr as usize, max_incl as usize, nanos)? else {
                    self.truncated = true;
                    self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                    break;
                };
                self.damaged += 1;
                self.skipped += found - at;
                base = found;
                pos = 0;
                n = (CHUNK as u64).min(size - found);
                continue;
            }
            self.tick(base + pos);
            let more = (CHUNK as u64).min(size - (base + n));
            if more == 0 {
                if n - pos >= hdr {
                    // the last packet lost its end: keep what is there
                    let h = win.get(base + pos, base + pos + 16)?;
                    let sec = rd32(h, 0, le);
                    let frac = rd32(h, 4, le);
                    let incl = rd32(h, 8, le) as u64;
                    let wlen = rd32(h, 12, le) as u64;
                    if wlen <= MAX_WIRE {
                        let ts = sec as f64 + frac as f64 * scale;
                        let rec = win.get(base + pos, base + n)?;
                        self.packet(rec, hdr as usize, rec.len(), wlen.max(incl), ts, lt, base + pos)?;
                    }
                }
                if n - pos > 0 {
                    self.truncated = true;
                    self.warnings.push("cut off mid-packet".to_string());
                }
                break;
            }
            n = n - pos + more;
            base += pos;
            pos = 0;
        }
        Ok(())
    }

    /// Bytes [lo, lo + count) of the file (fewer at its end), read apart from the main window.
    fn read_at(&mut self, lo: u64, count: usize, out: &mut Vec<u8>) -> io::Result<()> {
        if self.aux.is_none() {
            self.aux = Some(File::open(&self.path)?);
        }
        let f = self.aux.as_mut().expect("aux file");
        f.seek(SeekFrom::Start(lo))?;
        out.clear();
        f.take(count as u64).read_to_end(out)?;
        Ok(())
    }

    /// Offset of the first record after `at` that is followed by two more sane ones.
    fn resync_pcap(&mut self, at: u64, le: bool, hdr: usize, max_incl: usize, nanos: bool) -> io::Result<Option<u64>> {
        let frac_max: u32 = if nanos { 1_000_000_000 } else { 1_000_000 };
        let cap = max_incl.min(RESYNC_RECORD);
        let slack = 3 * hdr + 2 * cap;
        // -> (offset after the record, its seconds)
        let sane = |win: &[u8], p: usize, reference: Option<i64>| -> Option<(usize, i64)> {
            let sec = rd32(win, p, le) as i64;
            let fr = rd32(win, p + 4, le);
            let incl = rd32(win, p + 8, le) as usize;
            let wlen = rd32(win, p + 12, le) as usize;
            if incl == 0 || incl > cap || wlen < incl || wlen > cap || fr >= frac_max {
                return None;
            }
            if let Some(r) = reference {
                if sec < r - 3600 || sec > r + 2_592_000 {
                    return None;
                }
            }
            Some((p + hdr + incl, sec))
        };
        let size = self.size;
        let mut lo = at + 1;
        let stop = size.min(at + 1 + RESYNC_SPAN);
        let mut win: Vec<u8> = Vec::new();
        while lo < stop {
            self.read_at(lo, RESYNC_STEP + slack, &mut win)?;
            let m = win.len();
            let limit = ((stop - lo) as usize).min(RESYNC_STEP).min((m + 1).saturating_sub(hdr));
            'spot: for p in 0..limit {
                let Some((mut q, mut reference)) = sane(&win, p, None) else { continue };
                for _ in 0..2 {
                    // two more records, or the end of the file
                    if lo + q as u64 == size {
                        break;
                    }
                    if q + hdr > m {
                        continue 'spot;
                    }
                    match sane(&win, q, Some(reference)) {
                        Some(next) => (q, reference) = next,
                        None => continue 'spot,
                    }
                }
                return Ok(Some(lo + p as u64));
            }
            lo += RESYNC_STEP as u64;
        }
        Ok(None)
    }

    /// Offset of the first block after `at` that is followed by another sane one.
    fn resync_pcapng(&mut self, at: u64, le: bool) -> io::Result<Option<u64>> {
        // -> (end of the block, byte order after it)
        fn sane(win: &[u8], p: usize, m: usize, mut le: bool) -> Option<(usize, bool)> {
            if p + 12 > m {
                return None;
            }
            let mut low = 12;
            if win[p..p + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
                if win[p + 8..p + 12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                    le = true;
                } else if win[p + 8..p + 12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                    le = false;
                } else {
                    return None;
                }
                low = 28;
            } else if !matches!(rd32(win, p, le), 1 | 2 | 3 | 4 | 5 | 6 | 10) {
                return None;
            }
            let blen = rd32(win, p + 4, le) as usize;
            if blen < low || blen & 3 != 0 || blen > RESYNC_BLOCK || p + blen > m || win[p + blen - 4..p + blen] != win[p + 4..p + 8] {
                return None;
            }
            Some((p + blen, le))
        }
        let slack = 2 * RESYNC_BLOCK + 16;
        let size = self.size;
        let mut lo = at + 1;
        let stop = size.min(at + 1 + RESYNC_SPAN);
        let mut win: Vec<u8> = Vec::new();
        while lo < stop {
            self.read_at(lo, RESYNC_STEP + slack, &mut win)?;
            let m = win.len();
            let limit = ((stop - lo) as usize).min(RESYNC_STEP).min(m);
            for p in 0..limit {
                if let Some((q, order)) = sane(&win, p, m, le) {
                    if lo + q as u64 == size || sane(&win, q, m, order).is_some() {
                        return Ok(Some(lo + p as u64));
                    }
                }
            }
            lo += RESYNC_STEP as u64;
        }
        Ok(None)
    }

    /// pcapng.  `avail`, `base`, `pos`, `need` and `fin` follow the Python reader exactly.
    fn read_pcapng(&mut self, win: &mut Window, head_len: u64) -> io::Result<()> {
        self.format = "pcapng";
        let size = self.size;
        let mut le = true;
        let mut cur: Vec<(u32, f64, f64)> = Vec::new();
        let mut base: u64 = 0;
        let mut pos: u64 = 0;
        let mut avail: u64 = head_len + (CHUNK as u64).min(size - head_len);
        let mut need: u64 = 28;
        let mut fin = false;
        let mut ts: Option<f64> = None;
        let mut problem = false;
        loop {
            while avail - pos >= need {
                // The first 28 bytes of the block.  Python pads its last buffer with zeros, so
                // whatever lies past the end of the file reads as zero here too.
                let mut h = [0u8; 28];
                let have = 28.min(avail - pos);
                h[..have as usize].copy_from_slice(win.get(base + pos, base + pos + have)?);
                let btype = rd32(&h, 0, le);
                let mut blen = rd32(&h, 4, le) as u64;
                if btype == 0x0A0D_0D0A {
                    let e = if h[8..12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                        true
                    } else if h[8..12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                        false
                    } else {
                        problem = true;
                        break;
                    };
                    blen = rd32(&h, 4, e) as u64;
                    if blen < 28 || blen & 3 != 0 || blen > MAX_BLOCK {
                        problem = true;
                        break;
                    }
                    if pos + blen > avail {
                        break;
                    }
                    let blk = win.get(base + pos, base + pos + blen)?;
                    if blk[blen as usize - 4..] != blk[4..8] {
                        problem = true;
                        break;
                    }
                    le = e;
                    cur.clear();
                    self.sections.push((base + pos, le));
                    for (code, val) in options(blk, 24, blen as usize - 4, le) {
                        if code == 2 || code == 3 || code == 4 {
                            let text = fp::printable(rstrip0(val)).replace('?', " ").trim_matches(' ').to_string();
                            match code {
                                2 => self.hw = Some(text),
                                3 => self.os = Some(text),
                                _ => self.app = Some(text),
                            }
                        }
                    }
                    pos += blen;
                    continue;
                }
                if blen < 12 || blen & 3 != 0 || blen > MAX_BLOCK {
                    problem = true;
                    break;
                }
                if pos + blen > avail {
                    break;
                }
                let block = blen as usize;
                {
                    let blk = win.get(base + pos, base + pos + blen)?;
                    if blk[block - 4..] != blk[4..8] {
                        problem = true;
                        break;
                    }
                }
                if btype == 6 {
                    let iface = rd32(&h, 8, le) as usize;
                    if block >= 32 && iface < cur.len() {
                        let t_hi = rd32(&h, 12, le) as u64;
                        let t_lo = rd32(&h, 16, le) as u64;
                        let cap = (rd32(&h, 20, le) as usize).min(block - 32);
                        let wlen = rd32(&h, 24, le) as usize;
                        let (lt, mult, offs) = cur[iface];
                        let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                        ts = Some(t);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 28, 28 + cap, wlen.max(cap) as u64, t, lt, base + pos)?;
                    }
                } else if btype == 1 {
                    // (a block too short to hold these fields reads whatever follows it, as in Python)
                    let lt = rd16(&h, 8, le) as u32;
                    let snaplen = rd32(&h, 12, le);
                    let mut mult = 1e-6;
                    let mut offs = 0.0f64;
                    let blk = win.get(base + pos, base + pos + blen)?;
                    for (code, val) in options(blk, 16, block - 4, le) {
                        if code == 9 && !val.is_empty() {
                            let v = val[0];
                            if v & 0x80 != 0 {
                                let e = (v & 0x7F) as u32;
                                mult = if e <= 62 { 1.0 / (1u64 << e) as f64 } else { 1e-6 };
                            } else {
                                mult = if v <= 18 { 1.0 / 10u64.pow(v as u32) as f64 } else { 1e-6 };
                            }
                        } else if code == 14 && val.len() >= 8 {
                            let raw = [val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]];
                            offs = (if le { i64::from_le_bytes(raw) } else { i64::from_be_bytes(raw) }) as f64;
                        } else if code == 2 && self.interfaces.len() < 32 {
                            let name = fp::printable(rstrip0(val));
                            if !name.is_empty() && !self.interfaces.contains(&name) {
                                self.interfaces.push(name);
                            }
                        }
                    }
                    cur.push((lt, mult, offs));
                    self.ifaces.push((self.sections.len() - 1, lt, mult, offs));
                    if !self.linktypes.contains(&lt) {
                        self.linktypes.push(lt);
                    }
                    if snaplen > self.snaplen {
                        self.snaplen = snaplen;
                    }
                } else if btype == 3 {
                    if !cur.is_empty() && block >= 16 {
                        let wl = rd32(&h, 8, le) as usize;
                        let cap = wl.min(block - 16);
                        let t = *ts.get_or_insert(0.0);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 12, 12 + cap, wl as u64, t, cur[0].0, base + pos)?;
                    }
                } else if btype == 2 && block >= 32 {
                    let ifid = rd16(&h, 8, le) as usize;
                    if ifid < cur.len() {
                        let t_hi = rd32(&h, 12, le) as u64;
                        let t_lo = rd32(&h, 16, le) as u64;
                        let cap = (rd32(&h, 20, le) as usize).min(block - 32);
                        let wl = rd32(&h, 24, le) as usize;
                        let (lt, mult, offs) = cur[ifid];
                        let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                        ts = Some(t);
                        let blk = win.get(base + pos, base + pos + blen)?;
                        self.packet(blk, 28, 28 + cap, wl.max(cap) as u64, t, lt, base + pos)?;
                    }
                }
                pos += blen;
            }
            if problem {
                let at = base + pos;
                let found = if self.sections.is_empty() { None } else { self.resync_pcapng(at, le)? };
                let Some(found) = found else {
                    self.truncated = true;
                    self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                    break;
                };
                self.damaged += 1;
                self.skipped += found - at;
                base = found;
                pos = 0;
                avail = (CHUNK as u64).min(size - found);
                need = 28;
                fin = false;
                problem = false;
                continue;
            }
            if fin {
                if avail - pos > 0 {
                    if avail - pos >= 28 {
                        // the last packet lost its end: keep what is there
                        let h = win.get(base + pos, base + pos + 28)?;
                        let btype = rd32(h, 0, le);
                        let blen = rd32(h, 4, le) as u64;
                        let iface = rd32(h, 8, le) as usize;
                        if btype == 6 && blen >= 32 && iface < cur.len() {
                            let t_hi = rd32(h, 12, le) as u64;
                            let t_lo = rd32(h, 16, le) as u64;
                            let cap = (rd32(h, 20, le) as u64).min(blen - 32);
                            let wlen = rd32(h, 24, le) as u64;
                            let (lt, mult, offs) = cur[iface];
                            let t = ((t_hi << 32) | t_lo) as f64 * mult + offs;
                            let blk = win.get(base + pos, base + avail.min(pos + 28 + cap))?;
                            self.packet(blk, 28, blk.len(), wlen.max(cap), t, lt, base + pos)?;
                        }
                    }
                    self.truncated = true;
                    self.warnings.push("cut off mid-packet".to_string());
                }
                break;
            }
            self.tick(base + pos);
            let more = (CHUNK as u64).min(size - (base + avail));
            if more == 0 {
                need = 12;
                fin = true;
            }
            avail = avail - pos + more;
            base += pos;
            pos = 0;
        }
        Ok(())
    }

    // -- output ---------------------------------------------------------------------------------------

    fn write(&mut self, out: &Path) -> io::Result<()> {
        self.tl_flush();
        self.pkt_off.flush()?;
        while let Some((fk, serial)) = self.wait_order.pop_front() {
            // fragments whose first one never came
            if self.wait.get(&fk).map_or(false, |e| e.0 == serial) {
                self.give_up(&fk);
            }
        }
        let nf = self.recs.len();
        // one file per column, filled a block of flows at a time
        const COLUMNS: [&str; 35] = [
            "proto.u8", "fla.u8", "flb.u8", "syn.u8", "app.u8", "mark.u8", "ap.u16", "bp.u16", "tlsv.u16", "vlan.u16",
            "a.u32", "b.u32", "name.u32", "ja3.u32", "ja3s.u32", "ja4.u32", "ja4s.u32", "ja4h.u32", "ja4x.u32",
            "ja4t.u32", "ja4ts.u32", "ja4ssh.u32", "l2.u32", "tun.u32", "ta.u32", "tb.u32", "hassh.u32", "hasshs.u32",
            "tid.u32", "pka.u64", "pkb.u64", "bya.u64", "byb.u64", "t0.f64", "t1.f64",
        ];
        const BLOCK: usize = 1 << 14;
        let mut files = Vec::with_capacity(COLUMNS.len());
        for name in COLUMNS {
            files.push(File::create(out.join(name))?);
        }
        let mut cols: Vec<Vec<u8>> = (0..COLUMNS.len()).map(|_| Vec::with_capacity(BLOCK * 8)).collect();
        let mut ports = vec![false; 65536];
        for p in SERVER_PORTS {
            ports[p as usize] = true;
        }
        let recs = std::mem::take(&mut self.recs);
        let labels = std::mem::take(&mut self.labels);
        let ssh_flows = std::mem::take(&mut self.ssh);
        let mut ssh_seen: FxMap<(u32, u32, [u64; 4]), u32> = FxMap::default(); // sessions of a scan are all alike
        for (fid, r) in recs.iter().enumerate() {
            let mut l2 = 0;
            let swap = if r.l2 {
                l2 = self.sid(&labels[r.label as usize]);
                false
            } else if r.syn == 1 {
                false
            } else if r.syn == 2 {
                true
            } else {
                let lo_known = ports[r.plo as usize];
                let hi_known = ports[r.phi as usize];
                if !port_protocol(r.proto) || (lo_known == hi_known && (!lo_known || r.plo == r.phi)) {
                    r.first == 1
                } else if lo_known && hi_known {
                    r.plo < r.phi // the lower port is the server
                } else {
                    lo_known // the known port is the server
                }
            };
            let (x, y) = if swap { (1, 0) } else { (0, 1) };
            let (mut ssh, mut hassh, mut hasshs) = (0, 0, 0);
            if !ssh_flows.is_empty() {
                if let Some(s) = ssh_flows.get(&(fid as u32)) {
                    let key = (fp::mode(&s.hist[x]), fp::mode(&s.hist[y]), [s.n[x], s.n[y], s.ack[x], s.ack[y]]);
                    ssh = match ssh_seen.get(&key) {
                        Some(id) => *id,
                        None => {
                            let id = self.sid(&fp::ja4ssh(&s.hist[x], &s.hist[y], s.n[x], s.n[y], s.ack[x], s.ack[y]));
                            if ssh_seen.len() < MEMO_MAX {
                                ssh_seen.insert(key, id);
                            }
                            id
                        }
                    };
                    // what the client offered, and what the server did
                    if let Some(k) = &s.kex[x] {
                        hassh = self.sid(&hash::hex(&k.0));
                    }
                    if let Some(k) = &s.kex[y] {
                        hasshs = self.sid(&hash::hex(&k.1));
                    }
                }
            }
            let small = [r.proto, r.fl[x], r.fl[y], ((r.syn >> x) & 1) | (((r.syn >> y) & 1) << 1), r.app, r.mark];
            for (col, v) in cols[..6].iter_mut().zip(small) {
                col.push(v);
            }
            let (ap, bp) = if swap { (r.phi, r.plo) } else { (r.plo, r.phi) };
            for (col, v) in cols[6..10].iter_mut().zip([ap, bp, r.tlsv, r.vlan]) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            // the tunnel ends as the client and the server see them
            let (ta, tb) = if r.first as usize != x { (r.tb, r.ta) } else { (r.ta, r.tb) };
            let ids = [
                r.ip[x], r.ip[y], r.name, r.ja3, r.ja3s, r.ja4, r.ja4s, r.ja4h, r.ja4x, r.ja4t, r.ja4ts, ssh, l2, r.tun, ta, tb,
                hassh, hasshs, r.tid,
            ];
            for (col, v) in cols[10..29].iter_mut().zip(ids) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            for (col, v) in cols[29..33].iter_mut().zip([r.pk[x], r.pk[y], r.by[x], r.by[y]]) {
                col.extend_from_slice(&v.to_le_bytes());
            }
            cols[33].extend_from_slice(&r.t0.to_le_bytes());
            cols[34].extend_from_slice(&r.t1.to_le_bytes());
            if fid % BLOCK == BLOCK - 1 {
                for (f, col) in files.iter_mut().zip(cols.iter_mut()) {
                    f.write_all(col)?;
                    col.clear();
                }
            }
        }
        for (f, col) in files.iter_mut().zip(cols.iter()) {
            f.write_all(col)?;
        }
        drop(files);
        drop(cols);
        self.recs = recs;

        let mut ips = Vec::with_capacity(self.ip_list.len() * 17);
        for ip in &self.ip_list {
            ips.extend_from_slice(ip);
        }
        fs::write(out.join("ips.bin"), &ips)?;
        fs::write(out.join("strings.txt"), self.string_list.join("\n"))?;

        // frames grouped by flow
        let n = self.pkt_flow.len();
        write_u32s(&out.join("pkt_flow.u32"), &self.pkt_flow)?;
        let mut ix = vec![0u64; nf + 1];
        for (fid, r) in self.recs.iter().enumerate() {
            ix[fid + 1] = r.pk[0] + r.pk[1];
        }
        for i in 0..nf {
            ix[i + 1] += ix[i];
        }
        let mut cursor: Vec<u64> = ix[..nf].to_vec();
        let mut grouped = vec![0u32; n];
        for (frame, f) in self.pkt_flow.iter().enumerate() {
            let c = &mut cursor[*f as usize];
            grouped[*c as usize] = frame as u32;
            *c += 1;
        }
        write_u32s(&out.join("flow_pk.u32"), &grouped)?;
        let mut raw = Vec::with_capacity(ix.len() * 8);
        for v in &ix {
            raw.extend_from_slice(&v.to_le_bytes());
        }
        fs::write(out.join("flow_ix.u64"), &raw)?;

        let mut keys: Vec<i64> = self.timeline.keys().copied().collect();
        keys.sort_unstable();
        let (mut tk, mut tp, mut tb) = (Vec::new(), Vec::new(), Vec::new());
        for k in &keys {
            let v = self.timeline[k];
            tk.extend_from_slice(&k.to_le_bytes());
            tp.extend_from_slice(&v[0].to_le_bytes());
            tb.extend_from_slice(&v[1].to_le_bytes());
        }
        fs::write(out.join("tl_k.i64"), &tk)?;
        fs::write(out.join("tl_pk.u64"), &tp)?;
        fs::write(out.join("tl_by.u64"), &tb)?;

        let mut lines: Vec<String> = Vec::new();
        for (ip, names) in &self.names {
            for (name, hits) in names {
                lines.push(format!("A\t{}\t{}\t{}", hash::hex(ip), name, hits));
            }
        }
        for (name, q) in &self.queries {
            lines.push(format!("Q\t{}\t{}\t{}", name, q, self.nx.get(name).copied().unwrap_or(0)));
        }
        for (name, x) in &self.nx {
            if !self.queries.contains_key(name) {
                lines.push(format!("Q\t{}\t0\t{}", name, x));
            }
        }
        lines.sort_unstable();
        fs::write(out.join("dns.tsv"), lines.join("\n"))?;

        if self.damaged != 0 {
            let s = if self.damaged == 1 { "" } else { "s" };
            self.warnings.insert(0, format!("{} damaged spot{}, {} bytes skipped", self.damaged, s, self.skipped));
        }
        fs::write(out.join("meta.json"), self.meta(n, nf))?;
        Ok(())
    }

    fn meta(&self, n: usize, nf: usize) -> String {
        let opt = |v: &Option<String>| v.as_ref().map_or("null".to_string(), |s| json_str(s));
        let mut m = String::from("{");
        m.push_str(&format!("\"format\": {}, \"snaplen\": {}", json_str(self.format), self.snaplen));
        m.push_str(&format!(", \"app\": {}, \"os\": {}, \"hw\": {}", opt(&self.app), opt(&self.os), opt(&self.hw)));
        if let Some((le, nanos, hdr)) = self.pcap {
            m.push_str(&format!(", \"endian\": \"{}\", \"nanos\": {}, \"hdr\": {}", if le { "<" } else { ">" }, nanos, hdr));
        }
        m.push_str(&format!(", \"damaged\": {}, \"skipped\": {}", self.damaged, self.skipped));
        m.push_str(&format!(", \"engine\": \"rust\", \"version\": {}", VERSION));
        m.push_str(&format!(", \"packets\": {}, \"bytes\": {}, \"flows\": {}, \"ips\": {}", n, self.bytes, nf, self.ip_list.len()));
        m.push_str(&format!(
            ", \"first_ts\": {:?}, \"last_ts\": {:?}, \"truncated\": {}",
            self.first_ts.unwrap_or(0.0),
            self.last_ts.unwrap_or(0.0),
            self.truncated
        ));
        let list = |items: Vec<String>| format!("[{}]", items.join(", "));
        m.push_str(&format!(", \"warnings\": {}", list(self.warnings.iter().map(|w| json_str(w)).collect())));
        m.push_str(&format!(", \"linktypes\": {}", list(self.linktypes.iter().map(|v| v.to_string()).collect())));
        m.push_str(&format!(
            ", \"sections\": {}",
            list(self.sections.iter().map(|(o, le)| format!("[{}, \"{}\"]", o, if *le { "<" } else { ">" })).collect())
        ));
        m.push_str(&format!(
            ", \"ifaces\": {}",
            list(self.ifaces.iter().map(|(s, lt, mult, offs)| format!("[{}, {}, {:?}, {:?}]", s, lt, mult, offs)).collect())
        ));
        m.push_str(&format!(", \"interfaces\": {}", list(self.interfaces.iter().map(|w| json_str(w)).collect())));
        m.push_str(&format!(", \"tl_scale\": {:?}, \"overflow_packets\": {}}}", self.tl_scale, self.overflow_packets));
        m
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn rstrip0(mut v: &[u8]) -> &[u8] {
    while let [rest @ .., 0] = v {
        v = rest;
    }
    v
}

/// pcapng option list in [pos, end) -> (code, value) pairs.
fn options(buf: &[u8], mut pos: usize, end: usize, le: bool) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while pos + 4 <= end {
        let (a, b) = ([buf[pos], buf[pos + 1]], [buf[pos + 2], buf[pos + 3]]);
        let (code, ln) = if le {
            (u16::from_le_bytes(a), u16::from_le_bytes(b) as usize)
        } else {
            (u16::from_be_bytes(a), u16::from_be_bytes(b) as usize)
        };
        pos += 4;
        if code == 0 || pos + ln > end {
            break;
        }
        out.push((code, &buf[pos..pos + ln]));
        pos += (ln + 3) & !3;
    }
    out
}

#[inline]
fn rd32(b: &[u8], i: usize, le: bool) -> u32 {
    let v = [b[i], b[i + 1], b[i + 2], b[i + 3]];
    if le {
        u32::from_le_bytes(v)
    } else {
        u32::from_be_bytes(v)
    }
}

#[inline]
fn rd16(b: &[u8], i: usize, le: bool) -> u16 {
    if le {
        u16::from_le_bytes([b[i], b[i + 1]])
    } else {
        u16::from_be_bytes([b[i], b[i + 1]])
    }
}

/// A forward-only window on the file, filled in small steps so that a packet
/// is looked at while its bytes are still in the CPU cache.
struct Window {
    f: File,
    buf: Vec<u8>,
    off: u64,
    len: usize,
    eof: bool,
}

impl Window {
    fn new(f: File) -> Window {
        Window { f, buf: vec![0u8; 2 * STEP], off: 0, len: 0, eof: false }
    }

    /// Bytes [from, to) of the file.  `from` never goes backwards.
    #[inline]
    fn get(&mut self, from: u64, to: u64) -> io::Result<&[u8]> {
        let b = to.wrapping_sub(self.off);
        if from < self.off || b > self.len as u64 {
            return self.refill(from, to);
        }
        Ok(&self.buf[(from - self.off) as usize..b as usize])
    }

    #[cold]
    fn refill(&mut self, from: u64, to: u64) -> io::Result<&[u8]> {
        if from < self.off {
            return Err(io::Error::new(io::ErrorKind::Other, "window moved backwards"));
        }
        let drop = ((from - self.off) as usize).min(self.len);
        let mut skip = from - self.off - drop as u64;
        self.buf.copy_within(drop..self.len, 0);
        self.len -= drop;
        self.off = from - skip;
        if skip > 0 {
            // nothing of it is in the buffer: go there instead of reading up to it
            self.f.seek(SeekFrom::Start(from))?;
            self.off = from;
            skip = 0;
        }
        let want = (to - from) as usize;
        while (skip > 0 || self.len < want) && !self.eof {
            if self.buf.len() < self.len + STEP {
                self.buf.resize(self.len + STEP, 0);
            }
            match self.f.read(&mut self.buf[self.len..self.len + STEP]) {
                Ok(0) => self.eof = true,
                Ok(k) => {
                    self.len += k;
                    if skip > 0 {
                        let cut = (skip as usize).min(self.len);
                        self.buf.copy_within(cut..self.len, 0);
                        self.len -= cut;
                        self.off += cut as u64;
                        skip -= cut as u64;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if skip > 0 || self.len < want {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "file shrank while reading"));
        }
        Ok(&self.buf[..want])
    }
}

fn write_u32s(path: &Path, values: &[u32]) -> io::Result<()> {
    let mut f = File::create(path)?;
    let mut raw: Vec<u8> = Vec::with_capacity(1 << 20);
    for part in values.chunks(1 << 18) {
        raw.clear();
        raw.extend(part.iter().flat_map(|v| v.to_le_bytes()));
        f.write_all(&raw)?;
    }
    Ok(())
}

fn scan(path: &str, out: &str, max_flows: usize) -> Result<(), String> {
    let io_err = |e: io::Error| e.to_string();
    let size = fs::metadata(path).map_err(io_err)?.len();
    if size == 0 {
        return Err("empty file".to_string());
    }
    let mut win = Window::new(File::open(path).map_err(io_err)?);
    let head = win.get(0, size.min(24)).map_err(io_err)?.to_vec();
    const MAGICS: [[u8; 4]; 6] = [
        [0xd4, 0xc3, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xc3, 0xd4],
        [0x4d, 0x3c, 0xb2, 0xa1],
        [0xa1, 0xb2, 0x3c, 0x4d],
        [0x34, 0xcd, 0xb2, 0xa1],
        [0xa1, 0xb2, 0xcd, 0x34],
    ];
    let ng = head.len() >= 4 && head[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
    if !ng && !(head.len() == 24 && MAGICS.iter().any(|m| head[..4] == *m)) {
        return Err("not a pcap or pcapng file".to_string());
    }
    let dir = PathBuf::from(out);
    fs::create_dir_all(&dir).map_err(io_err)?;
    let pkt_off = File::create(dir.join("pkt_off.u64")).map_err(io_err)?;
    let mut sc = Scanner::new(max_flows.max(16), pkt_off, size, path);
    if ng {
        sc.read_pcapng(&mut win, head.len() as u64).map_err(io_err)?;
    } else {
        sc.read_pcap(&mut win, &head).map_err(io_err)?;
    }
    sc.write(&dir).map_err(io_err)?;
    sc.tick(size);
    std::mem::forget(sc); // the process ends here: no need to hand the memory back piece by piece
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: trawl-core scan <capture> <outdir> [--max-flows N]\n       trawl-core search <capture> <scandir> <patterns-file> <out-file> [--limit N]\n       trawl-core digest <capture> <scandir>\n       trawl-core lenses <scandir> <workdir>\n       trawl-core version";
    match args.get(1).map(|s| s.as_str()) {
        Some("scan") if args.len() >= 4 => {
            let mut max_flows = DEFAULT_MAX_FLOWS;
            let mut i = 4;
            while i < args.len() {
                if args[i] == "--max-flows" && i + 1 < args.len() {
                    match args[i + 1].parse::<usize>() {
                        Ok(v) => max_flows = v,
                        Err(_) => {
                            println!("ERR bad --max-flows value");
                            std::process::exit(2);
                        }
                    }
                    i += 2;
                } else {
                    println!("ERR {}", usage);
                    std::process::exit(2);
                }
            }
            match scan(&args[2], &args[3], max_flows) {
                Ok(()) => println!("OK"),
                Err(e) => {
                    println!("ERR {}", e);
                    std::process::exit(2);
                }
            }
        }
        Some("search") if args.len() == 6 || (args.len() == 8 && args[6] == "--limit") => {
            let limit = match args.get(7).map(|v| v.parse::<usize>()) {
                None => content::MAX_HITS,
                Some(Ok(v)) => v,
                Some(Err(_)) => {
                    println!("ERR bad --limit value");
                    std::process::exit(2);
                }
            };
            match content::search(&args[2], &args[3], &args[4], &args[5], limit) {
                Ok((hits, cut)) => println!("OK {} {}", hits, cut as u8),
                Err(e) => {
                    println!("ERR {}", e);
                    std::process::exit(2);
                }
            }
        }
        Some("digest") if args.len() == 4 => match content::digest(&args[2], &args[3]) {
            Ok(()) => println!("OK"),
            Err(e) => {
                println!("ERR {}", e);
                std::process::exit(2);
            }
        },
        Some("lenses") if args.len() == 4 => match lens::lenses(&args[2], &args[3]) {
            Ok(()) => println!("OK"),
            Err(e) => {
                println!("ERR {}", e);
                std::process::exit(2);
            }
        },
        Some("version") => println!("{}", VERSION),
        // digests of hex-encoded input, for checking the built-in hashes against a reference
        Some("md5") if args.len() == 3 => println!("{}", hash::md5_hex(&unhex(&args[2]))),
        Some("sha256") if args.len() == 3 => println!("{}", hash::sha256_hex(&unhex(&args[2]))),
        _ => {
            eprintln!("{}", usage);
            std::process::exit(2);
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0)).collect()
}
