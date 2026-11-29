//! pycapmap-core: one pass over a capture, flat arrays out.
//!
//! This is a port of py_func/engine_py.py and must write the same files byte
//! for byte (tests/test_engines.py compares them).  When a rule changes,
//! change both.

mod fp;
mod hash;

use hash::Fx;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const VERSION: u32 = 2;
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
const STEP: usize = 1 << 20; // bytes fetched from the file at a time
const MEMO_MAX: usize = 1 << 16; // remembered handshake shapes; beyond this they are simply recomputed

const SERVER_PORTS: [u16; 107] = [
    20, 21, 22, 23, 25, 37, 43, 53, 67, 68, 69, 79, 80, 88, 110, 111, 113, 119, 123, 135, 137, 138, 139, 143, 161,
    162, 179, 389, 427, 443, 445, 464, 465, 500, 512, 513, 514, 515, 520, 546, 547, 548, 554, 587, 631, 636, 853,
    873, 989, 990, 993, 995, 1080, 1194, 1433, 1521, 1701, 1723, 1812, 1813, 1883, 1900, 2049, 2375, 2376, 3128,
    3268, 3306, 3389, 3478, 3702, 4500, 4789, 5060, 5061, 5222, 5228, 5353, 5355, 5432, 5683, 5900, 5938, 5985,
    5986, 6379, 6443, 6667, 6697, 6881, 8000, 8008, 8080, 8088, 8443, 8883, 8888, 9000, 9090, 9100, 9200, 9418,
    11211, 17500, 27017, 51820, 57621,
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
}

enum Hit {
    L2(Label),
    Ip(Ip),
}

const TRUNCATED: Hit = Hit::L2(Label::S("Truncated frame"));

/// Link and network layers.  Every read is checked against `end`.
fn dissect(buf: &[u8], off: usize, end: usize, lt: u32) -> Hit {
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
        if end < w + 24 {
            return Hit::L2(Label::S("802.11 control"));
        }
        let fc0 = buf[w];
        let fc1 = buf[w + 1];
        if (fc0 >> 2) & 3 != 2 {
            return Hit::L2(Label::S("802.11 management"));
        }
        let sub = fc0 >> 4;
        if sub & 4 != 0 {
            return Hit::L2(Label::S("802.11 null data"));
        }
        if fc1 & 0x40 != 0 {
            return Hit::L2(Label::S("802.11 encrypted"));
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
            return Hit::L2(Label::S("802.11 data"));
        }
        et = be16(buf, q + 6);
        p = q + 8;
    } else {
        return Hit::L2(Label::LinkType(lt));
    }

    while et != 0x0800 && et != 0x86DD {
        if et == 0x8100 || et == 0x88A8 || et == 0x9100 || et == 0x9200 {
            if end < p + 4 {
                return TRUNCATED;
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
        } else {
            return Hit::L2(ethertype_label(et));
        }
    }

    let mut proto: u8;
    let fam: u8;
    let mut pend: usize;
    let mut l4: usize;
    let mut first: bool;
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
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
        pend = if tot >= ihl && p + tot <= end { p + tot } else { end };
        first = ((((buf[p + 6] & 0x1F) as usize) << 8) | buf[p + 7] as usize) == 0;
        l4 = p + ihl;
        src[..4].copy_from_slice(&buf[p + 12..p + 16]);
        dst[..4].copy_from_slice(&buf[p + 16..p + 20]);
        fam = 4;
    } else {
        if end < p + 40 {
            return Hit::L2(Label::S("IPv6 truncated"));
        }
        if buf[p] >> 4 != 6 {
            return Hit::L2(Label::S("IPv6 malformed"));
        }
        proto = buf[p + 6];
        let plen = be16(buf, p + 4);
        pend = if plen != 0 && p + 40 + plen <= end { p + 40 + plen } else { end };
        src.copy_from_slice(&buf[p + 8..p + 24]);
        dst.copy_from_slice(&buf[p + 24..p + 40]);
        l4 = p + 40;
        first = true;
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
                if be16(buf, l4 + 2) >> 3 != 0 {
                    first = false;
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
        fam = 6;
    }
    if l4 > pend {
        pend = end;
    }
    let (mut sport, mut dport) = ([0u8; 2], [0u8; 2]);
    if first && port_protocol(proto) && end >= l4 + 4 {
        sport.copy_from_slice(&buf[l4..l4 + 2]);
        dport.copy_from_slice(&buf[l4 + 2..l4 + 4]);
    }
    let tcp = proto == 6 && first && end >= l4 + 20;
    Hit::Ip(Ip { proto, fam, src, dst, sport, dport, l4, pend, tcp })
}

/// Decoded DNS name -> (bytes joined by '.', position after the name).
fn dns_name(buf: &[u8], mut pos: usize, base: usize, end: usize) -> Option<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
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
    Some((out, nxt.unwrap_or(pos)))
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    if data.len() < needle.len() {
        return None;
    }
    (0..=data.len() - needle.len()).find(|&i| &data[i..i + needle.len()] == needle)
}

fn http_start(p: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] =
        [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];
    METHODS.iter().any(|m| p.starts_with(m))
}

#[derive(Clone)]
struct Rec {
    pk: [u64; 2],
    by: [u64; 2],
    t0: f64,
    t1: f64,
    ack: [u64; 2],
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
    plo: u16,
    phi: u16,
    tlsv: u16,
    fl: [u8; 2],
    w: [u8; 2],
    syn: u8,
    first: u8,
    app: u8,
    proto: u8,
    l2: bool,
}

struct Stream {
    next: u32,
    data: Vec<u8>,
    kind: u8,
}

#[derive(Default)]
struct Ssh {
    hist: [BTreeMap<usize, u64>; 2],
    n: [u64; 2],
    ack: [u64; 2],
    frozen: bool,
}

struct Scanner {
    max_flows: usize,
    flows: FxMap<[u8; 38], u32>,
    l2: HashMap<Label, u32>,
    recs: Vec<Rec>,
    labels: Vec<String>,
    ips: FxMap<[u8; 17], u32>,
    ip_list: Vec<[u8; 17]>,
    strings: FxMap<String, u32>,
    string_list: Vec<String>,
    memo_ch: FxMap<Vec<u8>, (u32, u32)>,
    memo_sh: FxMap<Vec<u8>, (u32, u32)>,
    memo_x: FxMap<Vec<u8>, u32>,
    memo_t: FxMap<[u8; 43], u32>,
    scratch: Vec<u8>,
    pkt_off: BufWriter<File>,
    pkt_flow: Vec<u32>,
    timeline: FxMap<i64, [u64; 2]>,
    tl_scale: f64,
    tl_key: i64,
    tl_cur: [u64; 2],
    tl_valid: bool,
    streams: FxMap<u64, Stream>,
    ssh: FxMap<u32, Ssh>,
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
    last_key: [u8; 38],
    last_fid: u32,
    last_valid: bool,
    size: u64,
}

impl Scanner {
    fn new(max_flows: usize, pkt_off: File, size: u64) -> Scanner {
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
            scratch: Vec::new(),
            pkt_off: BufWriter::with_capacity(1 << 20, pkt_off),
            pkt_flow: Vec::new(),
            timeline: FxMap::default(),
            tl_scale: 1000.0,
            tl_key: 0,
            tl_cur: [0, 0],
            tl_valid: false,
            streams: FxMap::default(),
            ssh: FxMap::default(),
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
            last_key: [0u8; 38],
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
            ack: [0; 2],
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
            plo: 0,
            phi: 0,
            tlsv: 0,
            fl: [0; 2],
            w: [0; 2],
            syn: 0,
            first: d,
            app: 0,
            proto: 0,
            l2: false,
        });
        fid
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
        let mut d = 0usize;
        let mut ip: Option<Ip> = None;
        let fid = match dissect(buf, off, end, lt) {
            Hit::L2(label) => self.l2_flow(label, ts),
            Hit::Ip(h) => {
                let mut key = [0u8; 38];
                key[0] = h.proto;
                key[1] = h.fam;
                if (h.src, h.sport) <= (h.dst, h.dport) {
                    key[2..18].copy_from_slice(&h.src);
                    key[18..20].copy_from_slice(&h.sport);
                    key[20..36].copy_from_slice(&h.dst);
                    key[36..38].copy_from_slice(&h.dport);
                } else {
                    key[2..18].copy_from_slice(&h.dst);
                    key[18..20].copy_from_slice(&h.dport);
                    key[20..36].copy_from_slice(&h.src);
                    key[36..38].copy_from_slice(&h.sport);
                    d = 1;
                }
                let found = if self.last_valid && key == self.last_key {
                    Some(self.last_fid)
                } else {
                    self.flows.get(&key).copied()
                };
                match found {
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
                            self.flows.insert(key, fid);
                        }
                        self.last_key = key;
                        self.last_fid = fid;
                        self.last_valid = true;
                        ip = Some(h);
                        fid
                    }
                    None => {
                        if self.recs.len() >= self.max_flows {
                            self.overflow_packets += 1;
                            d = 0;
                            self.l2_flow(Label::S("flow limit"), ts)
                        } else {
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
                            self.flows.insert(key, fid);
                            self.last_key = key;
                            self.last_fid = fid;
                            self.last_valid = true;
                            ip = Some(h);
                            fid
                        }
                    }
                }
            }
        };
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
            let n = if pay >= l4 + 20 && pay <= h.pend { h.pend - pay } else { 0 };
            if n > 0 {
                if self.recs[fi].w[d] != 2 {
                    let seq = u32::from_be_bytes([buf[l4 + 4], buf[l4 + 5], buf[l4 + 6], buf[l4 + 7]]);
                    self.payload(fi, d, buf, pay, h.pend, seq);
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
                            *s.hist[d].entry(n).or_insert(0) += 1;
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
        } else if h.proto == 17 && end >= l4 + 8 {
            let sp = ((h.sport[0] as u16) << 8) | h.sport[1] as u16;
            let dp = ((h.dport[0] as u16) << 8) | h.dport[1] as u16;
            if sp == 53 || dp == 53 || sp == 5353 || dp == 5353 {
                self.dns(fi, buf, l4 + 8, h.pend, sp == 5353 || dp == 5353);
            }
        }
        Ok(())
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
        if let Some(id) = self.memo_t.get(&key) {
            return *id;
        }
        let t = fp::ja4t(buf, l4, end);
        let id = if t.is_empty() { 0 } else { self.sid(&t) };
        if self.memo_t.len() < MEMO_MAX {
            self.memo_t.insert(key, id);
        }
        id
    }

    // -- content ---------------------------------------------------------------------------------

    fn payload(&mut self, fi: usize, d: usize, buf: &[u8], pay: usize, pend: usize, seq: u32) {
        let n = pend - pay;
        let sk = ((fi as u64) << 1) | d as u64;
        if self.recs[fi].w[d] == 0 {
            let c = buf[pay];
            let kind = if c == 0x16 && n >= 6 && buf[pay + 1] == 3 && (buf[pay + 5] == 1 || buf[pay + 5] == 2) {
                1
            } else if (65..=90).contains(&c) && http_start(&buf[pay..pend.min(pay + 8)]) {
                2
            } else {
                if n >= 4 && &buf[pay..pay + 4] == b"SSH-" {
                    let r = &mut self.recs[fi];
                    r.app = 3;
                    let ack = r.ack;
                    self.ssh.entry(fi as u32).or_insert_with(|| Ssh { ack, ..Default::default() });
                }
                self.recs[fi].w[d] = 2;
                return;
            };
            if self.streams.len() >= MAX_STREAMS {
                self.recs[fi].w[d] = 2;
                return;
            }
            self.streams.insert(sk, Stream { next: seq.wrapping_add(n as u32), data: buf[pay..pend].to_vec(), kind });
            self.recs[fi].w[d] = 1;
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
        let done = if st.kind == 1 { self.tls(fi, &st.data) } else { self.http(fi, &st.data) };
        if done || st.data.len() > STREAM_CAP {
            self.recs[fi].w[d] = 2;
        } else {
            self.streams.insert(sk, st);
        }
    }

    /// Feed the bytes seen so far; true when nothing more is wanted.
    fn tls(&mut self, fi: usize, data: &[u8]) -> bool {
        let n = data.len();
        let mut p = 0;
        let mut hs: Vec<u8> = Vec::new();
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
                    let mut key = std::mem::take(&mut self.scratch);
                    h.key(&mut key);
                    let (ja3, ja4) = match self.memo_ch.get(&key) {
                        Some(ids) => *ids,
                        None => {
                            let (a, b) = h.prints();
                            let ids = (self.sid(&a), self.sid(&b));
                            if self.memo_ch.len() < MEMO_MAX {
                                self.memo_ch.insert(key.clone(), ids);
                            }
                            ids
                        }
                    };
                    self.scratch = key;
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
                let mut key = std::mem::take(&mut self.scratch);
                h.key(&mut key);
                let (ja3s, ja4s) = match self.memo_sh.get(&key) {
                    Some(ids) => *ids,
                    None => {
                        let (a, b) = h.prints();
                        let ids = (self.sid(&a), self.sid(&b));
                        if self.memo_sh.len() < MEMO_MAX {
                            self.memo_sh.insert(key.clone(), ids);
                        }
                        ids
                    }
                };
                self.scratch = key;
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
                        let id = match self.memo_x.get(der) {
                            Some(id) => *id,
                            None => {
                                let x = fp::ja4x(der);
                                let id = if x.is_empty() { 0 } else { self.sid(&x) };
                                if self.memo_x.len() < 4096 && der.len() <= 16384 {
                                    self.memo_x.insert(der.to_vec(), id);
                                }
                                id
                            }
                        };
                        if id != 0 {
                            self.recs[fi].ja4x = id;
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
        if let Some(h) = fp::http_request(&data[..i]) {
            let id = self.sid(&h.ja4h);
            self.recs[fi].ja4h = id;
            if !h.host.is_empty() && self.recs[fi].name == 0 {
                self.recs[fi].name = self.sid(&h.host);
            }
            if self.recs[fi].app == 0 {
                self.recs[fi].app = 2;
            }
        }
        true
    }

    fn dns(&mut self, fi: usize, buf: &[u8], p: usize, end: usize, mdns: bool) {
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
        let mut qname: Option<Vec<u8>> = None;
        for i in 0..qd {
            let Some((raw, next)) = dns_name(buf, pos, p, end) else { return };
            pos = next;
            if pos + 4 > end {
                return;
            }
            pos += 4;
            if i == 0 && !raw.is_empty() {
                qname = Some(raw.to_ascii_lowercase());
            }
        }
        self.recs[fi].app = 4;
        let text = match &qname {
            Some(q) => fp::printable(q),
            None => String::new(),
        };
        if !text.is_empty() && self.recs[fi].name == 0 {
            self.recs[fi].name = self.sid(&text);
        }
        if flags & 0x8000 == 0 {
            if !text.is_empty() && !mdns {
                if let Some(v) = self.queries.get_mut(&text) {
                    *v += 1;
                } else if self.queries.len() < MAX_DNS_NAMES {
                    self.queries.insert(text, 1);
                }
            }
            return;
        }
        if flags & 0x000F == 3 && !text.is_empty() && !mdns {
            if let Some(v) = self.nx.get_mut(&text) {
                *v += 1;
            } else if self.nx.len() < MAX_DNS_NAMES {
                self.nx.insert(text, 1);
            }
            return;
        }
        if an > 64 {
            an = 64;
        }
        for _ in 0..an {
            let Some((owner, next)) = dns_name(buf, pos, p, end) else { return };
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
                let label: &[u8] = if mdns || qname.is_none() { &owner } else { qname.as_deref().unwrap() };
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
        let mut bad = false;
        loop {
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
                let ts = sec as f64 + frac as f64 * scale;
                let rec = win.get(base + pos, base + end)?;
                self.packet(rec, hdr as usize, rec.len(), wlen.max(incl), ts, lt, base + pos)?;
                pos = end;
            }
            if bad {
                self.truncated = true;
                self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                break;
            }
            self.tick(base + pos);
            let more = (CHUNK as u64).min(size - (base + n));
            if more == 0 {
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
                    if h[8..12] == [0x4d, 0x3c, 0x2b, 0x1a] {
                        le = true;
                    } else if h[8..12] == [0x1a, 0x2b, 0x3c, 0x4d] {
                        le = false;
                    } else {
                        problem = true;
                        break;
                    }
                    blen = rd32(&h, 4, le) as u64;
                    if blen < 28 || blen & 3 != 0 || blen > MAX_BLOCK {
                        problem = true;
                        break;
                    }
                    if pos + blen > avail {
                        break;
                    }
                    cur.clear();
                    self.sections.push((base + pos, le));
                    let blk = win.get(base + pos, base + pos + blen)?;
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
                self.truncated = true;
                self.warnings.push(format!("damaged after packet {}", self.pkt_flow.len()));
                break;
            }
            if fin {
                if avail - pos > 0 {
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
        let nf = self.recs.len();
        let mut proto = Vec::with_capacity(nf);
        let mut fla = Vec::with_capacity(nf);
        let mut flb = Vec::with_capacity(nf);
        let mut syn = Vec::with_capacity(nf);
        let mut app = Vec::with_capacity(nf);
        let mut c16: [Vec<u8>; 3] = Default::default(); // ap bp tlsv
        let mut c32: [Vec<u8>; 13] = Default::default(); // a b name ja3 ja3s ja4 ja4s ja4h ja4x ja4t ja4ts ja4ssh l2
        let mut c64: [Vec<u8>; 6] = Default::default(); // pka pkb bya byb t0 t1
        let mut ports = vec![false; 65536];
        for p in SERVER_PORTS {
            ports[p as usize] = true;
        }
        for fid in 0..nf {
            let r = self.recs[fid].clone();
            let mut l2 = 0;
            let swap = if r.l2 {
                let label = self.labels[r.label as usize].clone();
                l2 = self.sid(&label);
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
            let mut ssh = 0;
            if let Some(s) = self.ssh.get(&(fid as u32)) {
                let text = fp::ja4ssh(&s.hist[x], &s.hist[y], s.n[x], s.n[y], s.ack[x], s.ack[y]);
                ssh = self.sid(&text);
            }
            proto.push(r.proto);
            fla.push(r.fl[x]);
            flb.push(r.fl[y]);
            syn.push(((r.syn >> x) & 1) | (((r.syn >> y) & 1) << 1));
            app.push(r.app);
            c16[0].extend_from_slice(&(if swap { r.phi } else { r.plo }).to_le_bytes());
            c16[1].extend_from_slice(&(if swap { r.plo } else { r.phi }).to_le_bytes());
            c16[2].extend_from_slice(&r.tlsv.to_le_bytes());
            for (i, v) in [r.ip[x], r.ip[y], r.name, r.ja3, r.ja3s, r.ja4, r.ja4s, r.ja4h, r.ja4x, r.ja4t, r.ja4ts, ssh, l2]
                .iter()
                .enumerate()
            {
                c32[i].extend_from_slice(&v.to_le_bytes());
            }
            for (i, v) in [r.pk[x], r.pk[y], r.by[x], r.by[y]].iter().enumerate() {
                c64[i].extend_from_slice(&v.to_le_bytes());
            }
            c64[4].extend_from_slice(&r.t0.to_le_bytes());
            c64[5].extend_from_slice(&r.t1.to_le_bytes());
        }
        fs::write(out.join("proto.u8"), &proto)?;
        fs::write(out.join("fla.u8"), &fla)?;
        fs::write(out.join("flb.u8"), &flb)?;
        fs::write(out.join("syn.u8"), &syn)?;
        fs::write(out.join("app.u8"), &app)?;
        for (name, col) in ["ap.u16", "bp.u16", "tlsv.u16"].iter().zip(c16.iter()) {
            fs::write(out.join(name), col)?;
        }
        let names32 = [
            "a.u32", "b.u32", "name.u32", "ja3.u32", "ja3s.u32", "ja4.u32", "ja4s.u32", "ja4h.u32", "ja4x.u32",
            "ja4t.u32", "ja4ts.u32", "ja4ssh.u32", "l2.u32",
        ];
        for (name, col) in names32.iter().zip(c32.iter()) {
            fs::write(out.join(name), col)?;
        }
        for (name, col) in ["pka.u64", "pkb.u64", "bya.u64", "byb.u64", "t0.f64", "t1.f64"].iter().zip(c64.iter()) {
            fs::write(out.join(name), col)?;
        }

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
    let mut sc = Scanner::new(max_flows.max(16), pkt_off, size);
    if ng {
        sc.read_pcapng(&mut win, head.len() as u64).map_err(io_err)?;
    } else {
        sc.read_pcap(&mut win, &head).map_err(io_err)?;
    }
    sc.write(&dir).map_err(io_err)?;
    sc.tick(size);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: pycapmap-core scan <capture> <outdir> [--max-flows N]";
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
