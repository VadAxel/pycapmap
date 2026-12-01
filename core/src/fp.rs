//! JA3, JA3S, JA4, JA4S, JA4H, JA4X, JA4T/JA4TS, JA4SSH.
//! Mirrors py_func/fingerprint.py; keep the two in step.

use crate::hash::{hex, md5_hex, sha256_hex};

pub const ZERO12: &str = "000000000000";

#[inline]
fn be16(b: &[u8], i: usize) -> u16 {
    ((b[i] as u16) << 8) | b[i + 1] as u16
}

/// First 12 hex digits of SHA-256; 12 zeros for nothing.
pub fn sha12(data: &[u8]) -> String {
    if data.is_empty() {
        return ZERO12.to_string();
    }
    let mut h = sha256_hex(data);
    h.truncate(12);
    h
}

pub fn grease(v: u16) -> bool {
    v & 0x0F0F == 0x0A0A && v >> 8 == v & 0xFF
}

/// Lower-cased host name, or "" if it has characters a name cannot have.
pub fn hostname(raw: &[u8]) -> String {
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == b'.' {
        end -= 1;
    }
    let name = &raw[..end];
    if name.is_empty() || name.len() > 253 {
        return String::new();
    }
    let mut out = String::with_capacity(name.len());
    for &c in name {
        let l = c.to_ascii_lowercase();
        if !(l.is_ascii_lowercase() || l.is_ascii_digit() || l == b'-' || l == b'.' || l == b'_') {
            return String::new();
        }
        out.push(l as char);
    }
    out
}

pub fn printable(raw: &[u8]) -> String {
    raw.iter().map(|&c| if (0x21..=0x7E).contains(&c) { c as char } else { '?' }).collect()
}

fn alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

pub fn alpn_code(alpn: &[u8]) -> String {
    if alpn.is_empty() {
        return "00".to_string();
    }
    let (a, z) = (alpn[0], alpn[alpn.len() - 1]);
    if alnum(a) && alnum(z) {
        return format!("{}{}", a as char, z as char);
    }
    let hx = hex(alpn);
    let hb = hx.as_bytes();
    format!("{}{}", hb[0] as char, hb[hb.len() - 1] as char)
}

pub fn tls_version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xFEFF => "d1",
        0xFEFD => "d2",
        0xFEFC => "d3",
        _ => "00",
    }
}

/// Big-endian u16 values at start, start+2, ... while the pair ends before `stop`.
fn u16s(d: &[u8], start: usize, stop: usize) -> Vec<u16> {
    let mut out = Vec::new();
    let mut i = start;
    while i + 1 < stop {
        out.push(be16(d, i));
        i += 2;
    }
    out
}

fn join_dec<T: std::fmt::Display>(v: &[T], sep: &str) -> String {
    let mut s = String::new();
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            s.push_str(sep);
        }
        s.push_str(&x.to_string());
    }
    s
}

fn join_hex4(v: &[u16]) -> String {
    let mut s = String::with_capacity(v.len() * 5);
    for (i, x) in v.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{:04x}", x));
    }
    s
}

/// What a ClientHello says, as far as the fingerprints care.
pub struct ClientHello {
    pub ver: u16,
    pub ciphers: Vec<u16>,
    pub exts: Vec<u16>,
    pub curves: Vec<u16>,
    pub pfs: Vec<u8>,
    pub sigs: Vec<u16>,
    pub vers: Vec<u16>,
    pub alpn: Vec<u8>,
    pub has_sni: bool,
    pub sni: String,
}

fn put16s(out: &mut Vec<u8>, v: &[u16]) {
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    for x in v {
        out.extend_from_slice(&x.to_le_bytes());
    }
}

fn put8s(out: &mut Vec<u8>, v: &[u8]) {
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    out.extend_from_slice(v);
}

impl ClientHello {
    /// Everything JA3 and JA4 depend on (the server name itself is not part of either).
    pub fn key(&self, quic: bool, out: &mut Vec<u8>) {
        out.clear();
        out.push(quic as u8);
        out.extend_from_slice(&self.ver.to_le_bytes());
        out.push(self.has_sni as u8);
        put16s(out, &self.ciphers);
        put16s(out, &self.exts);
        put16s(out, &self.curves);
        put8s(out, &self.pfs);
        put16s(out, &self.sigs);
        put16s(out, &self.vers);
        put8s(out, &self.alpn);
    }

    /// (JA3, JA4); `quic`: the hello came in QUIC, not over TCP
    pub fn prints(&self, quic: bool) -> (String, String) {
        let ja3_raw = format!(
            "{},{},{},{},{}",
            self.ver,
            join_dec(&self.ciphers, "-"),
            join_dec(&self.exts, "-"),
            join_dec(&self.curves, "-"),
            join_dec(&self.pfs, "-")
        );
        let version = self.vers.iter().copied().max().unwrap_or(self.ver);
        let a = format!(
            "{}{}{}{:02}{:02}{}",
            if quic { "q" } else { "t" },
            tls_version(version),
            if self.has_sni { "d" } else { "i" },
            self.ciphers.len().min(99),
            self.exts.len().min(99),
            alpn_code(&self.alpn)
        );
        let mut ciphers = self.ciphers.clone();
        ciphers.sort_unstable();
        let cs = join_hex4(&ciphers);
        let mut rest: Vec<u16> = self.exts.iter().copied().filter(|e| *e != 0 && *e != 16).collect();
        rest.sort_unstable();
        let mut es = join_hex4(&rest);
        if !es.is_empty() && !self.sigs.is_empty() {
            es.push('_');
            es.push_str(&join_hex4(&self.sigs));
        }
        (md5_hex(ja3_raw.as_bytes()), format!("{}_{}_{}", a, sha12(cs.as_bytes()), sha12(es.as_bytes())))
    }
}

pub fn client_hello(b: &[u8]) -> Option<ClientHello> {
    let n = b.len();
    if n < 35 {
        return None;
    }
    let ver = be16(b, 0);
    let mut p = 35 + b[34] as usize;
    if p + 2 > n {
        return None;
    }
    let cl = be16(b, p) as usize;
    p += 2;
    if p + cl > n {
        return None;
    }
    let ciphers: Vec<u16> = u16s(b, p, p + cl).into_iter().filter(|c| !grease(*c)).collect();
    p += cl;
    if p + 1 > n {
        return None;
    }
    p += 1 + b[p] as usize;
    let mut h = ClientHello {
        ver,
        ciphers,
        exts: Vec::new(),
        curves: Vec::new(),
        pfs: Vec::new(),
        sigs: Vec::new(),
        vers: Vec::new(),
        alpn: Vec::new(),
        has_sni: false,
        sni: String::new(),
    };
    if p + 2 <= n {
        let end = n.min(p + 2 + be16(b, p) as usize);
        p += 2;
        while p + 4 <= end {
            let t = be16(b, p);
            let ln = be16(b, p + 2) as usize;
            p += 4;
            if p + ln > end {
                break;
            }
            let d = &b[p..p + ln];
            p += ln;
            if grease(t) {
                continue;
            }
            h.exts.push(t);
            match t {
                0 => {
                    h.has_sni = true;
                    if ln >= 5 && d[2] == 0 {
                        h.sni = hostname(&d[5..ln.min(5 + be16(d, 3) as usize)]);
                    }
                }
                16 => {
                    if ln >= 3 {
                        h.alpn = d[3..ln.min(3 + d[2] as usize)].to_vec();
                    }
                }
                10 => {
                    if ln >= 2 {
                        h.curves = u16s(d, 2, ln.min(2 + be16(d, 0) as usize)).into_iter().filter(|c| !grease(*c)).collect();
                    }
                }
                11 => {
                    if ln >= 1 {
                        h.pfs = d[1..ln.min(1 + d[0] as usize)].to_vec();
                    }
                }
                13 => {
                    if ln >= 2 {
                        h.sigs = u16s(d, 2, ln.min(2 + be16(d, 0) as usize)).into_iter().filter(|c| !grease(*c)).collect();
                    }
                }
                43 => {
                    if ln >= 1 {
                        h.vers = u16s(d, 1, ln.min(1 + d[0] as usize)).into_iter().filter(|c| !grease(*c)).collect();
                    }
                }
                _ => {}
            }
        }
    }
    Some(h)
}

/// What a ServerHello says, as far as the fingerprints care.
pub struct ServerHello {
    pub ver: u16,
    pub cipher: u16,
    pub exts: Vec<u16>,
    pub version: u16,
    pub alpn: Vec<u8>,
}

impl ServerHello {
    pub fn key(&self, quic: bool, out: &mut Vec<u8>) {
        out.clear();
        out.push(quic as u8);
        out.extend_from_slice(&self.ver.to_le_bytes());
        out.extend_from_slice(&self.cipher.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        put16s(out, &self.exts);
        put8s(out, &self.alpn);
    }

    /// (JA3S, JA4S)
    pub fn prints(&self, quic: bool) -> (String, String) {
        let ja3s_raw = format!("{},{},{}", self.ver, self.cipher, join_dec(&self.exts, "-"));
        let es = join_hex4(&self.exts);
        let a = format!(
            "{}{}{:02}{}",
            if quic { "q" } else { "t" },
            tls_version(self.version),
            self.exts.len().min(99),
            alpn_code(&self.alpn)
        );
        (md5_hex(ja3s_raw.as_bytes()), format!("{}_{:04x}_{}", a, self.cipher, sha12(es.as_bytes())))
    }
}

pub fn server_hello(b: &[u8]) -> Option<ServerHello> {
    let n = b.len();
    if n < 35 {
        return None;
    }
    let ver = be16(b, 0);
    let mut p = 35 + b[34] as usize;
    if p + 3 > n {
        return None;
    }
    let cipher = be16(b, p);
    p += 3;
    let mut h = ServerHello { ver, cipher, exts: Vec::new(), version: ver, alpn: Vec::new() };
    if p + 2 <= n {
        let end = n.min(p + 2 + be16(b, p) as usize);
        p += 2;
        while p + 4 <= end {
            let t = be16(b, p);
            let ln = be16(b, p + 2) as usize;
            p += 4;
            if p + ln > end {
                break;
            }
            let d = &b[p..p + ln];
            p += ln;
            h.exts.push(t);
            if t == 43 && ln >= 2 {
                h.version = be16(d, 0);
            } else if t == 16 && ln >= 3 {
                h.alpn = d[3..ln.min(3 + d[2] as usize)].to_vec();
            }
        }
    }
    Some(h)
}

/// One DER element at p -> (tag, content_start, content_end).
fn der(b: &[u8], p: usize, end: usize) -> Option<(u8, usize, usize)> {
    if p + 2 > end {
        return None;
    }
    let tag = b[p];
    let mut ln = b[p + 1] as usize;
    let mut q = p + 2;
    if ln & 0x80 != 0 {
        let k = ln & 0x7F;
        if k == 0 || k > 4 || q + k > end {
            return None;
        }
        ln = 0;
        for i in 0..k {
            ln = (ln << 8) | b[q + i] as usize;
        }
        q += k;
    }
    if q + ln > end {
        return None;
    }
    Some((tag, q, q + ln))
}

fn name_oids(b: &[u8], mut p: usize, end: usize) -> Vec<String> {
    let mut out = Vec::new();
    while p < end {
        let Some(rdn) = der(b, p, end) else { break };
        let mut q = rdn.1;
        while q < rdn.2 {
            let Some(atv) = der(b, q, rdn.2) else { break };
            if let Some(oid) = der(b, atv.1, atv.2) {
                if oid.0 == 0x06 {
                    out.push(hex(&b[oid.1..oid.2]));
                }
            }
            q = atv.2;
        }
        p = rdn.2;
    }
    out
}

/// X.509 certificate (DER) -> (the SEQUENCEs of its body, extension OIDs).
#[allow(clippy::type_complexity)]
fn cert(d: &[u8]) -> Option<(Vec<(u8, usize, usize)>, Vec<String>)> {
    let n = d.len();
    let c = der(d, 0, n)?;
    if c.0 != 0x30 {
        return None;
    }
    let tbs = der(d, c.1, c.2)?;
    if tbs.0 != 0x30 {
        return None;
    }
    let (mut p, end) = (tbs.1, tbs.2);
    let mut seqs: Vec<(u8, usize, usize)> = Vec::new();
    let mut exts: Vec<String> = Vec::new();
    while p < end {
        let Some(e) = der(d, p, end) else { break };
        if e.0 == 0x30 {
            seqs.push(e);
        } else if e.0 == 0xA3 {
            if let Some(lst) = der(d, e.1, e.2) {
                let mut q = lst.1;
                while q < lst.2 {
                    let Some(x) = der(d, q, lst.2) else { break };
                    if let Some(oid) = der(d, x.1, x.2) {
                        if oid.0 == 0x06 {
                            exts.push(hex(&d[oid.1..oid.2]));
                        }
                    }
                    q = x.2;
                }
            }
        }
        p = e.2;
    }
    if seqs.len() < 4 {
        // signature, issuer, validity, subject
        return None;
    }
    Some((seqs, exts))
}

/// X.509 certificate (DER) -> (JA4X or "" if it cannot be walked, it names itself as its issuer).
pub fn ja4x(d: &[u8]) -> (String, bool) {
    let Some((seqs, exts)) = cert(d) else { return (String::new(), false) };
    let issuer = name_oids(d, seqs[1].1, seqs[1].2);
    let subject = name_oids(d, seqs[3].1, seqs[3].2);
    let text = format!(
        "{}_{}_{}",
        sha12(issuer.join(",").as_bytes()),
        sha12(subject.join(",").as_bytes()),
        sha12(exts.join(",").as_bytes())
    );
    let own = seqs[1].2 > seqs[1].1 && d[seqs[1].1..seqs[1].2] == d[seqs[3].1..seqs[3].2];
    (text, own)
}

fn split_seq<'a>(data: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + sep.len() <= data.len() {
        if &data[i..i + sep.len()] == sep {
            out.push(&data[start..i]);
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    out.push(&data[start..]);
    out
}

fn strip(mut v: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = v {
        if *first == b' ' || *first == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = v {
        if *last == b' ' || *last == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    v
}

fn join_bytes(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(p);
    }
    out
}

pub struct HttpRequest {
    pub ja4h: String,
    pub host: String,
}

/// Request line + headers -> JA4H and the Host name.  `seen` remembers the hash of header-name
/// lists, which are the same for every request a program makes.
pub fn http_request(head: &[u8], seen: &mut Vec<(Vec<u8>, String)>) -> Option<HttpRequest> {
    let lines = split_seq(head, b"\r\n");
    let req: Vec<&[u8]> = lines[0].split(|c| *c == b' ').collect();
    if req.len() < 3 {
        return None;
    }
    let mut names: Vec<&[u8]> = Vec::new();
    let mut cookies: Vec<&[u8]> = Vec::new();
    let (mut cookie, mut referer) = (false, false);
    let mut lang = "0000".to_string();
    let mut host = String::new();
    for line in &lines[1..] {
        if line.is_empty() {
            break;
        }
        let i = match line.iter().position(|c| *c == b':') {
            Some(i) if i > 0 => i,
            _ => continue,
        };
        let name = &line[..i];
        let value = strip(&line[i + 1..]);
        if name.eq_ignore_ascii_case(b"COOKIE") {
            cookie = true;
            for piece in value.split(|c| *c == b';') {
                let piece = strip(piece);
                if !piece.is_empty() {
                    cookies.push(piece);
                }
            }
        } else if name.eq_ignore_ascii_case(b"REFERER") {
            referer = true;
        } else {
            names.push(name);
            if name.eq_ignore_ascii_case(b"ACCEPT-LANGUAGE") {
                let first = value.split(|c| *c == b',').next().unwrap_or(&[]);
                let mut tag: Vec<u8> = first.iter().map(|c| c.to_ascii_lowercase()).filter(|c| *c != b'-').collect();
                tag.extend_from_slice(b"0000");
                tag.truncate(4);
                lang = printable(&tag);
            } else if name.eq_ignore_ascii_case(b"HOST") {
                let mut h = value;
                if let Some(k) = h.iter().rposition(|c| *c == b':') {
                    if k > 0 && !h.starts_with(b"[") {
                        h = &h[..k];
                    }
                }
                host = hostname(h);
            }
        }
    }
    let method = match req[0] {
        b"GET" => "ge",
        b"HEAD" => "he",
        b"OPTIONS" => "op",
        b"TRACE" => "tr",
        b"DELETE" => "de",
        b"PUT" => "pu",
        b"POST" => "po",
        b"PATCH" => "pa",
        b"CONNECT" => "co",
        _ => "un",
    };
    let version = match req[req.len() - 1] {
        b"HTTP/1.0" => "10",
        b"HTTP/1.1" => "11",
        b"HTTP/2.0" => "20",
        b"HTTP/3.0" => "30",
        _ => "00",
    };
    let a = format!(
        "{}{}{}{}{:02}{}",
        method,
        version,
        if cookie { "c" } else { "n" },
        if referer { "r" } else { "n" },
        names.len().min(99),
        lang
    );
    cookies.sort_unstable();
    let mut cnames: Vec<&[u8]> = cookies.iter().map(|c| c.split(|x| *x == b'=').next().unwrap_or(&[])).collect();
    cnames.sort_unstable();
    let joined = join_bytes(&names);
    let at = match seen.iter().position(|e| e.0 == joined) {
        Some(at) => at,
        None => {
            if seen.len() >= 64 {
                seen.remove(0);
            }
            let hash = sha12(&joined);
            seen.push((joined, hash));
            seen.len() - 1
        }
    };
    Some(HttpRequest {
        ja4h: format!("{}_{}_{}_{}", a, seen[at].1, sha12(&join_bytes(&cnames)), sha12(&join_bytes(&cookies))),
        host,
    })
}

/// TCP header at l4 (a SYN or SYN-ACK) -> JA4T / JA4TS, "" if the window is 0.
pub fn ja4t(buf: &[u8], l4: usize, end: usize) -> String {
    let win = be16(buf, l4 + 14);
    if win == 0 {
        return String::new();
    }
    let stop = end.min(l4 + (((buf[l4 + 12] >> 4) as usize) << 2));
    let mut kinds: Vec<u8> = Vec::new();
    let (mut mss, mut wscale) = (0u16, 0u8);
    let mut p = l4 + 20;
    while p < stop {
        let k = buf[p];
        if k == 0 {
            break;
        }
        kinds.push(k);
        if k == 1 {
            p += 1;
            continue;
        }
        if p + 1 >= stop {
            break;
        }
        let ln = buf[p + 1] as usize;
        if ln < 2 || p + ln > stop {
            break;
        }
        if k == 2 && ln == 4 {
            mss = be16(buf, p + 2);
        } else if k == 3 && ln == 3 {
            wscale = buf[p + 2];
        }
        p += ln;
    }
    let opts = if kinds.is_empty() { "00".to_string() } else { join_dec(&kinds, "-") };
    let mss_s = if mss != 0 { format!("{:02}", mss) } else { "00".to_string() };
    let ws_s = if wscale != 0 { wscale.to_string() } else { "00".to_string() };
    format!("{}_{}_{}_{}", win, opts, mss_s, ws_s)
}

/// Most common key; smallest wins a tie; 0 for nothing.
/// Most common length of (length, count) pairs; the smallest wins a tie; 0 for nothing.
pub fn mode(hist: &[(u32, u32)]) -> u32 {
    let (mut best, mut top) = (0u32, 0u32);
    for &(k, v) in hist {
        if v > top || (v == top && v != 0 && k < best) {
            best = k;
            top = v;
        }
    }
    best
}

pub fn ja4ssh(hc: &[(u32, u32)], hs: &[(u32, u32)], nc: u64, ns: u64, ac: u64, as_: u64) -> String {
    format!("c{}s{}_c{}s{}_c{}s{}", mode(hc), mode(hs), nc, ns, ac, as_)
}
