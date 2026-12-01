//! Second passes over a scanned capture: pattern search, and the digest two captures are compared by.
//! Mirrors py_func/content.py (the module text there explains the outputs); tests/test_engines.py
//! checks that both write the same bytes.
//!
//! The capture is read once, front to back, a window at a time.  What depends only on a packet
//! (matching, hashing) is done by several threads; what depends on the packets before it (the
//! seams of a flow, first-come tables, the limit) is then applied in file order.

use crate::hash::md5_key;
use crate::rx;
use crate::{dissect, rd16, rd32, FxMap, Hit, Part};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const MAX_FRAME: usize = 1 << 18;
pub const MAX_HITS: usize = 2_000_000;
const MAX_PATTERN: usize = 256;
const SEAMS: usize = 1 << 18; // flow directions whose last payload is remembered; then start over
const DISTINCT: usize = 1 << 20; // keys per kind
const KINDS: [&str; 5] = ["payload", "prefix", "head", "string", "shape"];
const DIGEST_VERSION: u32 = 2;
const SIMS: usize = 1 << 17; // flows whose beginnings are being gathered; then the older half is closed as it is
const SIM_WINDOW: usize = 128; // bytes of each direction that count for the similarity signature (simsig.py)
const SIM_BINS: usize = 32;
const SIM_LEAST: usize = 32; // pieces below which there is no signature
const WINDOW: usize = 1 << 23; // bytes of the capture worked on at a time: what the threads read is still in the cache
const SHARE: usize = 64; // packets handed to a thread at a time, at least

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
}

// ---- meta.json -------------------------------------------------------------------------------

enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn at(&self, i: usize) -> Option<&Json> {
        match self {
            Json::Arr(items) => items.get(i),
            _ => None,
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            Json::Num(v) => Some(*v),
            _ => None,
        }
    }
    fn text(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn items(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonText<'a> {
    b: &'a [u8],
    p: usize,
}

impl JsonText<'_> {
    fn space(&mut self) {
        while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\n' | b'\r' | b'\t') {
            self.p += 1;
        }
    }

    fn word(&mut self, word: &[u8], value: Json) -> Option<Json> {
        if self.b[self.p..].starts_with(word) {
            self.p += word.len();
            Some(value)
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<String> {
        self.p += 1; // the opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.p)?;
            self.p += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.b.get(self.p)?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let hex = std::str::from_utf8(self.b.get(self.p..self.p + 4)?).ok()?;
                            self.p += 4;
                            let ch = char::from_u32(u32::from_str_radix(hex, 16).ok()?).unwrap_or('?');
                            out.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > 64 {
            return None;
        }
        self.space();
        match *self.b.get(self.p)? {
            b'n' => self.word(b"null", Json::Null),
            b'N' => self.word(b"NaN", Json::Num(f64::NAN)),
            b'I' => self.word(b"Infinity", Json::Num(f64::INFINITY)),
            b'-' if self.b[self.p..].starts_with(b"-Infinity") => self.word(b"-Infinity", Json::Num(f64::NEG_INFINITY)),
            b't' => self.word(b"true", Json::Bool(true)),
            b'f' => self.word(b"false", Json::Bool(false)),
            b'"' => self.string().map(Json::Str),
            b'[' => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    if *self.b.get(self.p)? == b']' {
                        self.p += 1;
                        return Some(Json::Arr(items));
                    }
                    if !items.is_empty() {
                        if self.b[self.p] != b',' {
                            return None;
                        }
                        self.p += 1;
                    }
                    items.push(self.value(depth + 1)?);
                }
            }
            b'{' => {
                self.p += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    if *self.b.get(self.p)? == b'}' {
                        self.p += 1;
                        return Some(Json::Obj(items));
                    }
                    if !items.is_empty() {
                        if self.b[self.p] != b',' {
                            return None;
                        }
                        self.p += 1;
                        self.space();
                    }
                    if *self.b.get(self.p)? != b'"' {
                        return None;
                    }
                    let key = self.string()?;
                    self.space();
                    if *self.b.get(self.p)? != b':' {
                        return None;
                    }
                    self.p += 1;
                    items.push((key, self.value(depth + 1)?));
                }
            }
            _ => {
                let start = self.p;
                while self.p < self.b.len() && matches!(self.b[self.p], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.p += 1;
                }
                std::str::from_utf8(&self.b[start..self.p]).ok()?.parse::<f64>().ok().map(Json::Num)
            }
        }
    }
}

/// What the passes need to know of meta.json.
struct Meta {
    pcapng: bool,
    le: bool,
    hdr: usize,
    lt0: u32,
    sec_off: Vec<u64>,
    sec_le: Vec<bool>,
    sec_if: Vec<Vec<u32>>,
    flows: usize,
}

fn read_meta(folder: &Path) -> io::Result<Meta> {
    let raw = fs::read(folder.join("meta.json"))?;
    let json = JsonText { b: &raw, p: 0 }.value(0).ok_or_else(|| bad("bad meta.json"))?;
    let missing = || bad("bad meta.json");
    let pcapng = json.get("format").and_then(Json::text).ok_or_else(missing)? == "pcapng";
    let flows = json.get("flows").and_then(Json::num).ok_or_else(missing)? as usize;
    let mut meta = Meta { pcapng, le: true, hdr: 16, lt0: 0, sec_off: Vec::new(), sec_le: Vec::new(), sec_if: Vec::new(), flows };
    if pcapng {
        for s in json.get("sections").and_then(Json::items).ok_or_else(missing)? {
            meta.sec_off.push(s.at(0).and_then(Json::num).ok_or_else(missing)? as u64);
            meta.sec_le.push(s.at(1).and_then(Json::text).ok_or_else(missing)? == "<");
            meta.sec_if.push(Vec::new());
        }
        for i in json.get("ifaces").and_then(Json::items).ok_or_else(missing)? {
            let sec = i.at(0).and_then(Json::num).ok_or_else(missing)? as usize;
            let lt = i.at(1).and_then(Json::num).ok_or_else(missing)? as u32;
            meta.sec_if.get_mut(sec).ok_or_else(missing)?.push(lt);
        }
    } else {
        meta.le = json.get("endian").and_then(Json::text).ok_or_else(missing)? == "<";
        meta.hdr = json.get("hdr").and_then(Json::num).ok_or_else(missing)? as usize;
        meta.lt0 = json.get("linktypes").and_then(|v| v.at(0)).and_then(Json::num).ok_or_else(missing)? as u32;
    }
    Ok(meta)
}

// ---- the capture, a window at a time -----------------------------------------------------------

/// One indexed packet: where its captured bytes lie in the window.
#[derive(Clone, Copy)]
struct Desc {
    n: u32,
    flow: u32,
    lt: u32,
    start: u32,
    len: u32,
    wire: u64,
}

struct Frames {
    f: File,
    size: u64,
    buf: Vec<u8>,
    base: u64, // file offset of buf[0]
    len: usize,
    offs: BufReader<File>,
    flows: BufReader<File>,
    total: u64,
    n: u64,
    next: Option<(u64, u32)>, // a packet read from the index, not yet put in a window
    descs: Vec<Desc>,
    meta: Meta,
}

impl Frames {
    fn open(path: &str, folder: &Path) -> io::Result<Frames> {
        let meta = read_meta(folder)?;
        let f = File::open(path)?;
        let size = f.metadata()?.len();
        let offs = File::open(folder.join("pkt_off.u64"))?;
        let total = offs.metadata()?.len() / 8;
        let flows = File::open(folder.join("pkt_flow.u32"))?;
        if flows.metadata()?.len() / 4 < total {
            return Err(bad("pkt_flow.u32 is shorter than pkt_off.u64"));
        }
        Ok(Frames {
            f,
            size,
            buf: Vec::new(),
            base: 0,
            len: 0,
            offs: BufReader::with_capacity(1 << 16, offs),
            flows: BufReader::with_capacity(1 << 16, flows),
            total,
            n: 0,
            next: None,
            descs: Vec::new(),
            meta,
        })
    }

    fn index(&mut self) -> io::Result<Option<(u64, u32)>> {
        if let Some(e) = self.next.take() {
            return Ok(Some(e));
        }
        if self.n >= self.total {
            return Ok(None);
        }
        let (mut a, mut b) = ([0u8; 8], [0u8; 4]);
        self.offs.read_exact(&mut a)?;
        self.flows.read_exact(&mut b)?;
        Ok(Some((u64::from_le_bytes(a), u32::from_le_bytes(b))))
    }

    /// Make buf hold the file from `off` on: WINDOW bytes, fewer at its end.
    fn window(&mut self, off: u64) -> io::Result<()> {
        let want = (WINDOW as u64).min(self.size.saturating_sub(off)) as usize;
        if self.buf.len() < WINDOW {
            self.buf.resize(WINDOW, 0);
        }
        if off >= self.base && off < self.base + self.len as u64 {
            let skip = (off - self.base) as usize;
            self.buf.copy_within(skip..self.len, 0);
            self.len -= skip;
        } else {
            self.f.seek(SeekFrom::Start(off))?;
            self.len = 0;
        }
        self.base = off;
        while self.len < want {
            match self.f.read(&mut self.buf[self.len..want]) {
                Ok(0) => break,
                Ok(k) => self.len += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Where the packet at file offset `off` lies in the window; None if it reaches past it.
    fn describe(&self, off: u64) -> io::Result<Option<(u32, usize, usize, u64)>> {
        let m = &self.meta;
        let end_of_file = self.base + self.len as u64 >= self.size;
        if off < self.base {
            return Ok(None);
        }
        let rel = off - self.base;
        if rel > self.len as u64 {
            return Ok(if end_of_file { Some((if m.pcapng { 0 } else { m.lt0 }, self.len, 0, 0)) } else { None });
        }
        let rel = rel as usize;
        let avail = self.len - rel;
        let win = &self.buf[..self.len];
        if !m.pcapng {
            if avail < 16 {
                return Ok(if end_of_file { Some((m.lt0, self.len, 0, 0)) } else { None });
            }
            let incl = rd32(win, rel + 8, m.le) as usize;
            let wlen = rd32(win, rel + 12, m.le) as u64;
            let take = incl.min(MAX_FRAME);
            if avail < m.hdr + take && !end_of_file {
                return Ok(None);
            }
            let start = rel + m.hdr.min(avail);
            return Ok(Some((m.lt0, start, take.min(self.len - start), wlen.max(incl as u64))));
        }
        if avail < 28 {
            return Ok(if end_of_file { Some((0, self.len, 0, 0)) } else { None });
        }
        let sec = m.sec_off.partition_point(|&o| o <= off).max(1) - 1;
        let (le, ifs) = match (m.sec_le.get(sec), m.sec_if.get(sec)) {
            (Some(le), Some(ifs)) => (*le, ifs),
            _ => return Err(bad("bad meta.json")),
        };
        let btype = rd32(win, rel, le);
        let blen = rd32(win, rel + 4, le) as usize;
        let mut a = rd32(win, rel + 8, le) as usize;
        let cap = rd32(win, rel + 20, le) as usize;
        let wl = rd32(win, rel + 24, le) as usize;
        if btype == 3 {
            let take = a.min(blen.saturating_sub(16)).min(MAX_FRAME);
            if avail < 12 + take && !end_of_file {
                return Ok(None);
            }
            let lt = ifs.first().copied().unwrap_or(0);
            return Ok(Some((lt, rel + 12, take.min(avail - 12), a as u64)));
        }
        if btype != 6 {
            a = rd16(win, rel + 8, le) as usize; // the old packet block
        }
        let take = cap.min(blen.saturating_sub(32)).min(MAX_FRAME);
        if avail < 28 + take && !end_of_file {
            return Ok(None);
        }
        let lt = ifs.get(a).copied().unwrap_or(0);
        Ok(Some((lt, rel + 28, take.min(avail - 28), wl.max(cap) as u64)))
    }

    /// The next run of packets that fit in one window: fills `descs`; false when there are no more.
    fn batch(&mut self) -> io::Result<bool> {
        self.descs.clear();
        let Some((first, flow)) = self.index()? else { return Ok(false) };
        self.window(first)?;
        let mut cur = (first, flow);
        loop {
            match self.describe(cur.0)? {
                Some((lt, start, len, wire)) => {
                    self.descs.push(Desc { n: self.n as u32, flow: cur.1, lt, start: start as u32, len: len as u32, wire });
                    self.n += 1;
                }
                None => {
                    self.next = Some(cur);
                    break;
                }
            }
            match self.index()? {
                Some(e) => cur = e,
                None => break,
            }
        }
        Ok(true)
    }
}

fn threads() -> usize {
    if let Ok(v) = std::env::var("TRAWL_THREADS") {
        if let Ok(n) = v.parse::<usize>() {
            return n.clamp(1, 64);
        }
    }
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8)
}

/// Run `work` over `descs` in shares of `per` packets (returned), taken by whichever thread is free:
/// `outs[i]` gets what the i-th share gave.
#[allow(clippy::type_complexity)]
fn spread<O: Send + Default>(
    descs: &[Desc],
    win: &[u8],
    threads: usize,
    outs: &mut Vec<Mutex<O>>,
    work: &(dyn Fn(&[Desc], &[u8], &mut O) + Sync),
) -> usize {
    let per = if threads <= 1 { descs.len().max(1) } else { (descs.len() / (threads * 6)).clamp(SHARE, 8192) };
    let shares = (descs.len() + per - 1) / per;
    while outs.len() < shares {
        outs.push(Mutex::new(O::default()));
    }
    let run = |i: usize| {
        let mut out = outs[i].lock().unwrap_or_else(|e| e.into_inner());
        work(&descs[i * per..descs.len().min((i + 1) * per)], win, &mut out);
    };
    if shares <= 1 || threads <= 1 {
        (0..shares).for_each(run);
        return per;
    }
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads.min(shares) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= shares {
                    break;
                }
                run(i);
            });
        }
    });
    per
}

fn tick(done: u64, total: u64, hits: Option<usize>) {
    let out = io::stdout();
    let mut lock = out.lock();
    let _ = match hits {
        Some(h) => writeln!(lock, "P {} {} {}", done, total, h),
        None => writeln!(lock, "P {} {}", done, total),
    };
    let _ = lock.flush();
}

/// TCP or UDP payload of a frame: (first byte, end, it is TCP, direction as the scan orders it).
fn payload(data: &[u8], d: &Desc, parts: &mut Vec<Part>, udp: bool) -> Option<(usize, usize, bool, u8)> {
    let Hit::Ip(h) = dissect(data, 0, data.len(), d.lt, (data.len() as u64) < d.wire, parts) else { return None };
    let pay = if h.tcp {
        let pay = h.l4 + (((data[h.l4 + 12] >> 4) as usize) << 2);
        if pay < h.l4 + 20 || pay >= h.pend {
            return None;
        }
        pay
    } else if udp && h.proto == 17 && h.ports && h.pend > h.l4 + 8 {
        h.l4 + 8
    } else {
        return None;
    };
    Some((pay, h.pend, h.tcp, if (h.src, h.sport) <= (h.dst, h.dport) { 0 } else { 1 }))
}

// ---- search ------------------------------------------------------------------------------------

struct Pattern {
    pat: Vec<u8>,
    mask: Vec<u8>,
    anchor: usize,     // the byte looked for first: the one that says most
    inner: [bool; 256], // bytes that fit somewhere after the first place
}

impl Pattern {
    #[inline]
    fn at(&self, data: &[u8]) -> bool {
        data.iter().zip(self.pat.iter().zip(self.mask.iter())).all(|(d, (p, m))| d & m == *p)
    }
}

/// What is searched for: byte patterns under masks and regular expressions, each with its number.
struct Wanted {
    masked: Vec<(u32, Pattern)>,
    programs: Vec<(u32, rx::Program)>,
}

/// The patterns file: a count, then for every pattern its length, its bytes and its mask, or, with the
/// top bit of the length set, a regular expression as a program (py_func/rxprog.py).
fn read_patterns(path: &str) -> io::Result<Wanted> {
    let raw = fs::read(path)?;
    let short = || bad("bad patterns file");
    let word = |p: usize| raw.get(p..p + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or_else(short);
    let count = word(0)?;
    if count > 0xFFFF {
        return Err(bad("too many patterns"));
    }
    let mut p = 4;
    let mut out = Wanted { masked: Vec::new(), programs: Vec::new() };
    for index in 0..count as u32 {
        let len = word(p)?;
        p += 4;
        if len & 0x8000_0000 != 0 {
            let len = len & 0x7FFF_FFFF;
            let program = raw.get(p..p + len).and_then(rx::Program::read).ok_or_else(|| bad("bad regex program"))?;
            out.programs.push((index, program));
            p += len;
            continue;
        }
        if !(1..=MAX_PATTERN).contains(&len) {
            return Err(bad("pattern length"));
        }
        let mask = raw.get(p + len..p + 2 * len).ok_or_else(short)?.to_vec();
        // under a mask of 0 the byte given does not matter (to Python it is "any byte")
        let pat: Vec<u8> = raw[p..p + len].iter().zip(mask.iter()).map(|(b, m)| if *m == 0 { 0 } else { *b }).collect();
        p += 2 * len;
        if pat.iter().zip(mask.iter()).any(|(b, m)| b & !m != 0) {
            return Err(bad("pattern not normalised"));
        }
        // a byte that is rare in traffic and fully given is the quickest to look for
        let weight = |i: usize| {
            let common = match pat[i] {
                0x00 => 200,
                0xFF => 120,
                b' ' | b'e' | b't' | b'a' | b'o' | b'E' | b'T' | b'A' | b'O' => 60,
                0x21..=0x7E => 30,
                _ => 0,
            };
            (mask[i].count_ones() as i32) * 256 - common
        };
        let anchor = (0..len).max_by_key(|&i| (weight(i), std::cmp::Reverse(i))).unwrap_or(0);
        let mut inner = [false; 256];
        for (v, fits) in inner.iter_mut().enumerate() {
            *fits = (1..len).any(|q| v as u8 & mask[q] == pat[q]);
        }
        out.masked.push((index, Pattern { pat, mask, anchor, inner }));
    }
    if p != raw.len() {
        return Err(short());
    }
    Ok(out)
}

/// Leftmost matches of `p` in `data` that do not overlap.
fn matches(data: &[u8], p: &Pattern, mut found: impl FnMut(usize)) {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let len = p.pat.len();
    if data.len() < len {
        return;
    }
    let k = p.anchor;
    let (ab, am) = (p.pat[k], p.mask[k]);
    let (wb, wm) = (LO * ab as u64, LO * am as u64);
    let stop = data.len() - len + k + 1; // one past the last place the anchor byte can be
    let mut j = k;
    while j < stop {
        if j + 8 <= stop {
            let w = u64::from_le_bytes([data[j], data[j + 1], data[j + 2], data[j + 3], data[j + 4], data[j + 5], data[j + 6], data[j + 7]]);
            let x = (w & wm) ^ wb; // a zero byte where the anchor fits
            let t = x.wrapping_sub(LO) & !x & HI;
            if t == 0 {
                j += 8;
                continue;
            }
            j += (t.trailing_zeros() / 8) as usize;
        } else if data[j] & am != ab {
            j += 1;
            continue;
        }
        let start = j - k;
        if p.at(&data[start..start + len]) {
            found(start);
            j = start + len + k;
        } else {
            j += 1;
        }
    }
}

#[derive(Default)]
struct Found {
    hits: Vec<[u32; 3]>,
    ends: Vec<u32>,                // per frame: how many of `hits` there are up to and including it
    segs: Vec<(u32, u8, u32, u32)>, // TCP payloads: (frame of this share, direction, first byte, end)
    machine: rx::Machine,
    over: bool, // a regular expression took more steps than a packet may cost
}

fn search_frames(descs: &[Desc], win: &[u8], pats: &Wanted, seams: bool, out: &mut Found) {
    out.hits.clear();
    out.ends.clear();
    out.segs.clear();
    let mut parts: Vec<Part> = Vec::new();
    for (i, d) in descs.iter().enumerate() {
        let data = &win[d.start as usize..(d.start + d.len) as usize];
        for (idx, p) in &pats.masked {
            let value = (idx << 16) | p.pat.len() as u32;
            matches(data, p, |at| out.hits.push([d.n, at as u32, value]));
        }
        for (idx, program) in &pats.programs {
            let hits = &mut out.hits;
            let found = |at: usize, len: usize| hits.push([d.n, at as u32, (idx << 16) | len.min(0x7FFF) as u32]);
            if program.find(data, &mut out.machine, found).is_err() {
                out.over = true;
                return;
            }
        }
        out.ends.push(out.hits.len() as u32);
        if seams {
            if let Some((pay, pend, true, dir)) = payload(data, d, &mut parts, false) {
                out.segs.push((i as u32, dir, pay as u32, pend as u32));
            }
        }
    }
}

/// Find the patterns of `pattern_file` and write the hits to `out`.  -> (hits, cut short)
pub fn search(path: &str, folder: &str, pattern_file: &str, out: &str, limit: usize) -> io::Result<(usize, bool)> {
    let pats = read_patterns(pattern_file)?;
    let mut frames = Frames::open(path, Path::new(folder))?;
    let tail_n = pats.masked.iter().map(|(_, p)| p.pat.len()).max().unwrap_or(1) - 1;
    let threads = threads();
    let mut found: Vec<Mutex<Found>> = Vec::new();
    // the end of what each direction of a flow sent so far: slot number, then tail_n bytes a slot
    let mut slots: FxMap<u64, u32> = FxMap::default();
    let mut tails: Vec<u8> = Vec::new();
    let mut sizes: Vec<u8> = Vec::new();
    let mut rec: Vec<[u32; 3]> = Vec::new();
    let mut cut = false;
    'all: while frames.batch()? {
        let descs = &frames.descs;
        let win = &frames.buf[..frames.len];
        tick(descs[0].n as u64, frames.total, Some(rec.len()));
        let per = spread(descs, win, threads, &mut found, &|d, w, o| search_frames(d, w, &pats, tail_n > 0, o));
        if found.iter_mut().any(|share| share.get_mut().unwrap_or_else(|e| e.into_inner()).over) {
            return Err(bad("regex: more steps than a packet may cost"));
        }
        for (part, share) in descs.chunks(per).zip(found.iter_mut()) {
            let share = share.get_mut().unwrap_or_else(|e| e.into_inner());
            let (mut taken, mut seg) = (0usize, 0usize);
            for (i, d) in part.iter().enumerate() {
                let end = share.ends[i] as usize;
                rec.extend_from_slice(&share.hits[taken..end]);
                taken = end;
                if seg < share.segs.len() && share.segs[seg].0 == i as u32 {
                    let (_, dir, pay, pend) = share.segs[seg];
                    seg += 1;
                    let data = &win[(d.start + pay) as usize..(d.start + pend) as usize];
                    let last = &data[data.len().saturating_sub(tail_n)..];
                    let key = ((d.flow as u64) << 1) | dir as u64;
                    match slots.get(&key) {
                        None => {
                            if slots.len() >= SEAMS {
                                slots.clear();
                                tails.clear();
                                sizes.clear();
                            }
                            slots.insert(key, sizes.len() as u32);
                            sizes.push(last.len() as u8);
                            tails.extend_from_slice(last);
                            tails.resize(sizes.len() * tail_n, 0);
                        }
                        Some(&slot) => {
                            let at = slot as usize * tail_n;
                            let have = sizes[slot as usize] as usize;
                            let prev = &mut tails[at..at + tail_n];
                            for (idx, p) in &pats.masked {
                                // a match across the seam: q bytes of it before, the rest here; the one that
                                // starts first has the most before
                                let size = p.pat.len();
                                if !p.inner[data[0] as usize] {
                                    continue;
                                }
                                let most = have.min(size - 1);
                                let least = size.saturating_sub(data.len()).max(1);
                                let end = prev[have - 1];
                                for q in (least..=most).rev() {
                                    if end & p.mask[q - 1] == p.pat[q - 1]
                                        && data[0] & p.mask[q] == p.pat[q]
                                        && (0..q).all(|k| prev[have - q + k] & p.mask[k] == p.pat[k])
                                        && (q..size).all(|k| data[k - q] & p.mask[k] == p.pat[k])
                                    {
                                        rec.push([d.n, pay, (idx << 16) | 0x8000 | (size - q) as u32]);
                                        break;
                                    }
                                }
                            }
                            if last.len() >= tail_n {
                                prev.copy_from_slice(last);
                                sizes[slot as usize] = tail_n as u8;
                            } else {
                                let keep = have.min(tail_n - last.len());
                                prev.copy_within(have - keep..have, 0);
                                prev[keep..keep + last.len()].copy_from_slice(last);
                                sizes[slot as usize] = (keep + last.len()) as u8;
                            }
                        }
                    }
                }
                if rec.len() >= limit {
                    cut = true;
                    break 'all;
                }
            }
        }
    }
    rec.sort_unstable();
    rec.dedup();
    let mut raw: Vec<u8> = Vec::with_capacity(rec.len() * 12);
    for r in &rec {
        for v in r {
            raw.extend_from_slice(&v.to_le_bytes());
        }
    }
    fs::write(out, &raw)?;
    tick(frames.total, frames.total, Some(rec.len()));
    Ok((rec.len(), cut))
}

// ---- digest ------------------------------------------------------------------------------------

/// What one packet with a payload adds, as far as it can be told from the packet alone.
#[derive(Clone, Copy)]
struct Packet {
    n: u32,
    flow: u32,
    dir: u8,
    pay: u32,
    at: u32, // where the payload starts in the window
    size: u32,
    payload: u64, // keys; 0 for none
    prefix: u64,
    head: u64,    // counts only if it is the first payload of its direction
    strings: u32, // how many entries of `strings` are this packet's
}

#[derive(Default)]
struct Digested {
    packets: Vec<Packet>,
    strings: Vec<(u64, u32, u32)>, // key, offset in the frame, length
}

#[inline]
fn printable(b: u8) -> bool {
    b.wrapping_sub(0x20) < 0x5F
}

/// Filler: the same byte all the way.
#[inline]
fn filler(b: &[u8]) -> bool {
    b.iter().all(|&x| x == b[0])
}

fn digest_frames(descs: &[Desc], win: &[u8], out: &mut Digested) {
    out.packets.clear();
    out.strings.clear();
    let mut parts: Vec<Part> = Vec::new();
    for d in descs {
        let data = &win[d.start as usize..(d.start + d.len) as usize];
        let Some((pay, pend, _, dir)) = payload(data, d, &mut parts, true) else { continue };
        let body = &data[pay..pend];
        let size = body.len();
        let at = d.start + pay as u32;
        let mut p = Packet { n: d.n, flow: d.flow, dir, pay: pay as u32, at, size: size as u32, payload: 0, prefix: 0, head: 0, strings: 0 };
        if size >= 24 && !filler(&body[..size.min(4096)]) {
            p.payload = md5_key(&(size as u32).to_le_bytes(), &body[..size.min(4096)]);
        }
        if size >= 16 && !filler(&body[..16]) {
            p.prefix = md5_key(&[], &body[..16]);
        }
        if size >= 8 && !filler(&body[..size.min(32)]) {
            p.head = md5_key(&[], &body[..size.min(32)]);
        }
        // runs of 8 or more printable characters: every such run holds one of the bytes 7, 15, 23 ... after
        // the last run, so only those have to be looked at.  The first 32 runs count, filler or not.
        let mut runs = 0;
        let mut at = 7;
        while at < size && runs < 32 {
            if !printable(body[at]) {
                at += 8;
                continue;
            }
            let mut s = at;
            while s > 0 && printable(body[s - 1]) {
                s -= 1;
            }
            let mut e = at + 1;
            while e < size && printable(body[e]) {
                e += 1;
            }
            if e - s >= 8 {
                let ln = (e - s).min(64);
                if !filler(&body[s..s + ln]) {
                    out.strings.push((md5_key(&[], &body[s..s + ln]), (pay + s) as u32, ln as u32));
                    p.strings += 1;
                }
                runs += 1;
            }
            at = e + 8;
        }
        out.packets.push(p);
    }
}

struct Table {
    seen: FxMap<u64, (u64, u32, u32, u32)>, // key -> count, example frame (shape: flow), offset, length
    full: bool,
}

impl Table {
    #[inline]
    fn add(&mut self, key: u64, frame: u32, off: u32, ln: u32) {
        if let Some(e) = self.seen.get_mut(&key) {
            e.0 += 1;
        } else if self.seen.len() < DISTINCT {
            self.seen.insert(key, (1, frame, off, ln));
        } else {
            self.full = true;
        }
    }
}

/// The similarity signature of how a stream begins, as py_func/simsig.py makes it: every 4-byte piece
/// of the first bytes each side sent is hashed, the top five bits of the hash pick one of 32 bins, a bin
/// keeps its smallest hash and gives one byte.  `out` (32 zero bytes) stays as it is when there is too
/// little to go by; bytes that are one value repeated count as nothing.
fn signature(client: &[u8], server: &[u8], out: &mut [u8]) {
    let mut mins = [u64::MAX; SIM_BINS];
    let mut pieces = 0;
    for (tag, data) in [(0u64, client), (1u64 << 32, server)] {
        let data = &data[..data.len().min(SIM_WINDOW)];
        if data.len() < 4 || filler(data) {
            continue;
        }
        for piece in data.windows(4) {
            let v = u32::from_le_bytes([piece[0], piece[1], piece[2], piece[3]]) as u64 | tag;
            let mut h = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            h = (h ^ (h >> 32)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
            h ^= h >> 32;
            let bin = (h >> 59) as usize;
            let low = h & ((1 << 59) - 1);
            if low < mins[bin] {
                mins[bin] = low;
            }
        }
        pieces += data.len() - 3;
    }
    if pieces < SIM_LEAST {
        return;
    }
    for (bin, byte) in out.iter_mut().enumerate() {
        let mut j = bin;
        while mins[j] == u64::MAX {
            j = (j + 1) & (SIM_BINS - 1); // an empty bin borrows from the next one that is not
        }
        *byte = (mins[j] % 255 + 1) as u8;
    }
}

/// For every flow, which of its ends is the client as the scan has it: 0 the lower one (the direction
/// called 0 here), 1 the higher one, 2 for a flow without addresses.
fn clients(dir: &Path, flows: usize) -> io::Result<Vec<u8>> {
    let column = |name: &str, width: usize| -> io::Result<Vec<u8>> {
        let raw = fs::read(dir.join(name))?;
        if raw.len() < width * flows {
            return Err(bad("the scan has fewer flows than meta.json says"));
        }
        Ok(raw)
    };
    let (a, ap, b, bp) = (column("a.u32", 4)?, column("ap.u16", 2)?, column("b.u32", 4)?, column("bp.u16", 2)?);
    let ips = fs::read(dir.join("ips.bin"))?;
    // address and port of one end, as the scan compares them
    let end = |ids: &[u8], ports: &[u8], f: usize| -> ([u8; 18], usize) {
        let id = u32::from_le_bytes([ids[4 * f], ids[4 * f + 1], ids[4 * f + 2], ids[4 * f + 3]]) as usize;
        let from = (17 * id + 1).min(ips.len());
        let addr = &ips[from..(17 * id + 17).min(ips.len())];
        let mut out = [0u8; 18];
        out[..addr.len()].copy_from_slice(addr);
        out[addr.len()] = ports[2 * f + 1];
        out[addr.len() + 1] = ports[2 * f];
        (out, addr.len() + 2)
    };
    let mut out = vec![0u8; flows];
    for (f, who) in out.iter_mut().enumerate() {
        if a[4 * f..4 * f + 4] == [0, 0, 0, 0] {
            *who = 2;
            continue;
        }
        let ((x, xn), (y, yn)) = (end(&a, &ap, f), end(&b, &bp, f));
        *who = (x[..xn] > y[..yn]) as u8;
    }
    Ok(out)
}

/// What the two ends of one flow sent first, as far as it is known.
struct Begin {
    flow: u32,
    len: [u8; 2],
    data: [[u8; SIM_WINDOW]; 2], // of the lower end, of the higher end
}

const NOWHERE: u32 = u32::MAX;
const SIM_BATCH: usize = 4096; // closed flows whose signatures are worked out together

/// The beginnings of the flows, gathered for their signatures.
struct Sims {
    client: Vec<u8>,
    slot: Vec<u32>,       // flow -> where in `begins` it is being gathered, or NOWHERE
    begins: Vec<Begin>,
    free: Vec<u32>,
    open: usize,          // flows being gathered
    order: VecDeque<u32>, // ... oldest first (and some that are no more)
    closed: Vec<u32>,     // places in `begins` that wait for their signature
    out: Vec<u8>,
    threads: usize,
}

impl Sims {
    fn new(client: Vec<u8>, threads: usize) -> Sims {
        let flows = client.len();
        Sims {
            client,
            slot: vec![NOWHERE; flows],
            begins: Vec::new(),
            free: Vec::new(),
            open: 0,
            order: VecDeque::new(),
            closed: Vec::new(),
            out: vec![0u8; SIM_BINS * flows],
            threads,
        }
    }

    /// Nothing more is gathered of this flow; its signature is made of what there is.
    fn close(&mut self, flow: u32, spoke: &mut [u8]) {
        let f = flow as usize;
        self.closed.push(self.slot[f]);
        self.slot[f] = NOWHERE;
        self.open -= 1;
        spoke[2 * f] |= 2;
        spoke[2 * f + 1] |= 2;
        if self.closed.len() >= SIM_BATCH {
            self.sign();
        }
    }

    /// The signatures of the closed flows, by as many threads as there are.
    fn sign(&mut self) {
        let (begins, client) = (&self.begins, &self.client);
        let work = |places: &[u32]| -> Vec<u8> {
            let mut out = vec![0u8; SIM_BINS * places.len()];
            for (place, sig) in places.iter().zip(out.chunks_mut(SIM_BINS)) {
                let b = &begins[*place as usize];
                let (low, high) = (&b.data[0][..b.len[0] as usize], &b.data[1][..b.len[1] as usize]);
                if client[b.flow as usize] == 1 {
                    signature(high, low, sig);
                } else {
                    signature(low, high, sig);
                }
            }
            out
        };
        let per = ((self.closed.len() + self.threads - 1) / self.threads).max(SIM_BATCH / 8);
        let done: Vec<Vec<u8>> = if self.threads <= 1 || self.closed.len() <= per {
            vec![work(&self.closed)]
        } else {
            std::thread::scope(|s| {
                let hands: Vec<_> = self.closed.chunks(per).map(|places| s.spawn(move || work(places))).collect();
                hands.into_iter().map(|h| h.join().expect("a signing thread")).collect()
            })
        };
        for (places, sigs) in self.closed.chunks(per.max(1)).zip(done.iter()) {
            for (place, sig) in places.iter().zip(sigs.chunks(SIM_BINS)) {
                let f = self.begins[*place as usize].flow as usize;
                self.out[SIM_BINS * f..SIM_BINS * (f + 1)].copy_from_slice(sig);
            }
        }
        self.free.append(&mut self.closed);
    }

    /// A payload of a flow that is still being gathered, sent in direction `dir`.
    fn add(&mut self, flow: u32, dir: usize, body: &[u8], spoke: &mut [u8]) {
        let f = flow as usize;
        if self.slot[f] == NOWHERE {
            if self.open >= SIMS {
                let mut left = SIMS / 2;
                while left > 0 {
                    let Some(old) = self.order.pop_front() else { break };
                    if self.slot[old as usize] != NOWHERE {
                        self.close(old, spoke);
                        left -= 1;
                    }
                }
                self.sign();
            }
            let place = match self.free.pop() {
                Some(place) => place,
                None => {
                    self.begins.push(Begin { flow, len: [0, 0], data: [[0u8; SIM_WINDOW]; 2] });
                    self.begins.len() as u32 - 1
                }
            };
            let b = &mut self.begins[place as usize];
            b.flow = flow;
            b.len = [0, 0];
            self.slot[f] = place;
            self.open += 1;
            self.order.push_back(flow);
        }
        let known = self.client[f] != 2; // a flow without addresses has no client: all of it is the other's
        let b = &mut self.begins[self.slot[f] as usize];
        let side = if known { dir } else { 1 };
        let have = b.len[side] as usize;
        let take = body.len().min(SIM_WINDOW - have);
        b.data[side][have..have + take].copy_from_slice(&body[..take]);
        b.len[side] = (have + take) as u8;
        if have + take < SIM_WINDOW {
            return;
        }
        if known {
            spoke[2 * f + dir] |= 2;
            if (b.len[1 - dir] as usize) < SIM_WINDOW {
                return;
            }
        }
        self.close(flow, spoke);
    }

    /// The end of the capture: every flow is closed as it is.
    fn finish(&mut self, spoke: &mut [u8]) {
        while let Some(flow) = self.order.pop_front() {
            if self.slot[flow as usize] != NOWHERE {
                self.close(flow, spoke);
            }
        }
        self.sign();
    }
}

fn write_u64s(path: &Path, values: &[u64]) -> io::Result<()> {
    let mut raw: Vec<u8> = Vec::with_capacity(values.len() * 8);
    for v in values {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    fs::write(path, &raw)
}

/// Write the d_* files of `folder`.
pub fn digest(path: &str, folder: &str) -> io::Result<()> {
    let dir = Path::new(folder);
    let mut frames = Frames::open(path, dir)?;
    let flows = frames.meta.flows;
    let mut tables: Vec<Table> = KINDS.iter().map(|_| Table { seen: FxMap::default(), full: false }).collect();
    // this direction of the flow: 1 it has sent a payload, 2 nothing more of it goes into the flow's signature
    let mut spoke = vec![0u8; 2 * flows];
    let mut first = vec![0u8; flows]; // who sent the first payload (1 or 2)
    let mut count = vec![0u8; flows];
    let mut sizes = vec![0u16; 8 * flows];
    let mut sides = vec![0u8; 8 * flows];
    let threads = threads();
    let mut sims = Sims::new(clients(dir, flows)?, threads);
    let mut done: Vec<Mutex<Digested>> = Vec::new();
    while frames.batch()? {
        let descs = &frames.descs;
        tick(descs[0].n as u64, frames.total, None);
        let win = &frames.buf[..frames.len];
        let per = spread(descs, win, threads, &mut done, &digest_frames);
        for share in done.iter_mut().take((descs.len() + per - 1) / per) {
            let share = share.get_mut().unwrap_or_else(|e| e.into_inner());
            let mut string = 0usize;
            for p in &share.packets {
                let f = p.flow as usize;
                if f >= flows {
                    return Err(bad("pkt_flow.u32 names a flow meta.json does not have"));
                }
                if p.payload != 0 {
                    tables[0].add(p.payload, p.n, p.pay, p.size.min(4096));
                }
                if p.prefix != 0 {
                    tables[1].add(p.prefix, p.n, p.pay, 16);
                }
                let who = 2 * f + p.dir as usize;
                if spoke[who] & 1 == 0 {
                    spoke[who] |= 1;
                    if p.head != 0 {
                        tables[2].add(p.head, p.n, p.pay, p.size.min(32));
                    }
                }
                for &(key, off, ln) in &share.strings[string..string + p.strings as usize] {
                    tables[3].add(key, p.n, off, ln);
                }
                string += p.strings as usize;
                let c = count[f] as usize;
                if c < 8 {
                    if c == 0 {
                        first[f] = p.dir + 1;
                    }
                    sides[8 * f + c] = (first[f] != p.dir + 1) as u8;
                    sizes[8 * f + c] = p.size.min(65535) as u16;
                    count[f] = c as u8 + 1;
                }
                if spoke[who] & 2 == 0 {
                    sims.add(p.flow, p.dir as usize, &win[p.at as usize..(p.at + p.size) as usize], &mut spoke);
                }
            }
        }
    }
    sims.finish(&mut spoke);

    let mut per_flow = vec![0u64; flows];
    let mut texts: FxMap<u64, String> = FxMap::default();
    let mut text = String::new();
    for f in 0..flows {
        let c = count[f] as usize;
        if c < 3 {
            continue;
        }
        text.clear();
        for i in 0..c {
            use std::fmt::Write;
            if i > 0 {
                text.push(' ');
            }
            let _ = write!(text, "{}{}", if sides[8 * f + i] != 0 { '-' } else { '+' }, sizes[8 * f + i]);
        }
        let key = md5_key(&[], text.as_bytes());
        per_flow[f] = key;
        match texts.get_mut(&key) {
            Some(known) if *known == text => {}
            Some(known) => known.clone_from(&text),
            None => {
                texts.insert(key, text.clone());
            }
        }
        tables[4].add(key, f as u32, 0, c as u32);
    }
    let mut flat: Vec<u64> = Vec::new();
    for (kind, table) in KINDS.iter().zip(tables.iter()) {
        let mut keys: Vec<u64> = table.seen.keys().copied().collect();
        keys.sort_unstable();
        flat.clear();
        for key in keys {
            let (cnt, frame, off, ln) = table.seen[&key];
            flat.extend_from_slice(&[key, cnt, frame as u64, ((off as u64) << 32) | ln as u64]);
        }
        write_u64s(&dir.join(format!("d_{}.u64", kind)), &flat)?;
    }
    write_u64s(&dir.join("d_flow.u64"), &per_flow)?;
    fs::write(dir.join("d_sim.u8"), &sims.out)?;
    let mut keys: Vec<u64> = texts.keys().copied().filter(|k| tables[4].seen.contains_key(k)).collect();
    keys.sort_unstable();
    let mut shapes = String::new();
    for key in keys {
        shapes.push_str(&format!("{:016x} {}\n", key, texts[&key]));
    }
    fs::write(dir.join("d_shape.txt"), shapes)?;
    let mut full: Vec<&str> = KINDS.iter().zip(tables.iter()).filter(|(_, t)| t.full).map(|(k, _)| *k).collect();
    full.sort_unstable();
    let list: Vec<String> = full.iter().map(|k| format!("\"{}\"", k)).collect();
    fs::write(dir.join("d_meta.json"), format!("{{\"version\": {}, \"full\": [{}]}}", DIGEST_VERSION, list.join(", ")))?;
    tick(frames.total, frames.total, None);
    Ok(())
}
