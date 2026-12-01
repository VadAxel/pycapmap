//! The lens pass: flags that need the whole capture.
//!
//! Mirrors Session._lenses_py in py_func/session.py for thin, rare, beacon (with its period), rare
//! fingerprint, scan, upload and icmptun, and must give the same flags and periods bit for bit
//! (tests/test_engines.py compares them).  Python writes what only it knows into the work folder:
//! the flags so far (flags.u32), the label of every flow (label.u32), the kind of every host
//! (kind.u8) and the limits and flag bits by name (limits.txt).  The answer goes back into it:
//! the flags after the pass (lensed.u32) and the beacon periods (period.f32).

use crate::FxMap;
use std::fs;
use std::io;
use std::path::Path;

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_string())
}

fn u32s(path: &Path) -> io::Result<Vec<u32>> {
    Ok(fs::read(path)?.chunks_exact(4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).collect())
}

fn u16s(path: &Path) -> io::Result<Vec<u16>> {
    Ok(fs::read(path)?.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect())
}

fn u64s(path: &Path) -> io::Result<Vec<u64>> {
    Ok(fs::read(path)?.chunks_exact(8).map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])).collect())
}

fn f64s(path: &Path) -> io::Result<Vec<f64>> {
    Ok(u64s(path)?.into_iter().map(f64::from_bits).collect())
}

/// limits.txt: a name and its value on every line.
struct Limits(FxMap<String, String>);

impl Limits {
    fn read(path: &Path) -> io::Result<Limits> {
        let text = fs::read_to_string(path)?;
        Ok(Limits(text.lines().filter_map(|l| l.split_once(' ')).map(|(k, v)| (k.to_string(), v.trim().to_string())).collect()))
    }

    fn text(&self, name: &str) -> io::Result<&str> {
        self.0.get(name).map(|s| s.as_str()).ok_or_else(|| bad("limits.txt lacks a name"))
    }

    fn int(&self, name: &str) -> io::Result<u64> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a whole number"))
    }

    fn bit(&self, name: &str) -> io::Result<u32> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a flag"))
    }

    fn float(&self, name: &str) -> io::Result<f64> {
        self.text(name)?.parse().map_err(|_| bad("limits.txt: not a number"))
    }
}

struct Scan {
    n: usize,
    hosts: usize,
    a: Vec<u32>,
    b: Vec<u32>,
    bp: Vec<u16>,
    proto: Vec<u8>,
    t0: Vec<f64>,
    t1: Vec<f64>,
    pka: Vec<u64>,
    pkb: Vec<u64>,
    bya: Vec<u64>,
    byb: Vec<u64>,
    ja3: Vec<u32>,
    ja4: Vec<u32>,
    flags: Vec<u32>,
    label: Vec<u32>,
    kind: Vec<u8>,
    noise: u32,
    external: u32,
}

impl Scan {
    /// A flow between addresses.
    #[inline]
    fn ip(&self, i: usize) -> bool {
        self.a[i] != 0
    }

    /// ... that is not noise.
    #[inline]
    fn quiet(&self, i: usize) -> bool {
        self.a[i] != 0 && self.flags[i] & self.noise == 0
    }

    /// ... and goes to an outside address.
    #[inline]
    fn ext(&self, i: usize) -> bool {
        self.quiet(i) && self.flags[i] & self.external != 0
    }
}

/// How many different low halves there are for every high half of the values.
fn fan(mut pairs: Vec<u64>) -> FxMap<u32, u32> {
    pairs.sort_unstable();
    pairs.dedup();
    let mut out: FxMap<u32, u32> = FxMap::default();
    for p in pairs {
        *out.entry((p >> 32) as u32).or_insert(0) += 1;
    }
    out
}

/// thin: long, and next to nothing sent.
fn thin(s: &Scan, seconds: f64, rate: f64) -> Vec<u32> {
    let mut out = Vec::new();
    for i in 0..s.n {
        if s.quiet(i) {
            let dur = s.t1[i] - s.t0[i];
            let (pk, tot) = (s.pka[i].wrapping_add(s.pkb[i]), s.bya[i].wrapping_add(s.byb[i]));
            if dur >= seconds && pk >= 4 && (tot as f64) / dur < rate {
                out.push(i as u32);
            }
        }
    }
    out
}

/// rare: few clients talk to the address (and to the name).
fn rare(s: &Scan, fanin: u64) -> Vec<u32> {
    let mut seen = vec![false; s.hosts];
    let mut inside = 0;
    for i in 0..s.n {
        let c = s.a[i] as usize;
        if c != 0 && s.kind[c] == 1 && !std::mem::replace(&mut seen[c], true) {
            inside += 1;
        }
    }
    let ext: Vec<usize> = (0..s.n).filter(|&i| s.ext(i)).collect();
    let mut out = Vec::new();
    if inside >= 5 {
        let by_ip = fan(ext.iter().map(|&i| ((s.b[i] as u64) << 32) | s.a[i] as u64).collect());
        let by_name = fan(ext.iter().filter(|&&i| s.label[i] != 0).map(|&i| ((s.label[i] as u64) << 32) | s.a[i] as u64).collect());
        for &i in &ext {
            let lab = s.label[i];
            if by_ip[&s.b[i]] as u64 <= fanin && (lab == 0 || by_name[&lab] as u64 <= fanin) {
                out.push(i as u32);
            }
        }
    } else {
        let mut per_server: FxMap<u32, u64> = FxMap::default();
        for &i in &ext {
            *per_server.entry(s.b[i]).or_insert(0) += 1;
        }
        for &i in &ext {
            if per_server[&s.b[i]] <= fanin {
                out.push(i as u32);
            }
        }
    }
    out
}

/// beacon: the same client, server and port again and again at a steady pace -> (flow, the pace).
fn beacon(s: &Scan, ports: &[bool; 256], least: u64, jitter: f64) -> Vec<(u32, f64)> {
    let mut keyed: Vec<(u64, u32, u32)> = (0..s.n)
        .filter(|&i| s.quiet(i) && ports[s.proto[i] as usize])
        .map(|i| (((s.a[i] as u64) << 32) | s.b[i] as u64, ((s.bp[i] as u32) << 8) | s.proto[i] as u32, i as u32))
        .collect();
    keyed.sort_unstable();
    let mut out = Vec::new();
    let (mut starts, mut gaps, mut devs): (Vec<f64>, Vec<f64>, Vec<f64>) = (Vec::new(), Vec::new(), Vec::new());
    let mut from = 0;
    while from < keyed.len() {
        let mut to = from + 1;
        while to < keyed.len() && (keyed[to].0, keyed[to].1) == (keyed[from].0, keyed[from].1) {
            to += 1;
        }
        let group = &keyed[from..to];
        from = to;
        if (group.len() as u64) < least || group.len() < 2 {
            continue;
        }
        starts.clear();
        starts.extend(group.iter().map(|g| s.t0[g.2 as usize]));
        starts.sort_unstable_by(|x, y| x.total_cmp(y));
        gaps.clear();
        gaps.extend(starts.windows(2).map(|w| w[1] - w[0]));
        gaps.sort_unstable_by(|x, y| x.total_cmp(y));
        let mid = gaps[gaps.len() / 2];
        if mid < 1.0 {
            continue;
        }
        devs.clear();
        devs.extend(gaps.iter().map(|g| (g - mid).abs()));
        devs.sort_unstable_by(|x, y| x.total_cmp(y));
        let dev = devs[(0.8 * (gaps.len() - 1) as f64 + 0.5) as usize];
        if dev / mid <= jitter {
            out.extend(group.iter().map(|g| (g.2, mid)));
        }
    }
    out
}

/// rare fingerprint: one client only.
fn rarefp(s: &Scan) -> Vec<u32> {
    let print = |i: usize| if s.ja4[i] != 0 { s.ja4[i] } else { s.ja3[i] };
    let pairs: Vec<u64> = (0..s.n).filter(|&i| s.ip(i) && print(i) != 0).map(|i| ((print(i) as u64) << 32) | s.a[i] as u64).collect();
    let mut seen = vec![false; s.hosts];
    let mut clients = 0;
    for p in &pairs {
        if !std::mem::replace(&mut seen[(p & 0xFFFF_FFFF) as usize], true) {
            clients += 1;
        }
    }
    if clients < 3 {
        return Vec::new();
    }
    let users = fan(pairs);
    (0..s.n).filter(|&i| s.ip(i) && print(i) != 0 && users[&print(i)] == 1).map(|i| i as u32).collect()
}

/// scan: many unanswered ports on one host, or one port on many hosts.
fn scan(s: &Scan, unanswered: u32, ports: u64, hosts: u64) -> Vec<u32> {
    let mut out = Vec::new();
    // (client, what the group is by, what is counted in it, flow)
    let mut fails: Vec<(u32, u32, u32, u32)> =
        (0..s.n).filter(|&i| s.ip(i) && s.flags[i] & unanswered != 0).map(|i| (s.a[i], s.b[i], s.bp[i] as u32, i as u32)).collect();
    for (round, least) in [ports, hosts].into_iter().enumerate() {
        if round == 1 {
            for f in fails.iter_mut() {
                *f = (f.0, f.2, f.1, f.3); // by port, the servers counted
            }
        }
        fails.sort_unstable();
        let mut from = 0;
        while from < fails.len() {
            let (mut to, mut different) = (from + 1, 1u64);
            while to < fails.len() && (fails[to].0, fails[to].1) == (fails[from].0, fails[from].1) {
                different += (fails[to].2 != fails[to - 1].2) as u64;
                to += 1;
            }
            if different >= least {
                out.extend(fails[from..to].iter().map(|f| f.3));
            }
            from = to;
        }
    }
    out
}

/// upload: far more went out to one outside host than came back, over all streams with it.
fn upload(s: &Scan, bytes: u64, ratio: u64) -> Vec<u32> {
    // (the inside host, the outside one), what went out and what came back, seen from the inside
    let side = |i: usize| -> Option<((u32, u32), u64, u64)> {
        let (a, b) = (s.a[i], s.b[i]);
        if s.kind[b as usize] == 2 && s.kind[a as usize] == 1 {
            Some(((a, b), s.bya[i], s.byb[i]))
        } else if s.kind[a as usize] == 2 && s.kind[b as usize] == 1 {
            Some(((b, a), s.byb[i], s.bya[i])) // an outside client that pulls from an inside server
        } else {
            None
        }
    };
    let mut sums: FxMap<(u32, u32), (u128, u128)> = FxMap::default();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        if let Some((key, up, down)) = side(i) {
            let e = sums.entry(key).or_insert((0, 0));
            e.0 += up as u128;
            e.1 += down as u128;
        }
    }
    let mut out = Vec::new();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        if let Some((key, _, _)) = side(i) {
            let (up, down) = sums[&key];
            if up >= bytes as u128 && up >= ratio as u128 * down && (s.bya[i] > s.byb[i]) == (s.a[i] == key.0) {
                out.push(i as u32);
            }
        }
    }
    out
}

/// icmptun: ping that carries a lot, or whose answers are not echoes.
fn icmptun(s: &Scan, packets: u64, size: u64, bytes: u64) -> io::Result<Vec<u32>> {
    const EXACT: u64 = 1 << 53; // whole numbers up to here are what they are as floats, too
    let mut out = Vec::new();
    for i in (0..s.n).filter(|&i| s.quiet(i)) {
        let (pk, tot) = (s.pka[i].wrapping_add(s.pkb[i]), s.bya[i].wrapping_add(s.byb[i]));
        if (s.proto[i] == 1 || s.proto[i] == 58) && pk >= packets {
            let mut lopsided = false;
            if s.pka[i] >= 5 && s.pkb[i] >= 5 {
                if s.bya[i] >= EXACT || s.byb[i] >= EXACT || s.pka[i] >= EXACT || s.pkb[i] >= EXACT {
                    return Err(bad("numbers too large to divide as Python does"));
                }
                let (ma, mb) = (s.bya[i] as f64 / s.pka[i] as f64, s.byb[i] as f64 / s.pkb[i] as f64);
                lopsided = (ma - mb).abs() > 0.25 * ma.max(mb) && tot >= bytes;
            }
            if tot as u128 >= size as u128 * pk as u128 || lopsided {
                out.push(i as u32);
            }
        }
    }
    Ok(out)
}

/// Read the scan in `scan` and what Python left in `work`; write the flags and periods there.
pub fn lenses(scan_dir: &str, work: &str) -> io::Result<()> {
    let (dir, work) = (Path::new(scan_dir), Path::new(work));
    let limits = Limits::read(&work.join("limits.txt"))?;
    let proto = fs::read(dir.join("proto.u8"))?;
    let n = proto.len();
    let hosts = fs::metadata(dir.join("ips.bin"))?.len() as usize / 17;
    let s = Scan {
        n,
        hosts,
        a: u32s(&dir.join("a.u32"))?,
        b: u32s(&dir.join("b.u32"))?,
        bp: u16s(&dir.join("bp.u16"))?,
        proto,
        t0: f64s(&dir.join("t0.f64"))?,
        t1: f64s(&dir.join("t1.f64"))?,
        pka: u64s(&dir.join("pka.u64"))?,
        pkb: u64s(&dir.join("pkb.u64"))?,
        bya: u64s(&dir.join("bya.u64"))?,
        byb: u64s(&dir.join("byb.u64"))?,
        ja3: u32s(&dir.join("ja3.u32"))?,
        ja4: u32s(&dir.join("ja4.u32"))?,
        flags: u32s(&work.join("flags.u32"))?,
        label: u32s(&work.join("label.u32"))?,
        kind: fs::read(work.join("kind.u8"))?,
        noise: limits.bit("NOISE")?,
        external: limits.bit("EXTERNAL")?,
    };
    let sizes = [s.a.len(), s.b.len(), s.bp.len(), s.t0.len(), s.t1.len(), s.pka.len(), s.pkb.len(), s.bya.len(), s.byb.len(),
                 s.ja3.len(), s.ja4.len(), s.flags.len(), s.label.len()];
    if sizes.iter().any(|&len| len != n) || s.kind.len() != hosts {
        return Err(bad("the columns are not of one length"));
    }
    if s.a.iter().chain(s.b.iter()).any(|&h| h as usize >= hosts) {
        return Err(bad("a flow names a host ips.bin does not have"));
    }
    let mut ports = [false; 256];
    for word in limits.text("PORT_PROTOCOLS")?.split_whitespace() {
        ports[word.parse::<u8>().map_err(|_| bad("limits.txt: not a protocol"))? as usize] = true;
    }
    let (thin_seconds, thin_rate) = (limits.float("THIN_SECONDS")?, limits.float("THIN_RATE")?);
    let rare_fanin = limits.int("RARE_FANIN")?;
    let (beacon_min, beacon_jitter) = (limits.int("BEACON_MIN")?, limits.float("BEACON_JITTER")?);
    let (scan_ports, sweep_hosts, unanswered) = (limits.int("SCAN_PORTS")?, limits.int("SWEEP_HOSTS")?, limits.bit("UNANSWERED")?);
    let (upload_bytes, upload_ratio) = (limits.int("UPLOAD_BYTES")?, limits.int("UPLOAD_RATIO")?);
    let (ping_packets, ping_size, ping_bytes) = (limits.int("ICMPTUN_PACKETS")?, limits.int("ICMPTUN_SIZE")?, limits.int("ICMPTUN_BYTES")?);
    let bits = [limits.bit("THIN")?, limits.bit("RARE")?, limits.bit("RAREFP")?, limits.bit("SCAN")?, limits.bit("UPLOAD")?,
                limits.bit("ICMPTUN")?];
    let beacon_bit = limits.bit("BEACON")?;

    // the lenses do not read what the others write: each in a thread of its own
    let s = &s;
    let (marked, paced, pings) = std::thread::scope(|t| {
        let hands = [
            t.spawn(move || thin(s, thin_seconds, thin_rate)),
            t.spawn(move || rare(s, rare_fanin)),
            t.spawn(move || rarefp(s)),
            t.spawn(move || scan(s, unanswered, scan_ports, sweep_hosts)),
            t.spawn(move || upload(s, upload_bytes, upload_ratio)),
        ];
        let pings = t.spawn(move || icmptun(s, ping_packets, ping_size, ping_bytes));
        let paced = beacon(s, &ports, beacon_min, beacon_jitter);
        let marked: Vec<Vec<u32>> = hands.into_iter().map(|h| h.join().expect("a lens")).collect();
        (marked, paced, pings.join().expect("a lens"))
    });
    let mut flags = s.flags.clone();
    for (ids, bit) in marked.iter().chain(std::iter::once(&pings?)).zip(bits) {
        for &i in ids {
            flags[i as usize] |= bit;
        }
    }
    let mut period = vec![0f32; n];
    for (i, mid) in paced {
        flags[i as usize] |= beacon_bit;
        period[i as usize] = mid as f32;
    }
    let mut raw = Vec::with_capacity(4 * n);
    flags.iter().for_each(|v| raw.extend_from_slice(&v.to_le_bytes()));
    fs::write(work.join("lensed.u32"), &raw)?;
    raw.clear();
    period.iter().for_each(|v| raw.extend_from_slice(&v.to_le_bytes()));
    fs::write(work.join("period.f32"), &raw)
}
