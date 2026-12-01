//! QUIC Initial packets: anyone on the path can derive their keys, so their hellos can be read.
//! Mirrors what the engine uses of py_func/quic.py: versions 1, 2 and draft-29.

use crate::hash::hmac_sha256;

pub const INITIAL: usize = 0;
const RETRY: usize = 3;
const HELLO_CAP: usize = 8192; // bytes of a hello that are put together
const FAILS: u8 = 8; // packets of a flow that may fail to open before it is left alone

/// salt, label prefix, the type bits of Initial, 0-RTT, Handshake and Retry
fn version(v: u32) -> Option<(&'static [u8; 20], &'static str, [u8; 4])> {
    match v {
        0x0000_0001 => Some((
            &[0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a],
            "quic ",
            [0, 1, 2, 3],
        )),
        0x6B33_43CF => Some((
            &[0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9],
            "quicv2 ",
            [1, 2, 3, 0],
        )),
        0xFF00_001D => Some((
            &[0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99],
            "quic ",
            [0, 1, 2, 3],
        )),
        _ => None,
    }
}

// ---- AES-128 ------------------------------------------------------------------------------------

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (if x & 0x80 != 0 { 0x1B } else { 0 })
}

/// The S-box, worked out rather than typed in.
const fn sbox() -> [u8; 256] {
    let mut exp = [0u8; 510];
    let mut log = [0u8; 256];
    let mut v: u8 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = v;
        exp[i + 255] = v;
        log[v as usize] = i as u8;
        v ^= xtime(v); // times 3, a generator
        i += 1;
    }
    let mut out = [0u8; 256];
    let mut x = 0;
    while x < 256 {
        let inv = if x == 0 { 0 } else { exp[255 - log[x] as usize] };
        let mut s = inv;
        let mut k = 1;
        while k < 5 {
            s ^= inv.rotate_left(k);
            k += 1;
        }
        out[x] = s ^ 0x63;
        x += 1;
    }
    out
}

const SBOX: [u8; 256] = sbox();

/// Round table: a byte through the S-box and its column of MixColumns, as (2s, s, s, 3s).
const fn table() -> [u32; 256] {
    let mut out = [0u32; 256];
    let mut x = 0;
    while x < 256 {
        let s = SBOX[x];
        let s2 = xtime(s);
        out[x] = ((s2 as u32) << 24) | ((s as u32) << 16) | ((s as u32) << 8) | (s2 ^ s) as u32;
        x += 1;
    }
    out
}

const TE: [u32; 256] = table();

/// Whether the processor's own AES and carry-less multiplication are used.
fn fast() -> bool {
    !crate::hash::portable() && hw::there()
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use std::arch::aarch64::*;

    pub fn there() -> bool {
        // (Apple's processors all have the multiplication; older compilers cannot ask them)
        std::arch::is_aarch64_feature_detected!("aes")
            && (std::arch::is_aarch64_feature_detected!("pmull") || cfg!(target_vendor = "apple"))
    }

    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn block(keys: &[[u8; 16]; 11], data: &[u8; 16]) -> uint8x16_t {
        let mut b = vld1q_u8(data.as_ptr());
        for key in &keys[..9] {
            b = vaesmcq_u8(vaeseq_u8(b, vld1q_u8(key.as_ptr())));
        }
        veorq_u8(vaeseq_u8(b, vld1q_u8(keys[9].as_ptr())), vld1q_u8(keys[10].as_ptr()))
    }

    /// AES-128 of one block.
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn encrypt(keys: &[[u8; 16]; 11], data: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        vst1q_u8(out.as_mut_ptr(), block(keys, data));
        out
    }

    /// `data` under the key stream of the counter blocks from number `first` on, appended to `out`.
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn ctr(keys: &[[u8; 16]; 11], counter: &mut [u8; 16], first: u32, data: &[u8], out: &mut Vec<u8>) {
        let mut stream = [0u8; 16];
        for (i, part) in data.chunks(16).enumerate() {
            counter[12..].copy_from_slice(&(first.wrapping_add(i as u32)).to_be_bytes());
            vst1q_u8(stream.as_mut_ptr(), block(keys, counter));
            out.extend(part.iter().zip(stream.iter()).map(|(a, b)| a ^ b));
        }
    }

    /// The product of two elements of the field of GHASH, both with x^0 in the lowest bit.
    #[inline]
    #[target_feature(enable = "neon,aes")]
    unsafe fn times(x: u128, h: u128) -> u128 {
        let (x0, x1, h0, h1) = (x as u64, (x >> 64) as u64, h as u64, (h >> 64) as u64);
        let mid = vmull_p64(x0, h1) ^ vmull_p64(x1, h0);
        let low = vmull_p64(x0, h0) ^ (mid << 64);
        let high = vmull_p64(x1, h1) ^ (mid >> 64);
        // what lies above x^127 comes back down: x^128 = x^7 + x^2 + x + 1
        let a = vmull_p64(high as u64, 0x87);
        let b = vmull_p64((high >> 64) as u64, 0x87);
        low ^ a ^ (b << 64) ^ vmull_p64((b >> 64) as u64, 0x87)
    }

    /// GHASH of `aad` and `text` under `h`, which has x^0 in its lowest bit; the result has it in the top one.
    #[target_feature(enable = "neon,aes")]
    pub unsafe fn ghash(h: u128, aad: &[u8], text: &[u8]) -> u128 {
        let mut y = 0u128;
        for part in [aad, text] {
            for data in part.chunks(16) {
                let mut b = [0u8; 16];
                b[..data.len()].copy_from_slice(data);
                y = times(y ^ u128::from_be_bytes(b).reverse_bits(), h);
            }
        }
        let lengths = ((aad.len() as u128 * 8) << 64) | (text.len() as u128 * 8);
        times(y ^ lengths.reverse_bits(), h).reverse_bits()
    }
}

#[cfg(not(target_arch = "aarch64"))]
mod hw {
    pub fn there() -> bool {
        false
    }
}

pub struct Aes {
    words: [u32; 44],
    #[cfg(target_arch = "aarch64")]
    keys: [[u8; 16]; 11], // the same round keys as bytes
    fast: bool,
}

impl Aes {
    pub fn new(key: &[u8]) -> Aes {
        let mut w = [0u32; 44];
        for i in 0..4 {
            w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon: u8 = 1;
        for i in 4..44 {
            let mut t = w[i - 1];
            if i % 4 == 0 {
                let b = t.rotate_left(8).to_be_bytes();
                t = u32::from_be_bytes([SBOX[b[0] as usize] ^ rcon, SBOX[b[1] as usize], SBOX[b[2] as usize], SBOX[b[3] as usize]]);
                rcon = xtime(rcon);
            }
            w[i] = w[i - 4] ^ t;
        }
        #[cfg(target_arch = "aarch64")]
        let keys = {
            let mut keys = [[0u8; 16]; 11];
            for (i, word) in w.iter().enumerate() {
                keys[i / 4][4 * (i % 4)..4 * (i % 4) + 4].copy_from_slice(&word.to_be_bytes());
            }
            keys
        };
        Aes {
            words: w,
            #[cfg(target_arch = "aarch64")]
            keys,
            fast: fast(),
        }
    }

    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        #[cfg(target_arch = "aarch64")]
        if self.fast {
            // SAFETY: `fast` is only set when the processor has these instructions.
            return unsafe { hw::encrypt(&self.keys, block) };
        }
        let w = &self.words;
        let mut s = [0u32; 4];
        for i in 0..4 {
            s[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]) ^ w[i];
        }
        for round in 1..10 {
            let mut t = [0u32; 4];
            for (c, out) in t.iter_mut().enumerate() {
                *out = TE[(s[c] >> 24) as usize]
                    ^ TE[((s[(c + 1) & 3] >> 16) & 0xFF) as usize].rotate_right(8)
                    ^ TE[((s[(c + 2) & 3] >> 8) & 0xFF) as usize].rotate_right(16)
                    ^ TE[(s[(c + 3) & 3] & 0xFF) as usize].rotate_right(24)
                    ^ w[4 * round + c];
            }
            s = t;
        }
        let mut out = [0u8; 16];
        for c in 0..4 {
            let v = ((SBOX[(s[c] >> 24) as usize] as u32) << 24)
                | ((SBOX[((s[(c + 1) & 3] >> 16) & 0xFF) as usize] as u32) << 16)
                | ((SBOX[((s[(c + 2) & 3] >> 8) & 0xFF) as usize] as u32) << 8)
                | SBOX[(s[(c + 3) & 3] & 0xFF) as usize] as u32;
            out[4 * c..4 * c + 4].copy_from_slice(&(v ^ w[40 + c]).to_be_bytes());
        }
        out
    }

    /// `data` under the key stream of the counter blocks from number `first` on, into `out`.
    fn ctr(&self, counter: &mut [u8; 16], first: u32, data: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(data.len());
        #[cfg(target_arch = "aarch64")]
        if self.fast {
            // SAFETY: as in `encrypt`.
            return unsafe { hw::ctr(&self.keys, counter, first, data, out) };
        }
        for (i, part) in data.chunks(16).enumerate() {
            counter[12..].copy_from_slice(&(first.wrapping_add(i as u32)).to_be_bytes());
            let stream = self.encrypt(counter);
            out.extend(part.iter().zip(stream.iter()).map(|(a, b)| a ^ b));
        }
    }
}

// ---- GCM ------------------------------------------------------------------------------------------

/// A field element times x: one place down, and what falls off comes back as x^128 = x^7 + x^2 + x + 1.
const fn half(v: u128) -> u128 {
    (v >> 1) ^ if v & 1 != 0 { 0xE1u128 << 120 } else { 0 }
}

/// What four bits pushed out at the bottom come back as.
const fn fold() -> [u128; 16] {
    let mut out = [0u128; 16];
    let mut r = 0;
    while r < 16 {
        out[r] = half(half(half(half(r as u128))));
        r += 1;
    }
    out
}

const FOLD: [u128; 16] = fold();

/// Multiplication by the hash key.  A block is a number with x^0 in its top bit.
struct Ghash {
    by: [u128; 16], // the key times each value of the top four bits
    #[cfg(target_arch = "aarch64")]
    h: u128, // the key with x^0 in its lowest bit
    #[cfg(target_arch = "aarch64")]
    fast: bool,
}

impl Ghash {
    fn new(h: u128) -> Ghash {
        let mut by = [0u128; 16];
        for (n, slot) in by.iter_mut().enumerate() {
            let (mut z, mut v) = (0u128, h);
            for bit in 0..4 {
                if n & (8 >> bit) != 0 {
                    z ^= v;
                }
                v = half(v);
            }
            *slot = z;
        }
        Ghash {
            by,
            #[cfg(target_arch = "aarch64")]
            h: h.reverse_bits(),
            #[cfg(target_arch = "aarch64")]
            fast: fast(),
        }
    }

    /// Four bits at a time.
    #[inline]
    fn times(&self, x: u128) -> u128 {
        let mut z = 0u128;
        for j in 0..32 {
            z = (z >> 4) ^ FOLD[(z & 15) as usize] ^ self.by[((x >> (4 * j)) & 15) as usize];
        }
        z
    }

    fn of(&self, aad: &[u8], text: &[u8]) -> u128 {
        #[cfg(target_arch = "aarch64")]
        if self.fast {
            // SAFETY: `fast` is only set when the processor has these instructions.
            return unsafe { hw::ghash(self.h, aad, text) };
        }
        let mut y = 0u128;
        for part in [aad, text] {
            for block in part.chunks(16) {
                let mut b = [0u8; 16];
                b[..block.len()].copy_from_slice(block);
                y = self.times(y ^ u128::from_be_bytes(b));
            }
        }
        self.times(y ^ (((aad.len() as u128 * 8) << 64) | (text.len() as u128 * 8)))
    }
}

/// Key, IV and header key of one direction, ready for use.
pub struct Side {
    key: Aes,
    iv: [u8; 12],
    hp: Aes,
    hash: Ghash,
}

impl Side {
    fn new(key: &[u8], iv: &[u8], hp: &[u8]) -> Side {
        let key = Aes::new(key);
        let hash = Ghash::new(u128::from_be_bytes(key.encrypt(&[0u8; 16])));
        let mut n = [0u8; 12];
        n.copy_from_slice(iv);
        Side { key, iv: n, hp: Aes::new(hp), hash }
    }

    /// AES-128-GCM: the plaintext into `out`; false if the tag is not right.
    fn unseal(&self, nonce: &[u8; 12], aad: &[u8], sealed: &[u8], out: &mut Vec<u8>) -> bool {
        if sealed.len() < 16 {
            return false;
        }
        let (cipher, tag) = sealed.split_at(sealed.len() - 16);
        let mut counter = [0u8; 16];
        counter[..12].copy_from_slice(nonce);
        counter[15] = 1;
        let want = self.hash.of(aad, cipher) ^ u128::from_be_bytes(self.key.encrypt(&counter));
        if want.to_be_bytes() != tag {
            return false;
        }
        self.key.ctr(&mut counter, 2, cipher, out);
        true
    }
}

// ---- keys ----------------------------------------------------------------------------------------------

/// HKDF-Expand-Label of TLS 1.3 with SHA-256, for at most one block of output.
fn expand(secret: &[u8], label: &str, size: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(16 + label.len());
    info.extend_from_slice(&(size as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    info.push(1);
    let mut out = hmac_sha256(secret, &info).to_vec();
    out.truncate(size);
    out
}

/// What protects the Initial packets of one connection attempt.
pub struct Keys {
    version: u32,
    dcid: Vec<u8>,
    secret: [u8; 32],
    prefix: &'static str,
    sides: [Option<Side>; 2],
}

impl Keys {
    fn new(v: u32, dcid: &[u8]) -> Option<Keys> {
        let (salt, prefix, _) = version(v)?;
        Some(Keys { version: v, dcid: dcid.to_vec(), secret: hmac_sha256(salt, dcid), prefix, sides: [None, None] })
    }

    fn side(&mut self, who: usize) -> &Side {
        if self.sides[who].is_none() {
            let secret = expand(&self.secret, if who == 1 { "server in" } else { "client in" }, 32);
            let label = |what: &str| format!("{}{}", self.prefix, what);
            self.sides[who] = Some(Side::new(&expand(&secret, &label("key"), 16), &expand(&secret, &label("iv"), 12), &expand(&secret, &label("hp"), 16)));
        }
        self.sides[who].as_ref().expect("side")
    }
}

// ---- packets ---------------------------------------------------------------------------------------------

/// Variable-length integer at p -> (value, position after it); None if it does not fit before n.
fn varint(b: &[u8], p: usize, n: usize) -> Option<(usize, usize)> {
    if p >= n {
        return None;
    }
    let size = 1usize << (b[p] >> 6);
    if p + size > n {
        return None;
    }
    let mut v = (b[p] & 0x3F) as usize;
    for &x in &b[p + 1..p + size] {
        v = (v << 8) | x as usize;
    }
    Some((v, p + size))
}

/// Long-header packets of known versions at the start of a datagram, at most four:
/// (kind, version, where the destination id is, its length, start, where the packet number is, end).
fn packets(data: &[u8]) -> Vec<(usize, u32, usize, usize, usize, usize, usize)> {
    let mut out = Vec::new();
    let (mut p, n) = (0usize, data.len());
    while out.len() < 4 && n >= p + 7 && data[p] & 0x80 != 0 {
        let v = u32::from_be_bytes([data[p + 1], data[p + 2], data[p + 3], data[p + 4]]);
        let dl = data[p + 5] as usize;
        let Some((_, _, kinds)) = version(v) else { break };
        if dl > 20 {
            break;
        }
        let mut q = p + 6 + dl;
        if q >= n {
            break;
        }
        let sl = data[q] as usize;
        q += 1 + sl;
        if sl > 20 || q > n {
            break;
        }
        let bits = (data[p] >> 4) & 3;
        let kind = kinds.iter().position(|&k| k == bits).unwrap_or(RETRY);
        if kind == RETRY {
            break;
        }
        if kind == INITIAL {
            let Some((size, next)) = varint(data, q, n) else { break };
            q = next + size;
        }
        let Some((size, next)) = varint(data, q, n) else { break };
        q = next;
        if q + size > n || size < 20 {
            break;
        }
        out.push((kind, v, p + 6, dl, p, q, q + size));
        p = q + size;
    }
    out
}

/// The packet at start..end unprotected: its frames into `out`; false when the tag does not fit.
fn open_initial(data: &[u8], start: usize, pn_at: usize, end: usize, side: &Side, out: &mut Vec<u8>) -> bool {
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&data[pn_at + 4..pn_at + 20]);
    let mask = side.hp.encrypt(&sample);
    let first = data[start] ^ (mask[0] & 0x0F);
    let size = (first & 3) as usize + 1;
    let mut aad = Vec::with_capacity(pn_at - start + size);
    aad.push(first);
    aad.extend_from_slice(&data[start + 1..pn_at]);
    let mut nonce = side.iv;
    for i in 0..size {
        let b = data[pn_at + i] ^ mask[1 + i];
        aad.push(b);
        nonce[12 - size + i] ^= b;
    }
    side.unseal(&nonce, &aad, &data[pn_at + size..end], out)
}

/// CRYPTO frames of an Initial's payload -> (offset, start, end); reading stops at a frame it does not know.
fn crypto(frames: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut out = Vec::new();
    let (mut p, n) = (0usize, frames.len());
    while p < n {
        let kind = frames[p];
        if kind == 0 {
            while p < n && frames[p] == 0 {
                p += 1; // PADDING, usually a lot of it
            }
        } else if kind == 1 {
            p += 1; // PING
        } else if kind == 2 || kind == 3 {
            // ACK: largest, delay, count, first range, ranges
            p += 1;
            let mut count = 0usize;
            for i in 0..4 {
                let Some((v, next)) = varint(frames, p, n) else { return out };
                p = next;
                if i == 2 {
                    count = v;
                }
            }
            let more = count.saturating_mul(2).saturating_add(if kind == 3 { 3 } else { 0 });
            for _ in 0..more {
                let Some((_, next)) = varint(frames, p, n) else { return out };
                p = next;
            }
        } else if kind == 6 {
            let Some((off, next)) = varint(frames, p + 1, n) else { return out };
            let Some((size, next)) = varint(frames, next, n) else { return out };
            if next + size > n {
                return out;
            }
            out.push((off, next, next + size));
            p = next + size;
        } else {
            return out;
        }
    }
    out
}

/// The Initial packets of one flow, in the order they come: the hellos they carry.
pub struct Hello {
    side: Option<usize>, // the direction the client sends in, once one of its packets opened
    keys: Option<Keys>,
    buf: [Vec<u8>; 2],
    have: [Vec<u8>; 2],
    fill: [usize; 2],
    read: [bool; 2],
    fails: u8,
    plain: Vec<u8>,
}

impl Hello {
    pub fn new() -> Hello {
        Hello { side: None, keys: None, buf: [Vec::new(), Vec::new()], have: [Vec::new(), Vec::new()], fill: [0, 0], read: [false, false], fails: 0, plain: Vec::new() }
    }

    /// Both hellos were read, or too many packets did not open.
    pub fn done(&self) -> bool {
        (self.read[0] && self.read[1]) || self.fails >= FAILS
    }

    /// One datagram sent in direction `d` -> (who, body) per hello that it completes: who is 0 for the
    /// client's, 1 for the server's, body the handshake message without its four header bytes.
    pub fn datagram(&mut self, d: usize, data: &[u8]) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        let mut plain = std::mem::take(&mut self.plain);
        for (kind, v, at, dl, start, pn_at, end) in packets(data) {
            if kind != INITIAL {
                continue;
            }
            if self.fails >= FAILS {
                break;
            }
            let dcid = &data[at..at + dl];
            let who;
            if self.side.is_none() || self.side == Some(d) {
                // The client's.  Its keys come from the destination id of its first Initial and stay, also
                // when it goes on with an id the server chose; a new attempt after a Retry has new ones.
                let (mut ok, mut same) = (false, false);
                if let Some(k) = &mut self.keys {
                    if k.version == v {
                        ok = open_initial(data, start, pn_at, end, k.side(0), &mut plain);
                        same = k.dcid == dcid;
                        self.fails += !ok as u8;
                    }
                }
                if !ok {
                    if same {
                        continue;
                    }
                    let Some(mut k) = Keys::new(v, dcid) else { continue };
                    if !open_initial(data, start, pn_at, end, k.side(0), &mut plain) {
                        self.fails += 1;
                        continue;
                    }
                    // the first, or a new attempt: start over
                    self.side = Some(d);
                    self.keys = Some(k);
                    self.buf = [Vec::new(), Vec::new()];
                    self.have = [Vec::new(), Vec::new()];
                    self.fill = [0, 0];
                    self.read = [false, false];
                }
                who = 0;
            } else {
                match &mut self.keys {
                    Some(k) if k.version == v => {
                        if !open_initial(data, start, pn_at, end, k.side(1), &mut plain) {
                            self.fails += 1;
                            continue;
                        }
                    }
                    _ => continue,
                }
                who = 1;
            }
            if self.read[who] {
                continue;
            }
            let (buf, have) = (&mut self.buf[who], &mut self.have[who]);
            for (off, from, to) in crypto(&plain) {
                if off < HELLO_CAP {
                    let size = (to - from).min(HELLO_CAP - off);
                    if buf.len() < off + size {
                        buf.resize(off + size, 0);
                        have.resize(off + size, 0);
                    }
                    buf[off..off + size].copy_from_slice(&plain[from..from + size]);
                    have[off..off + size].fill(1);
                }
            }
            let mut fill = self.fill[who];
            while fill < have.len() && have[fill] != 0 {
                fill += 1;
            }
            self.fill[who] = fill;
            if fill < 4 {
                continue;
            }
            let need = 4 + (((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | buf[3] as usize);
            if buf[0] as usize != 1 + who || need > HELLO_CAP {
                self.read[who] = true; // not a hello, or one too long to put together
            } else if fill >= need {
                self.read[who] = true;
                out.push((who, buf[4..need].to_vec()));
            }
            if self.read[who] {
                self.buf[who] = Vec::new(); // nothing more is kept of it
                self.have[who] = Vec::new();
            }
        }
        self.plain = plain;
        out
    }
}
