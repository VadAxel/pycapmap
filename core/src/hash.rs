//! MD5 and SHA-256 (std only), plus the small hasher used for the tables.

use std::hash::Hasher;

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15,
    21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8,
    0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87,
    0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
    0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];
const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
    0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// Message plus the standard padding: 0x80, zeros, 64-bit bit length.
fn padded(data: &[u8], big_endian_len: bool) -> Vec<u8> {
    let mut m = Vec::with_capacity(data.len() + 72);
    m.extend_from_slice(data);
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    let bits = (data.len() as u64).wrapping_mul(8);
    if big_endian_len {
        m.extend_from_slice(&bits.to_be_bytes());
    } else {
        m.extend_from_slice(&bits.to_le_bytes());
    }
    m
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 15) as usize] as char);
    }
    out
}

pub fn md5_hex(data: &[u8]) -> String {
    hex(&md5(data))
}

pub fn md5(data: &[u8]) -> [u8; 16] {
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for block in padded(data, false).chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

#[inline]
fn md5_block(s: &mut [u32; 4], block: &[u8]) {
    #[inline(always)]
    fn f1(b: u32, c: u32, d: u32) -> u32 {
        d ^ (b & (c ^ d))
    }
    #[inline(always)]
    fn f2(b: u32, c: u32, d: u32) -> u32 {
        c ^ (d & (b ^ c))
    }
    #[inline(always)]
    fn f3(b: u32, c: u32, d: u32) -> u32 {
        b ^ c ^ d
    }
    #[inline(always)]
    fn f4(b: u32, c: u32, d: u32) -> u32 {
        c ^ (b | !d)
    }
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
    }
    let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
    // one step: $a = $b + rotl($a + f($b, $c, $d) + word + constant, shift); four of them turn the wheel once
    macro_rules! step {
        ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $i:expr, $g:expr, $s:expr) => {
            $a = $b.wrapping_add($a.wrapping_add($f($b, $c, $d)).wrapping_add(m[($g) & 15]).wrapping_add(MD5_K[$i]).rotate_left($s));
        };
    }
    // $mul and $add say which word a step takes: word (step * $mul + $add) mod 16
    macro_rules! round {
        ($from:expr, $f:ident, $mul:expr, $add:expr, $s0:expr, $s1:expr, $s2:expr, $s3:expr) => {
            let mut i = $from;
            while i < $from + 16 {
                step!($f, a, b, c, d, i, $mul * i + $add, $s0);
                step!($f, d, a, b, c, i + 1, $mul * (i + 1) + $add, $s1);
                step!($f, c, d, a, b, i + 2, $mul * (i + 2) + $add, $s2);
                step!($f, b, c, d, a, i + 3, $mul * (i + 3) + $add, $s3);
                i += 4;
            }
        };
    }
    round!(0, f1, 1, 0, 7, 12, 17, 22);
    round!(16, f2, 5, 1, 5, 9, 14, 20);
    round!(32, f3, 3, 5, 4, 11, 16, 23);
    round!(48, f4, 7, 0, 6, 10, 15, 21);
    s[0] = s[0].wrapping_add(a);
    s[1] = s[1].wrapping_add(b);
    s[2] = s[2].wrapping_add(c);
    s[3] = s[3].wrapping_add(d);
}

/// The first 8 bytes of MD5(head + body) as a little-endian number, 1 for 0.  `head` is shorter than
/// a block.  Nothing is copied but the ends.
pub fn md5_key(head: &[u8], body: &[u8]) -> u64 {
    let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut buf = [0u8; 64];
    let mut fill = head.len();
    buf[..fill].copy_from_slice(head);
    let mut rest = body;
    if fill > 0 {
        let take = (64 - fill).min(rest.len());
        buf[fill..fill + take].copy_from_slice(&rest[..take]);
        fill += take;
        rest = &rest[take..];
        if fill == 64 {
            md5_block(&mut s, &buf);
            fill = 0;
        }
    }
    if fill == 0 {
        while rest.len() >= 64 {
            md5_block(&mut s, &rest[..64]);
            rest = &rest[64..];
        }
        buf[..rest.len()].copy_from_slice(rest);
        fill = rest.len();
    }
    buf[fill] = 0x80;
    buf[fill + 1..].fill(0);
    if fill + 1 > 56 {
        md5_block(&mut s, &buf);
        buf.fill(0);
    }
    buf[56..].copy_from_slice(&(((head.len() + body.len()) as u64).wrapping_mul(8)).to_le_bytes());
    md5_block(&mut s, &buf);
    let key = (s[0] as u64) | ((s[1] as u64) << 32);
    if key == 0 {
        1
    } else {
        key
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

/// HMAC with SHA-256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(data);
    let mut outer = Vec::with_capacity(96);
    outer.extend(block.iter().map(|b| b ^ 0x5C));
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] =
        [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    #[cfg(target_arch = "aarch64")]
    let fast = !portable() && std::arch::is_aarch64_feature_detected!("sha2");
    for block in padded(data, true).chunks_exact(64) {
        #[cfg(target_arch = "aarch64")]
        if fast {
            // SAFETY: the processor has these instructions, and a block is 64 bytes.
            unsafe { sha256_block_hw(&mut h, block) };
            continue;
        }
        sha256_block(&mut h, block);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// TRAWL_PORTABLE in the environment: what only some processors can do is not used, so that the
/// code for the others can be tested on one that can.
pub fn portable() -> bool {
    use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
    static STATE: AtomicU8 = AtomicU8::new(0);
    match STATE.load(Relaxed) {
        0 => {
            let yes = std::env::var_os("TRAWL_PORTABLE").is_some();
            STATE.store(1 + yes as u8, Relaxed);
            yes
        }
        state => state == 2,
    }
}

fn sha256_block(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let mut v = *h;
    for i in 0..64 {
        let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
        let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
        let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA_K[i]).wrapping_add(w[i]);
        let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
        let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        let t2 = s0.wrapping_add(maj);
        v[7] = v[6];
        v[6] = v[5];
        v[5] = v[4];
        v[4] = v[3].wrapping_add(t1);
        v[3] = v[2];
        v[2] = v[1];
        v[1] = v[0];
        v[0] = t1.wrapping_add(t2);
    }
    for i in 0..8 {
        h[i] = h[i].wrapping_add(v[i]);
    }
}

/// The same with the processor's own SHA-256 steps, four rounds at a time.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,sha2")]
unsafe fn sha256_block_hw(h: &mut [u32; 8], block: &[u8]) {
    use std::arch::aarch64::*;
    let (first, second) = (vld1q_u32(h.as_ptr()), vld1q_u32(h.as_ptr().add(4)));
    let (mut abcd, mut efgh) = (first, second);
    let mut w = [vdupq_n_u32(0); 4];
    for (i, words) in w.iter_mut().enumerate() {
        *words = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16 * i))));
    }
    for i in 0..16 {
        let wk = vaddq_u32(w[i % 4], vld1q_u32(SHA_K.as_ptr().add(4 * i)));
        if i < 12 {
            // the four words sixteen further on
            w[i % 4] = vsha256su1q_u32(vsha256su0q_u32(w[i % 4], w[(i + 1) % 4]), w[(i + 2) % 4], w[(i + 3) % 4]);
        }
        let before = abcd;
        abcd = vsha256hq_u32(abcd, efgh, wk);
        efgh = vsha256h2q_u32(efgh, before, wk);
    }
    vst1q_u32(h.as_mut_ptr(), vaddq_u32(abcd, first));
    vst1q_u32(h.as_mut_ptr().add(4), vaddq_u32(efgh, second));
}

/// FxHash-style hasher: fast, not collision resistant, fine for in-process tables.
#[derive(Default, Clone, Copy)]
pub struct Fx(u64);

const SEED: u64 = 0x517c_c1b7_2722_0a95;

impl Fx {
    #[inline]
    fn add(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(SEED);
    }
}

impl Hasher for Fx {
    #[inline]
    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add(u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut t = [0u8; 8];
            t[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(t));
        }
    }
    #[inline]
    fn write_u8(&mut self, v: u8) {
        self.add(v as u64);
    }
    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.add(v as u64);
    }
    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.add(v);
    }
    #[inline]
    fn write_i64(&mut self, v: i64) {
        self.add(v as u64);
    }
    #[inline]
    fn write_usize(&mut self, v: usize) {
        self.add(v as u64);
    }
}
