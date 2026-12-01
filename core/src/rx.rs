//! Regular expressions, run the way Python runs them.
//!
//! Python parses the expression and py_func/rxprog.py (which describes the program) turns it into
//! instructions.  The matcher here backtracks through them in the order Python's own matcher tries
//! things, and the search walks a packet as `finditer` does, so both find the same matches.

const MAX_CODE: usize = 20000;
const MAX_NEST: usize = 70; // lookaheads inside lookaheads
pub const STEPS: u64 = 1 << 27; // what one packet may cost; beyond this Python is asked instead
const MAX_BACK: usize = 1 << 22; // ways back that are kept open at one time
const FOREVER: u32 = u32::MAX;
const NOWHERE: usize = usize::MAX;

#[derive(Clone, Copy)]
enum One {
    Byte(u8),
    Any,
    Set(u32),
}

#[derive(Clone, Copy)]
enum Ins {
    Match,
    One(One),
    Lit(u32, u32),
    At(u8),
    Split(u32, u32),
    Jmp(u32),
    Rep1 { one: One, least: u32, most: u32, greedy: bool },
    LoopInit(u32),
    Loop { r: u32, least: u32, most: u32, greedy: bool, out: u32 },
    LoopNext(u32, u32),
    Look { negative: bool, after: u32 },
    SubMatch,
}

pub struct Program {
    code: Vec<Ins>,
    sets: Vec<[u8; 32]>,
    lits: Vec<u8>,
    loops: usize,
    first: Option<[bool; 256]>, // the bytes a match can begin with, if it cannot be empty
}

/// What has to be undone or tried next when the way taken leads nowhere.
#[derive(Clone, Copy)]
enum Back {
    Alt(u32, usize),               // go on there
    Count(u32, u32),               // a loop's count as it was
    Last(u32, usize),              // ... and where its last round began
    Fewer(u32, usize, usize),      // a greedy one-byte repeat gives one back: tail, where it is, how far back it may go
    More(u32, usize, u32),         // a lazy one takes one more: its instruction, where it is, how many it has
    Round(u32, usize),             // a lazy loop goes another round after all: its head, where it is
}

#[derive(Default)]
pub struct Machine {
    back: Vec<Back>,
    count: Vec<u32>,
    last: Vec<usize>,
    steps: u64,
}

pub struct TooMuch;

#[inline]
fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

impl Program {
    /// The program as rxprog.py packs it; None if it is not one.
    pub fn read(raw: &[u8]) -> Option<Program> {
        let mut p = 0usize;
        let num = |p: &mut usize| -> Option<u32> {
            let b = raw.get(*p..*p + 4)?;
            *p += 4;
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        };
        if raw.get(..4)? != b"TRX1" {
            return None;
        }
        p += 4;
        let (n, loops, nsets) = (num(&mut p)? as usize, num(&mut p)? as usize, num(&mut p)? as usize);
        if n == 0 || n > MAX_CODE + 2 || loops > MAX_CODE || nsets > MAX_CODE {
            return None;
        }
        let mut sets = Vec::with_capacity(nsets);
        for _ in 0..nsets {
            let mut set = [0u8; 32];
            set.copy_from_slice(raw.get(p..p + 32)?);
            sets.push(set);
            p += 32;
        }
        let size = num(&mut p)? as usize;
        let lits = raw.get(p..p.checked_add(size)?)?.to_vec();
        p += size;
        let mut code = Vec::with_capacity(n);
        let one = |kind: u32, value: u32| -> Option<One> {
            match kind {
                1 if value < 256 => Some(One::Byte(value as u8)),
                2 => Some(One::Any),
                3 if (value as usize) < nsets => Some(One::Set(value)),
                _ => None,
            }
        };
        let at = |v: u32| if (v as usize) < n { Some(v) } else { None };
        for _ in 0..n {
            let op = *raw.get(p)?;
            p += 1;
            let ins = match op {
                0 => Ins::Match,
                1 => Ins::One(one(1, num(&mut p)?)?),
                2 => Ins::One(One::Any),
                3 => Ins::One(one(3, num(&mut p)?)?),
                4 => {
                    let (from, len) = (num(&mut p)?, num(&mut p)?);
                    if len == 0 || from as usize + len as usize > lits.len() {
                        return None;
                    }
                    Ins::Lit(from, len)
                }
                5 => {
                    let kind = num(&mut p)?;
                    if kind > 6 {
                        return None;
                    }
                    Ins::At(kind as u8)
                }
                6 => Ins::Split(at(num(&mut p)?)?, at(num(&mut p)?)?),
                7 => Ins::Jmp(at(num(&mut p)?)?),
                8 => {
                    let one = one(num(&mut p)?, num(&mut p)?)?;
                    let (least, most, greedy) = (num(&mut p)?, num(&mut p)?, num(&mut p)?);
                    if least > most || least == FOREVER {
                        return None;
                    }
                    Ins::Rep1 { one, least, most, greedy: greedy != 0 }
                }
                9 => Ins::LoopInit(num(&mut p)?),
                10 => {
                    let (r, least, most, greedy, out) = (num(&mut p)?, num(&mut p)?, num(&mut p)?, num(&mut p)?, num(&mut p)?);
                    if least > most || least == FOREVER {
                        return None;
                    }
                    Ins::Loop { r, least, most, greedy: greedy != 0, out: at(out)? }
                }
                11 => Ins::LoopNext(num(&mut p)?, at(num(&mut p)?)?),
                12 => {
                    let (negative, after) = (num(&mut p)?, num(&mut p)?);
                    Ins::Look { negative: negative != 0, after: at(after)? }
                }
                13 => Ins::SubMatch,
                _ => return None,
            };
            if let Ins::LoopInit(r) | Ins::Loop { r, .. } | Ins::LoopNext(r, _) = ins {
                if r as usize >= loops {
                    return None;
                }
            }
            code.push(ins);
        }
        // every instruction but the last leads to the next one: the last has to end the expression
        if p != raw.len() || !matches!(code[n - 1], Ins::Match) {
            return None;
        }
        let mut prog = Program { code, sets, lits, loops, first: None };
        prog.first = prog.begins();
        Some(prog)
    }

    #[inline]
    fn takes(&self, one: One, b: u8) -> bool {
        match one {
            One::Byte(c) => b == c,
            One::Any => true,
            One::Set(i) => self.sets[i as usize][(b >> 3) as usize] & (1 << (b & 7)) != 0,
        }
    }

    /// The bytes a match can begin with; None if a match can be empty (or that is too hard to tell).
    fn begins(&self) -> Option<[bool; 256]> {
        let mut first = [false; 256];
        let mut seen = vec![false; self.code.len()];
        let mut todo = vec![0u32];
        let note = |first: &mut [bool; 256], one: One| {
            for v in 0..=255u8 {
                if self.takes(one, v) {
                    first[v as usize] = true;
                }
            }
        };
        while let Some(pc) = todo.pop() {
            if std::mem::replace(&mut seen[pc as usize], true) {
                continue;
            }
            match self.code[pc as usize] {
                Ins::Match | Ins::SubMatch => return None,
                Ins::One(one) => note(&mut first, one),
                Ins::Lit(from, _) => first[self.lits[from as usize] as usize] = true,
                Ins::At(_) | Ins::LoopInit(_) => todo.push(pc + 1),
                Ins::Split(a, b) => todo.extend([a, b]),
                Ins::Jmp(a) => todo.push(a),
                Ins::Rep1 { one, least, .. } => {
                    note(&mut first, one);
                    if least == 0 {
                        todo.push(pc + 1);
                    }
                }
                // (a loop may leave after any number of rounds: what it leaves to counts, whatever its least)
                Ins::Loop { out, .. } => todo.extend([pc + 1, out]),
                Ins::LoopNext(_, head) => todo.push(head),
                Ins::Look { after, .. } => todo.push(after),
            }
        }
        Some(first)
    }

    /// The matches of the expression in `data`, as Python's finditer walks it: the ones that are not
    /// empty go to `found` as (start, length).
    pub fn find(&self, data: &[u8], m: &mut Machine, mut found: impl FnMut(usize, usize)) -> Result<(), TooMuch> {
        if data.is_empty() {
            return Ok(());
        }
        m.steps = 0;
        m.count.clear();
        m.count.resize(self.loops, 0);
        m.last.clear();
        m.last.resize(self.loops, NOWHERE);
        let n = data.len();
        let (mut from, mut advance) = (0usize, false);
        loop {
            let mut hit = None;
            let mut q = from;
            while q <= n {
                if let Some(first) = &self.first {
                    // a match is not empty and begins with one of these
                    while q < n && !first[data[q] as usize] {
                        q += 1;
                    }
                    if q >= n {
                        break;
                    }
                }
                if let Some(end) = self.run(data, 0, q, if advance && q == from { q } else { NOWHERE }, m, 0)? {
                    hit = Some((q, end));
                    break;
                }
                q += 1;
            }
            let Some((start, end)) = hit else { return Ok(()) };
            if end > start {
                found(start, end - start);
            }
            advance = end == start; // after an empty match the next one may begin here too, but not be empty
            from = end;
        }
    }

    /// Match from instruction `pc` at `pos`: where the match ends.  A match that would end at `not` does not count.
    fn run(&self, data: &[u8], pc: u32, pos: usize, not: usize, m: &mut Machine, nest: usize) -> Result<Option<usize>, TooMuch> {
        let floor = m.back.len();
        let n = data.len();
        let (mut pc, mut pos) = (pc as usize, pos);
        loop {
            m.steps += 1;
            if m.steps > STEPS || m.back.len() > MAX_BACK {
                m.back.truncate(floor);
                return Err(TooMuch);
            }
            let ok = match self.code[pc] {
                Ins::Match => {
                    if pos != not {
                        m.back.truncate(floor);
                        return Ok(Some(pos));
                    }
                    false
                }
                Ins::SubMatch => {
                    m.back.truncate(floor);
                    return Ok(Some(pos));
                }
                Ins::One(one) => {
                    if pos < n && self.takes(one, data[pos]) {
                        pos += 1;
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Ins::Lit(from, len) => {
                    let lit = &self.lits[from as usize..(from + len) as usize];
                    if data[pos..].starts_with(lit) {
                        pos += lit.len();
                        pc += 1;
                        true
                    } else {
                        false
                    }
                }
                Ins::At(kind) => {
                    let ok = match kind {
                        0 => pos == 0,
                        1 => pos == 0 || data[pos - 1] == b'\n',
                        2 => pos == n || (pos + 1 == n && data[pos] == b'\n'),
                        3 => pos == n || data[pos] == b'\n',
                        4 => pos == n,
                        _ => {
                            let before = pos > 0 && word(data[pos - 1]);
                            let here = pos < n && word(data[pos]);
                            (before != here) == (kind == 5)
                        }
                    };
                    pc += 1;
                    ok
                }
                Ins::Split(a, b) => {
                    m.back.push(Back::Alt(b, pos));
                    pc = a as usize;
                    true
                }
                Ins::Jmp(a) => {
                    pc = a as usize;
                    true
                }
                Ins::Rep1 { one, least, most, greedy } => {
                    let room = n - pos;
                    if greedy {
                        let most = (most as usize).min(room);
                        let mut k = 0;
                        while k < most && self.takes(one, data[pos + k]) {
                            k += 1;
                        }
                        m.steps += (k / 8) as u64;
                        if k < least as usize {
                            false
                        } else {
                            if k > least as usize {
                                m.back.push(Back::Fewer(pc as u32 + 1, pos + k, pos + least as usize));
                            }
                            pos += k;
                            pc += 1;
                            true
                        }
                    } else if least as usize > room || !(0..least as usize).all(|k| self.takes(one, data[pos + k])) {
                        false
                    } else {
                        pos += least as usize;
                        if most > least {
                            m.back.push(Back::More(pc as u32, pos, least));
                        }
                        pc += 1;
                        true
                    }
                }
                Ins::LoopInit(r) => {
                    m.back.push(Back::Count(r, m.count[r as usize]));
                    m.back.push(Back::Last(r, m.last[r as usize]));
                    m.count[r as usize] = 0;
                    m.last[r as usize] = NOWHERE;
                    pc += 1;
                    true
                }
                Ins::Loop { r, least, most, greedy, out } => {
                    let done = m.count[r as usize];
                    if done < least {
                        pc += 1; // rounds that have to be
                    } else if (done < most || most == FOREVER) && m.last[r as usize] != pos {
                        // one more may be; not after a round that took nothing
                        if greedy {
                            m.back.push(Back::Alt(out, pos));
                            m.back.push(Back::Last(r, m.last[r as usize]));
                            m.last[r as usize] = pos;
                            pc += 1;
                        } else {
                            m.back.push(Back::Round(pc as u32, pos));
                            pc = out as usize;
                        }
                    } else {
                        pc = out as usize;
                    }
                    true
                }
                Ins::LoopNext(r, head) => {
                    m.back.push(Back::Count(r, m.count[r as usize]));
                    m.count[r as usize] = m.count[r as usize].saturating_add(1);
                    pc = head as usize;
                    true
                }
                Ins::Look { negative, after } => {
                    if nest >= MAX_NEST {
                        m.back.truncate(floor);
                        return Err(TooMuch);
                    }
                    let seen = match self.run(data, pc as u32 + 1, pos, NOWHERE, m, nest + 1) {
                        Ok(end) => end.is_some(),
                        Err(e) => {
                            m.back.truncate(floor);
                            return Err(e);
                        }
                    };
                    pc = after as usize;
                    seen != negative
                }
            };
            if ok {
                continue;
            }
            // this way leads nowhere: back to the last place where there was another
            loop {
                if m.back.len() <= floor {
                    return Ok(None);
                }
                match m.back.pop().expect("a way back") {
                    Back::Count(r, v) => m.count[r as usize] = v,
                    Back::Last(r, v) => m.last[r as usize] = v,
                    Back::Alt(to, at) => {
                        pc = to as usize;
                        pos = at;
                        break;
                    }
                    Back::Fewer(tail, at, least) => {
                        let at = at - 1;
                        if at > least {
                            m.back.push(Back::Fewer(tail, at, least));
                        }
                        pc = tail as usize;
                        pos = at;
                        break;
                    }
                    Back::More(rep, at, have) => {
                        let Ins::Rep1 { one, most, .. } = self.code[rep as usize] else { continue };
                        if at < n && self.takes(one, data[at]) {
                            if have + 1 < most {
                                m.back.push(Back::More(rep, at + 1, have + 1));
                            }
                            pc = rep as usize + 1;
                            pos = at + 1;
                            break;
                        }
                    }
                    Back::Round(head, at) => {
                        let Ins::Loop { r, .. } = self.code[head as usize] else { continue };
                        m.back.push(Back::Last(r, m.last[r as usize]));
                        m.last[r as usize] = at;
                        pc = head as usize + 1;
                        pos = at;
                        break;
                    }
                }
            }
        }
    }
}
