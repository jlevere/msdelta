//! Byte-exact DCM manifest compressor (`DeltaCompressBuffer`, RAW file type).
//!
//! Port of the verified Python reference encoder (`lean11/reference/dcm`). It
//! reproduces `UpdateCompression.dll`'s `CreateDeltaB` for a WinSxS manifest
//! against the base manifest from `wcp.dll` (flags `0x20000`, FileTime
//! `0x019db1ded5d71680`) and wraps the PA30 patch in the `DCM\x01` prefix.
//!
//! Pipeline:
//! 1. [`Search`] — binary-tree match finder (`PseudoLzxSearch`).
//! 2. [`compress_parse`] — 64-bucket cost-ring shortest-path parse
//!    (`PseudoLzxCompress::Compress`, `FindCandidates`, `AddCandidate`) using
//!    the flat (initial) cost model.
//! 3. Two outputs are built: A = "simple" patch with flat Huffman tables and
//!    B = optimal composite format (statistics blocks, `ContractBlocks`,
//!    package-merge lengths, `CompressionLengths::Write`). B only wins when it
//!    is strictly smaller.
//!
//! Cases the reference does not cover and that are not implemented here
//! return an error instead of producing wrong bytes (see [`compress_manifest`]).

use crate::{Error, Result};

// ---------------------------------------------------------------------------
// Bit writer and PA30 container
// ---------------------------------------------------------------------------

/// Number of bits needed to represent `v` (0 for 0).
#[inline]
fn bit_len(v: u64) -> u32 {
    64 - v.leading_zeros()
}

/// Index of the highest set bit (`BitFunctions::highest`); `v` must be non-zero.
#[inline]
fn high(v: u64) -> u32 {
    debug_assert!(v != 0);
    bit_len(v) - 1
}

/// LSB-first bit writer with the 3-bit padding header MSDelta buffers start with.
struct BitWriter {
    bytes: Vec<u8>,
    /// Number of bits written so far (including the 3 header bits).
    n: usize,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter {
            bytes: vec![0],
            n: 3,
        }
    }

    /// Write the low `n` bits of `val` (`n <= 64`).
    fn write(&mut self, val: u64, n: u32) {
        if n == 0 {
            return;
        }
        let mut val = if n >= 64 {
            val
        } else {
            val & ((1u64 << n) - 1)
        };
        let mut left = n as usize;
        while left > 0 {
            let byte = self.n / 8;
            let off = self.n % 8;
            if byte >= self.bytes.len() {
                self.bytes.push(0);
            }
            let take = (8 - off).min(left);
            let chunk = (val & ((1u64 << take) - 1)) as u8;
            self.bytes[byte] |= chunk << off;
            val = if take >= 64 { 0 } else { val >> take };
            self.n += take;
            left -= take;
        }
    }

    /// Variable-length 64-bit integer (`BitWriter::WriteInt64`).
    fn i64(&mut self, val: u64) {
        let high32 = val >> 32;
        if high32 == 0 {
            let low = val & 0xffff_ffff;
            let nib = if low == 0 { 0 } else { (bit_len(low) - 1) / 4 };
            self.write(1u64 << nib, nib + 1);
            self.write(low, (nib + 1) * 4);
        } else {
            let hi = high(high32);
            let nib = hi / 4;
            let hvb = (hi & !3) + 4;
            self.write(1u64 << (nib + 8), nib + 9);
            self.write(val & 0xffff_ffff, 32);
            self.write(high32, hvb);
        }
    }

    /// Escape-length number (`val >= 256`).
    fn number(&mut self, val: u64) {
        debug_assert!(val >= 256);
        let nib = (bit_len(val) - 1).saturating_sub(8);
        self.write(1u64 << nib, nib + 1);
        self.write(val, nib + 8);
    }

    fn align(&mut self) {
        let pad = (8 - self.n % 8) % 8;
        self.write(0, pad as u32);
    }

    /// Length-prefixed, byte-aligned buffer.
    fn buffer(&mut self, data: &[u8]) {
        self.i64(data.len() as u64);
        self.align();
        self.bytes.extend_from_slice(data);
        self.n += 8 * data.len();
    }

    /// Pad to a byte boundary and store the pad count in the 3 header bits.
    fn finish(mut self) -> Vec<u8> {
        let pad = (8 - self.n % 8) % 8;
        self.n += pad;
        let want = self.n / 8;
        self.bytes.resize(want, 0);
        self.bytes[0] = (self.bytes[0] & !7) | pad as u8;
        self.bytes
    }
}

/// FileTime written into the PA30 header by `DeltaCompressBuffer`.
const FILETIME: u64 = 0x019d_b1de_d5d7_1680;

/// Wrap a patch bitstream into a PA30 buffer (hash and pre buffers empty).
fn pa30_wrap(patch: &[u8], target_size: usize) -> Vec<u8> {
    let mut w = BitWriter::new();
    // file_type_set, file_type, flags, target size, rift-less marker.
    for x in [1u64, 1, 0x20000, target_size as u64, 0] {
        w.i64(x);
    }
    w.buffer(&[]);
    w.buffer(&[]);
    w.buffer(patch);
    let mut out = Vec::with_capacity(12 + w.bytes.len());
    out.extend_from_slice(b"PA30");
    out.extend_from_slice(&FILETIME.to_le_bytes());
    out.extend_from_slice(&w.finish());
    out
}

// ---------------------------------------------------------------------------
// Huffman code assignment and the symbol writer
// ---------------------------------------------------------------------------

/// Number of main-tree symbols (256 literals + 43 slots * 8 length classes).
const MAIN_SYMS: usize = 600;
/// Number of length-tree symbols.
const LEN_SYMS: usize = 256;
/// Number of aligned-offset symbols.
const ALIGN_SYMS: usize = 16;
/// Total code lengths of one segment (main + length + aligned).
const ALL_SYMS: usize = MAIN_SYMS + LEN_SYMS + ALIGN_SYMS;

/// Canonical code assignment: per symbol `(bit-reversed code, length)`, length 0 = unused.
fn codes(lengths: &[u8]) -> Vec<(u32, u8)> {
    let mut cnt = [0u32; 18];
    for &l in lengths {
        cnt[l as usize] += 1;
    }
    cnt[0] = 0;
    let mut base = [0u32; 18];
    let mut acc = 0u32;
    for l in (1..=16).rev() {
        base[l] = acc;
        acc = (acc + cnt[l]) >> 1;
    }
    let mut out = vec![(0u32, 0u8); lengths.len()];
    for (s, &l) in lengths.iter().enumerate() {
        if l != 0 {
            let mut c = base[l as usize];
            base[l as usize] += 1;
            let mut r = 0u32;
            for _ in 0..l {
                r = (r << 1) | (c & 1);
                c >>= 1;
            }
            out[s] = (r, l);
        }
    }
    out
}

/// Flat (initial) code lengths for `n` symbols.
fn flat(n: usize) -> Vec<u8> {
    if n <= 2 {
        return vec![1; n];
    }
    let b = bit_len((n - 1) as u64);
    let full = 1usize << b;
    let sh = full - n;
    let mut v = vec![(b - 1) as u8; sh];
    v.extend(std::iter::repeat_n(b as u8, n - sh));
    v
}

/// The three flat tables of the initial (simple) format, concatenated (872 entries).
fn flat_lengths() -> Vec<u8> {
    let mut v = flat(MAIN_SYMS);
    v.extend(flat(LEN_SYMS));
    v.extend(flat(ALIGN_SYMS));
    v
}

/// Decomposed offset of a match symbol.
struct OffsetParts {
    /// Offset slot (0..=6 are the special slots, `7 + adj` otherwise; far slots map to 7).
    slot: u32,
    /// Verbatim bits (value, count), including the far-slot escape prefix.
    verbatim: (u64, u32),
    /// Aligned-offset symbol, if any.
    aligned: Option<usize>,
    /// Bits counted as "extra" by the statistics (verbatim bits incl. escape bits).
    extra: u32,
}

/// Split a raw offset symbol (`raw >= 0x54000`) as `CompressionFormat::WriteSymbol` does.
///
/// Slots `adj >= 0x24` (distances >= 2^18) use the escape path: main slot 7 with a
/// 3/5/6 bit prefix selecting the real slot, followed by the verbatim bits.
fn offset_parts(raw: u32) -> OffsetParts {
    if (0x54000..=0x54003).contains(&raw) {
        return OffsetParts {
            slot: raw - 0x53ffd,
            verbatim: (0, 0),
            aligned: None,
            extra: 0,
        };
    }
    let d = (raw - 0x54003) as u64;
    if d <= 3 {
        return OffsetParts {
            slot: d as u32 + 7,
            verbatim: (0, 0),
            aligned: None,
            extra: 0,
        };
    }
    let hi = high(d);
    let adj = ((d >> (hi - 1)) + 2 * (hi as u64 - 1)) as u32;
    let ex = hi - 1;
    let (mut vv, mut vb, aligned) = if ex > 3 {
        let nv = ex - 4;
        ((d >> 4) & ((1u64 << nv) - 1), nv, Some((d & 15) as usize))
    } else {
        (d & ((1u64 << ex) - 1), ex, None)
    };
    let mut slot = adj + 7;
    if adj >= 0x24 {
        // Escape path: the slot number is stored as a prefix of the verbatim bits.
        let (v, e) = if adj - 0x24 < 4 {
            (((vv << 2) | (adj - 0x24) as u64) << 1, 3)
        } else if adj - 0x28 < 8 {
            ((((vv << 3) | (adj - 0x28) as u64) << 2) | 1, 5)
        } else {
            ((((vv << 4) | (adj - 0x30) as u64) << 2) | 3, 6)
        };
        vv = v;
        vb += e;
        slot = 7;
    }
    OffsetParts {
        slot,
        verbatim: (vv, vb),
        aligned,
        extra: vb,
    }
}

/// Huffman tables of one segment with precomputed codes.
struct Tables {
    cm: Vec<(u32, u8)>,
    cl: Vec<(u32, u8)>,
    ca: Vec<(u32, u8)>,
}

impl Tables {
    /// Build from the concatenated 872 code lengths.
    fn new(l: &[u8]) -> Self {
        Tables {
            cm: codes(&l[..MAIN_SYMS]),
            cl: codes(&l[MAIN_SYMS..MAIN_SYMS + LEN_SYMS]),
            ca: codes(&l[MAIN_SYMS + LEN_SYMS..]),
        }
    }
}

/// Emit one symbol (`CompressionFormat::WriteSymbol`).
fn write_sym(w: &mut BitWriter, t: &Tables, raw: u32, ln: u32) -> Result<()> {
    if ln == 1 && raw < 256 {
        let (c, l) = t.cm[raw as usize];
        if l == 0 {
            return Err(Error::Malformed("dcm encode: symbol without code"));
        }
        w.write(c as u64, l as u32);
        return Ok(());
    }
    let p = offset_parts(raw);
    let ls = if ln - 1 <= 7 { ln - 1 } else { 0 };
    let (c, l) = t.cm[0x100 + (p.slot * 8 + ls) as usize];
    if l == 0 {
        return Err(Error::Malformed("dcm encode: symbol without code"));
    }
    w.write(c as u64, l as u32);
    if p.verbatim.1 != 0 {
        w.write(p.verbatim.0, p.verbatim.1);
    }
    if let Some(a) = p.aligned {
        let (c, l) = t.ca[a];
        if l == 0 {
            return Err(Error::Malformed("dcm encode: symbol without code"));
        }
        w.write(c as u64, l as u32);
    }
    if ls == 0 {
        let e = ln - 8;
        if e < 256 {
            let (c, l) = t.cl[e as usize];
            if l == 0 {
                return Err(Error::Malformed("dcm encode: symbol without code"));
            }
            w.write(c as u64, l as u32);
        } else {
            let (c, l) = t.cl[0];
            if l == 0 {
                return Err(Error::Malformed("dcm encode: symbol without code"));
            }
            w.write(c as u64, l as u32);
            w.number(e as u64);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Match finder (PseudoLzxSearch)
// ---------------------------------------------------------------------------

/// Candidate distances per length are stored in `arr`; this is its capacity.
const ARR_SIZE: usize = 300;

/// Binary-tree match finder with a 2-byte head table (`PseudoLzxSearch`).
struct Search<'a> {
    buf: &'a [u8],
    total: usize,
    head: Vec<i32>,
    nd: Vec<i32>,
    /// Short-distance run table, indexed by distance 1..=16.
    st: [usize; 18],
    pos: usize,
    /// Best short-distance run length at the current position.
    b7c: usize,
    /// Number of valid entries in `arr`.
    count: usize,
    /// `arr[len]` = distance of a match of at least `len` bytes.
    arr: [u32; ARR_SIZE],
    /// Length / distance of a "long match" result (`llen != 0` => long match found).
    llen: usize,
    ldist: usize,
}

impl<'a> Search<'a> {
    fn new(buf: &'a [u8], total: usize) -> Self {
        let mut s = Search {
            buf,
            total,
            head: vec![-1; 65536],
            nd: vec![0; 2 * total + 2],
            st: [0; 18],
            pos: 0,
            b7c: 0,
            count: 0,
            arr: [0; ARR_SIZE],
            llen: 0,
            ldist: 0,
        };
        if total > 1 {
            s.head[buf[0] as usize | ((buf[1] as usize) << 8)] = 0;
            s.nd[0] = -1;
            s.nd[1] = -1;
        }
        s
    }

    /// Advance to `target`, inserting every skipped position, then look up `target`.
    /// Returns the "long match found" flag.
    fn advance_to(&mut self, target: usize) -> bool {
        if self.pos == target {
            return self.llen != 0;
        }
        debug_assert!(self.pos < target);
        let buf = self.buf;
        loop {
            self.pos += 1;
            let p = self.pos;
            self.b7c = 0;
            let mut best = 0usize;
            let end = self.total;
            for d in 1..16usize {
                if p < d {
                    break;
                }
                if self.st[d] == 0 {
                    if best + 1 < d && buf[p] == buf[p - d] {
                        let mut n = 1usize;
                        let mut k = 1usize;
                        let mut cnt = end - p;
                        loop {
                            cnt -= 1;
                            if cnt == 0 || buf[p + k] != buf[p - d + k] {
                                break;
                            }
                            n += 1;
                            k += 1;
                        }
                        self.st[d] = n;
                        best = self.b7c;
                        if self.b7c < n {
                            self.b7c = n;
                            best = n;
                        }
                    }
                } else {
                    self.st[d] -= 1;
                    let n = self.st[d];
                    best = self.b7c;
                    if self.b7c < n {
                        self.b7c = n;
                        best = n;
                    }
                }
            }
            if p == target {
                return self.lookup();
            }
            self.insert();
        }
    }

    /// Walk / update the binary tree at the current position. With `lookup`
    /// the candidate array is filled; returns true for a "long match".
    fn tree(&mut self, lookup: bool) -> bool {
        let buf = self.buf;
        let p = self.pos;
        let end = self.total;
        let key = buf[p] as usize | ((buf[p + 1] as usize) << 8);
        let mut cur = self.head[key] as isize;
        self.head[key] = p as i32;
        if cur == -1 {
            self.nd[2 * p] = -1;
            self.nd[2 * p + 1] = -1;
            return false;
        }
        let lim = if end - p >= 0x80 { p + 0x80 } else { end };
        let mut start = 2usize;
        let mut la = 2usize;
        let mut lb = 2usize;
        let mut pa = 2 * p;
        let mut pb = 2 * p + 1;
        if lookup {
            self.count = 2;
            self.arr[2] = (p as isize - cur) as u32;
        }
        let mut depth = 100;
        loop {
            let cu = cur as usize;
            let mut q = p + start;
            let mut c = cu + start;
            while buf[q] == buf[c] {
                q += 1;
                c += 1;
                if q == lim {
                    self.nd[pb] = self.nd[2 * cu + 1];
                    self.nd[pa] = self.nd[2 * cu];
                    if lookup {
                        while q != end && buf[q] == buf[q - p + cu] {
                            q += 1;
                        }
                        self.llen = q - p;
                        self.ldist = p - cu;
                        return true;
                    }
                    return false;
                }
            }
            let ln = q - p;
            if buf[q] < buf[q - p + cu] {
                if la < ln {
                    if lookup {
                        while self.count < ln {
                            self.count += 1;
                            self.arr[self.count] = (p - cu) as u32;
                        }
                    }
                    la = ln;
                    start = lb;
                    if ln < lb {
                        start = ln;
                    }
                }
                self.nd[pb] = cu as i32;
                pb = 2 * cu;
                cur = self.nd[pb] as isize;
            } else {
                if lb < ln {
                    if lookup {
                        while self.count < ln {
                            self.count += 1;
                            self.arr[self.count] = (p - cu) as u32;
                        }
                    }
                    lb = ln;
                    start = ln;
                    if la < ln {
                        start = la;
                    }
                }
                self.nd[pa] = cu as i32;
                pa = 2 * cu + 1;
                cur = self.nd[pa] as isize;
            }
            if cur == -1 {
                break;
            }
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        self.nd[pb] = -1;
        self.nd[pa] = -1;
        false
    }

    /// `InternalInsert`: insert the current position without a lookup.
    fn insert(&mut self) {
        self.count = 0;
        self.llen = 0;
        if self.total - self.pos > 2 && self.b7c < 0x20 {
            self.tree(false);
        }
    }

    /// Look up matches at the current position (fills `count`/`arr` or `llen`/`ldist`).
    fn lookup(&mut self) -> bool {
        self.count = 0;
        self.llen = 0;
        if self.total - self.pos > 2 {
            if self.b7c < 0x20 {
                return self.tree(true);
            }
            let mut n = 0usize;
            for d in 1..=16usize {
                let v = self.st[d];
                if n < v {
                    if v > 0x7f {
                        self.llen = v;
                        self.ldist = d;
                        return true;
                    }
                    while n < v {
                        n += 1;
                        self.arr[n] = d as u32;
                    }
                    self.count = n;
                }
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Cost estimation and the parser
// ---------------------------------------------------------------------------

/// Code lengths used for cost estimation (main / length / aligned tables).
struct Lengths {
    main: Vec<u8>,
    lens: Vec<u8>,
    al: Vec<u8>,
}

/// `EstimateSymbol`: bit cost of a symbol under the given code lengths.
fn est(l: &Lengths, raw: u32, ln: u32) -> i64 {
    if ln == 1 {
        return l.main[raw as usize] as i64;
    }
    let mut ex: i64;
    let mut slot: u32;
    if raw < 0x54000 {
        if raw.wrapping_sub(0x28000) < 0x4000 {
            ex = 14;
            slot = 0;
        } else if raw.wrapping_sub(0x20000) < 0x14000 {
            ex = 16;
            slot = 1;
        } else {
            ex = 18;
            slot = 2;
        }
    } else if raw - 0x54000 < 4 {
        ex = 0;
        slot = raw - 0x53ffd;
    } else {
        let d = (raw - 0x54003) as u64;
        if d < 4 {
            ex = 0;
            slot = d as u32;
        } else {
            let h = high(d) - 1;
            slot = ((d >> h) + 2 * h as u64) as u32;
            ex = h as i64;
            if h > 3 {
                ex = h as i64 + l.al[(d & 15) as usize] as i64 - 4;
            }
            if slot > 0x23 {
                ex += if slot < 0x28 {
                    3
                } else if slot < 0x30 {
                    5
                } else {
                    6
                };
                slot = 0;
            }
        }
        slot += 7;
    }
    let base = 0x100 + slot as usize * 8;
    if ln - 1 < 8 {
        return ex + l.main[base + ln as usize - 1] as i64;
    }
    ex += l.main[base] as i64;
    let e = ln - 8;
    if e < 256 {
        ex + l.lens[e as usize] as i64
    } else {
        ex + l.lens[0] as i64 + 2 * high(e as u64) as i64 - 7
    }
}

/// A parsed symbol: raw offset code (or literal byte) and match length.
type Sym = (u32, u32);

/// Capacity of the history pool (`0x4000` items).
const POOL_ITEMS: usize = 0x4000;
/// Free-item threshold below which the real encoder flushes mid-way.
const POOL_MIN_FREE: usize = 0x40;

/// One cost-ring node of the parser.
#[derive(Clone, Copy)]
struct Node {
    /// 0 = free, 1 = committed, 2 = candidate.
    state: u8,
    reach: usize,
    sym: Sym,
    hist: usize,
    lru: [usize; 3],
}

/// Reference-counted history pool (a tree of chosen symbols).
struct Pool {
    refc: Vec<u32>,
    /// Per item: (position, symbol, parent id).
    items: Vec<(usize, Sym, usize)>,
    free: Vec<usize>,
}

impl Pool {
    fn alloc(&mut self, parent: usize, pos: usize, sym: Sym) -> Result<usize> {
        let i = self
            .free
            .pop()
            .ok_or(Error::Unsupported("dcm encode: history pool exhausted"))?;
        self.refc[parent] += 1;
        self.refc[i] = 1;
        self.items[i] = (pos, sym, parent);
        Ok(i)
    }

    fn release(&mut self, mut i: usize) {
        loop {
            self.refc[i] -= 1;
            if self.refc[i] != 0 || i == 0 {
                return;
            }
            let par = self.items[i].2;
            self.free.push(i);
            i = par;
        }
    }
}

struct Parser<'a> {
    buf: &'a [u8],
    total: usize,
    /// Source-copy distance (reference length); 0 disables source copies.
    r: usize,
    lens: &'a Lengths,
    search: Search<'a>,
    nodes: [Node; 64],
    cur: usize,
    pool: Pool,
}

impl<'a> Parser<'a> {
    /// `AddCandidate`: keep the candidate if it reaches further than the node's current one.
    fn add(&mut self, sym: Sym, cost: i64, pos: usize, lru: [usize; 3]) -> Result<()> {
        let idx = ((self.cur as i64 + cost) & 63) as usize;
        let reach = pos + sym.1 as usize;
        if self.nodes[idx].reach < reach {
            if self.nodes[idx].state == 1 {
                let h = self.nodes[idx].hist;
                self.pool.release(h);
            }
            let n = &mut self.nodes[idx];
            n.state = 2;
            n.reach = reach;
            n.sym = sym;
            n.lru = lru;
        }
        Ok(())
    }

    /// `FindCandidates` for the node at `cur`.
    fn find_candidates(&mut self) -> Result<()> {
        let buf = self.buf;
        let total = self.total;
        let r = self.r;
        let n0 = self.nodes[self.cur];
        let pos = n0.reach;
        let lru = n0.lru;
        self.nodes[self.cur].state = 0;
        self.nodes[self.cur].reach = 0;
        let b = buf[pos];
        let c = est(self.lens, b as u32, 1);
        self.add((b as u32, 1), c, pos, lru)?;
        let mut best = 1usize;
        let mut srcdist = 0usize;
        if r != 0 && r <= pos && buf[pos] == buf[pos - r] {
            srcdist = r;
            let mut n = 1usize;
            let mut k = 1usize;
            let mut cnt = total - pos - 1;
            while cnt != 0 {
                if buf[pos + k] != buf[pos + k - r] {
                    break;
                }
                n += 1;
                k += 1;
                cnt -= 1;
            }
            if n > 1 {
                let d = r;
                let nlru = if d == lru[0] {
                    [d, lru[1], lru[2]]
                } else if d == lru[1] {
                    [d, lru[0], lru[2]]
                } else {
                    [d, lru[0], lru[1]]
                };
                let c = est(self.lens, 0x54000, n as u32);
                self.add((0x54000, n as u32), c, pos, nlru)?;
                if n > 31 {
                    return Ok(());
                }
                let mut m = n - 1;
                while m > 1 {
                    let c = est(self.lens, 0x54000, m as u32);
                    self.add((0x54000, m as u32), c, pos, nlru)?;
                    m -= 1;
                }
                best = n;
            }
        } else if r != 0 && r <= pos {
            srcdist = r;
        }
        for i in 0..3usize {
            let d = lru[i];
            if d != 0 && d != srcdist && buf[pos] == buf[pos - d] {
                let mut n = 1usize;
                let mut k = 1usize;
                let mut cnt = total - pos;
                loop {
                    cnt -= 1;
                    if cnt == 0 || buf[pos + k] != buf[pos - d + k] {
                        break;
                    }
                    n += 1;
                    k += 1;
                }
                if best < n {
                    let nlru = match i {
                        0 => [d, lru[1], lru[2]],
                        1 => [d, lru[0], lru[2]],
                        _ => [d, lru[0], lru[1]],
                    };
                    let raw = 0x54001 + i as u32;
                    let c = est(self.lens, raw, n as u32);
                    self.add((raw, n as u32), c, pos, nlru)?;
                    if n > 0x3f {
                        return Ok(());
                    }
                    let mut m = n - 1;
                    while m > best {
                        let c = est(self.lens, raw, m as u32);
                        self.add((raw, m as u32), c, pos, nlru)?;
                        m -= 1;
                    }
                    best = n;
                }
            }
        }
        let found = self.search.advance_to(pos);
        let cnt = self.search.count;
        if !found && cnt <= best {
            return Ok(());
        }
        if !found {
            let nl = |d: usize| [d, lru[0], lru[1]];
            let mut d = self.search.arr[cnt] as usize;
            let mut raw = d as u32 + 0x54003;
            let c = est(self.lens, raw, cnt as u32);
            self.add((raw, cnt as u32), c, pos, nl(d))?;
            let mut m = cnt - 1;
            while m > best {
                let d2 = self.search.arr[m] as usize;
                if d2 != d {
                    d = d2;
                    raw = d as u32 + 0x54003;
                }
                let c = est(self.lens, raw, m as u32);
                self.add((raw, m as u32), c, pos, nl(d))?;
                m -= 1;
            }
        } else {
            let d = self.search.ldist;
            let ln = self.search.llen;
            if srcdist != d {
                if lru.contains(&d) {
                    return Ok(());
                }
                let raw = d as u32 + 0x54003;
                let c = est(self.lens, raw, ln as u32);
                self.add((raw, ln as u32), c, pos, [d, lru[0], lru[1]])?;
            }
        }
        Ok(())
    }
}

/// `PseudoLzxCompress::Compress` (parse only): returns the symbol stream for
/// `buf[start..]`. `buf` = reference + target; `start` = reference length.
fn compress_parse(buf: &[u8], start: usize, lens: &Lengths) -> Result<Vec<Sym>> {
    let total = buf.len();
    if total >= (1 << 30) {
        return Err(Error::Unsupported("dcm encode: input too large"));
    }
    let tlen = total - start;
    let empty = Node {
        state: 0,
        reach: 0,
        sym: (0, 0),
        hist: 0,
        lru: [0; 3],
    };
    let mut pool = Pool {
        refc: vec![0; POOL_ITEMS],
        items: vec![(0, (0, 0), 0); POOL_ITEMS],
        free: (1..POOL_ITEMS).rev().collect(),
    };
    pool.refc[0] = 1;
    pool.items[0] = (start, (0, 0), 0);
    let mut ps = Parser {
        buf,
        total,
        r: start,
        lens,
        search: Search::new(buf, total),
        nodes: [empty; 64],
        cur: 0,
        pool,
    };
    ps.nodes[0].state = 1;
    ps.nodes[0].reach = start;
    let end = total;
    if tlen < 2 {
        ps.nodes[ps.cur].reach = end;
    } else {
        while ps.nodes[ps.cur].reach < end {
            if ps.pool.free.len() < POOL_MIN_FREE {
                // Mid-way Flush + GetStatisticsEstimate re-parse is not implemented.
                return Err(Error::Unsupported(
                    "dcm encode: history pool exhausted (mid-way flush not implemented)",
                ));
            }
            let curhist = ps.nodes[ps.cur].hist;
            let curpos = ps.nodes[ps.cur].reach;
            ps.find_candidates()?;
            let mut c16 = ps.cur;
            loop {
                c16 = (c16 + 1) & 63;
                if ps.nodes[c16].state != 0 {
                    break;
                }
            }
            let mut bfree = true;
            if ps.nodes[c16].state == 2 {
                ps.nodes[c16].state = 1;
                let sym = ps.nodes[c16].sym;
                if sym.1 != 1 {
                    let h = ps.pool.alloc(curhist, curpos, sym)?;
                    ps.nodes[c16].hist = h;
                } else {
                    ps.nodes[c16].hist = curhist;
                    bfree = false;
                }
            }
            let mut u17 = c16;
            let mut u18 = ps.nodes[c16].reach;
            loop {
                let u19 = u18;
                if u17 == ps.cur {
                    ps.cur = c16;
                    if bfree {
                        ps.pool.release(curhist);
                    }
                    break;
                }
                u17 = (u17 + 1) & 63;
                let nn = ps.nodes[u17];
                if nn.state == 0 {
                    u18 = u19;
                    continue;
                }
                u18 = nn.reach;
                if nn.state == 1 {
                    if u19 < u18 {
                        continue;
                    }
                    ps.pool.release(nn.hist);
                } else if u19 < u18 {
                    ps.nodes[u17].state = 1;
                    let h = ps.pool.alloc(curhist, curpos, nn.sym)?;
                    ps.nodes[u17].hist = h;
                    continue;
                }
                ps.nodes[u17].state = 0;
                ps.nodes[u17].reach = 0;
                u18 = u19;
            }
        }
    }
    // Flush: walk the history chain back to the root and emit symbols in order.
    let mut path: Vec<(usize, Sym)> = Vec::new();
    let mut i = ps.nodes[ps.cur].hist;
    while i != 0 {
        let (pos, sym, par) = ps.pool.items[i];
        path.push((pos, sym));
        i = par;
    }
    path.reverse();
    let mut out: Vec<Sym> = Vec::new();
    let mut p = start;
    for (pos, sym) in path {
        while p < pos {
            out.push((buf[p] as u32, 1));
            p += 1;
        }
        out.push(sym);
        p += sym.1 as usize;
    }
    while p < ps.nodes[ps.cur].reach {
        out.push((buf[p] as u32, 1));
        p += 1;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Package-merge code lengths
// ---------------------------------------------------------------------------

/// Item of a package-merge level: a leaf or a package of two items of the level below.
#[derive(Clone, Copy)]
enum PmItem {
    Leaf(usize),
    Pkg(usize, usize),
}

/// Length-limited Huffman code lengths by package-merge
/// (`statichuffman::PackageMergeCalculator::Calculate`).
///
/// Symbols are sorted stably by weight; with `skip_zero` zero weights get
/// length 0. Weights are scaled to `u64::MAX / (n * max_len)`; on equal
/// weights a package goes before a leaf.
fn package_merge(weights: &[i64], max_len: usize, skip_zero: bool) -> Vec<u8> {
    let n_total = weights.len();
    let mut lengths = vec![0u8; n_total];
    let mut idx: Vec<usize> = (0..n_total)
        .filter(|&i| !(skip_zero && weights[i] == 0))
        .collect();
    idx.sort_by_key(|&i| weights[i]); // stable
    let n = idx.len();
    if n == 0 {
        return lengths;
    }
    if n == 1 {
        lengths[idx[0]] = 1;
        return lengths;
    }
    let scale = u64::MAX / (n_total as u64 * max_len as u64);
    let maxw = (weights[idx[n - 1]].max(1)) as u64;
    let (mul, div) = if scale < maxw {
        (1u64, (maxw - 1) / scale + 1)
    } else {
        (if skip_zero { 1 } else { scale / maxw }, 1u64)
    };
    let w: Vec<u64> = idx
        .iter()
        .map(|&i| {
            let v = ((weights[i] as u128 * mul as u128) / div as u128) as u64;
            if v == 0 {
                1
            } else {
                v
            }
        })
        .collect();
    // levels[k] = merged list of (weight, item) at level k.
    let leaves: Vec<(u64, PmItem)> = (0..n).map(|k| (w[k], PmItem::Leaf(k))).collect();
    let mut levels: Vec<Vec<(u64, PmItem)>> = vec![leaves.clone()];
    for _ in 1..max_len {
        let prev = levels.last().unwrap();
        let pk: Vec<(u64, PmItem)> = (0..prev.len() / 2)
            .map(|j| {
                (
                    prev[2 * j].0 + prev[2 * j + 1].0,
                    PmItem::Pkg(2 * j, 2 * j + 1),
                )
            })
            .collect();
        let mut merged = Vec::with_capacity(leaves.len() + pk.len());
        let (mut a, mut b) = (0usize, 0usize);
        while a < leaves.len() || b < pk.len() {
            let take_leaf = if a == leaves.len() {
                false
            } else if b == pk.len() {
                true
            } else {
                leaves[a].0 < pk[b].0 // package first on ties
            };
            if take_leaf {
                merged.push(leaves[a]);
                a += 1;
            } else {
                merged.push(pk[b]);
                b += 1;
            }
        }
        levels.push(merged);
    }
    let mut counts = vec![0u8; n];
    let top = levels.len() - 1;
    let mut stack: Vec<(usize, usize)> = (0..2 * n - 2).map(|i| (top, i)).collect();
    while let Some((lv, i)) = stack.pop() {
        match levels[lv][i].1 {
            PmItem::Leaf(k) => counts[k] += 1,
            PmItem::Pkg(a, b) => {
                stack.push((lv - 1, a));
                stack.push((lv - 1, b));
            }
        }
    }
    for (rank, &sym) in idx.iter().enumerate() {
        lengths[sym] = counts[rank];
    }
    lengths
}

// ---------------------------------------------------------------------------
// Statistics blocks, ContractBlocks and the optimal composite format
// ---------------------------------------------------------------------------

/// Cumulative symbol statistics (`CompressionStatistics`).
#[derive(Clone)]
struct Stats {
    main: Vec<i64>,
    len: Vec<i64>,
    al: Vec<i64>,
    tm: i64,
    tl: i64,
    ta: i64,
    /// Verbatim offset bits plus escape-length number bits.
    extra: i64,
}

impl Stats {
    fn new() -> Self {
        Stats {
            main: vec![0; MAIN_SYMS],
            len: vec![0; LEN_SYMS],
            al: vec![0; ALIGN_SYMS],
            tm: 0,
            tl: 0,
            ta: 0,
            extra: 0,
        }
    }

    /// Account one symbol exactly like `CompressionFormat::WriteSymbol`/`WriteChar`.
    fn add_sym(&mut self, raw: u32, ln: u32) {
        if ln == 1 && raw < 256 {
            self.main[raw as usize] += 1;
            self.tm += 1;
            return;
        }
        let p = offset_parts(raw);
        let ls = if ln - 1 <= 7 { ln - 1 } else { 0 };
        self.main[0x100 + (p.slot * 8 + ls) as usize] += 1;
        self.tm += 1;
        self.extra += p.extra as i64;
        if let Some(a) = p.aligned {
            self.al[a] += 1;
            self.ta += 1;
        }
        if ls == 0 {
            let e = ln - 8;
            self.len[if e < 256 { e as usize } else { 0 }] += 1;
            self.tl += 1;
            if e >= 256 {
                self.extra += 2 * high(e as u64) as i64 - 7;
            }
        }
    }
}

/// `CompensateEstimate(a, b)`: estimated bit cost of coding the symbols between the
/// cumulative blocks `a` and `b` with their own tables (log2 / truncation exactly
/// as the original double arithmetic).
fn compensate(a: &Stats, b: &Stats) -> i64 {
    let mut tot: i64 = 0;
    let tables: [(&[i64], &[i64], i64, i64); 3] = [
        (a.main.as_slice(), b.main.as_slice(), a.tm, b.tm),
        (a.len.as_slice(), b.len.as_slice(), a.tl, b.tl),
        (a.al.as_slice(), b.al.as_slice(), a.ta, b.ta),
    ];
    for (ca, cb, ta, tb) in tables {
        let t = tb - ta;
        if t != 0 {
            for k in 0..ca.len() {
                let c = cb[k] - ca[k];
                if c != 0 {
                    let v = -((c as f64 / t as f64).ln() / 2.0f64.ln()) * c as f64;
                    tot += v as i64; // truncation toward zero
                }
            }
        }
    }
    (b.extra - a.extra) + tot + 0x9c4
}

/// Statistics block (`CompositeFormat::BlockStruct`).
struct Block {
    stats: Stats,
    /// Start position of the following symbol when the block was closed.
    pos: u64,
    cost: i64,
    back: usize,
}

/// Symbols per statistics block.
const BLOCK_SYMS: u32 = 0x800;
/// Maximum number of live statistics blocks before `ContractBlocks` must compact.
const MAX_BLOCKS: usize = 0x80;

/// One output segment: start boundary and its 872 code lengths.
struct Segment {
    boundary: u64,
    lengths: Vec<u8>,
}

/// `ContractBlocks` DP step for block `last`: cost[last] = min_k(cost[k] + Compensate(k, last)).
fn contract_step(blocks: &mut [Block], last: usize) {
    if last == 0 {
        return;
    }
    let mut best: Option<i64> = None;
    let mut bk = 0usize;
    for k in 0..last {
        let c = compensate(&blocks[k].stats, &blocks[last].stats) + blocks[k].cost;
        if best.is_none_or(|b| c < b) {
            best = Some(c);
            bk = k;
        }
    }
    blocks[last].cost = best.unwrap_or(0);
    blocks[last].back = bk;
}

/// Statistics blocks over the symbol stream followed by the final `ContractBlocks`;
/// returns the optimal segments.
fn optimal_segments(syms: &[Sym], start: usize) -> Result<Vec<Segment>> {
    let mut cum = Stats::new();
    let mut blocks = vec![Block {
        stats: cum.clone(),
        pos: 0,
        cost: 0,
        back: 0,
    }];
    let mut remaining = 0u32;
    let mut pos = start as u64;
    for &(raw, ln) in syms {
        if remaining == 0 {
            let last = blocks.len() - 1;
            blocks[last].pos = pos;
            blocks[last].stats = cum.clone();
            contract_step(&mut blocks, last);
            if last != 0 {
                let b = &blocks[last];
                let p = &blocks[b.back];
                let small = (b.stats.tm - p.stats.tm) < 0xffc_07ff
                    && (b.stats.extra - p.stats.extra) < 0xc07_ffff
                    && b.cost - p.cost < 0xc07_ffff;
                if !(small && blocks.len() < MAX_BLOCKS) {
                    return Err(Error::Unsupported(
                        "dcm encode: mid-stream block contraction not implemented",
                    ));
                }
            }
            blocks.push(Block {
                stats: Stats::new(),
                pos: 0,
                cost: 0,
                back: 0,
            });
            remaining = BLOCK_SYMS;
        }
        remaining -= 1;
        cum.add_sym(raw, ln);
        pos += ln as u64;
    }
    let last = blocks.len() - 1;
    blocks[last].pos = u64::MAX;
    blocks[last].stats = cum.clone();
    contract_step(&mut blocks, last);
    let mut chain = Vec::new();
    let mut k = last;
    while k != 0 {
        chain.push(k);
        k = blocks[k].back;
    }
    chain.push(0);
    chain.reverse();
    let mut segs = Vec::new();
    for ab in chain.windows(2) {
        let (sa, sb) = (&blocks[ab[0]].stats, &blocks[ab[1]].stats);
        let diff =
            |x: &[i64], y: &[i64]| -> Vec<i64> { x.iter().zip(y).map(|(p, q)| q - p).collect() };
        let mut lengths = package_merge(&diff(&sa.main, &sb.main), 16, true);
        lengths.extend(package_merge(&diff(&sa.len, &sb.len), 16, true));
        lengths.extend(package_merge(&diff(&sa.al, &sb.al), 16, true));
        segs.push(Segment {
            boundary: blocks[ab[0]].pos,
            lengths,
        });
    }
    Ok(segs)
}

// ---------------------------------------------------------------------------
// Composite format writer (CompositeFormat::ToBitWriter)
// ---------------------------------------------------------------------------

/// One pretree-coded token of a code-length table: (symbol, extra value, extra bits).
type LenToken = (usize, u32, u32);

/// `CompressionLengths::Write`: cheapest tokenization of one 872-entry length table
/// (given the previous table) under the pretree lengths `plen`.
///
/// Operations: 0 = raw length, 1 = delta to the previous table (+-1..3),
/// 2 = run of the previous entry, 3 = run equal to the previous table.
fn lengths_dp(cur: &[u8], prev: &[u8], plen: &[u8]) -> Result<Vec<LenToken>> {
    const N: usize = 0x368;
    const INF: i64 = i64::MAX / 4;
    let mut cost = vec![INF; N + 1];
    let mut back = vec![usize::MAX; N + 1];
    let mut op = vec![4u8; N + 1];
    cost[0] = 0;
    back[0] = 0;
    for i in 0..N {
        let c0 = cost[i];
        if c0 == INF {
            continue;
        }
        let v = cur[i] as usize;
        let b = if v < 39 { plen[v] as i64 } else { 0 };
        if b != 0 && c0 + b < cost[i + 1] {
            cost[i + 1] = c0 + b;
            back[i + 1] = i;
            op[i + 1] = 0;
        }
        if v > 5 {
            let pv = prev[i] as usize;
            let mut u: Option<usize> = None;
            if pv < v {
                let d = v - pv;
                if d <= 3 {
                    u = Some(d - 1);
                }
            } else if v < pv {
                let d = pv - v;
                if d <= 3 {
                    u = Some(d + 2);
                }
            }
            if let Some(u) = u {
                if u < 6 {
                    let b = plen[u + 0x11] as i64;
                    if b != 0 && c0 + b < cost[i + 1] {
                        cost[i + 1] = c0 + b;
                        back[i + 1] = i;
                        op[i + 1] = 1;
                    }
                }
            }
        }
        let lim = (N - 1 - i).min(0x7f);
        let mut n = 0usize;
        if i != 0 && lim != 0 {
            while n < lim && cur[i + n] == cur[i - 1] {
                n += 1;
            }
        }
        if n != 0 {
            let sb = if n < 4 {
                let b = plen[n + 0x16] as i64;
                (b != 0).then_some(b)
            } else {
                let hb = high(n as u64) as usize;
                let b = plen[hb + 0x18] as i64;
                (b != 0).then_some(b + hb as i64)
            };
            if let Some(sb) = sb {
                if c0 + sb < cost[i + n] {
                    cost[i + n] = c0 + sb;
                    back[i + n] = i;
                    op[i + n] = 2;
                }
            }
        }
        if lim != 0 {
            let mut m = 0usize;
            while m < lim && cur[i + m] == prev[i + m] {
                m += 1;
            }
            if m != 0 {
                let sb = if m < 4 {
                    let b = plen[m + 0x1e] as i64;
                    (b != 0).then_some(b)
                } else {
                    let hb = high(m as u64) as usize;
                    let b = plen[hb + 0x20] as i64;
                    (b != 0).then_some(b + hb as i64)
                };
                if let Some(sb) = sb {
                    if c0 + sb < cost[i + m] {
                        cost[i + m] = c0 + sb;
                        back[i + m] = i;
                        op[i + m] = 3;
                    }
                }
            }
        }
    }
    if op[N] == 4 {
        return Err(Error::Malformed("dcm encode: length table not codable"));
    }
    let mut path = Vec::new();
    let mut j = N;
    while j != 0 {
        path.push(j);
        j = back[j];
    }
    path.reverse();
    let mut out = Vec::with_capacity(path.len());
    let mut i = 0usize;
    for j in path {
        let n = j - i;
        let (sym, ev, eb) = match op[j] {
            0 => (cur[i] as usize, 0, 0),
            1 => {
                let (c, p) = (cur[i] as usize, prev[i] as usize);
                if p < c {
                    (c - p + 0x10, 0, 0)
                } else {
                    (p - c + 0x13, 0, 0)
                }
            }
            2 => {
                if n < 4 {
                    (n + 0x16, 0, 0)
                } else {
                    let hb = high(n as u64);
                    (hb as usize + 0x18, (n - (1usize << hb)) as u32, hb)
                }
            }
            _ => {
                if n < 4 {
                    (n + 0x1e, 0, 0)
                } else {
                    let hb = high(n as u64);
                    (hb as usize + 0x20, (n - (1usize << hb)) as u32, hb)
                }
            }
        };
        out.push((sym, ev, eb));
        i = j;
    }
    Ok(out)
}

/// Write the complex (non-simple) composite format header: segment boundaries,
/// pretree and the per-segment code length tables. The pretree is built in two
/// passes (nominal weights, then actual token frequencies).
fn write_format(w: &mut BitWriter, segs: &[Segment]) -> Result<()> {
    w.write(0, 1);
    w.i64(segs.len() as u64);
    let mut prevb = 0u64;
    for s in segs {
        w.i64(s.boundary.wrapping_sub(prevb));
        prevb = s.boundary;
    }
    let mut init = vec![1i64; 39];
    init[17] = 3;
    init[25] = 2;
    let plen0 = package_merge(&init, 15, true);
    let mut freq = vec![0i64; 39];
    let zero = vec![0u8; ALL_SYMS];
    let mut prev: &[u8] = &zero;
    for s in segs {
        for (sym, _, _) in lengths_dp(&s.lengths, prev, &plen0)? {
            freq[sym] += 1;
        }
        prev = &s.lengths;
    }
    let plen = package_merge(&freq, 15, true);
    for &l in &plen {
        w.write(l as u64, 4);
    }
    let pc = codes(&plen);
    let mut prev: &[u8] = &zero;
    for s in segs {
        for (sym, ev, eb) in lengths_dp(&s.lengths, prev, &plen)? {
            let (c, l) = pc[sym];
            w.write(c as u64, l as u32);
            if eb != 0 {
                w.write(ev as u64, eb);
            }
        }
        prev = &s.lengths;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Encode the patch bitstream (`DeltaCreator::CreatePseudoLzxPatch`): the smaller of
/// the simple (flat tables) and the optimal composite encoding.
fn encode_patch(base: &[u8], xml: &[u8]) -> Result<Vec<u8>> {
    let r = base.len();
    let mut buf = Vec::with_capacity(r + xml.len());
    buf.extend_from_slice(base);
    buf.extend_from_slice(xml);
    let fl = flat_lengths();
    let lens = Lengths {
        main: fl[..MAIN_SYMS].to_vec(),
        lens: fl[MAIN_SYMS..MAIN_SYMS + LEN_SYMS].to_vec(),
        al: fl[MAIN_SYMS + LEN_SYMS..].to_vec(),
    };
    let syms = compress_parse(&buf, r, &lens)?;

    // A: simple format (flat tables, no length header).
    let flat_tables = Tables::new(&fl);
    let mut w = BitWriter::new();
    w.write(0, 1);
    w.write(1, 1);
    for &(raw, ln) in &syms {
        write_sym(&mut w, &flat_tables, raw, ln)?;
    }
    let a = w.finish();

    // B: optimal composite format.
    let segs = optimal_segments(&syms, r)?;
    let mut w = BitWriter::new();
    w.write(0, 1);
    let b = if segs.len() == 1 && segs[0].boundary == 0 && segs[0].lengths == fl {
        w.write(1, 1);
        None
    } else {
        write_format(&mut w, &segs)?;
        let tabs: Vec<Tables> = segs.iter().map(|s| Tables::new(&s.lengths)).collect();
        let mut si = 0usize;
        let mut pos = r as u64;
        for &(raw, ln) in &syms {
            while si + 1 < segs.len() && pos >= segs[si + 1].boundary {
                si += 1;
            }
            write_sym(&mut w, &tabs[si], raw, ln)?;
            pos += ln as u64;
        }
        Some(w.finish())
    };
    Ok(match b {
        Some(b) if b.len() < a.len() => b,
        _ => a,
    })
}

/// Compress a WinSxS manifest `xml` against the base manifest `base` exactly like
/// `UpdateCompression.dll` (`DeltaCompressBuffer`, RAW, flags `0x20000`) and return
/// the `DCM\x01`-wrapped PA30 buffer.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] (never wrong bytes) for cases the reference
/// encoder was not verified for or that are not implemented:
/// * empty `xml`, empty `base` or `base` longer than `0x3fff` bytes (signed-delta
///   offset classes would be needed),
/// * inputs so large that the 0x4000-item history pool runs out (mid-way flush),
/// * more statistics blocks than the `ContractBlocks` compaction threshold.
pub fn compress_manifest(base: &[u8], xml: &[u8]) -> Result<Vec<u8>> {
    if xml.is_empty() || base.is_empty() || base.len() > 0x3fff {
        return Err(Error::Unsupported(
            "dcm encode: unsupported base/target size",
        ));
    }
    let patch = encode_patch(base, xml)?;
    let pa30 = pa30_wrap(&patch, xml.len());
    let mut out = Vec::with_capacity(4 + pa30.len());
    out.extend_from_slice(b"DCM\x01");
    out.extend_from_slice(&pa30);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &[u8] = include_bytes!("../tests/fixtures/base_manifest.bin");

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn fnv(b: &[u8]) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &x in b {
            h = (h ^ x as u64).wrapping_mul(0x100_0000_01b3);
        }
        h
    }

    #[test]
    fn bitwriter_i64_matches_python() {
        let mut w = BitWriter::new();
        for v in [
            0u64,
            1,
            15,
            16,
            255,
            256,
            0x1234_5678,
            0x1_0000_0001,
            1 << 40,
            9066,
            (1 << 63) - 1,
        ] {
            w.i64(v);
        }
        assert_eq!(
            hex(&w.finish()),
            "0be30be13f010210cf8a4602600000004000100000000020506d0400f0ffffffffffffff0f"
        );
    }

    #[test]
    fn flat_tables() {
        assert_eq!(flat(3), vec![1, 2, 2]);
        assert_eq!(flat(5), vec![2, 2, 2, 3, 3]);
        let m = flat(600);
        assert_eq!(&m[422..426], &[9, 9, 10, 10]);
        assert_eq!(m[599], 10);
        assert_eq!(&flat(256)[..2], &[8, 8]);
        assert_eq!(&flat(16)[..2], &[4, 4]);
    }

    #[test]
    fn canonical_codes() {
        let c = codes(&[2, 1, 3, 3, 0, 3]);
        assert_eq!(c, vec![(2, 2), (1, 1), (0, 3), (4, 3), (0, 0), (2, 3)]);
    }

    #[test]
    fn package_merge_matches_python() {
        assert_eq!(
            package_merge(&[5, 0, 1, 1, 2, 7, 0, 3], 16, true),
            vec![2, 0, 5, 5, 4, 1, 0, 3]
        );
        assert_eq!(&package_merge(&[1; 39], 15, true)[..5], &[6, 6, 6, 6, 6]);
        let mut w = vec![1i64; 39];
        w[3] = 3;
        w[4] = 2;
        let l = package_merge(&w, 15, true);
        assert_eq!(&l[..8], &[6, 6, 6, 4, 4, 6, 6, 6]);
        assert_eq!(l[20], 5);
    }

    #[test]
    fn offset_parts_far_slots_roundtrip_through_decoder_formula() {
        // Escape slots: decode like pa30.py decode_offset and compare the distance.
        for d in [
            0x2_0000u64,
            0x2_0001,
            0x3_ffff,
            0x4_0000,
            0x7_1234,
            0x10_0000,
            0x7fff_ffff,
        ] {
            let p = offset_parts(d as u32 + 0x54003);
            assert!(p.slot >= 7);
            let (val, nb) = p.verbatim;
            let mut pos = 0u32;
            let mut bits = |n: u32| -> u64 {
                let v = (val >> pos) & ((1u64 << n) - 1);
                pos += n;
                v
            };
            let ev = if p.slot == 7 {
                if bits(1) == 0 {
                    bits(2) + 0x24
                } else if bits(1) == 0 {
                    bits(3) + 4 + 0x24
                } else {
                    bits(4) + 8 + 4 + 0x24
                }
            } else {
                (p.slot - 7) as u64
            };
            let base = (ev & 1) + 2;
            let half = (ev >> 1) - 1;
            let dist = if half < 4 {
                (base << half) | if half > 0 { bits(half as u32) } else { 0 }
            } else {
                let hb = (half - 4) as u32;
                let mut v = base;
                if hb > 0 {
                    v = (v << hb) | bits(hb);
                }
                (v << 4) | p.aligned.unwrap() as u64
            };
            assert_eq!(pos, nb, "all verbatim bits consumed for d={d:#x}");
            assert_eq!(dist, d, "d={d:#x}");
        }
    }

    #[test]
    fn tiny_manifest_matches_python() {
        let mut x = BASE[..400].to_vec();
        x.extend_from_slice(b"<!-- hello -->");
        x.extend_from_slice(&BASE[400..700]);
        let out = compress_manifest(BASE, &x).unwrap();
        assert_eq!(
            hex(&out),
            "44434d01504133308016d7d5deb19d011803020008952504015e00b2034044293c850ae561e0a100e9f23898340c6e022009"
        );
    }

    /// Re-encode the committed fixtures' decoded XML and compare with the Python encoder's output.
    #[cfg(feature = "winsxs")]
    #[test]
    fn fixtures_match_python_and_roundtrip() {
        // (file prefix, expected length, expected FNV-1a of the Python encoder output)
        let expect: [(&str, usize, u64); 6] = [
            ("amd64_dual_netvg63a.inf", 2852, 0x3abd4f224e182fec),
            ("amd64_microsoft-windows-core_", 65, 0xb8f2799e0a7e568c),
            (
                "amd64_microsoft-windows-font-truetype-gadugi",
                355,
                0x3f18f0bd7b98cb28,
            ),
            (
                "amd64_microsoft-windows-network-security",
                9292,
                0x89002ea9ed9f2628,
            ),
            (
                "amd64_microsoft-windows-s..riencehost",
                696,
                0xc69ad61d038fa507,
            ),
            ("amd64_multipoint-srcres", 249, 0x579c072d66cd77af),
        ];
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        for (prefix, len, h) in expect {
            let path = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".manifest"))
                })
                .unwrap();
            let dcm = std::fs::read(&path).unwrap();
            let xml = crate::winsxs::decompress(BASE, &dcm).unwrap();
            let out = compress_manifest(BASE, &xml).unwrap();
            assert_eq!(out.len(), len, "{prefix}");
            assert_eq!(fnv(&out), h, "{prefix}");
            assert_eq!(
                crate::winsxs::decompress(BASE, &out).unwrap(),
                xml,
                "{prefix}"
            );
        }
    }

    /// A target repeating an early chunk at a distance > 2^18 (after a long run that
    /// parses into few symbols) exercises the far offset slots (>= 0x24, escape path)
    /// and the escape length number.
    #[cfg(feature = "winsxs")]
    #[test]
    fn far_offsets_roundtrip() {
        let mut s = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        };
        let chunk: Vec<u8> = (0..3000).map(|_| rnd()).collect();
        let mut xml = chunk.clone();
        xml.extend(std::iter::repeat_n(b'a', 270_000));
        xml.extend_from_slice(&chunk);
        xml.extend((0..300).map(|_| rnd()));
        xml.extend_from_slice(&chunk[1000..2000]);
        let out = compress_manifest(BASE, &xml).unwrap();
        assert_eq!(crate::winsxs::decompress(BASE, &out).unwrap(), xml);
    }

    /// Full corpus check against the Windows reference output.
    ///
    /// `MSDELTA_DCM_REF=/path/to/lean11/reference/dcm cargo test --features winsxs \
    ///  dcm_encode -- --ignored --nocapture`
    #[cfg(feature = "winsxs")]
    #[test]
    #[ignore]
    fn corpus_matches_windows() {
        use std::path::Path;
        let Ok(root) = std::env::var("MSDELTA_DCM_REF") else {
            eprintln!("MSDELTA_DCM_REF not set; skipping");
            return;
        };
        let root = Path::new(&root);
        let dll = std::fs::read(root.join("wcp-10068.dll")).unwrap();
        let base = crate::winsxs::extract_base(&dll).unwrap();
        assert_eq!(base.len(), 9066);

        let run = |xml_dir: &str, ref_dir: &str| -> (usize, usize, Vec<String>) {
            let (mut ok, mut n, mut bad) = (0, 0, Vec::new());
            let Ok(rd) = std::fs::read_dir(root.join(xml_dir)) else {
                return (0, 0, bad);
            };
            let mut names: Vec<_> = rd.map(|e| e.unwrap().file_name()).collect();
            names.sort();
            for name in names {
                let rp = root.join(ref_dir).join(&name);
                if !rp.exists() {
                    continue;
                }
                n += 1;
                let xml = std::fs::read(root.join(xml_dir).join(&name)).unwrap();
                let want = std::fs::read(rp).unwrap();
                match compress_manifest(&base, &xml) {
                    Ok(out) => {
                        if out == want {
                            ok += 1;
                        } else {
                            bad.push(format!("{}: differs", name.to_string_lossy()));
                        }
                        let back = crate::winsxs::decompress(&base, &out).unwrap();
                        assert_eq!(back, xml, "roundtrip {}", name.to_string_lossy());
                    }
                    Err(e) => bad.push(format!("{}: {e}", name.to_string_lossy())),
                }
            }
            (ok, n, bad)
        };

        let (ok, n, bad) = run("xml", "dism");
        eprintln!("xml/ vs dism/: {ok}/{n} identical");
        for b in &bad {
            eprintln!("  {b}");
        }
        assert_eq!((ok, n), (36, 36));

        let (ok, n, bad) = run("imgxml", "img");
        eprintln!("imgxml/ vs img/: {ok}/{n} identical (informational)");
        for b in bad.iter().take(20) {
            eprintln!("  {b}");
        }
    }
}
