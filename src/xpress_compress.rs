//! XPRESS Huffman compressor, byte-identical to Windows' `RtlCompressBufferXpressHuffStandard`
//! (ntdll 10.0.26100, 0x180079050 / XpressBuildHuffmanEncodings 0x180079850 / XpressDoHuffmanPass
//! 0x180079cb0) and the Compression API container of `cabinet!CompressOrDecompress` (0x180011ce0).
//!
//! Needed for reverse deltas: `ReversePatchFormat::PackDeletes` compresses the deleted-bytes blob
//! with `CreateCompressor(COMPRESS_ALGORITHM_XPRESS_HUFF)` + `Compress`, so a byte-exact
//! `ApplyDeltaGetReverseB` needs this exact encoder (greedy hash matcher, Windows' Huffman builder).

const BLOCK: usize = 0x10000;
const T1: usize = 0xaf6;
const T2: usize = 0x12ee;

/// Windows `RtlCompressBuffer(COMPRESSION_FORMAT_XPRESS_HUFF, standard engine)`. `None` when the
/// output would not fit in `out_limit` bytes (STATUS_BUFFER_TOO_SMALL).
pub fn rtl_compress_xpress_huff(src: &[u8], out_limit: usize) -> Option<Vec<u8>> {
    if out_limit < 300 {
        return None;
    }
    let n = src.len();
    let mut out: Vec<u8> = Vec::new();
    // position tables: hash -> earlier position; Windows initialises them with the buffer start
    let mut t1 = vec![0usize; T1];
    let mut t2 = vec![0usize; T2];
    let b = |i: usize| -> u8 { src[i] };
    let u32_at = |i: usize| -> u32 { u32::from_le_bytes(src[i..i + 4].try_into().unwrap()) };
    let mut cur = 0usize;
    loop {
        let mut lit_freq = [0u32; 256];
        let mut match_freq = [0u32; 256];
        let mut extra_len_bytes = 0u64; // local_a8
        let mut offset_bits = 0u64; // local_98
        let block_end = (cur + BLOCK).min(n);
        // matching stops 40 bytes before the block end (the rest are literals)
        let limit = block_end.saturating_sub(40);
        let mut inter: Vec<u8> = vec![0; 4]; // intermediate stream, first flag slot at 0
        let mut flag_slot = 0usize;
        let mut flags: i32 = 1;
        // returns whether the flag word was flushed (32 tokens)
        let push_flag =
            |inter: &mut Vec<u8>, flag_slot: &mut usize, flags: &mut i32, bit: i32| -> bool {
                let was_negative = *flags < 1;
                *flags = flags.wrapping_mul(2).wrapping_add(bit);
                if was_negative {
                    inter[*flag_slot..*flag_slot + 4].copy_from_slice(&flags.to_le_bytes());
                    *flag_slot = inter.len();
                    inter.extend_from_slice(&[0; 4]);
                    *flags = 1;
                }
                was_negative
            };
        if cur == 0 && n > 0 {
            // the very first byte is a literal without a flag shift check (flags = 2)
            lit_freq[b(0) as usize] += 1;
            inter.push(b(0));
            flags = 2;
            cur = 1;
        }
        let mut lvar_extra = 0u64;
        let mut lvar_off = 0u64;
        if cur < limit {
            // Windows checks the limit only after a match or after a literal that flushed a flag
            // word; other literals jump straight back to the match search (ntdll 0x1800794a4)
            loop {
                let c = cur;
                let h = b(c) as usize + 2 * (b(c + 2) as usize + 4 * b(c + 1) as usize);
                let cand = t1[h];
                t1[h] = c;
                // (match end, match source end)
                let mut found: Option<(usize, usize)> = None;
                if b(cand) == b(c)
                    && b(cand + 1) == b(c + 1)
                    && b(cand + 2) == b(c + 2)
                    && c - cand <= 0xffff
                {
                    let mut p25 = cand;
                    let mut deep = b(c + 3) == b(cand + 3);
                    if !deep {
                        let i2 = h + b(c + 3) as usize;
                        let cand2 = t2[i2];
                        t2[h + b(cand + 3) as usize] = cand;
                        if c - cand2 < 0x10000 && u32_at(c) == u32_at(cand2) {
                            t2[h + b(c + 3) as usize] = c;
                            p25 = cand2;
                            deep = true;
                        } else {
                            found = Some((c + 3, cand + 3));
                        }
                    }
                    if deep {
                        let mut p26 = p25;
                        let mut stop: Option<(usize, usize)> = None;
                        if b(c + 4) != b(p25 + 4) {
                            let mut b11 = b(c + 1).wrapping_add(0x61).wrapping_add(b(c + 2));
                            b11 = b11.rotate_right(1) ^ b(c);
                            let mut b24 = b(c).wrapping_add(b(c + 3));
                            b24 = b24.rotate_left(3) ^ b(c + 1);
                            let idx = (b24.rotate_right(1) as usize
                                + b11.rotate_left(3) as usize * 4)
                                * 2;
                            p26 = t2[idx + b(c + 4) as usize];
                            t2[idx + b(p25 + 4) as usize] = p25;
                            if c - p26 > 0xffff
                                || u32_at(c) != u32_at(p26)
                                || b(c + 4) != b(p26 + 4)
                                || p26 == c
                            {
                                stop = Some((c + 4, p25 + 4));
                            } else {
                                t2[idx + b(c + 4) as usize] = c;
                            }
                        }
                        if stop.is_none() {
                            let mut p27 = p26;
                            if b(c + 5) != b(p26 + 5) {
                                let b0 = b(c);
                                let b5 = b(c + 3).rotate_left(3) ^ b(c + 1);
                                let s = b(c + 4) & 7;
                                let b6 = b0.rotate_right(1).wrapping_add(0x45) ^ b(c + 4);
                                let idx = ((b0.rotate_left(s as u32) ^ b(c + 2)) as usize
                                    + (b5.rotate_right(1) as usize + b6.rotate_left(3) as usize)
                                        * 4)
                                    * 2;
                                p27 = t2[idx + b(c + 5) as usize];
                                t2[idx + b(p26 + 5) as usize] = p26;
                                if c - p27 > 0xffff
                                    || u32_at(c) != u32_at(p27)
                                    || b(c + 4) != b(p27 + 4)
                                    || b(c + 5) != b(p27 + 5)
                                    || p27 == c
                                {
                                    stop = Some((c + 5, p26 + 5));
                                } else {
                                    t2[idx + b(c + 5) as usize] = c;
                                }
                            }
                            if stop.is_none() {
                                // extend: first differing byte, bounded by the end of the input
                                let mut e = c + 6;
                                let mut s = p27 + 6;
                                while e < n && src[e] == src[s] {
                                    e += 1;
                                    s += 1;
                                }
                                stop = Some((e, s));
                            }
                        }
                        found = stop;
                    }
                }
                let emit_literal = match found {
                    None => true,
                    Some((e, s)) => e - c == 3 && e - s > 0x1000,
                };
                if emit_literal {
                    lit_freq[b(c) as usize] += 1;
                    inter.push(b(c));
                    let flushed = push_flag(&mut inter, &mut flag_slot, &mut flags, 0);
                    cur = c + 1;
                    if !flushed || cur < limit {
                        continue;
                    }
                    break;
                }
                let (e, s) = found.unwrap();
                let len = e - c;
                let dist = e - s;
                let hb = usize::BITS - 1 - dist.leading_zeros();
                offset_bits += hb as u64;
                let l3 = len - 3;
                let sym: u8;
                if l3 < 0xf {
                    sym = (hb as u8) * 0x10 + l3 as u8;
                    inter.push(sym);
                } else {
                    sym = (hb as u8) * 0x10 + 0xf;
                    inter.push(sym);
                    if len - 0x12 < 0xff {
                        extra_len_bytes += 1;
                        inter.push((len - 0x12) as u8);
                    } else {
                        inter.push(0xff);
                        if l3 < 0x10000 {
                            extra_len_bytes += 3;
                            inter.extend_from_slice(&(l3 as u16).to_le_bytes());
                        } else {
                            extra_len_bytes += 7;
                            inter.extend_from_slice(&[0, 0]);
                            inter.extend_from_slice(&(l3 as u32).to_le_bytes());
                        }
                    }
                }
                match_freq[sym as usize] += 1;
                inter.extend_from_slice(&((dist - (1usize << hb)) as u16).to_le_bytes());
                push_flag(&mut inter, &mut flag_slot, &mut flags, 1);
                cur = e;
                if cur >= limit {
                    break;
                }
            }
            lvar_extra = extra_len_bytes;
            lvar_off = offset_bits;
        }
        // the block's tail: literals only
        while cur < block_end {
            lit_freq[b(cur) as usize] += 1;
            inter.push(b(cur));
            push_flag(&mut inter, &mut flag_slot, &mut flags, 0);
            cur += 1;
        }
        while flags > 0 {
            flags = flags.wrapping_mul(2).wrapping_add(1);
        }
        let last_flags = flags.wrapping_mul(2).wrapping_add(1);
        inter[flag_slot..flag_slot + 4].copy_from_slice(&last_flags.to_le_bytes());
        let last = cur >= n;
        if last {
            match_freq[0] += 1; // end-of-stream symbol 256
        }
        let mut freq = [0u32; 512];
        freq[..256].copy_from_slice(&lit_freq);
        freq[256..].copy_from_slice(&match_freq);
        let (codes, nibbles, bits) = build_huffman(&freq);
        if out_limit
            <= out.len()
                + 0x102
                + lvar_extra as usize
                + ((bits + 0x1f + lvar_off) >> 5) as usize * 4
        {
            return None;
        }
        huffman_pass(&codes, &nibbles, &inter, last, &mut out);
        if last {
            break;
        }
    }
    Some(out)
}

/// Code (length, bits) per symbol, the 256-byte nibble length table, and the symbols' total bit count.
fn build_huffman(freq: &[u32; 512]) -> ([(u16, u16); 512], [u8; 256], u64) {
    let mut codes = [(0u16, 0u16); 512];
    let mut nib = [0u8; 256];
    let syms: Vec<usize> = (0..512).filter(|&s| freq[s] != 0).collect();
    if syms.len() < 2 {
        if let Some(&s) = syms.first() {
            nib[s >> 1] = if s & 1 == 0 { 1 } else { 0x10 };
            codes[s] = (1, 0);
            return (codes, nib, freq[s] as u64);
        }
        return (codes, nib, 0);
    }
    // stable two-pass radix sort by frequency (low byte, then the rest), ties by symbol
    let mut a = [0u16; 257];
    let mut bb = [0u16; 258];
    for &s in &syms {
        a[(freq[s] & 0xff) as usize + 1] += 1;
        bb[(freq[s] >> 8) as usize + 1] += 1;
    }
    for i in 1..256 {
        a[i] = a[i].wrapping_add(a[i - 1]);
        bb[i] = bb[i].wrapping_add(bb[i - 1]);
    }
    let mut order = vec![0usize; syms.len()];
    for &s in &syms {
        let k = (freq[s] & 0xff) as usize;
        order[a[k] as usize] = s;
        a[k] += 1;
    }
    let count = syms.len();
    // node: (weight, child1 or 0 / depth for leaves, child2 or symbol); index 0.. leaves, then internal
    let mut nodes: Vec<(u64, usize, usize)> = vec![(0, 0, 0); count];
    for &s in &order {
        let k = (freq[s] >> 8) as usize;
        let pos = bb[k] as usize;
        bb[k] += 1;
        nodes[pos] = (freq[s] as u64, 0, s);
    }
    // internal nodes refer to node indexes + 1 (0 marks a leaf)
    let mut lens = [0u8; 512];
    loop {
        nodes.truncate(count);
        nodes.push((nodes[0].0 + nodes[1].0, 1, 2));
        let mut leaf = 2usize;
        let mut inner = count;
        let mut last = count;
        while leaf != count || inner != last {
            let take = |nodes: &Vec<(u64, usize, usize)>,
                        leaf: &mut usize,
                        inner: &mut usize,
                        new: usize|
             -> usize {
                if *leaf == count || (*inner < new && nodes[*inner].0 < nodes[*leaf].0) {
                    *inner += 1;
                    *inner - 1
                } else {
                    *leaf += 1;
                    *leaf - 1
                }
            };
            let new = last + 1;
            let c1 = take(&nodes, &mut leaf, &mut inner, new);
            let c2 = take(&nodes, &mut leaf, &mut inner, new);
            let w = nodes[c1].0 + nodes[c2].0;
            nodes.push((w, c1 + 1, c2 + 1));
            last = new;
        }
        // depth-first: follow child2, stack child1
        let mut stack: Vec<(usize, u64)> = Vec::new();
        let mut node = last;
        let mut depth = 0u64;
        loop {
            while nodes[node].1 != 0 && node >= count {
                depth += 1;
                stack.push((nodes[node].1 - 1, depth));
                node = nodes[node].2 - 1;
            }
            nodes[node].1 = depth as usize;
            lens[nodes[node].2] = depth as u8;
            match stack.pop() {
                Some((n, d)) => {
                    node = n;
                    depth = d;
                }
                None => break,
            }
        }
        if nodes[0].1 < 16 {
            break;
        }
        for n in nodes.iter_mut().take(count) {
            n.1 = 0;
            n.0 = (n.0 + 1) >> 1;
        }
    }
    let max = nodes[0].1 as u64;
    let min = nodes[count - 1].1 as u64;
    let mut code: u16 = 0;
    let mut bits = 0u64;
    let mut l = min;
    while l <= max {
        let mut sum = 0u64;
        for s in 0..512 {
            if lens[s] as u64 == l {
                sum += freq[s] as u64;
                nib[s >> 1] |= if s & 1 == 0 { l as u8 } else { (l as u8) << 4 };
                codes[s] = (l as u16, code);
                code = code.wrapping_add(1);
            }
        }
        code = code.wrapping_mul(2);
        bits += sum * l;
        l += 1;
    }
    (codes, nib, bits)
}

struct BitOut {
    acc: u16,
    free: u32,
    slot1: usize,
    slot2: usize,
    next: usize,
}

impl BitOut {
    fn put(&mut self, out: &mut Vec<u8>, len: u32, value: u16) -> usize {
        // returns the byte position after which raw bytes may follow (the stream's "next" pointer)
        if self.free < len {
            let w = (value >> (len - self.free)) | ((self.acc as u32) << self.free) as u16;
            out[self.slot1..self.slot1 + 2].copy_from_slice(&w.to_le_bytes());
            self.free += 16 - len;
            self.acc = value;
            self.slot1 = self.slot2;
            self.slot2 = self.next;
            self.next += 2;
            if out.len() < self.next {
                out.resize(self.next, 0);
            }
        } else {
            self.free -= len;
            self.acc = ((self.acc as u32) << len) as u16 | value;
        }
        self.next
    }
}

/// `XpressDoHuffmanPass`: table + bit stream of one block.
fn huffman_pass(
    codes: &[(u16, u16); 512],
    nib: &[u8; 256],
    inter: &[u8],
    last: bool,
    out: &mut Vec<u8>,
) {
    let base = out.len();
    out.extend_from_slice(nib);
    out.resize(base + 0x104, 0);
    let mut w = BitOut {
        acc: 0,
        free: 16,
        slot1: base + 0x100,
        slot2: base + 0x102,
        next: base + 0x104,
    };
    let mut p = 0usize;
    'words: loop {
        let mut f = i32::from_le_bytes(inter[p..p + 4].try_into().unwrap());
        p += 4;
        let mut first = true;
        loop {
            // 32 tokens per word, MSB first; a 1 bit appended after the first shift marks the end
            if !first && f == i32::MIN {
                continue 'words;
            }
            let is_match = f < 0;
            f = if first {
                f.wrapping_mul(2).wrapping_add(1)
            } else {
                f.wrapping_mul(2)
            };
            first = false;
            if is_match {
                if p >= inter.len() {
                    if last {
                        let (l, c) = codes[256];
                        w.put(out, l as u32, c);
                    }
                    let tail = ((w.acc as u32) << (w.free & 0x1f)) as u16;
                    out[w.slot1..w.slot1 + 2].copy_from_slice(&tail.to_le_bytes());
                    out[w.slot2..w.slot2 + 2].copy_from_slice(&0u16.to_le_bytes());
                    out.truncate(w.next.max(base));
                    return;
                }
                let sym = inter[p];
                p += 1;
                let (l, c) = codes[256 + sym as usize];
                w.put(out, l as u32, c);
                // raw extra length bytes go to the byte stream position
                if sym & 0xf == 0xf {
                    let x = inter[p];
                    let mut raw = vec![x];
                    p += 1;
                    if x == 0xff {
                        let v = u16::from_le_bytes([inter[p], inter[p + 1]]);
                        raw.extend_from_slice(&inter[p..p + 2]);
                        p += 2;
                        if v == 0 {
                            raw.extend_from_slice(&inter[p..p + 4]);
                            p += 4;
                        }
                    }
                    let at = w.next;
                    if out.len() < at + raw.len() {
                        out.resize(at + raw.len(), 0);
                    }
                    out[at..at + raw.len()].copy_from_slice(&raw);
                    w.next += raw.len();
                }
                let nb = (sym >> 4) as u32;
                let off = u16::from_le_bytes([inter[p], inter[p + 1]]);
                p += 2;
                w.put(out, nb, off);
            } else {
                let sym = inter[p];
                p += 1;
                let (l, c) = codes[sym as usize];
                w.put(out, l as u32, c);
            }
        }
    }
}

/// Compression API buffer (`CreateCompressor(COMPRESS_ALGORITHM_XPRESS_HUFF)` + `Compress`): 24-byte
/// header (magic, size, CRC byte, algorithm, total, block size), then per chunk of at most 64 MiB its
/// compressed size (u32) followed by its data.
pub fn compress_container(src: &[u8]) -> Vec<u8> {
    compress_api(src, usize::MAX).expect("unbounded output always fits")
}

/// `Compress` into an output buffer of `capacity` bytes; `None` = ERROR_INSUFFICIENT_BUFFER. Per chunk
/// (`XpressCompress`) the encoder may use `min(room, len - 1)` bytes, `RtlCompressBuffer` needs at least
/// 300 of them; a chunk that does not compress is stored raw if it fits into the room.
pub fn compress_api(src: &[u8], capacity: usize) -> Option<Vec<u8>> {
    let n = src.len();
    let block = n.clamp(1, 0x400_0000);
    let chunks = n.div_ceil(block);
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xc0e5_510au32.to_le_bytes());
    hdr[4..6].copy_from_slice(&0x18u16.to_le_bytes());
    hdr[7] = 4;
    hdr[8..16].copy_from_slice(&(n as u64).to_le_bytes());
    hdr[16..24].copy_from_slice(&(block as u64).to_le_bytes());
    let mut crc = crc32_update(0, &hdr[0..6]);
    crc = crc32_update(crc, &hdr[7..24]);
    hdr[6] = crc as u8;
    let mut out = hdr.to_vec();
    if capacity < out.len() + 4 * chunks {
        return None;
    }
    // (sizes interleaved with the chunks, not a table in front: a 72 MB deletes payload of a reverse
    // delta, Defender MpAsBase.vdm 26100.7309, has two chunks; DISM's decodes, a table did not)
    for chunk in src.chunks(block) {
        let room = capacity - out.len() - 4;
        let data = match rtl_compress_xpress_huff(chunk, room.min(chunk.len().saturating_sub(1))) {
            Some(d) => d,
            None if chunk.len() <= room => chunk.to_vec(),
            None => return None,
        };
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&data);
    }
    Some(out)
}

/// `RtlComputeCrc32` (CRC-32/ISO-HDLC, like zlib's crc32).
fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &byte in data {
        c ^= byte as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::*;

    /// More than one 64 MiB chunk: sizes interleaved with the chunks, the decoder reads it back.
    #[test]
    fn multi_chunk_container_round_trips() {
        let n = 0x400_0000 + 0x12345;
        let mut x: u32 = 0x1234_5678;
        let src: Vec<u8> = (0..n)
            .map(|i| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if i % 7 == 0 {
                    (x >> 24) as u8
                } else {
                    (i / 4096) as u8
                }
            })
            .collect();
        let packed = compress_container(&src);
        assert_eq!(crate::xpress::decompress_container(&packed).unwrap(), src);
    }

    /// Real (plain, compressed) delete blobs from DISM's reverse deltas: XPRESS_PAIRS=<dir with
    /// NNNNN/deletes.plain + deletes.xpress>.
    #[test]
    #[ignore]
    fn matches_windows_on_dism_pairs() {
        let Some(dir) = std::env::var_os("XPRESS_PAIRS") else {
            return;
        };
        let mut dirs: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .collect();
        dirs.sort();
        let (mut ok, mut bad) = (0, 0);
        for d in &dirs {
            let plain = std::fs::read(d.join("deletes.plain")).unwrap();
            let want = std::fs::read(d.join("deletes.xpress")).unwrap();
            let got = compress_container(&plain);
            if got == want {
                ok += 1;
            } else {
                bad += 1;
                if bad <= 5 {
                    let first = got
                        .iter()
                        .zip(&want)
                        .position(|(a, b)| a != b)
                        .unwrap_or(got.len().min(want.len()));
                    eprintln!(
                        "{}: {} vs {} bytes, first diff at {first}",
                        d.display(),
                        got.len(),
                        want.len()
                    );
                }
            }
        }
        eprintln!("xpress pairs: {ok} equal, {bad} differ");
        assert_eq!(bad, 0);
    }
}
