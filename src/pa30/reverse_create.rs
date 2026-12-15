//! Reverse delta creation as `ApplyDeltaGetReverseB` does it (UpdateCompression.dll): the body is
//! `PRSM` reversal data (`ReversePatchFormat::WriteReversePatch` 0x180048548) with three sections,
//! source copies (`PackSourceCopyData` 0x180047914), deleted bytes (`PackDeletes` 0x180047208) and
//! single-byte patches (`PackPatches` 0x18004773c). Inverse of `reverse::apply_reversal`.

use crate::bitstream::BitWriter;
use crate::lzx::rift::{IntFormat, RiftEntry, RiftTable};
use crate::Result;

const PRSM_MAGIC: u32 = 0x4d53_5250;

/// Type 0: `(left = source offset, right = target offset)` per copy plus its length (default format).
pub(crate) fn pack_source_copies(copies: &[(i64, i64, i64)]) -> Result<Vec<u8>> {
    let mut w = BitWriter::new();
    w.write_bits(0, 32);
    w.write_bits(1, 32);
    let rift = RiftTable {
        entries: copies
            .iter()
            .map(|&(s, t, _)| RiftEntry {
                source: s,
                target: t,
            })
            .collect(),
    };
    rift.to_writer_ms(&mut w)?;
    let fmt = IntFormat::init_default()?;
    for &(_, _, len) in copies {
        fmt.write_number(&mut w, len);
    }
    Ok(w.finish())
}

/// Type 1: `(left = source offset, right = run length)` per deleted run and the deleted bytes,
/// XPRESS-compressed when the Compression API container fits into the plain size.
pub(crate) fn pack_deletes(runs: &[(i64, i64)], bytes: &[u8]) -> Result<Vec<u8>> {
    let mut w = BitWriter::new();
    w.write_bits(1, 32);
    w.write_bits(1, 32);
    // PackDeletes compresses into a buffer as large as the plain bytes; on ERROR_INSUFFICIENT_BUFFER the
    // bytes stay plain
    let packed = if bytes.is_empty() {
        None
    } else {
        crate::xpress_compress::compress_api(bytes, bytes.len())
    };
    w.write_bits(packed.is_some() as u64, 32);
    let rift = RiftTable {
        entries: runs
            .iter()
            .map(|&(s, n)| RiftEntry {
                source: s,
                target: n,
            })
            .collect(),
    };
    rift.to_writer_ms(&mut w)?;
    w.write_buffer(packed.as_deref().unwrap_or(bytes));
    Ok(w.finish())
}

/// Type 2: `(left = source offset, right = source byte)` per byte that differs after the copies.
pub(crate) fn pack_patches(patches: &[(i64, i64)]) -> Result<Vec<u8>> {
    let mut w = BitWriter::new();
    w.write_bits(2, 32);
    w.write_bits(1, 32);
    let rift = RiftTable {
        entries: patches
            .iter()
            .map(|&(s, b)| RiftEntry {
                source: s,
                target: b,
            })
            .collect(),
    };
    rift.to_writer_ms(&mut w)?;
    Ok(w.finish())
}

pub(crate) fn write_reverse_patch(sections: &[Vec<u8>]) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.write_bits(PRSM_MAGIC as u64, 32);
    w.write_bits(1, 32);
    for s in sections {
        w.write_buffer(s);
    }
    w.finish()
}

/// `ReverseData::CreateReverseDeltaPatch` (0x1800377d0): copy hints sorted by source offset with MSVC's
/// `std::sort`, uncovered source ranges become deletes, bytes that differ under a copy become patches.
pub(crate) fn reversal_data(
    mut hints: Vec<(i64, i64, i64)>,
    source: &[u8],
    target: &[u8],
) -> Result<Vec<u8>> {
    crate::msvc_sort::sort(&mut hints, &|a: &(i64, i64, i64), b: &(i64, i64, i64)| {
        (a.0 as u64) < (b.0 as u64)
    });
    let size = source.len() as u64;
    let mut runs: Vec<(i64, i64)> = Vec::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut cur = 0u64;
    for &(src, _, len) in &hints {
        let start = src as u64;
        let end = start.wrapping_add(len as u64);
        if cur < start {
            let n = if start <= size {
                start - cur
            } else {
                size - cur
            };
            runs.push((cur as i64, n as i64));
            bytes.extend_from_slice(&source[cur as usize..(cur + n) as usize]);
            cur = end;
            if size <= cur {
                break;
            }
        } else if cur < end {
            cur = end;
            if size <= cur {
                break;
            }
        }
    }
    if cur < size {
        runs.push((cur as i64, (size - cur) as i64));
        bytes.extend_from_slice(&source[cur as usize..]);
    }
    let mut patches: Vec<(i64, i64)> = Vec::new();
    let mut sorted = true;
    for &(src, dst, len) in &hints {
        for i in 0..len.max(0) as u64 {
            let s = (src as u64).wrapping_add(i);
            let t = (dst as u64).wrapping_add(i);
            if s >= size || t >= target.len() as u64 {
                break;
            }
            if target[t as usize] != source[s as usize] {
                if patches.last().is_some_and(|p| p.0 > s as i64) {
                    sorted = false;
                }
                patches.push((s as i64, source[s as usize] as i64));
            }
        }
    }
    if !sorted {
        // RiftTable::Sort (0x1800396bc) only runs on an out-of-order table
        patches.sort_by_key(|p| p.0);
    }
    let sections = vec![
        pack_source_copies(&hints)?,
        pack_deletes(&runs, &bytes)?,
        pack_patches(&patches)?,
    ];
    Ok(write_reverse_patch(&sections))
}

/// `ApplyDeltaGetReverseB`: applies `delta` to `reference` and returns the target with the reverse delta
/// (target -> reference). `reverse_time` is the FILETIME of the reverse delta (CBS passes the forward
/// delta's own time). Header as `DeltaPatch::GetReverseHeader2` (0x180021fb8) builds it.
pub fn apply_get_reverse(
    reference: &[u8],
    delta: &[u8],
    reverse_time: Option<u64>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let fwd = super::parse(delta)?.header;
    let (target, hints) = crate::lzx::record_copy_hints(|| super::apply(reference, delta));
    let target = target?;
    let body = reversal_data(hints, reference, &target)?;
    let time = reverse_time.unwrap_or(fwd.target_file_time);
    let file_type_set = fwd.file_type_set | 0x100;
    let mut outer = BitWriter::new();
    match &fwd.pa31_extra {
        Some(x) => {
            let mut h = BitWriter::new();
            h.write_i64(file_type_set);
            h.write_i64(fwd.file_type);
            h.write_i64(fwd.flags);
            h.write_i64(reference.len() as i64);
            h.write_i64(fwd.hash_alg_id as i64);
            h.write_buffer(&x.source_hash);
            h.write_i64(x.header_size as i64);
            h.write_i64(x.format_version as i64);
            h.write_i64(x.min_client_version as i64);
            h.write_buffer(&fwd.target_hash);
            outer.write_buffer(&h.finish());
        }
        None => {
            let hash = super::signature::get_signature(reference, 0x8004)?.hash;
            outer.write_i64(file_type_set);
            outer.write_i64(fwd.file_type);
            outer.write_i64(fwd.flags);
            outer.write_i64(reference.len() as i64);
            outer.write_i64(0x8004);
            outer.write_buffer(&hash);
        }
    }
    // a reverse delta carries one reversal-data buffer instead of the preprocess + patch pair
    outer.write_buffer(&body);
    let magic: &[u8; 4] = if fwd.pa31_extra.is_some() {
        b"PA31"
    } else {
        b"PA30"
    };
    let mut out = magic.to_vec();
    out.extend_from_slice(&time.to_le_bytes());
    out.extend_from_slice(&outer.finish());
    Ok((target, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitstream::BitReader;

    /// Re-encodes every section of DISM's reverse deltas (REVERSE_DIR = directory tree with the
    /// `r\` files as WinSxS stores them, 4-byte CRC + PA31) and compares byte for byte.
    #[test]
    #[ignore]
    fn sections_match_dism_reverse_deltas() {
        let Some(dir) = std::env::var_os("REVERSE_DIR") else {
            return;
        };
        let mut files = Vec::new();
        let mut stack = vec![std::path::PathBuf::from(dir)];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                if e.file_type().unwrap().is_dir() {
                    stack.push(e.path());
                } else {
                    files.push(e.path());
                }
            }
        }
        files.sort();
        let (mut ok, mut bad, mut body_ok) = ([0usize; 3], [0usize; 3], 0usize);
        for f in &files {
            let raw = std::fs::read(f).unwrap();
            let parsed = crate::pa30::parse(&raw[4..]).unwrap();
            let mut r = BitReader::new(&parsed.patch_data).unwrap();
            assert_eq!(r.read_bits(32).unwrap() as u32, PRSM_MAGIC);
            let _ = r.read_bits(32).unwrap();
            let mut ours = Vec::new();
            while r.remaining() > 0 {
                let sec = r.read_buffer().unwrap();
                let mut sr = BitReader::new(&sec).unwrap();
                let ty = sr.read_bits(32).unwrap() as usize;
                let _ = sr.read_bits(32).unwrap();
                let rebuilt = match ty {
                    0 => {
                        let rift = RiftTable::from_reader(&mut sr).unwrap();
                        let fmt = IntFormat::init_default().unwrap();
                        let copies: Vec<(i64, i64, i64)> = rift
                            .entries
                            .iter()
                            .map(|e| (e.source, e.target, fmt.read_number(&mut sr).unwrap()))
                            .collect();
                        pack_source_copies(&copies).unwrap()
                    }
                    1 => {
                        let compressed = sr.read_bits(32).unwrap() != 0;
                        let rift = RiftTable::from_reader(&mut sr).unwrap();
                        let blob = sr.read_buffer().unwrap();
                        let plain = if compressed {
                            crate::xpress::decompress_container(&blob).unwrap()
                        } else {
                            blob
                        };
                        let runs: Vec<(i64, i64)> =
                            rift.entries.iter().map(|e| (e.source, e.target)).collect();
                        pack_deletes(&runs, &plain).unwrap()
                    }
                    _ => {
                        let rift = RiftTable::from_reader(&mut sr).unwrap();
                        let p: Vec<(i64, i64)> =
                            rift.entries.iter().map(|e| (e.source, e.target)).collect();
                        pack_patches(&p).unwrap()
                    }
                };
                if rebuilt == sec {
                    ok[ty.min(2)] += 1;
                } else {
                    bad[ty.min(2)] += 1;
                    if bad.iter().sum::<usize>() <= 6 {
                        let at = rebuilt
                            .iter()
                            .zip(&sec)
                            .position(|(a, b)| a != b)
                            .unwrap_or(rebuilt.len().min(sec.len()));
                        eprintln!(
                            "{} type {ty}: {} vs {} bytes, first diff {at}",
                            f.display(),
                            rebuilt.len(),
                            sec.len()
                        );
                    }
                }
                ours.push(rebuilt);
            }
            if write_reverse_patch(&ours) == parsed.patch_data {
                body_ok += 1;
            }
        }
        eprintln!(
            "sections ok {ok:?} differ {bad:?}; whole bodies equal {body_ok} of {}",
            files.len()
        );
        assert_eq!(bad, [0, 0, 0]);
    }
}
