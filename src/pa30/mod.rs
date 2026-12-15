//! PA30 -- Microsoft's binary delta format, decoded by `msdelta.dll!ApplyDeltaB`.
//!
//! The format is undocumented; this module is built from reverse-engineering
//! `msdelta.dll` and `UpdateCompression.dll` (with PDB symbols).

mod copy_map;
mod encode;
pub(crate) mod header;
#[cfg(test)]
mod native_copy_tests;
#[cfg(test)]
mod native_header_tests;
#[cfg(test)]
mod native_postprocess_tests;
#[cfg(test)]
mod native_reverse_header_tests;
#[cfg(test)]
pub(crate) mod pipeline_tests;
pub(crate) mod preprocess;
pub(crate) mod reverse;
pub mod reverse_create;
pub(crate) mod signature;

pub use encode::{
    apply_get_reverse, create, get_info, get_info_ex, Codec, CreateOptions, FileType,
};
pub use header::{parse, parse_header, FormatVersion, Header, Pa31Extra, ParsedDelta, MAGIC};
pub use signature::{
    get_signature, normalize_for_signature, DeltaHash, HASH_ALG_MD5, HASH_ALG_NONE, HASH_ALG_SHA256,
};

use header::PA19_MAGIC;
#[cfg(test)]
use pipeline_tests::{record_buffer, record_rift};
use preprocess::parse_pe_preprocess;
use signature::hex_str;

use crate::{Error, Result};

use copy_map::build_pe_copy_rift_with_cli_rift;
#[cfg(test)]
use copy_map::{
    build_pe_copy_rift, build_pe_copy_rift_unfolded, build_pe_io2rva,
    fold_target_to_source_rift_for_decompressor, merge_rift_entries,
};

#[cfg(test)]
fn apply_classic_cli_source_transforms(
    image: &mut [u8],
    pe: &crate::pe::parse::PeInfo,
    metadata: &crate::pe::cli::metadata::CliMetadataModel,
    cli_map: &crate::pe::cli::map::CliMapModel,
    rva_map: &crate::lzx::rift::RiftTable,
    flags: u64,
) {
    if flags & crate::pe::transform::transform_flags::CLI_DISASM != 0 {
        #[cfg(test)]
        record_buffer("TransformCliDisasm", "before", image, None);
        crate::pe::cli::disasm::transform_cli_disasm_tokens(image, pe, metadata, cli_map);
        #[cfg(test)]
        record_buffer("TransformCliDisasm", "after", image, None);
    }
    if flags & crate::pe::transform::transform_flags::CLI_METADATA != 0 {
        #[cfg(test)]
        record_buffer("TransformCliMetadata", "before", image, None);
        crate::pe::cli::metadata_transform::transform_cli_metadata_with_rva_map(
            image, metadata, cli_map, rva_map,
        );
        #[cfg(test)]
        record_buffer("TransformCliMetadata", "after", image, None);
    }
}

/// Apply a delta to a reference buffer.
///
/// Supports PA30, PA31, and PA19 formats.
/// Equivalent to `ApplyDeltaB(0, reference, delta, &out)` on Windows.
pub fn apply(reference: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    apply_impl(reference, delta, true)
}

/// Debug aid: with `MSDELTA_STAGE_DIR` set, apply writes its stage buffers there.
/// Largest target an apply accepts. WinSxS payloads reach ~135 MB (LCU 26H2), so
/// the old 64 MB cap rejected real servicing files; 1 GiB still bounds memory.
pub(crate) const MAX_TARGET_SIZE: usize = 1024 * 1024 * 1024;

fn stage_dump(name: &str, bytes: &[u8]) {
    if let Some(dir) = std::env::var_os("MSDELTA_STAGE_DIR") {
        let _ = std::fs::write(std::path::Path::new(&dir).join(name), bytes);
    }
}

/// Like [`apply`], but returns the reconstructed bytes even when they fail the embedded target hash
/// (for locating where a decode diverges).
pub fn apply_unverified(reference: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    apply_impl(reference, delta, false)
}

/// Apply core with an optional target-hash check. `verify = false` returns the
/// reconstructed bytes even when they fail the embedded hash -- used by the
/// coverage harness to inspect *where* a decode diverges.
pub(crate) fn apply_impl(reference: &[u8], delta: &[u8], verify: bool) -> Result<Vec<u8>> {
    if delta.len() >= 4 && &delta[..4] == PA19_MAGIC {
        return crate::pa19::apply(reference, delta);
    }

    let parsed = parse(delta)?;
    #[cfg(test)]
    record_buffer("Apply", "before", reference, None);
    let target_size = parsed.header.target_size as usize;

    if target_size > MAX_TARGET_SIZE {
        return Err(Error::Malformed("target size exceeds 1 GiB limit"));
    }

    // Reverse delta: reconstruct the source from the reference (which is the
    // target the delta was diffed against). target_size is the source length.
    if parsed.header.file_type_set & 0x100 != 0 {
        let output = reverse::apply_reversal(reference, &parsed.patch_data, target_size)?;
        if verify && parsed.header.hash_alg_id != 0 && !parsed.header.target_hash.is_empty() {
            let computed = get_signature(&output, parsed.header.hash_alg_id as u32)?;
            if computed.hash != parsed.header.target_hash {
                return Err(Error::HashMismatch {
                    expected: hex_str(&parsed.header.target_hash),
                    got: hex_str(&computed.hash),
                });
            }
        }
        return Ok(output);
    }

    // UpdateCompression checks the original source before PE normalization.
    // Reverse playback takes a separate native path without this check.
    if let Some(extra) = &parsed.header.pa31_extra {
        if !extra.source_hash.is_empty() {
            let computed = get_signature(reference, parsed.header.hash_alg_id as u32)?;
            if computed.hash != extra.source_hash {
                return Err(Error::SourceHashMismatch {
                    expected: hex_str(&extra.source_hash),
                    got: hex_str(&computed.hash),
                });
            }
        }
    }

    let has_pe_preprocess = parsed.header.file_type != 1 && !parsed.preprocess.is_empty();
    let managed_branch = if has_pe_preprocess && crate::pe::transform::is_managed_pe(reference) {
        let Some(branch) =
            crate::pe::transform::managed_branch_for_file_type(parsed.header.file_type)
        else {
            return Err(Error::Unsupported(unsupported_managed_transform(
                parsed.header.file_type,
            )));
        };
        Some(branch)
    } else {
        None
    };

    let pp = if has_pe_preprocess {
        let pp = if managed_branch == Some(crate::pe::transform::ManagedBranch::Cli4) {
            preprocess::parse_cli4_pe_preprocess(&parsed.preprocess)?
        } else {
            parse_pe_preprocess(&parsed.preprocess)?
        };
        // Some managed deltas carry CLI metadata/map state in the preprocess
        // although the reference has no CLR header (the basis is another,
        // unmanaged file). Genuine PreProcessPEForApply picks the CLI flavor by
        // file type (0x18003c9ec) and builds the source CliMetadata from the
        // reference's CLR header; without one it stays empty, so there is no CLI
        // compression rift and the CLI source stages do nothing (lean11 #13,
        // KB5137006 fixture 1048). That is exactly the classic path with no
        // source metadata. The CLI4 preprocess has its own bitstream layout, so
        // that case stays unsupported until a fixture shows it.
        let classic_by_file_type =
            crate::pe::transform::managed_branch_for_file_type(parsed.header.file_type)
                == Some(crate::pe::transform::ManagedBranch::ClassicCli);
        if managed_branch.is_none() && pp.has_managed_cli_state() && !classic_by_file_type {
            return Err(Error::Unsupported(unsupported_managed_transform(
                parsed.header.file_type,
            )));
        }
        Some(pp)
    } else {
        None
    };

    // For PE deltas, msdelta normalizes the copy source by zeroing the
    // optional-header CheckSum before applying. Mirror that so copies resolve
    // identically (the target's real checksum is carried as literals).
    let mut caller_rift = None;
    let pe_ref;
    let decode_ref: &[u8] = if let Some(pp) = &pp {
        let mut r = reference.to_vec();
        let source_metadata = match managed_branch {
            Some(crate::pe::transform::ManagedBranch::ClassicCli) => {
                Some(crate::pe::cli::metadata::parse_native_classic_source_metadata(&r)?)
            }
            Some(crate::pe::transform::ManagedBranch::Cli4) => {
                Some(crate::pe::cli::metadata::parse_cli_metadata_from_pe(
                    &r,
                    crate::pe::cli::schema::CliSchemaFlavor::Cli4,
                )?)
            }
            None => None,
        };
        // Build T(source): transform the reference exactly as genuine
        // PreProcessPEForApply does before the LZX copy stage, so copies land
        // bit-identical. PE and classic CLI stages run together in native
        // order, gated by transform flags and architecture.
        if let Ok(src_pe) = crate::pe::parse::PeInfo::parse_lenient(&r) {
            crate::pe::transform::build_transformed_source_with_cli(
                &mut r,
                &src_pe,
                &pp.preprocess_rift,
                parsed.header.flags as u64,
                pp.target_info.image_base,
                pp.target_info.time_date_stamp,
                source_metadata
                    .as_ref()
                    .map(|metadata| crate::pe::atom::ClassicCliSource {
                        metadata,
                        map: &pp.cli_map,
                    }),
            );
        }
        let cli_rift = if let Some(metadata) = &source_metadata {
            if metadata.flavor == crate::pe::cli::schema::CliSchemaFlavor::Cli4 {
                crate::pe::cli::rift::build_cli4_compression_rift_from_transformed_source(
                    metadata,
                    &pp.target_info.target_metadata,
                    &pp.cli_map,
                    &r,
                )?
            } else {
                crate::pe::cli::rift::build_cli_compression_rift_from_transformed_source(
                    metadata,
                    &pp.target_info.target_metadata,
                    &pp.cli_map,
                    &r,
                )
            }
        } else {
            crate::lzx::rift::RiftTable {
                entries: Vec::new(),
            }
        };
        caller_rift = Some(build_pe_copy_rift_with_cli_rift(reference, pp, &cli_rift));
        if std::env::var_os("MSDELTA_STAGE_DIR").is_some() {
            let fmt = |t: &crate::lzx::rift::RiftTable| {
                t.entries
                    .iter()
                    .map(|e| format!("{:#x} {:#x}\n", e.source, e.target))
                    .collect::<String>()
            };
            stage_dump("cli-rift.txt", fmt(&cli_rift).as_bytes());
            stage_dump(
                "caller-rift.txt",
                fmt(caller_rift.as_ref().unwrap()).as_bytes(),
            );
            if let Some(m) = &source_metadata {
                let mut x = format!(
                    "source metadata off {:#x} size {:#x} streams {:?} heap widths {:?}\n",
                    m.metadata_file_offset, m.metadata_size, m.streams, m.heap_widths
                );
                for t in 0..64 {
                    if m.row_counts[t] != 0 {
                        x.push_str(&format!(
                            "table {t:#04x}: {} rows x {} @ {:?}\n",
                            m.row_counts[t], m.row_sizes[t], m.table_file_offsets[t]
                        ));
                    }
                }
                let tm = &pp.target_info.target_metadata;
                x.push_str(&format!(
                    "target metadata off {:#x} size {:#x} streams {:?} heap widths {:?}\n",
                    tm.metadata_file_offset, tm.metadata_size, tm.streams, tm.heap_widths
                ));
                for t in 0..64 {
                    if tm.row_counts[t] != 0 {
                        x.push_str(&format!(
                            "table {t:#04x}: {} rows x {} @ {:?}\n",
                            tm.row_counts[t], tm.row_sizes[t], tm.table_file_offsets[t]
                        ));
                    }
                }
                stage_dump("metadata.txt", x.as_bytes());
            }
        }
        #[cfg(test)]
        {
            record_rift("CliRift", "after", &cli_rift);
            record_rift("CallerRift", "after", caller_rift.as_ref().unwrap());
        }
        pe_ref = r;
        &pe_ref
    } else {
        reference
    };
    #[cfg(test)]
    record_buffer("TransformedSource", "after", decode_ref, None);
    stage_dump("1-transformed-source", decode_ref);

    // Discriminate the patch codec by its actual leading bytes, not by
    // file_type_set: genuine reverse deltas (ApplyDeltaGetReverseB) carry
    // file_type_set 0x101 but are plain LZX, which collides with our old
    // LZMS-wrapped bsdiff container (also 0x101). Only a real LZMS compression-
    // API container starts with its magic; everything else is PseudoLzx.
    const LZMS_API_MAGIC: [u8; 4] = 0xC0E5_510Au32.to_le_bytes();
    let is_lzms = parsed.patch_data.len() >= 4 && parsed.patch_data[..4] == LZMS_API_MAGIC;
    #[cfg(test)]
    record_buffer("Decompress", "before", decode_ref, None);
    let mut output = if is_lzms {
        let decompressed = lzms::decompress_compression_api(&parsed.patch_data)?;
        stage_dump("bsdiff-payload", &decompressed);
        // An LZMS Compression-API container in a PA3x delta normally holds the
        // target image directly: RAW/baseless content compressed whole, so the
        // container's uncompressed_total equals target_size and the decompressed
        // bytes ARE the target -- there is no bsdiff layer to replay. Only when
        // the payload differs in length from the target do we fall back to
        // treating it as a bsdiff patch stream against the reference.
        //
        // Genuine BsDiffCompressor::ApplyPatch only takes the payload verbatim
        // when the source is empty; otherwise it runs bspatch against the
        // PREPROCESSED source (the buffer PreProcessForApply returns), not the
        // raw reference. Using the raw reference leaves every byte the PE
        // transforms rewrite (CheckSum, .idata characteristics, image base, ...)
        // offset by the difference between the raw and transformed source.
        if decode_ref.is_empty() {
            if decompressed.len() != target_size {
                return Err(Error::Malformed("baseless LZMS payload size mismatch"));
            }
            decompressed
        } else {
            crate::bsdiff::bspatch(decode_ref, target_size, &decompressed)?
        }
    } else {
        if std::env::var_os("MSDELTA_STAGE_DIR").is_some() {
            let (out, src) = crate::lzx::decompress_with_copy_source(
                decode_ref,
                &parsed.patch_data,
                target_size,
                caller_rift.as_ref(),
            )?;
            let bytes: Vec<u8> = src.iter().flat_map(|v| v.to_le_bytes()).collect();
            stage_dump("copy-src", &bytes);
            out
        } else {
            crate::lzx::decompress_with_rift(
                decode_ref,
                &parsed.patch_data,
                target_size,
                caller_rift.as_ref(),
            )?
        }
    };
    #[cfg(test)]
    record_buffer("Decompress", "after", &output, None);

    stage_dump("2-decoded", &output);
    if let Some(pp) = pp
        .as_ref()
        .filter(|_| std::env::var_os("MSDELTA_STAGE_DIR").is_some())
    {
        stage_dump(
            "target-info.txt",
            format!(
                "image_base={:#x}\ntime_date_stamp={:#x}\nchecksum={:#x}\nflags={:#x}\nfile_type={:#x}\npreprocess_rift={:?}\n",
                pp.target_info.image_base, pp.target_info.time_date_stamp, pp.target_info.checksum, parsed.header.flags, parsed.header.file_type, pp.preprocess_rift.entries
            )
            .as_bytes(),
        );
        let mut cm = String::new();
        for (t, r) in pp.cli_map.tables.iter().enumerate() {
            if !r.entries.is_empty() {
                cm.push_str(&format!("table {t:#04x}: {:?}\n", r.entries));
            }
        }
        for (n, r) in [
            ("strings", &pp.cli_map.strings),
            ("us", &pp.cli_map.user_strings),
            ("blob", &pp.cli_map.blob),
            ("guid", &pp.cli_map.guid),
        ] {
            if !r.entries.is_empty() {
                cm.push_str(&format!(
                    "{n}: {} entries: {:?}\n",
                    r.entries.len(),
                    r.entries
                        .iter()
                        .map(|e| (e.source, e.target))
                        .collect::<Vec<_>>()
                ));
            }
        }
        stage_dump("cli-map.txt", cm.as_bytes());
    }
    if let Some(pp) = &pp {
        // No timestamp rewrite after decoding: genuine ApplyForward runs PreProcessForApply ->
        // ApplyPseudoLzx -> VerifyChecksum -> E8x86::PostProcess and nothing else. The target
        // timestamp reaches the output through T(source); a rewrite of every source-timestamp
        // word also hit data that only looks like one (KB5127690 addinprocess32.exe, .text).
        let _ = (reference, pp);
        // AMD64 DisasmX64 + PdataX64 now run as SOURCE transforms in
        // build_transformed_source (decode_ref = T(source)), mirroring genuine
        // PreProcessPEForApply -- so they are no longer post-decode passes here.
    }

    // The x86 0xE8/0xE9 CALL/JMP un-translation is gated by header flag bit 0:
    // genuine ApplyDeltaB reads a transform-selection flag word from the header
    // and only runs E8x86::PostProcess when bit 0 is set. The encoder sets it
    // per-file (whether the transform helps), so resource-only PEs that should
    // NOT be touched have it clear -- which is why applying it unconditionally
    // regressed ~184 .mui. See notes/pa31-lcu-gaps/REGRESSION-AND-HANDOFF.md.
    if parsed.header.flags & 1 != 0 {
        #[cfg(test)]
        record_buffer("PostProcessI386", "before", &output, None);
        crate::pe::transform::undo_x86_e8_translation(&mut output);
        #[cfg(test)]
        record_buffer("PostProcessI386", "after", &output, None);
    }
    #[cfg(test)]
    record_buffer("Apply", "after", &output, None);
    stage_dump("3-output", &output);

    if verify && parsed.header.hash_alg_id != 0 && !parsed.header.target_hash.is_empty() {
        let computed = get_signature(&output, parsed.header.hash_alg_id as u32)?;
        if computed.hash != parsed.header.target_hash {
            return Err(Error::HashMismatch {
                expected: hex_str(&parsed.header.target_hash),
                got: hex_str(&computed.hash),
            });
        }
    }

    Ok(output)
}

fn unsupported_managed_transform(file_type: i64) -> &'static str {
    match crate::pe::transform::managed_branch_for_file_type(file_type) {
        Some(crate::pe::transform::ManagedBranch::ClassicCli) => {
            "ManagedFileTypeBranch: classic CLI metadata transform (managed/.NET image)"
        }
        Some(crate::pe::transform::ManagedBranch::Cli4) => {
            "ManagedFileTypeBranch: CLI4 metadata transform (managed/.NET image)"
        }
        None => "ManagedFileTypeBranch: unknown managed PE file type",
    }
}

/// Apply a delta into a caller-provided buffer.
///
/// Equivalent to `ApplyDeltaProvidedB(...)` on Windows. The output buffer
/// must be at least `target_size` bytes (from `get_info().target_size`).
pub fn apply_into(reference: &[u8], delta: &[u8], output: &mut [u8]) -> Result<usize> {
    let result = apply(reference, delta)?;
    if output.len() < result.len() {
        return Err(Error::Malformed("output buffer too small"));
    }
    output[..result.len()].copy_from_slice(&result);
    Ok(result.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lzx::rift::RiftTable;
    use crate::pe::cli::metadata::parse_cli_metadata_from_pe;
    use crate::pe::cli::rift::build_cli_compression_rift_from_transformed_source;
    use crate::pe::cli::schema::CliSchemaFlavor;
    use crate::pe::parse::DataDirectoryKind;
    use std::path::PathBuf;

    const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    const MANAGED_NATIVE_CASES: &[&str] = &[
        "cli-const-string",
        "cli-add-method",
        "cli-generics-signature",
        "cli-custom-attribute",
        "cli-resource",
        "cli-platform-x64",
        "cli-properties-events",
        "cli-interface-impl",
        "cli-constructor-token-boundary",
        "cli-static-constructor-token-boundary",
        "cli-constructor-user-string-boundary",
        "cli-exception-switch",
        "cli-pinvoke-module",
        "cli-nested-struct-enum-array",
    ];

    fn fixture_paths() -> Vec<PathBuf> {
        let mut paths: Vec<_> = std::fs::read_dir(FIXTURES_DIR)
            .expect("fixtures dir")
            .filter_map(|e| {
                let p = e.ok()?.path();
                if p.extension().and_then(|s| s.to_str()) == Some("manifest") {
                    Some(p)
                } else {
                    None
                }
            })
            .collect();
        paths.sort();
        paths
    }

    fn strip_dcm(data: &[u8]) -> &[u8] {
        &data[4..]
    }

    #[test]
    fn parse_smallest_fixture_header() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "amd64_microsoft-windows-core_31bf3856ad364e35_10.0.26100.1_none_a943f5e781a44c5c.manifest",
            ),
        )
        .unwrap();
        let pa30 = strip_dcm(&data);
        let header = parse_header(pa30).unwrap();

        assert_eq!(header.target_file_time, 0x019db1ded5d71680);
        assert_eq!(header.file_type_set, 1);
        assert_eq!(header.file_type, 1);
        assert_eq!(header.flags, 0x20000);
        assert_eq!(header.target_size, 415);
        assert_eq!(header.hash_alg_id, 0);
        assert!(header.target_hash.is_empty());
    }

    #[test]
    fn parse_smallest_fixture_full() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "amd64_microsoft-windows-core_31bf3856ad364e35_10.0.26100.1_none_a943f5e781a44c5c.manifest",
            ),
        )
        .unwrap();
        let pa30 = strip_dcm(&data);
        let parsed = parse(pa30).unwrap();

        assert_eq!(parsed.header.target_size, 415);
        assert!(
            parsed.preprocess.is_empty(),
            "RAW file type should have empty preprocess buffer"
        );
        assert!(
            !parsed.patch_data.is_empty(),
            "patch data should not be empty"
        );
    }

    #[test]
    fn parse_all_fixtures_full() {
        for path in fixture_paths() {
            let data = std::fs::read(&path).unwrap();
            let pa30 = strip_dcm(&data);
            let parsed = parse(pa30).unwrap_or_else(|e| {
                panic!("failed to parse {}: {}", path.display(), e);
            });

            assert!(
                parsed.preprocess.is_empty(),
                "RAW file type should have empty preprocess: {}",
                path.display()
            );
            assert!(
                !parsed.patch_data.is_empty(),
                "patch data empty: {}",
                path.display()
            );
            assert!(
                parsed.header.target_size > 0,
                "target_size must be positive: {}",
                path.display()
            );
        }
    }

    #[test]
    fn parse_all_fixtures() {
        let expected_sizes: &[(&str, i64)] = &[
            ("amd64_dual", 52889),
            ("amd64_microsoft-windows-core", 415),
            ("amd64_microsoft-windows-font", 2305),
            ("amd64_microsoft-windows-network", 96246),
            ("amd64_microsoft-windows-s", 7080),
            ("amd64_multipoint", 1961),
            ("wow64_microsoft-windows-o", 3263571),
        ];

        for path in fixture_paths() {
            let data = std::fs::read(&path).unwrap();
            let pa30 = strip_dcm(&data);
            let header = parse_header(pa30).unwrap_or_else(|e| {
                panic!("failed to parse {}: {}", path.display(), e);
            });

            assert_eq!(header.file_type_set, 1, "{}", path.display());
            assert_eq!(header.file_type, 1, "{}", path.display());
            assert_eq!(header.flags, 0x20000, "{}", path.display());
            assert_eq!(header.hash_alg_id, 0, "{}", path.display());
            assert!(header.target_hash.is_empty(), "{}", path.display());
            assert!(header.target_size > 0, "{}", path.display());

            let fname = path.file_name().unwrap().to_str().unwrap();
            for &(prefix, expected_size) in expected_sizes {
                if fname.starts_with(prefix) {
                    assert_eq!(
                        header.target_size, expected_size,
                        "target_size mismatch for {}",
                        fname
                    );
                    break;
                }
            }
        }
    }

    fn base_manifest() -> Vec<u8> {
        std::fs::read(PathBuf::from(FIXTURES_DIR).join("base_manifest.bin")).unwrap()
    }

    fn managed_native_corpus_dir() -> PathBuf {
        PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/atoms/ManagedNativeCorpus"
        ))
    }

    #[test]
    fn apply_cli4_managed_file_types_never_return_a_wrong_target() {
        let case = managed_native_corpus_dir().join("cli-const-string");
        let source = std::fs::read(case.join("source.dll")).unwrap();
        let original = std::fs::read(case.join("delta.pa30")).unwrap();
        let parsed = parse(&original).unwrap();
        let target = std::fs::read(case.join("target.dll")).unwrap();
        assert_eq!(apply(&source, &original).unwrap(), target);

        for file_type in [0x10, 0x20, 0x40, 0x80] {
            let mut writer = crate::bitstream::BitWriter::new();
            writer.write_i64(parsed.header.file_type_set | file_type);
            writer.write_i64(file_type);
            writer.write_i64(parsed.header.flags);
            writer.write_i64(parsed.header.target_size);
            writer.write_i64(i64::from(parsed.header.hash_alg_id));
            writer.write_buffer(&parsed.header.target_hash);
            writer.write_buffer(&parsed.preprocess);
            writer.write_buffer(&parsed.patch_data);
            let mut delta = original[..header::BITSTREAM_OFFSET].to_vec();
            delta.extend(writer.finish());
            // CLI4 transforms are supported. On a classic source they either fail
            // (layout check, target hash) or yield the hash-verified target.
            if let Ok(output) = apply(&source, &delta) {
                assert_eq!(output, target);
            }
        }
    }

    #[test]
    fn apply_smallest_fixture() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "amd64_microsoft-windows-core_31bf3856ad364e35_10.0.26100.1_none_a943f5e781a44c5c.manifest",
            ),
        )
        .unwrap();
        let pa30 = strip_dcm(&data);
        let base = base_manifest();

        let result = apply(&base, pa30);
        match &result {
            Ok(output) => {
                assert_eq!(output.len(), 415);
                let text = std::str::from_utf8(output).expect("output should be valid UTF-8");
                assert!(text.contains("<?xml"), "output should be XML");
                assert!(
                    text.contains("assembly"),
                    "output should contain assembly tag"
                );
            }
            Err(e) => {
                panic!("decompression failed: {e}");
            }
        }
    }

    #[test]
    fn apply_all_fixtures() {
        let base = base_manifest();
        let mut failures = Vec::new();
        for path in fixture_paths() {
            let data = std::fs::read(&path).unwrap();
            let pa30 = strip_dcm(&data);
            let header = parse_header(pa30).unwrap();
            let result = apply(&base, pa30);
            let fname = path.file_name().unwrap().to_str().unwrap().to_string();
            match &result {
                Ok(output) => {
                    assert_eq!(
                        output.len(),
                        header.target_size as usize,
                        "size mismatch: {fname}",
                    );
                    let text = std::str::from_utf8(output).expect("should be UTF-8");
                    assert!(text.contains("<?xml"), "should be XML: {fname}");
                }
                Err(e) => {
                    failures.push(format!("{fname}: {e}"));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "decompression failures:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn managed_final_copy_rift_sums_pe_and_cli_rifts_from_native_corpus() {
        let root = managed_native_corpus_dir();
        if !root.exists() {
            return;
        }

        let empty_cli_rift = RiftTable {
            entries: Vec::new(),
        };
        let mut cases_with_target_metadata = 0usize;
        let mut cases_changed_by_cli_rift = 0usize;

        for case in MANAGED_NATIVE_CASES {
            let case_dir = root.join(case);
            let source =
                std::fs::read(case_dir.join("source.dll")).expect("read managed source fixture");
            let delta =
                std::fs::read(case_dir.join("delta.pa30")).expect("read managed delta fixture");
            let parsed = parse(&delta).expect("parse managed delta");
            let preprocess =
                parse_pe_preprocess(&parsed.preprocess).expect("parse classic managed preprocess");
            let pe_unfolded = build_pe_copy_rift_unfolded(&source, &preprocess)
                .unwrap_or_else(|| panic!("{case}: source PE should parse"));
            let pe_only = build_pe_copy_rift(&source, &preprocess);

            assert_eq!(
                build_pe_copy_rift_with_cli_rift(&source, &preprocess, &empty_cli_rift),
                pe_only,
                "{case}: empty CLI rift must preserve unmanaged PE-copy rift"
            );

            if !preprocess.target_info.has_target_metadata() {
                continue;
            }
            cases_with_target_metadata += 1;

            let source_metadata = parse_cli_metadata_from_pe(&source, CliSchemaFlavor::Classic)
                .expect("parse source CLI metadata");
            let cli_rift = build_cli_compression_rift_from_transformed_source(
                &source_metadata,
                &preprocess.target_info.target_metadata,
                &preprocess.cli_map,
                &source,
            );
            let summed_unfolded = merge_rift_entries(&pe_unfolded, &cli_rift);
            let expected =
                fold_target_to_source_rift_for_decompressor(source.len(), &summed_unfolded);
            let final_rift = build_pe_copy_rift_with_cli_rift(&source, &preprocess, &cli_rift);

            assert_eq!(
                final_rift, expected,
                "{case}: final managed rift must sum PE and CLI maps before LZX folding"
            );
            assert!(
                final_rift
                    .entries
                    .windows(2)
                    .all(|window| window[0].source <= window[1].source),
                "{case}: final managed rift should be sorted in decompressor domain"
            );

            if !cli_rift.entries.is_empty() && final_rift != pe_only {
                cases_changed_by_cli_rift += 1;
            }
        }

        assert!(
            cases_with_target_metadata > 0,
            "managed corpus should include at least one classic CLI metadata case"
        );
        assert!(
            cases_changed_by_cli_rift > 0,
            "at least one managed final rift should differ from the PE-only rift"
        );
    }

    #[test]
    fn snapshot_smallest_fixture() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "amd64_microsoft-windows-core_31bf3856ad364e35_10.0.26100.1_none_a943f5e781a44c5c.manifest",
            ),
        )
        .unwrap();
        let base = base_manifest();
        let pa30 = strip_dcm(&data);
        let output = apply(&base, pa30).unwrap();
        let text = std::str::from_utf8(&output).unwrap();
        insta::assert_snapshot!("BOOTSTRAP_smallest_manifest", text);
    }

    #[test]
    fn debug_wow64_divergence() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "wow64_microsoft-windows-o..euapcommonproxystub_31bf3856ad364e35_10.0.26100.7309_none_38de5e2364a9fd20.manifest",
            ),
        ).unwrap();
        let golden_path = PathBuf::from(FIXTURES_DIR).join("wow64_golden.xml");
        if !golden_path.exists() {
            eprintln!("SKIP: no golden file");
            return;
        }
        let golden = std::fs::read(&golden_path).unwrap();
        let base = base_manifest();
        let pa30 = strip_dcm(&data);
        let parsed = parse(pa30).unwrap();
        let (partial, err) = crate::lzx::decompress_partial(
            &base,
            &parsed.patch_data,
            parsed.header.target_size as usize,
        );

        if let Some(e) = &err {
            eprintln!("Decompression error after {} bytes: {e}", partial.len());
        }

        let compare_len = partial.len().min(golden.len());
        let mut first_diff = None;
        for i in 0..compare_len {
            if partial[i] != golden[i] {
                first_diff = Some(i);
                break;
            }
        }

        if let Some(pos) = first_diff {
            eprintln!(
                "wow64 diverges at byte {pos} of {compare_len} -- known issue, see notes/blockers.md"
            );
        } else if err.is_some() {
            eprintln!("Partial output ({compare_len} bytes) matches golden");
        } else {
            assert_eq!(partial.len(), golden.len(), "size mismatch with golden");
        }
    }

    #[test]
    fn roundtrip_simple() {
        let reference =
            b"Hello, this is a reference buffer with some repeated content. Hello again!";
        let target = b"Hello, this is a modified buffer with some repeated content. Goodbye!";

        let delta = create(reference, target).unwrap();
        assert!(delta.starts_with(b"PA30"));

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target, "round-trip failed");
    }

    #[test]
    fn roundtrip_pa31() {
        let reference =
            b"Hello, this is a reference buffer with some repeated content. Hello again!";
        let target = b"Hello, this is a modified buffer with some repeated content. Goodbye!";

        let delta = CreateOptions::new()
            .version(FormatVersion::PA31)
            .execute(reference, target)
            .unwrap();
        assert!(delta.starts_with(b"PA31"));

        let header = parse_header(&delta).unwrap();
        assert_eq!(header.version, FormatVersion::PA31);
        assert!(header.pa31_extra.is_some());

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target);
    }

    #[test]
    fn roundtrip_bsdiff_simple() {
        let reference =
            b"Hello, this is a reference buffer with some repeated content. Hello again!";
        let target = b"Hello, this is a modified buffer with some repeated content. Goodbye!";

        let delta = CreateOptions::new()
            .codec(Codec::BsDiff)
            .execute(reference, target)
            .unwrap();
        assert!(delta.starts_with(b"PA30"));

        let header = parse_header(&delta).unwrap();
        assert_eq!(header.flags & 0x100, 0x100);

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target);
    }

    #[test]
    fn roundtrip_bsdiff_empty_target() {
        let reference = b"some reference data here";
        let delta = CreateOptions::new()
            .codec(Codec::BsDiff)
            .execute(reference, b"")
            .unwrap();
        let recovered = apply(reference, &delta).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn roundtrip_bsdiff_with_hash() {
        let reference = b"reference for bsdiff hash test";
        let target = b"target for bsdiff hash test with integrity checking";

        let delta = CreateOptions::new()
            .codec(Codec::BsDiff)
            .hash_algorithm(HASH_ALG_SHA256)
            .execute(reference, target)
            .unwrap();

        let header = parse_header(&delta).unwrap();
        assert_eq!(header.hash_alg_id, HASH_ALG_SHA256 as i32);
        assert_eq!(header.flags & 0x100, 0x100);

        let header2 = parse_header(&delta).unwrap();
        assert_eq!(header2.target_size, target.len() as i64);
        assert_eq!(header2.target_hash.len(), 32);

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target);
    }

    #[test]
    fn roundtrip_identical() {
        let data = b"The reference and target are the same.";
        let delta = create(data, data).unwrap();
        let recovered = apply(data, &delta).unwrap();
        assert_eq!(recovered, data.as_slice());
    }

    #[test]
    fn roundtrip_empty_target() {
        let reference = b"some reference data";
        let delta = create(reference, b"").unwrap();
        let recovered = apply(reference, &delta).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn preprocess_buffer_roundtrip() {
        use crate::lzx::rift::{RiftEntry, RiftTable};
        let rift = RiftTable {
            entries: vec![
                RiftEntry {
                    source: 0,
                    target: 0,
                },
                RiftEntry {
                    source: 0x1000,
                    target: 0x1200,
                },
            ],
        };
        let empty_rift = RiftTable { entries: vec![] };
        let buf = preprocess::build_pe_preprocess(
            0x140000000,
            0xCAFEBABE,
            0x12345678,
            &rift,
            &empty_rift,
        );
        let parsed = preprocess::parse_pe_preprocess(&buf).unwrap();
        assert_eq!(parsed.target_info.image_base, 0x140000000);
        assert_eq!(parsed.target_info.time_date_stamp, 0x12345678);
        assert_eq!(
            parsed.target_info.target_rva_to_file_offset.entries.len(),
            2
        );
        assert_eq!(
            parsed.target_info.target_rva_to_file_offset.entries[0].source,
            0
        );
        assert_eq!(
            parsed.target_info.target_rva_to_file_offset.entries[0].target,
            0
        );
        assert_eq!(
            parsed.target_info.target_rva_to_file_offset.entries[1].source,
            0x1000
        );
        assert_eq!(
            parsed.target_info.target_rva_to_file_offset.entries[1].target,
            0x1200
        );
        assert!(parsed.preprocess_rift.entries.is_empty());
    }

    #[test]
    fn roundtrip_pe_cmd_to_cmd_patched() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let src = delta_source("cmd.exe");
        let tgt = delta_source("cmd_patched.exe");
        let delta = CreateOptions::new()
            .file_type(FileType::Auto)
            .execute(&src, &tgt)
            .unwrap();
        let header = parse_header(&delta).unwrap();
        assert_eq!(header.file_type, 8, "should detect AMD64");
        let recovered = apply(&src, &delta).unwrap();
        assert_eq!(recovered.len(), tgt.len());
        assert_eq!(recovered, tgt);
    }

    #[test]
    fn roundtrip_pe_advapi32() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let src = delta_source("advapi32_old.dll");
        let tgt = delta_source("advapi32_new.dll");
        let delta = CreateOptions::new()
            .file_type(FileType::Auto)
            .execute(&src, &tgt)
            .unwrap();
        let header = parse_header(&delta).unwrap();
        assert_eq!(header.file_type, 8);
        let recovered = apply(&src, &delta).unwrap();
        assert_eq!(recovered.len(), tgt.len());
        assert_eq!(recovered, tgt);
    }

    #[test]
    fn roundtrip_with_md5() {
        let reference = b"reference data for hash test";
        let target = b"target data that should be integrity-checked with MD5";

        let delta = CreateOptions::new()
            .hash_algorithm(HASH_ALG_MD5)
            .execute(reference, target)
            .unwrap();

        let header = parse_header(&delta).unwrap();
        assert_eq!(header.hash_alg_id, HASH_ALG_MD5 as i32);
        assert_eq!(header.target_hash.len(), 16);

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target);
    }

    #[test]
    fn roundtrip_with_sha256() {
        let reference = b"reference data for hash test";
        let target = b"target data that should be integrity-checked with SHA256";

        let delta = CreateOptions::new()
            .hash_algorithm(HASH_ALG_SHA256)
            .execute(reference, target)
            .unwrap();

        let header = parse_header(&delta).unwrap();
        assert_eq!(header.hash_alg_id, HASH_ALG_SHA256 as i32);
        assert_eq!(header.target_hash.len(), 32);

        let recovered = apply(reference, &delta).unwrap();
        assert_eq!(recovered, target);
    }

    #[test]
    fn roundtrip_all_fixtures() {
        let base = base_manifest();
        let mut failures = Vec::new();
        for path in fixture_paths() {
            let data = std::fs::read(&path).unwrap();
            let pa30 = strip_dcm(&data);
            let target = apply(&base, pa30).unwrap();

            let fname = path.file_name().unwrap().to_str().unwrap().to_string();
            if target.len() > 500_000 {
                continue;
            }
            match create(&base, &target) {
                Ok(our_delta) => match apply(&base, &our_delta) {
                    Ok(recovered) => {
                        if recovered != target {
                            failures.push(format!("{fname}: content mismatch"));
                        }
                    }
                    Err(e) => failures.push(format!("{fname}: decode error: {e}")),
                },
                Err(e) => failures.push(format!("{fname}: encode error: {e}")),
            }
        }
        assert!(
            failures.is_empty(),
            "round-trip failures:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn decoder_matches_msdelta_dll() {
        use md5::{Digest, Md5};
        let golden_hashes: &[(&str, &str)] = &[
            ("65|", "05CE391BCD42CC29C917F242AF7EEFC8"),
            ("249|", "625E5A94109DEC39C60506B26F377CAF"),
            ("355|", "91FC84854C00CDB72644457E20D96CC7"),
            ("696|", "0260B236B57AF816BE98A50B2A5AACEE"),
            ("2852|", "906500830BF571878E536274CC1CE756"),
            ("9292|", "5F8671540358C1B95B2AD263BFAB7008"),
            ("175668|", "672F3A6D63609E3830089EB7763C31B7"),
        ];

        let base = base_manifest();
        let mut failures = Vec::new();

        for path in fixture_paths() {
            let data = std::fs::read(&path).unwrap();
            let pa30 = strip_dcm(&data);
            let output = apply(&base, pa30).unwrap();

            // digest 0.11's output array no longer implements UpperHex.
            let hash: String = Md5::digest(&output)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect();
            let file_size = data.len();
            let key = format!("{file_size}|");

            if let Some(&(_, expected_md5)) = golden_hashes.iter().find(|(k, _)| *k == key) {
                if hash != expected_md5 {
                    failures.push(format!(
                        "{}: MD5 mismatch: ours={hash} msdelta={}",
                        path.file_name().unwrap().to_str().unwrap(),
                        expected_md5
                    ));
                }
            }
        }

        assert!(
            failures.is_empty(),
            "decoder output differs from msdelta.dll:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn reverse_delta_roundtrip() {
        let reference = b"Hello, this is a reference buffer with content.";
        let target = b"Hello, this is a modified buffer with new content!";

        let (decoded_target, reverse_delta) =
            apply_get_reverse(reference, &create(reference, target).unwrap()).unwrap();
        assert_eq!(decoded_target, target);

        let recovered_reference = apply(target, &reverse_delta).unwrap();
        assert_eq!(recovered_reference, reference.as_slice());
    }

    #[test]
    fn get_info_basic() {
        let data = std::fs::read(
            PathBuf::from(FIXTURES_DIR).join(
                "amd64_microsoft-windows-core_31bf3856ad364e35_10.0.26100.1_none_a943f5e781a44c5c.manifest",
            ),
        ).unwrap();
        let pa30 = strip_dcm(&data);
        let info = get_info(pa30).unwrap();
        assert_eq!(info.target_size, 415);
        assert_eq!(info.file_type, 1);
    }

    #[test]
    fn signature_md5() {
        let data = b"Hello, World!";
        let sig = get_signature(data, HASH_ALG_MD5).unwrap();
        assert_eq!(sig.alg_id, HASH_ALG_MD5);
        assert_eq!(sig.hash.len(), 16); // MD5 = 128 bits
    }

    #[test]
    fn signature_sha256() {
        let data = b"Hello, World!";
        let sig = get_signature(data, HASH_ALG_SHA256).unwrap();
        assert_eq!(sig.alg_id, HASH_ALG_SHA256);
        assert_eq!(sig.hash.len(), 32); // SHA-256 = 256 bits
    }

    #[test]
    fn detect_pa19() {
        // PA19 with enough bytes for the header parser
        let mut data = b"PA19".to_vec();
        data.extend_from_slice(&[0u8; 28]); // pad for header fields
        match parse_header(&data) {
            Ok(h) => assert_eq!(h.version, FormatVersion::PA19),
            Err(e) => panic!("PA19 parse failed: {e}"),
        }
    }

    #[test]
    fn reject_truncated() {
        assert!(matches!(parse_header(b"PA3"), Err(Error::Truncated)));
        assert!(matches!(
            parse_header(b"PA30\x00\x00"),
            Err(Error::Truncated)
        ));
    }

    #[test]
    fn reject_bad_magic() {
        let data = b"XX30\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        assert!(matches!(parse_header(data), Err(Error::BadMagic { .. })));
    }

    #[test]
    fn fuzz_crash_no_panic() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let reference = b"minimal reference buffer for fuzzing";
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("fuzz_crash")
            {
                let data = std::fs::read(&path).unwrap();
                let result = apply(reference, &data);
                assert!(
                    result.is_err(),
                    "malformed input {} should return Err",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn apply_pe_amd64_delta() {
        let dir = PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/deltas"
        ));
        if !dir.exists() {
            return;
        }
        let src = std::fs::read(dir.join("sources/cmd.exe")).unwrap();
        let tgt = std::fs::read(dir.join("sources/cmd_patched.exe")).unwrap();
        let delta = std::fs::read(dir.join("cmd__to__cmd_patched__pe_amd64.pa30")).unwrap();
        let result = apply(&src, &delta).unwrap();
        assert_eq!(result, tgt);
    }

    /// Genuine PE-transform oracle fixtures (gitignored; only present in the
    /// main working tree). Locks in the AMD64 `.pdata` RVA-remap gain and the
    /// cabinet control so the transform pass cannot silently regress.
    #[test]
    fn pe_transform_oracle_fixtures() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures");
        if !dir.join("comctl32.delta").exists() {
            return;
        }

        // Count differing bytes inside the named section of two PE images.
        // Uses the lenient parser: goblin rejects some genuine system images
        // (notably the i386 comctl32 fixture).
        fn section_diff(truth: &[u8], ours: &[u8], section: &str) -> usize {
            let pe = crate::pe::parse::PeInfo::parse_lenient(truth).unwrap();
            let s = pe.sections.iter().find(|s| s.name == section).unwrap();
            let (off, len) = (s.raw_offset as usize, s.raw_size as usize);
            let end = (off + len).min(truth.len()).min(ours.len());
            (off..end).filter(|&i| truth[i] != ours[i]).count()
        }

        // cabinet: near-identical control -- must stay byte-exact.
        let cab_old = std::fs::read(dir.join("cabinet_old.dll")).unwrap();
        let cab_delta = std::fs::read(dir.join("cabinet.delta")).unwrap();
        let cab_new = std::fs::read(dir.join("cabinet_new.dll")).unwrap();
        let cab_out = apply(&cab_old, &cab_delta).unwrap();
        assert_eq!(cab_out, cab_new, "cabinet control regressed");

        // comctl32 amd64: BYTE-EXACT. The amd64 T(source) architecture --
        // DisasmX64 (RIP-relative disp32 / rel32) and PdataX64 (RUNTIME_FUNCTION
        // RVA fields) run as SOURCE transforms before the LZX copy stage, exactly
        // as genuine PreProcessPEForApply does -- so both copied and literal-
        // provided bytes land the transformed value. 644585 -> 0.
        let old = std::fs::read(dir.join("comctl32_old.dll")).unwrap();
        let delta = std::fs::read(dir.join("comctl32.delta")).unwrap();
        let truth = std::fs::read(dir.join("comctl32_new.dll")).unwrap();
        let out = apply(&old, &delta).unwrap();
        assert_eq!(out.len(), truth.len(), "comctl32 length");
        assert_eq!(out, truth, "comctl32 amd64 not byte-exact");

        // comctl32 i386 (file_type 2): the target-file-offset rift composition
        // (section boundaries + intra-section preprocess breakpoints) relays the
        // tail sections so .idata/.didat/.rsrc reconstruct byte-exactly and .data
        // nearly so. The residual lives in .text (relative CALL/JMP displacement
        // rewrites) and .reloc (relocation-table regeneration), neither of which
        // is implemented yet -- those need the per-byte transform marker map.
        let x86_old = match std::fs::read(dir.join("comctl32x86_old.dll")) {
            Ok(d) => d,
            Err(_) => return,
        };
        let x86_delta = std::fs::read(dir.join("comctl32x86.delta")).unwrap();
        let x86_truth = std::fs::read(dir.join("comctl32x86_new.dll")).unwrap();
        let x86_out = apply(&x86_old, &x86_delta).unwrap();
        assert_eq!(x86_out.len(), x86_truth.len(), "comctl32 x86 length");
        // Locked at 0: copy placement is exact for these directories.
        assert_eq!(
            section_diff(&x86_truth, &x86_out, ".idata"),
            0,
            "comctl32 x86 .idata regressed (was 0)"
        );
        assert_eq!(
            section_diff(&x86_truth, &x86_out, ".didat"),
            0,
            "comctl32 x86 .didat regressed (was 0)"
        );
        assert_eq!(
            section_diff(&x86_truth, &x86_out, ".rsrc"),
            0,
            "comctl32 x86 .rsrc regressed (was 0)"
        );
        assert!(
            section_diff(&x86_truth, &x86_out, ".data") <= 5,
            "comctl32 x86 .data regressed (was 5, pre-rift 764)"
        );
        // The full i386 transform family (T(source): relative calls/jmps,
        // relocation operand rewrite + .reloc block rebuild, MarkNonExe gate,
        // export-table RVA mapping) reconstructs comctl32 x86 BYTE-EXACTLY --
        // 644585 total diffs pre-campaign -> 0.
        assert_eq!(x86_out, x86_truth, "comctl32 x86 not byte-exact");
    }

    /// Per-section diff report for the genuine PE fixtures via the full
    /// `apply()` path. A progress harness for the remaining transforms
    /// (notably the i386 .reloc block rebuild). Ignored (needs the gitignored
    /// fixtures); run with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn pe_fixture_section_report() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures");
        if !dir.join("comctl32x86.delta").exists() {
            eprintln!("pe fixtures absent; skipping");
            return;
        }
        let report = |name: &str, old: &str, delta: &str, truth: &str| {
            let o = std::fs::read(dir.join(old)).unwrap();
            let d = std::fs::read(dir.join(delta)).unwrap();
            let t = std::fs::read(dir.join(truth)).unwrap();
            let out = apply(&o, &d).unwrap();
            let pe = crate::pe::parse::PeInfo::parse_lenient(&t).unwrap();
            let total: usize = (0..out.len().min(t.len()))
                .filter(|&i| out[i] != t[i])
                .count();
            eprintln!("{name}: total diff = {total}");
            for s in &pe.sections {
                let (a, len) = (s.raw_offset as usize, s.raw_size as usize);
                let end = (a + len).min(t.len()).min(out.len());
                let n = (a..end).filter(|&i| out[i] != t[i]).count();
                if n > 0 {
                    eprintln!("  {:<8} diff = {n}", s.name);
                }
            }
        };
        report(
            "comctl32 x86",
            "comctl32x86_old.dll",
            "comctl32x86.delta",
            "comctl32x86_new.dll",
        );
        report(
            "comctl32 amd64",
            "comctl32_old.dll",
            "comctl32.delta",
            "comctl32_new.dll",
        );
    }

    /// T(source) oracle: reconstruct genuine's transformed source by inverting
    /// the delta's copy ops against the known target (truth), then diff our
    /// `build_transformed_source` against it BY SOURCE OFFSET + SECTION. This
    /// isolates source-transform bugs from decode/copy/literal noise -- the
    /// instrument for driving the remaining transforms to byte-exact. Ignored
    /// (needs gitignored fixtures); run with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn tsource_oracle() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures");
        if !dir.join("comctl32x86.delta").exists() {
            eprintln!("pe fixtures absent; skipping");
            return;
        }
        // FIX=<matrix-fixture-dirname> runs the oracle on a coverage-matrix
        // fixture (base.bin/forward.delta/truth.bin) instead of comctl32.
        if let Ok(fix) = std::env::var("FIX") {
            let fd = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("notes/pe-fixtures-matrix")
                .join(&fix);
            return run_tsource_oracle(
                &fix,
                std::fs::read(fd.join("base.bin")).unwrap(),
                std::fs::read(fd.join("forward.delta")).unwrap(),
                std::fs::read(fd.join("truth.bin")).unwrap(),
            );
        }
        let check = |label: &str, oldf: &str, deltaf: &str, truthf: &str| {
            let old = std::fs::read(dir.join(oldf)).unwrap();
            let delta_raw = std::fs::read(dir.join(deltaf)).unwrap();
            let truth = std::fs::read(dir.join(truthf)).unwrap();
            run_tsource_oracle(label, old, delta_raw, truth);
        };
        check(
            "comctl32 x86",
            "comctl32x86_old.dll",
            "comctl32x86.delta",
            "comctl32x86_new.dll",
        );
    }

    fn run_tsource_oracle(label: &str, old: Vec<u8>, delta_raw: Vec<u8>, truth: Vec<u8>) {
        {
            let parsed = parse(&delta_raw).unwrap();
            let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
            let combined = build_pe_copy_rift(&old, &pp);
            if std::env::var("RIFTDUMP").is_ok() {
                let spe0 = crate::pe::parse::PeInfo::parse_lenient(&old).unwrap();
                eprintln!(
                    "{label}: src_base={:#x} tgt_base={:#x} rift_entries={} pe_rift={}",
                    spe0.image_base,
                    pp.target_info.image_base,
                    pp.preprocess_rift.entries.len(),
                    pp.target_info.target_rva_to_file_offset.entries.len()
                );
                for e in pp.preprocess_rift.entries.iter().take(12) {
                    eprintln!(
                        "  rift src={:#x} -> tgt={:#x} (off {})",
                        e.source,
                        e.target,
                        e.target - e.source
                    );
                }
            }

            // Copy-source map from a decode (offsets are content-independent).
            let mut zsrc = old.clone();
            crate::pe::transform::zero_pe_checksum(&mut zsrc);
            let (_out, copy_src) = crate::lzx::decompress_with_copy_source(
                &zsrc,
                &parsed.patch_data,
                parsed.header.target_size as usize,
                Some(&combined),
            )
            .unwrap();

            // observed_Tsrc[s] = truth[o] for every output byte o that copied
            // reference offset s. This is genuine's T(source) at copied offsets.
            let mut observed: Vec<Option<u8>> = vec![None; old.len()];
            for (o, &s) in copy_src.iter().enumerate() {
                if s >= 0 && (s as usize) < observed.len() && o < truth.len() {
                    observed[s as usize] = Some(truth[o]);
                }
            }

            // Our T(source).
            let mut mine = old.clone();
            crate::pe::transform::zero_pe_checksum(&mut mine);
            let spe = crate::pe::parse::PeInfo::parse_lenient(&mine).unwrap();
            crate::pe::transform::build_transformed_source(
                &mut mine,
                &spe,
                &pp.preprocess_rift,
                parsed.header.flags as u64,
                pp.target_info.image_base,
                pp.target_info.time_date_stamp,
            );

            let sec_of = |fo: usize| -> String {
                spe.sections
                    .iter()
                    .find(|s| {
                        fo >= s.raw_offset as usize && fo < (s.raw_offset + s.raw_size) as usize
                    })
                    .map(|s| s.name.clone())
                    .unwrap_or_else(|| "<hdr/gap>".into())
            };
            let mut by_sec = std::collections::BTreeMap::<String, usize>::new();
            let mut covered = 0usize;
            let mut shown = 0usize;
            for (s, obs) in observed.iter().enumerate() {
                let Some(t) = obs else { continue };
                covered += 1;
                if mine[s] != *t {
                    let sec = sec_of(s);
                    *by_sec.entry(sec.clone()).or_default() += 1;
                    let want = std::env::var("SECFILTER").unwrap_or_else(|_| ".text".into());
                    if shown < 14 && sec == want {
                        let w = |buf: &[u8]| -> String {
                            (s.saturating_sub(6)..(s + 6).min(buf.len()))
                                .map(|k| format!("{:02x}", buf[k]))
                                .collect::<Vec<_>>()
                                .join(" ")
                        };
                        let g: Vec<u8> = (s.saturating_sub(6)..(s + 6).min(old.len()))
                            .map(|k| observed[k].unwrap_or(old[k]))
                            .collect();
                        eprintln!("  TSDIFF fo={s:#x} [{sec}]");
                        eprintln!("    raw    : {}", w(&old));
                        eprintln!(
                            "    genuine: {}",
                            g.iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        );
                        eprintln!("    mine   : {}", w(&mine));
                        shown += 1;
                    }
                }
            }
            let total: usize = by_sec.values().sum();
            eprintln!(
                "{label}: T(source) mismatches = {total} over {covered} copied bytes; by section: {by_sec:?}"
            );
        };
    }

    /// Dump the .reloc block structure of raw source vs genuine truth, to ground
    /// the block-rebuild implementation. Ignored; `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn reloc_structure_dump() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures");
        if !dir.join("comctl32x86.delta").exists() {
            return;
        }
        let old = std::fs::read(dir.join("comctl32x86_old.dll")).unwrap();
        let truth = std::fs::read(dir.join("comctl32x86_new.dll")).unwrap();
        let dump = |label: &str, img: &[u8]| {
            let pe = crate::pe::parse::PeInfo::parse_lenient(img).unwrap();
            let reloc = pe
                .data_directory(DataDirectoryKind::BaseRelocation)
                .unwrap();
            let (rrva, rsize) = (reloc.rva, reloc.size);
            let fo = pe.rva_to_file_offset(rrva).unwrap();
            eprintln!("{label}: reloc rva={rrva:#x} size={rsize:#x} fo={fo:#x}");
            let mut bo = fo;
            let end = fo + rsize as usize;
            let mut blocks = 0;
            while bo + 8 <= end && blocks < 8 {
                let page = u32::from_le_bytes(img[bo..bo + 4].try_into().unwrap());
                let sz = u32::from_le_bytes(img[bo + 4..bo + 8].try_into().unwrap());
                let nent = if sz >= 8 { (sz - 8) / 2 } else { 0 };
                let first: Vec<String> = (0..nent.min(4))
                    .map(|j| {
                        let e = u16::from_le_bytes(
                            img[bo + 8 + j as usize * 2..bo + 8 + j as usize * 2 + 2]
                                .try_into()
                                .unwrap(),
                        );
                        format!("t{}:{:#05x}", e >> 12, e & 0xfff)
                    })
                    .collect();
                eprintln!(
                    "  page={page:#x} size={sz:#x} nent={nent} [{}]",
                    first.join(" ")
                );
                if sz < 8 {
                    break;
                }
                bo += sz as usize;
                blocks += 1;
            }
        };
        dump("raw source", &old);
        dump("genuine truth", &truth);

        // Build our T(source) and compare its .reloc to truth's.
        let delta_raw = std::fs::read(dir.join("comctl32x86.delta")).unwrap();
        let parsed = parse(&delta_raw).unwrap();
        let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
        let mut mine = old.clone();
        crate::pe::transform::zero_pe_checksum(&mut mine);
        let spe = crate::pe::parse::PeInfo::parse_lenient(&mine).unwrap();
        crate::pe::transform::build_transformed_source(
            &mut mine,
            &spe,
            &pp.preprocess_rift,
            parsed.header.flags as u64,
            pp.target_info.image_base,
            pp.target_info.time_date_stamp,
        );
        dump("mine T(source)", &mine);
        // First divergence in .reloc between mine and truth.
        let reloc = spe
            .data_directory(DataDirectoryKind::BaseRelocation)
            .unwrap();
        let (rrva, rsize) = (reloc.rva, reloc.size);
        let mfo = spe.rva_to_file_offset(rrva).unwrap();
        let tpe = crate::pe::parse::PeInfo::parse_lenient(&truth).unwrap();
        let target_reloc = tpe
            .data_directory(DataDirectoryKind::BaseRelocation)
            .unwrap();
        let tfo = tpe.rva_to_file_offset(target_reloc.rva).unwrap();
        for k in 0..(rsize as usize) {
            if mine.get(mfo + k) != truth.get(tfo + k) {
                eprintln!(
                    "first .reloc divergence at block-rel {:#x}: mine={:02x?} truth={:02x?}",
                    k,
                    &mine[mfo + k..mfo + k + 16],
                    &truth[tfo + k..tfo + k + 16]
                );
                break;
            }
        }
    }

    /// Coverage matrix: apply every minted (base, delta, truth) triple in
    /// notes/pe-fixtures-matrix and report per-fixture pass/diff + per-section
    /// breakdown. The systematic breadth check across diverse DLLs/arches.
    /// Ignored (needs the gitignored fixtures); `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn pe_coverage_matrix() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-matrix");
        if !root.exists() {
            eprintln!("matrix fixtures absent; skipping");
            return;
        }
        let mut dirs: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        let mut exact = 0;
        let mut nonzero = 0;
        let mut errored = 0;
        let mut rows: Vec<(String, String)> = Vec::new();
        for d in &dirs {
            let name = d.file_name().unwrap().to_string_lossy().to_string();
            let (base, delta, truth) = (
                std::fs::read(d.join("base.bin")),
                std::fs::read(d.join("forward.delta")),
                std::fs::read(d.join("truth.bin")),
            );
            let (Ok(base), Ok(delta), Ok(truth)) = (base, delta, truth) else {
                continue;
            };
            let (ft, fl) = parse(&delta)
                .map(|p| (p.header.file_type, p.header.flags))
                .unwrap_or((-1, 0));
            match apply_impl(&base, &delta, false) {
                Ok(out) => {
                    let total: usize = (0..out.len().min(truth.len()))
                        .filter(|&i| out[i] != truth[i])
                        .count()
                        + (out.len() as i64 - truth.len() as i64).unsigned_abs() as usize;
                    if total == 0 {
                        exact += 1;
                    } else {
                        nonzero += 1;
                        // per-section breakdown of the worst offenders
                        let secs = crate::pe::parse::PeInfo::parse_lenient(&truth)
                            .map(|pe| {
                                let mut v: Vec<(String, usize)> = pe
                                    .sections
                                    .iter()
                                    .map(|s| {
                                        let a = s.raw_offset as usize;
                                        let e = (a + s.raw_size as usize)
                                            .min(truth.len())
                                            .min(out.len());
                                        let n = (a..e).filter(|&i| out[i] != truth[i]).count();
                                        (s.name.clone(), n)
                                    })
                                    .filter(|(_, n)| *n > 0)
                                    .collect();
                                v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
                                v.iter()
                                    .take(4)
                                    .map(|(s, n)| format!("{s}:{n}"))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default();
                        rows.push((
                            name.clone(),
                            format!("ft={ft} fl={fl:#x} DIFF={total} [{secs}]"),
                        ));
                    }
                }
                Err(e) => {
                    errored += 1;
                    rows.push((name.clone(), format!("ft={ft} fl={fl:#x} ERR={e}")));
                }
            }
        }
        eprintln!("\n=== PE COVERAGE MATRIX ({} fixtures) ===", dirs.len());
        for (n, info) in &rows {
            eprintln!("  {n:<60} {info}");
        }
        eprintln!(
            "\nSUMMARY: byte-exact={exact}  diff={nonzero}  errored={errored}  total={}",
            dirs.len()
        );
    }

    /// Rift-composition corpus: validate `build_pe_copy_rift` against genuine
    /// dpx's composed copy rift dumped by the lab harness (notes/lab/rifts/<fix>.rift,
    /// gitignored). Each line is `target_fo,source_fo` (hex, possibly negative as
    /// 0xffff.. unsigned). We compare our composed rift (with the ref_len shift
    /// removed) to genuine's, ignoring only the i64::MIN/MAX wrap sentinels.
    /// This exercises the multiply/reverse composition across every minted
    /// topology (4..304 entries). Ignored; needs the gitignored dumps.
    #[test]
    #[ignore]
    fn rift_corpus() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-matrix");
        let rifts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/lab/rifts");
        if !rifts.exists() {
            eprintln!("rift dumps absent; skipping");
            return;
        }
        // A value within this of i64::MIN/MAX is a wrap sentinel, not a real entry.
        let is_sentinel = |v: i64| !(-0x7000_0000_0000_0000..=0x7000_0000_0000_0000).contains(&v);
        let parse_hex = |s: &str| -> i64 {
            u64::from_str_radix(s.trim(), 16)
                .map(|u| u as i64)
                .unwrap_or(0)
        };
        let mut pass = 0;
        let mut fail = 0;
        let mut rows: Vec<String> = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(&rifts)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "rift"))
            .collect();
        entries.sort();
        for rp in &entries {
            let fix = rp.file_stem().unwrap().to_string_lossy().to_string();
            let d = root.join(&fix);
            let (Ok(base), Ok(delta)) = (
                std::fs::read(d.join("base.bin")),
                std::fs::read(d.join("forward.delta")),
            ) else {
                continue;
            };
            let Ok(parsed) = parse(&delta) else { continue };
            if parsed.preprocess.is_empty() {
                continue;
            }
            let Ok(pp) = parse_pe_preprocess(&parsed.preprocess) else {
                continue;
            };
            // Managed (.NET) images carry a CLI-metadata rift contribution we do
            // not implement (apply_impl rejects them up front); their composed
            // rift legitimately differs, so they are out of scope here.
            if pp.has_managed_cli_state() {
                continue;
            }
            let reflen = base.len() as i64;
            let ours = build_pe_copy_rift(&base, &pp);

            // Genuine (target_fo, source_fo) set, sentinels dropped.
            let mut want: Vec<(i64, i64)> = std::fs::read_to_string(rp)
                .unwrap()
                .lines()
                .filter_map(|l| l.split_once(','))
                .map(|(a, b)| (parse_hex(a), parse_hex(b)))
                .filter(|&(t, s)| !is_sentinel(t) && !is_sentinel(s))
                .collect();
            want.sort();
            // Ours, ref_len removed, sentinels dropped.
            let mut got: Vec<(i64, i64)> = ours
                .entries
                .iter()
                .map(|e| (e.source.wrapping_sub(reflen), e.target))
                .filter(|&(t, s)| !is_sentinel(t) && !is_sentinel(s))
                .collect();
            got.sort();
            got.dedup();
            want.dedup();
            if got == want {
                pass += 1;
            } else {
                fail += 1;
                let only_want: Vec<_> = want.iter().filter(|e| !got.contains(e)).take(4).collect();
                let only_got: Vec<_> = got.iter().filter(|e| !want.contains(e)).take(4).collect();
                rows.push(format!(
                    "{fix}: genuine={} ours={} | missing={:x?} extra={:x?}",
                    want.len(),
                    got.len(),
                    only_want,
                    only_got
                ));
            }
        }
        eprintln!("\n=== RIFT CORPUS ===");
        for r in &rows {
            eprintln!("  {r}");
        }
        eprintln!("\nrift corpus: {pass} match / {fail} differ");
        assert_eq!(
            fail, 0,
            "rift composition diverges from genuine on {fail} fixtures"
        );
    }

    /// Large-scale bulk corpus: apply every minted (base, delta) pair in
    /// notes/pe-fixtures-bulk and verify the output SHA-256 against the genuine
    /// truth hash recorded in manifest.csv (fixid,truth_sha256,base_len). Ships
    /// only base+delta+hash (no truth.bin) to keep the corpus transferable, so it
    /// scales to hundreds of diverse WinSxS version-pair fixtures. Reports
    /// byte-exact / mismatch / managed-rejected / errored. Ignored; needs the
    /// gitignored corpus. `cargo test --release --lib bulk_corpus -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn bulk_corpus() {
        use digest::Digest;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-bulk");
        let manifest = root.join("manifest.csv");
        if !manifest.exists() {
            eprintln!("bulk corpus absent; skipping");
            return;
        }
        let txt = std::fs::read_to_string(&manifest).unwrap();
        let (mut exact, mut mismatch, mut managed, mut errored, mut total) = (0, 0, 0, 0, 0);
        let mut bad: Vec<String> = Vec::new();
        for line in txt.lines() {
            let mut it = line.split(',');
            let (Some(fid), Some(sha)) = (it.next(), it.next()) else {
                continue;
            };
            let d = root.join(fid);
            let (Ok(base), Ok(delta)) = (
                std::fs::read(d.join("base.bin")),
                std::fs::read(d.join("forward.delta")),
            ) else {
                continue;
            };
            total += 1;
            match apply_impl(&base, &delta, false) {
                Ok(out) => {
                    let mut h = sha2::Sha256::new();
                    h.update(&out);
                    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    if got == sha {
                        exact += 1;
                    } else {
                        mismatch += 1;
                        let (ft, fl) = parse(&delta)
                            .map(|p| (p.header.file_type, p.header.flags))
                            .unwrap_or((-1, 0));
                        let arch = fid.split("__").next().unwrap_or("?");
                        bad.push(format!("{arch} ft={ft} fl={fl:#x} {fid}"));
                    }
                }
                Err(Error::Unsupported(_)) => managed += 1,
                Err(e) => {
                    errored += 1;
                    if bad.len() < 25 {
                        bad.push(format!("{fid} ERR={e}"));
                    }
                }
            }
        }
        eprintln!("\n=== BULK CORPUS ({total} fixtures) ===");
        for b in &bad {
            eprintln!("  FAIL {b}");
        }
        eprintln!(
            "byte-exact={exact}  mismatch={mismatch}  managed-rejected={managed}  errored={errored}  total={total}"
        );
        // Exploratory breadth corpus (randomly minted, regenerable, gitignored):
        // a generous floor catches a catastrophic decode regression without
        // red-failing on the known long-tail edges (drivers, codecs, .NET
        // satellites). The curated matrix / 377 RAW / rift corpora are the strict
        // regression gates.
        assert!(
            total == 0 || exact * 100 >= total * 80,
            "bulk byte-exact rate {exact}/{total} fell below 80%"
        );
    }

    /// Encode oracle: for every bulk fixture whose genuine delta we decode
    /// byte-exact, reconstruct the genuine target, run OUR `create`, and compare
    /// our delta to the genuine msdelta delta. This turns "encode = self-
    /// consistency" into "encode measured against N genuine msdelta deltas" --
    /// the native ground truth is the captured `forward.delta`, no Windows
    /// needed. Reports byte-exact-vs-genuine, decodes-back-correct (our delta is
    /// at least valid), wrong (our delta misreconstructs -- an encoder bug),
    /// create-failed, and the flag / file-type / size gap that the gap-closing
    /// work must attack. Ignored; needs the gitignored corpus.
    /// `cargo test --release --lib encode_oracle -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn encode_oracle() {
        use digest::Digest;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-bulk");
        let manifest = root.join("manifest.csv");
        if !manifest.exists() {
            eprintln!("bulk corpus absent; skipping");
            return;
        }
        let txt = std::fs::read_to_string(&manifest).unwrap();
        let (mut byte_exact, mut correct, mut wrong, mut failed, mut total) =
            (0u32, 0u32, 0u32, 0u32, 0u32);
        let (mut ft_match, mut flag_match) = (0u32, 0u32);
        let (mut size_ours, mut size_genuine) = (0u64, 0u64);
        let mut examples: Vec<String> = Vec::new();
        let mut wrong_names: Vec<String> = Vec::new();
        for line in txt.lines() {
            let mut it = line.split(',');
            let (Some(fid), Some(sha)) = (it.next(), it.next()) else {
                continue;
            };
            let d = root.join(fid);
            let (Ok(base), Ok(genuine)) = (
                std::fs::read(d.join("base.bin")),
                std::fs::read(d.join("forward.delta")),
            ) else {
                continue;
            };
            // Only fixtures we decode byte-exact give a trustworthy genuine target.
            let Ok(target) = apply_impl(&base, &genuine, false) else {
                continue;
            };
            let mut h = sha2::Sha256::new();
            h.update(&target);
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            if got != sha {
                continue;
            }
            total += 1;
            // Engage the PE encoder (Auto), not the RAW default of `create()`.
            let ours = match crate::pa30::encode::CreateOptions::new()
                .file_type(crate::pa30::encode::FileType::Auto)
                .execute(&base, &target)
            {
                Ok(d) => d,
                Err(_) => {
                    failed += 1;
                    continue;
                }
            };
            size_ours += ours.len() as u64;
            size_genuine += genuine.len() as u64;
            let (g_ft, g_fl) = parse(&genuine)
                .map(|p| (p.header.file_type, p.header.flags))
                .unwrap_or((-1, 0));
            let (o_ft, o_fl) = parse(&ours)
                .map(|p| (p.header.file_type, p.header.flags))
                .unwrap_or((-2, 0));
            if o_ft == g_ft {
                ft_match += 1;
            }
            if o_fl == g_fl {
                flag_match += 1;
            }
            if ours == genuine {
                byte_exact += 1;
            } else {
                let reconstructs =
                    matches!(apply_impl(&base, &ours, false), Ok(back) if back == target);
                if reconstructs {
                    correct += 1;
                    if examples.len() < 20 {
                        let arch = fid.split("__").next().unwrap_or("?");
                        examples.push(format!(
                            "{arch} genuine[ft={g_ft} fl={g_fl:#x} {}B] ours[ft={o_ft} fl={o_fl:#x} {}B] {fid}",
                            genuine.len(),
                            ours.len()
                        ));
                    }
                } else {
                    wrong += 1;
                    let arch = fid.split("__").next().unwrap_or("?");
                    wrong_names.push(format!(
                        "{arch} genuine[ft={g_ft} fl={g_fl:#x} {}B] ours[ft={o_ft} fl={o_fl:#x} {}B] {fid}",
                        genuine.len(),
                        ours.len()
                    ));
                }
            }
        }
        eprintln!("\n=== ENCODE ORACLE ({total} reconstructable fixtures) ===");
        for w in &wrong_names {
            eprintln!("  WRONG {w}");
        }
        for e in &examples {
            eprintln!("  DIFF {e}");
        }
        eprintln!(
            "byte-exact-vs-genuine={byte_exact}  decodes-back-correct={correct}  wrong(encoder bug)={wrong}  create-failed={failed}"
        );
        eprintln!("same-file_type={ft_match}/{total}  same-flags={flag_match}/{total}");
        if total > 0 {
            eprintln!(
                "our bytes={size_ours}  genuine bytes={size_genuine}  size ratio={:.2}x",
                size_ours as f64 / size_genuine.max(1) as f64
            );
        }
    }

    /// Byte-diff probe for one bulk fixture: reconstruct the genuine target, run
    /// OUR create(Auto), and pinpoint where decode(ours) first diverges from the
    /// target (root-causes a `wrong` case) and where OUR delta first diverges
    /// from the genuine delta (maps the byte-exact gap). `FIX=<fid>`; defaults to
    /// the first bulk fixture. Ignored.
    /// `FIX=amd64__..._certadm.dll__112 cargo test --release --lib encode_byte_diff -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn encode_byte_diff() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-bulk");
        if !root.join("manifest.csv").exists() {
            eprintln!("bulk corpus absent; skipping");
            return;
        }
        let fid = std::env::var("FIX").unwrap_or_else(|_| {
            std::fs::read_to_string(root.join("manifest.csv"))
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .split(',')
                .next()
                .unwrap()
                .to_string()
        });
        let d = root.join(&fid);
        let base = std::fs::read(d.join("base.bin")).unwrap();
        let genuine = std::fs::read(d.join("forward.delta")).unwrap();
        let target = apply_impl(&base, &genuine, false).expect("decode genuine");
        let ours = crate::pa30::encode::CreateOptions::new()
            .file_type(crate::pa30::encode::FileType::Auto)
            .execute(&base, &target)
            .expect("our create");

        eprintln!("\n=== BYTE DIFF {fid} ===");
        eprintln!(
            "target={}B  genuine_delta={}B  our_delta={}B",
            target.len(),
            genuine.len(),
            ours.len()
        );

        // Where does decode(ours) diverge from target? (root-cause a `wrong` case)
        match apply_impl(&base, &ours, false) {
            Ok(back) if back == target => eprintln!("decode(ours) == target: reconstructs OK"),
            Ok(back) => {
                let first = back.iter().zip(&target).position(|(a, b)| a != b);
                let n = back.iter().zip(&target).filter(|(a, b)| a != b).count();
                eprintln!(
                    "decode(ours) WRONG: len ours={} target={}, {n} diff bytes, first @ {first:?}",
                    back.len(),
                    target.len()
                );
                // Show each diff byte: offset, decoded-vs-target value, and which
                // section it lands in (file-offset domain) -- to name the transform.
                if let Ok(pe) = crate::pe::parse::PeInfo::parse_lenient(&target) {
                    for (off, (a, b)) in back.iter().zip(&target).enumerate() {
                        if a != b {
                            let sec = pe
                                .sections
                                .iter()
                                .find(|s| {
                                    let lo = s.raw_offset as usize;
                                    off >= lo && off < lo + s.raw_size as usize
                                })
                                .map(|s| s.name.as_str())
                                .unwrap_or("<header/gap>");
                            eprintln!("  diff @ {off:#x}: ours={a:#04x} target={b:#04x} in {sec}");
                        }
                    }
                }
            }
            Err(e) => eprintln!("decode(ours) ERR: {e}"),
        }

        // Where does our delta diverge from the genuine delta? (byte-exact gap)
        let first_delta_diff = ours.iter().zip(&genuine).position(|(a, b)| a != b);
        eprintln!("our delta vs genuine: first diff @ {first_delta_diff:?} (12-byte PA30 header, then header fields, preprocess, patch)");
        let lo = first_delta_diff.unwrap_or(12).saturating_sub(4);
        let hx = |b: &[u8]| {
            b.iter()
                .skip(lo)
                .take(24)
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        eprintln!("  genuine[{lo}..]: {}", hx(&genuine));
        eprintln!("  ours   [{lo}..]: {}", hx(&ours));

        let pg = parse(&genuine).unwrap();
        let po = parse(&ours).unwrap();
        let hdr = |p: &crate::pa30::header::ParsedDelta| {
            format!(
                "fts={:#x} ft={:#x} fl={:#x} tsize={} halg={} hash={}B preprocess={}B patch={}B",
                p.header.file_type_set,
                p.header.file_type,
                p.header.flags,
                p.header.target_size,
                p.header.hash_alg_id,
                p.header.target_hash.len(),
                p.preprocess.len(),
                p.patch_data.len(),
            )
        };
        eprintln!("  genuine: {}", hdr(&pg));
        eprintln!("  ours:    {}", hdr(&po));
    }

    /// amd64 ground-truth probe: apply a matrix fixture and dump the final
    /// output-vs-truth byte diffs for one section, with context. Unlike the
    /// tsource_oracle this is NON-circular -- it compares our real apply output
    /// to genuine truth directly, the right instrument for the post-decode amd64
    /// transforms (.pdata/.reloc/RIP-rel). `FIX=<dir> SEC=<.pdata> [N=<count>]`.
    /// Ignored; `cargo test --release --lib amd64_probe -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn amd64_probe() {
        let fix = match std::env::var("FIX") {
            Ok(f) => f,
            Err(_) => {
                eprintln!("set FIX=<matrix dir>");
                return;
            }
        };
        let sec_want = std::env::var("SEC").unwrap_or_else(|_| ".pdata".into());
        let limit: usize = std::env::var("N")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(16);
        // Special case: the comctl32 amd64 fixture lives in notes/pe-fixtures
        // (the cleanest amd64 .pdata-only signal), not the matrix dir.
        let (base, delta, truth) = if fix == "comctl32-amd64" {
            let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures");
            (
                std::fs::read(d.join("comctl32_old.dll")).unwrap(),
                std::fs::read(d.join("comctl32.delta")).unwrap(),
                std::fs::read(d.join("comctl32_new.dll")).unwrap(),
            )
        } else {
            let fd = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("notes/pe-fixtures-matrix")
                .join(&fix);
            if !fd.exists() {
                eprintln!("fixture absent");
                return;
            }
            (
                std::fs::read(fd.join("base.bin")).unwrap(),
                std::fs::read(fd.join("forward.delta")).unwrap(),
                std::fs::read(fd.join("truth.bin")).unwrap(),
            )
        };
        let out = apply_impl(&base, &delta, false).unwrap();
        // DUMP_TSRC=<path>: write OUR build_transformed_source output (T(source))
        // for byte-diff against genuine's dpx-dumped T(source) (lab harness).
        if let Ok(path) = std::env::var("DUMP_TSRC") {
            let parsed = parse(&delta).unwrap();
            let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
            let mut t = base.clone();
            crate::pe::transform::zero_pe_checksum(&mut t);
            let spe = crate::pe::parse::PeInfo::parse_lenient(&t).unwrap();
            // Parse source CLI metadata BEFORE transforms (mirrors apply_impl).
            let source_metadata = if crate::pe::transform::is_managed_pe(&t) {
                crate::pe::cli::metadata::parse_cli_metadata_from_pe(
                    &t,
                    crate::pe::cli::schema::CliSchemaFlavor::Classic,
                )
                .ok()
            } else {
                None
            };
            crate::pe::transform::build_transformed_source(
                &mut t,
                &spe,
                &pp.preprocess_rift,
                parsed.header.flags as u64,
                pp.target_info.image_base,
                pp.target_info.time_date_stamp,
            );
            if let Some(md) = &source_metadata {
                apply_classic_cli_source_transforms(
                    &mut t,
                    &spe,
                    md,
                    &pp.cli_map,
                    &pp.preprocess_rift,
                    parsed.header.flags as u64,
                );
            }
            std::fs::write(&path, &t).unwrap();
            eprintln!("wrote our T(source) to {path} ({} bytes)", t.len());
        }
        // REF_TSRC=<path>: decode against a PROVIDED T(source) (e.g. genuine's
        // lab dump) with OUR copy rift, to isolate T(source) bugs from rift/decode.
        if let Ok(refp) = std::env::var("REF_TSRC") {
            let parsed = parse(&delta).unwrap();
            let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
            let rift = build_pe_copy_rift(&base, &pp);
            let gref = std::fs::read(&refp).unwrap();
            let (dec, csrc) = crate::lzx::decompress_with_copy_source(
                &gref,
                &parsed.patch_data,
                parsed.header.target_size as usize,
                Some(&rift),
            )
            .unwrap();
            let tpe2 = crate::pe::parse::PeInfo::parse_lenient(&truth).unwrap();
            let total = (0..dec.len().min(truth.len()))
                .filter(|&i| dec[i] != truth[i])
                .count();
            let sec = tpe2.sections.iter().find(|s| s.name == ".idata");
            let idata = sec
                .map(|s| {
                    let a = s.raw_offset as usize;
                    let e = (a + s.raw_size as usize).min(truth.len()).min(dec.len());
                    (a..e).filter(|&i| dec[i] != truth[i]).count()
                })
                .unwrap_or(0);
            eprintln!(
                "REF_TSRC decode: total diff={total} .idata={idata} (genuine T(source) + our rift)"
            );
            // For the first few .idata diffs: is it a copy (csrc>=0, reading the
            // wrong source) or a literal (csrc==-1)? gref==genuine T(source).
            if let Some(s) = sec {
                let a = s.raw_offset as usize;
                let e = (a + s.raw_size as usize).min(truth.len()).min(dec.len());
                let mut shown = 0;
                let mut i = a;
                while i < e && shown < 8 {
                    if dec[i] != truth[i] {
                        let cs = csrc[i];
                        let kind = if cs < 0 {
                            "LITERAL".to_string()
                        } else {
                            format!(
                                "copy<-src {cs:#x} grefbyte={:#04x}",
                                gref.get(cs as usize).copied().unwrap_or(0)
                            )
                        };
                        eprintln!(
                            "  .idata fo={i:#x} out={:#04x} truth={:#04x}  {kind}",
                            dec[i], truth[i]
                        );
                        shown += 1;
                        while i < e && dec[i] != truth[i] {
                            i += 1;
                        }
                        continue;
                    }
                    i += 1;
                }
            }
        }
        if std::env::var("RIFTDUMP").is_ok() {
            let parsed = parse(&delta).unwrap();
            let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
            eprintln!(
                "preprocess_rift ({} entries):",
                pp.preprocess_rift.entries.len()
            );
            for e in &pp.preprocess_rift.entries {
                eprintln!(
                    "  src={:#x} -> tgt={:#x} (off {})",
                    e.source,
                    e.target,
                    e.target - e.source
                );
            }
            // Our composed copy rift, with the ref_len shift removed so it is in
            // the same target_fo -> source_fo domain as genuine's dumped rift.
            let reflen = base.len() as i64;
            let composed = build_pe_copy_rift(&base, &pp);
            eprintln!(
                "build_pe_copy_rift ({} entries) [source-ref_len, target]:",
                composed.entries.len()
            );
            for e in &composed.entries {
                eprintln!("  {:x},{:x}", e.source.wrapping_sub(reflen), e.target);
            }
            // FORWARDCHAIN: dump the forward chain (source_fo -> target_fo)
            // io2rva_src . preprocess_rift . pe_rift, as raw (source,target) pairs
            // so the scratch Reverse port can be validated against genuine.
            if std::env::var("FORWARDCHAIN").is_ok() {
                if let Ok(src_pe) = crate::pe::parse::PeInfo::parse_lenient(&base) {
                    let io2rva_src = build_pe_io2rva(&src_pe);
                    eprintln!("io2rva_src ({} entries):", io2rva_src.entries.len());
                    for e in &io2rva_src.entries {
                        eprintln!("  {:x},{:x}", e.source, e.target);
                    }
                    eprintln!(
                        "pe_rift ({} entries):",
                        pp.target_info.target_rva_to_file_offset.entries.len()
                    );
                    for e in &pp.target_info.target_rva_to_file_offset.entries {
                        eprintln!("  {:x},{:x}", e.source, e.target);
                    }
                    let fwd = io2rva_src
                        .multiply(&pp.preprocess_rift)
                        .multiply(&pp.target_info.target_rva_to_file_offset);
                    eprintln!(
                        "forward_chain ({} entries) [source_fo,target_fo]:",
                        fwd.entries.len()
                    );
                    for e in &fwd.entries {
                        eprintln!("  {:x},{:x}", e.source, e.target);
                    }
                }
            }
        }
        let tpe = crate::pe::parse::PeInfo::parse_lenient(&truth).unwrap();
        // SEC=ALL scans the whole buffer (catches header/gap diffs); otherwise a
        // named section's raw range.
        let (a, e) = if sec_want == "ALL" {
            (0usize, out.len().min(truth.len()))
        } else {
            let Some(sec) = tpe.sections.iter().find(|s| s.name == sec_want) else {
                eprintln!("section {sec_want} not found");
                return;
            };
            (
                sec.raw_offset as usize,
                (sec.raw_offset + sec.raw_size) as usize,
            )
        };
        let sec = tpe
            .sections
            .iter()
            .find(|s| s.name == sec_want)
            .unwrap_or(&tpe.sections[0]);
        let n: usize = (a..e.min(out.len()).min(truth.len()))
            .filter(|&i| out[i] != truth[i])
            .count();
        eprintln!(
            "{fix} [{sec_want}] rva={:#x} fo={:#x} size={:#x}: {n} diffs",
            sec.virtual_address, sec.raw_offset, sec.raw_size
        );
        let mut shown = 0usize;
        let mut i = a;
        while i < e.min(out.len()).min(truth.len()) && shown < limit {
            if out[i] != truth[i] {
                let rva = sec.virtual_address as usize + (i - sec.raw_offset as usize);
                let w = |b: &[u8]| {
                    (i.saturating_sub(4)..(i + 12).min(b.len()))
                        .map(|k| format!("{:02x}", b[k]))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                eprintln!("  fo={i:#x} rva={rva:#x}");
                eprintln!("    out  : {}", w(&out));
                eprintln!("    truth: {}", w(&truth));
                shown += 1;
                // skip to the next run of equal bytes to avoid spamming one field
                while i < e && out[i] != truth[i] {
                    i += 1;
                }
                continue;
            }
            i += 1;
        }
    }

    /// Classify the output-vs-truth byte diffs of a managed matrix fixture by
    /// CLI metadata stream, and (for #Blob diffs) by whether the enclosing blob
    /// is referenced by a signature column we transform -- pinpoints the managed
    /// decode-tail gap. `FIX=<dir> cargo test --release --lib cli_diff_classify -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cli_diff_classify() {
        use crate::pe::cli::blob::read_compressed_u32;
        use crate::pe::cli::metadata::{parse_cli_metadata_from_pe, CliStream};
        use crate::pe::cli::schema::{column_width, table_schema, CliSchemaFlavor};
        let Ok(fix) = std::env::var("FIX") else {
            eprintln!("set FIX=<matrix dir>");
            return;
        };
        let fd = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("notes/pe-fixtures-matrix")
            .join(&fix);
        if !fd.exists() {
            eprintln!("fixture absent");
            return;
        }
        let base = std::fs::read(fd.join("base.bin")).unwrap();
        let delta = std::fs::read(fd.join("forward.delta")).unwrap();
        let truth = std::fs::read(fd.join("truth.bin")).unwrap();
        let out = apply_impl(&base, &delta, false).unwrap();
        let md = parse_cli_metadata_from_pe(&truth, CliSchemaFlavor::Classic)
            .expect("parse truth metadata");

        let rng =
            |s: Option<CliStream>| s.map(|x| (x.file_offset, x.file_offset + x.size as usize));
        let blob = rng(md.streams.blob);
        let strings = rng(md.streams.strings);
        let us = rng(md.streams.user_strings);
        let guid = rng(md.streams.guid);
        let tab = (
            md.streams.tables.file_offset,
            md.streams.tables.file_offset + md.streams.tables.size as usize,
        );
        let classify = |i: usize| -> &'static str {
            for (name, r) in [
                ("blob", blob),
                ("strings", strings),
                ("us", us),
                ("guid", guid),
            ] {
                if let Some((a, b)) = r {
                    if i >= a && i < b {
                        return name;
                    }
                }
            }
            if i >= tab.0 && i < tab.1 {
                "tables"
            } else {
                "other"
            }
        };
        let n = out.len().min(truth.len());
        let mut per = std::collections::BTreeMap::<&str, usize>::new();
        let mut blob_diffs = Vec::new();
        for i in 0..n {
            if out[i] != truth[i] {
                let c = classify(i);
                *per.entry(c).or_default() += 1;
                if c == "blob" {
                    blob_diffs.push(i);
                }
            }
        }
        eprintln!("total diffs by stream: {per:?}");
        eprintln!(
            "md_file_off={:#x} md_size={:#x} streams: blob={blob:#x?} strings={strings:#x?} us={us:#x?} guid={guid:#x?} tables={tab:#x?}",
            md.metadata_file_offset, md.metadata_size
        );
        if let Ok(tpe) = crate::pe::parse::PeInfo::parse_lenient(&truth) {
            for s in &tpe.sections {
                eprintln!(
                    "  sec {} fo={:#x}..{:#x} rva={:#x}",
                    s.name,
                    s.raw_offset,
                    s.raw_offset + s.raw_size,
                    s.virtual_address
                );
            }
        }
        let mut other = Vec::new();
        for i in 0..n {
            if out[i] != truth[i] && classify(i) == "other" {
                other.push(i);
            }
        }
        eprintln!("first 'other' diff offsets:");
        for &i in other.iter().take(14) {
            let w = |b: &[u8]| {
                (i.saturating_sub(4)..(i + 8).min(b.len()))
                    .map(|k| format!("{:02x}", b[k]))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            eprintln!(
                "  fo={i:#x}  out[{}] truth[{}]  ctx_out: {}",
                out[i],
                truth[i],
                w(&out)
            );
            eprintln!("                              ctx_tru: {}", w(&truth));
        }

        let Some((blob_start, blob_end)) = blob else {
            return;
        };
        // Walk the #Blob heap of truth: each entry = compressed-len prefix + data.
        // Record (abs_value_start, abs_value_end, metadata_offset).
        let mut blobs: Vec<(usize, usize, u32)> = Vec::new();
        let mut p = blob_start + 1; // entry 0 is the empty blob
        while p < blob_end {
            let Ok((len, prefix)) = read_compressed_u32(&truth[p..blob_end]) else {
                break;
            };
            let vs = p + prefix;
            let ve = (vs + len as usize).min(blob_end);
            blobs.push((vs, ve, (p - blob_start) as u32));
            if len == 0 && prefix == 0 {
                break;
            }
            p = ve;
        }
        // Target signature-blob offsets referenced by the columns we transform.
        let is_sig = |t: u8, c: &str| {
            matches!(
                (t, c),
                (0x04, "Signature")
                    | (0x06, "Signature")
                    | (0x0a, "Signature")
                    | (0x11, "Signature")
                    | (0x17, "Type")
                    | (0x1b, "Signature")
            )
        };
        let mut sig_offsets = std::collections::BTreeSet::<u32>::new();
        for t in 0..64u8 {
            let Some(schema) = table_schema(t) else {
                continue;
            };
            let rc = md.row_counts[t as usize] as usize;
            let rs = md.row_sizes[t as usize] as usize;
            let Some(tfo) = md.table_file_offsets[t as usize] else {
                continue;
            };
            if rc == 0 || rs == 0 {
                continue;
            }
            for r in 0..rc {
                let mut co = 0usize;
                for col in schema.columns {
                    let w = column_width(col.kind, &md.row_counts, md.heap_widths) as usize;
                    if is_sig(t, col.name) {
                        let off = tfo + r * rs + co;
                        let v = match w {
                            2 => u16::from_le_bytes(truth[off..off + 2].try_into().unwrap()) as u32,
                            4 => u32::from_le_bytes(truth[off..off + 4].try_into().unwrap()),
                            _ => 0,
                        };
                        if v != 0 {
                            sig_offsets.insert(v);
                        }
                    }
                    co += w;
                }
            }
        }
        // For each blob diff: enclosing blob + whether it's a signature blob.
        let mut visited = 0usize;
        let mut unvisited = 0usize;
        let mut unvisited_blobs = std::collections::BTreeSet::<u32>::new();
        for &i in &blob_diffs {
            match blobs.iter().find(|&&(s, e, _)| i >= s && i < e) {
                Some(&(_, _, moff)) => {
                    if sig_offsets.contains(&moff) {
                        visited += 1;
                    } else {
                        unvisited += 1;
                        unvisited_blobs.insert(moff);
                    }
                }
                None => unvisited += 1,
            }
        }
        eprintln!(
            "blob diffs: {} in signature blobs (visited), {} in non-signature blobs (NOT visited); distinct unvisited blobs={}",
            visited,
            unvisited,
            unvisited_blobs.len()
        );
        eprintln!(
            "first unvisited blob metadata-offsets: {:?}",
            unvisited_blobs.iter().take(12).collect::<Vec<_>>()
        );
    }

    /// Dump the parsed CLI map table rifts for a managed corpus case.
    /// `CASE=cli-interface-impl cargo test --release --lib cli_map_dump -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cli_map_dump() {
        // FIX=<matrix dir> uses notes/pe-fixtures-matrix/<dir>/forward.delta;
        // else CASE=<case> uses the curated managed corpus delta.pa30.
        let delta = if let Ok(fix) = std::env::var("FIX") {
            let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("notes/pe-fixtures-matrix")
                .join(&fix)
                .join("forward.delta");
            if !d.exists() {
                eprintln!("matrix fixture absent");
                return;
            }
            std::fs::read(d).unwrap()
        } else {
            let case = std::env::var("CASE").unwrap_or_else(|_| "cli-interface-impl".into());
            let dir = managed_native_corpus_dir().join(&case);
            if !dir.exists() {
                eprintln!("case absent");
                return;
            }
            std::fs::read(dir.join("delta.pa30")).unwrap()
        };
        let parsed = parse(&delta).unwrap();
        let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();
        let m = &pp.cli_map;
        for t in 0u8..64 {
            let r = &m.tables[t as usize];
            if !r.entries.is_empty() {
                let pairs: Vec<_> = r.entries.iter().map(|e| (e.source, e.target)).collect();
                eprintln!("table {t:#x}: entries={pairs:?}");
                let samples: Vec<_> = (1..=8).map(|rid| rid as i64 + r.map(rid as i64)).collect();
                eprintln!("   map(1..=8) -> {samples:?}");
            }
        }
        if !m.user_strings.entries.is_empty() {
            eprintln!("user_strings entries={:?}", m.user_strings.entries);
        }
        eprintln!(
            "blob entries={:?} strings entries={:?}",
            m.blob.entries.len(),
            m.strings.entries.len()
        );
    }

    /// Trace copy/literal provenance of a managed corpus apply at given output
    /// offsets. `CASE=cli-interface-impl OFFS=603,622,633 cargo test --release
    /// --lib cli_provenance -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cli_provenance() {
        use crate::pe::cli::schema::CliSchemaFlavor;
        let case = std::env::var("CASE").unwrap_or_else(|_| "cli-interface-impl".into());
        let offs: Vec<usize> = std::env::var("OFFS")
            .unwrap_or_else(|_| "603,622,633".into())
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        let dir = managed_native_corpus_dir().join(&case);
        if !dir.exists() {
            eprintln!("case absent");
            return;
        }
        let source = std::fs::read(dir.join("source.dll")).unwrap();
        let delta = std::fs::read(dir.join("delta.pa30")).unwrap();
        let target = std::fs::read(dir.join("target.dll")).unwrap();
        let parsed = parse(&delta).unwrap();
        let target_size = parsed.header.target_size as usize;
        let flags = parsed.header.flags as u64;
        let pp = parse_pe_preprocess(&parsed.preprocess).unwrap();

        let mut r = source.clone();
        crate::pe::transform::zero_pe_checksum(&mut r);
        let metadata =
            parse_cli_metadata_from_pe(&r, CliSchemaFlavor::Classic).expect("source metadata");
        let src_pe = crate::pe::parse::PeInfo::parse_lenient(&r).unwrap();
        crate::pe::transform::build_transformed_source(
            &mut r,
            &src_pe,
            &pp.preprocess_rift,
            flags,
            pp.target_info.image_base,
            pp.target_info.time_date_stamp,
        );
        // T(source) BEFORE the CLI source transforms, to see what they changed.
        let pre_cli = r.clone();
        apply_classic_cli_source_transforms(
            &mut r,
            &src_pe,
            &metadata,
            &pp.cli_map,
            &pp.preprocess_rift,
            flags,
        );
        let cli_rift = crate::pe::cli::rift::build_cli_compression_rift_from_transformed_source(
            &metadata,
            &pp.target_info.target_metadata,
            &pp.cli_map,
            &r,
        );
        let caller_rift = build_pe_copy_rift_with_cli_rift(&source, &pp, &cli_rift);
        let (out, csrc) = crate::lzx::decompress_with_copy_source(
            &r,
            &parsed.patch_data,
            target_size,
            Some(&caller_rift),
        )
        .unwrap();

        for &o in &offs {
            let cs = csrc.get(o).copied().unwrap_or(-1);
            eprintln!(
                "out fo={o:#x}: out={:#04x} truth={:#04x} csrc={cs}",
                out.get(o).copied().unwrap_or(0),
                target.get(o).copied().unwrap_or(0),
            );
            if cs >= 0 {
                let s = cs as usize;
                let w = |b: &[u8], a: usize| {
                    (a.saturating_sub(4)..(a + 6).min(b.len()))
                        .map(|k| format!("{:02x}", b[k]))
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                eprintln!(
                    "   COPY from T(src) fo={s:#x}: post_cli={:#04x} pre_cli={:#04x}",
                    r.get(s).copied().unwrap_or(0),
                    pre_cli.get(s).copied().unwrap_or(0)
                );
                eprintln!("     T(src) post-cli ctx: {}", w(&r, s));
                eprintln!("     T(src) pre-cli  ctx: {}", w(&pre_cli, s));
            } else {
                eprintln!("   LITERAL");
            }
        }
    }

    /// Which table column(s) reference a given #Blob offset, in a matrix fixture's
    /// SOURCE metadata. `FIX=<dir> BLOBOFF=0x5ca cargo test --release --lib
    /// find_blob_ref -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn find_blob_ref() {
        use crate::pe::cli::metadata::parse_cli_metadata_from_pe;
        use crate::pe::cli::schema::{
            column_width, table_schema, CliSchemaFlavor, ColumnKind, HeapKind,
        };
        let Ok(fix) = std::env::var("FIX") else {
            return;
        };
        let target: u32 = std::env::var("BLOBOFF")
            .ok()
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let base = std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("notes/pe-fixtures-matrix")
                .join(&fix)
                .join("base.bin"),
        )
        .unwrap();
        let md = parse_cli_metadata_from_pe(&base, CliSchemaFlavor::Classic).unwrap();
        for t in 0..64u8 {
            let Some(schema) = table_schema(t) else {
                continue;
            };
            let rc = md.row_counts[t as usize] as usize;
            let rs = md.row_sizes[t as usize] as usize;
            let Some(tfo) = md.table_file_offsets[t as usize] else {
                continue;
            };
            if rc == 0 || rs == 0 {
                continue;
            }
            for r in 0..rc {
                let mut co = 0usize;
                for col in schema.columns {
                    let w = column_width(col.kind, &md.row_counts, md.heap_widths) as usize;
                    if matches!(col.kind, ColumnKind::Heap(HeapKind::Blob)) {
                        let off = tfo + r * rs + co;
                        let v = match w {
                            2 => u16::from_le_bytes(base[off..off + 2].try_into().unwrap()) as u32,
                            4 => u32::from_le_bytes(base[off..off + 4].try_into().unwrap()),
                            _ => 0,
                        };
                        if v == target {
                            eprintln!(
                                "blob {target:#x} <- table {t:#04x} col {:?} row {}",
                                col.name,
                                r + 1
                            );
                        }
                    }
                    co += w;
                }
            }
        }
    }

    /// Decide parse-vs-walker for the managed tail with ground truth: derive the
    /// TRUE TypeDef rift by matching source/target rows by (Namespace, Name), and
    /// check it against our delta-parsed `cli_map.tables[2]`. If they match, the
    /// bitstream parse is correct and the over-remap is a WALKER bug; if not, the
    /// parse is wrong. `FIX=<matrix dir> cargo test --release --lib
    /// cli_true_rift_check -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn cli_true_rift_check() {
        use crate::pe::cli::metadata::{
            parse_cli_metadata_from_pe, CliColumnValue, CliMetadataModel,
        };
        use crate::pe::cli::schema::{CliSchemaFlavor, HeapKind};
        use crate::pe::cli::tokens::StringsHeapOffset;
        let Ok(fix) = std::env::var("FIX") else {
            return;
        };
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("notes/pe-fixtures-matrix")
            .join(&fix);
        if !dir.exists() {
            eprintln!("fixture absent");
            return;
        }
        let base = std::fs::read(dir.join("base.bin")).unwrap();
        let truth = std::fs::read(dir.join("truth.bin")).unwrap();
        let delta = std::fs::read(dir.join("forward.delta")).unwrap();
        let pp = parse_pe_preprocess(&parse(&delta).unwrap().preprocess).unwrap();
        let typedef_rift = &pp.cli_map.tables[0x02];

        let names = |img: &[u8], md: &CliMetadataModel| -> std::collections::HashMap<String, u32> {
            let mut m = std::collections::HashMap::new();
            for rid in 1..=md.row_counts[0x02] {
                let Ok(row) = md.table_row_by_id(img, 0x02, rid) else {
                    continue;
                };
                let s = |col| match row.column(col) {
                    Ok(CliColumnValue::Heap {
                        kind: HeapKind::Strings,
                        offset,
                    }) => md
                        .strings(img, StringsHeapOffset::new(offset))
                        .unwrap_or("")
                        .to_string(),
                    _ => String::new(),
                };
                m.insert(format!("{}.{}", s("Namespace"), s("Name")), rid);
            }
            m
        };
        let md_b = parse_cli_metadata_from_pe(&base, CliSchemaFlavor::Classic).unwrap();
        let md_t = parse_cli_metadata_from_pe(&truth, CliSchemaFlavor::Classic).unwrap();
        let src = names(&base, &md_b);
        let tgt = names(&truth, &md_t);
        let (mut ok, mut bad) = (0u32, 0u32);
        let mut first = Vec::new();
        for (name, &src_row) in &src {
            let Some(&true_tgt) = tgt.get(name) else {
                continue;
            };
            let ours = (src_row as i64 + typedef_rift.map(src_row as i64)) as u32;
            if ours == true_tgt {
                ok += 1;
            } else {
                bad += 1;
                if first.len() < 15 {
                    first.push(format!(
                        "  row {src_row} '{name}': true->{true_tgt} ours->{ours}"
                    ));
                }
            }
        }
        eprintln!("TypeDef rift: parsed matches true mapping for {ok} rows, MISMATCH for {bad}");
        for f in &first {
            eprintln!("{f}");
        }
        eprintln!("=> MISMATCH>0 => PARSE wrong; 0 => parse right, over-remap is the WALKER");
    }

    const DELTA_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/deltas");

    fn delta_source(name: &str) -> Vec<u8> {
        std::fs::read(PathBuf::from(DELTA_DIR).join("sources").join(name)).unwrap()
    }

    fn delta_file(name: &str) -> Vec<u8> {
        std::fs::read(PathBuf::from(DELTA_DIR).join(name)).unwrap()
    }

    #[test]
    fn apply_raw_cmd_to_where() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("cmd.exe"),
            &delta_file("cmd__to__where__raw.pa30"),
        )
        .unwrap();
        let expected = delta_source("where.exe");
        assert_eq!(result.len(), expected.len(), "size mismatch");
        let mut diffs = 0;
        let mut first = None;
        for i in 0..result.len() {
            if result[i] != expected[i] {
                if first.is_none() {
                    first = Some(i);
                }
                diffs += 1;
            }
        }
        assert_eq!(
            diffs,
            0,
            "first diff at {:?}, total {diffs} diffs out of {}",
            first,
            result.len()
        );
    }

    #[test]
    fn apply_raw_cmd_to_notepad() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("cmd.exe"),
            &delta_file("cmd__to__notepad__raw.pa30"),
        )
        .unwrap();
        assert_eq!(result, delta_source("notepad.exe"));
    }

    #[test]
    fn apply_raw_cmd_to_notepad_flag0x20000() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("cmd.exe"),
            &delta_file("cmd__to__notepad__raw_flag0x20000.pa30"),
        )
        .unwrap();
        assert_eq!(result, delta_source("notepad.exe"));
    }

    #[test]
    fn apply_prsm_cmd_to_notepad() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("cmd.exe"),
            &delta_file("cmd__to__notepad__raw_bsdiff_flag0x100.pa30"),
        )
        .unwrap();
        assert_eq!(result, delta_source("notepad.exe"));
    }

    #[test]
    fn apply_raw_advapi32() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("advapi32_old.dll"),
            &delta_file("advapi32_raw.pa30"),
        )
        .unwrap();
        assert_eq!(result, delta_source("advapi32_new.dll"));
    }

    #[test]
    fn apply_pe_advapi32() {
        if !PathBuf::from(DELTA_DIR).exists() {
            return;
        }
        let result = apply(
            &delta_source("advapi32_old.dll"),
            &delta_file("advapi32_pe.pa30"),
        )
        .unwrap();
        let expected = delta_source("advapi32_new.dll");
        let mut diffs = Vec::new();
        for i in 0..result.len().min(expected.len()) {
            if result[i] != expected[i] {
                diffs.push(i);
            }
        }
        if !diffs.is_empty() {
            for &i in diffs.iter().take(20) {
                eprintln!(
                    "  diff[{i}]: got={:#04x} want={:#04x}",
                    result[i], expected[i]
                );
            }
            panic!("{} diffs, first at {}", diffs.len(), diffs[0]);
        }
        assert_eq!(result.len(), expected.len());
    }
}

#[cfg(test)]
mod managed_bulk_probe {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// Real managed WinSxS version-pair corpus (notes/pe-fixtures-managed, gitignored):
    /// at-scale managed decode pass rate + the genuine file_type distribution
    /// (classic 2/4/8 vs CLI4 0x10/0x20/0x40/0x80). Ignored.
    #[test]
    #[ignore]
    fn managed_bulk_decode() {
        use digest::Digest;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("notes/pe-fixtures-managed");
        let manifest = root.join("manifest.csv");
        if !manifest.exists() {
            eprintln!("managed bulk absent; skipping");
            return;
        }
        let txt = std::fs::read_to_string(&manifest).unwrap();
        let (mut exact, mut mismatch, mut errored, mut total) = (0u32, 0u32, 0u32, 0u32);
        let mut ft_hist: BTreeMap<i64, u32> = BTreeMap::new();
        let mut bad: Vec<String> = Vec::new();
        for line in txt.lines() {
            let mut it = line.split(',');
            let (Some(fid), Some(sha)) = (it.next(), it.next()) else {
                continue;
            };
            let d = root.join(fid);
            let (Ok(base), Ok(delta)) = (
                std::fs::read(d.join("base.bin")),
                std::fs::read(d.join("forward.delta")),
            ) else {
                continue;
            };
            total += 1;
            let ft = parse(&delta).map(|p| p.header.file_type).unwrap_or(-1);
            *ft_hist.entry(ft).or_default() += 1;
            match apply_impl(&base, &delta, false) {
                Ok(out) => {
                    let mut h = sha2::Sha256::new();
                    h.update(&out);
                    let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
                    if got == sha {
                        exact += 1;
                    } else {
                        mismatch += 1;
                        bad.push(format!("MISMATCH ft={ft} {fid}"));
                    }
                }
                Err(e) => {
                    errored += 1;
                    bad.push(format!("ERR ft={ft} {fid}: {e}"));
                }
            }
        }
        eprintln!("\n=== MANAGED BULK ({total} real WinSxS managed pairs) ===");
        for b in &bad {
            eprintln!("  {b}");
        }
        eprintln!("file_type histogram (2/4/8=classic, 0x10/0x20/0x40/0x80=CLI4): {ft_hist:?}");
        eprintln!("byte-exact={exact}  mismatch={mismatch}  errored={errored}  total={total}");
    }
}

#[cfg(test)]
mod native_metadata_benefit_tests;
