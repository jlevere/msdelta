//! CLI signature blob token remapping.

use crate::pe::cli::blob::{
    compressed_u32_width, read_compressed_u32, write_compressed_u32_preserving_width,
};
use crate::pe::cli::map::CliMapModel;
use crate::pe::cli::schema::{table, CodedIndexKind};

const ELEMENT_TYPE_VOID: u8 = 0x01;
const ELEMENT_TYPE_TYPEDBYREF: u8 = 0x16;
const ELEMENT_TYPE_PTR: u8 = 0x0f;
const ELEMENT_TYPE_BYREF: u8 = 0x10;
const ELEMENT_TYPE_VALUETYPE: u8 = 0x11;
const ELEMENT_TYPE_CLASS: u8 = 0x12;
const ELEMENT_TYPE_VAR: u8 = 0x13;
const ELEMENT_TYPE_ARRAY: u8 = 0x14;
const ELEMENT_TYPE_GENERICINST: u8 = 0x15;
const ELEMENT_TYPE_FNPTR: u8 = 0x1b;
const ELEMENT_TYPE_SZARRAY: u8 = 0x1d;
const ELEMENT_TYPE_MVAR: u8 = 0x1e;
const ELEMENT_TYPE_CMOD_REQD: u8 = 0x1f;
const ELEMENT_TYPE_CMOD_OPT: u8 = 0x20;

const IMAGE_CEE_CS_CALLCONV_GENERIC: u8 = 0x10;
const CALLCONV_FIELD: u8 = 0x06;
const CALLCONV_LOCAL_SIG: u8 = 0x07;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignatureDialect {
    // Preserve existing behavior for kinds outside the native fixture coverage.
    LegacyCompatibility,
    ClassicPa30,
    /// The CLI4 `CliBlobTransformer` of UpdateCompression.dll, one to one
    /// (`TransformType`, `GetNumber`, `TransformTypeDef`, `TransformSentinel`).
    /// Backed by the managed files of the 24H2/25H2/26H2 LCUs.
    Cli4Native,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Walk {
    Complete,
    // The argument count remains unread; method slot accounting continues.
    GenericOuterComplete,
    StopBlob,
}

pub(crate) fn transform_classic_method_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::ClassicPa30;
    transformer.transform_method_signature();
    transformer.rewrites
}

pub(crate) fn transform_classic_type_spec_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::ClassicPa30;
    transformer.transform_type();
    transformer.rewrites
}

/// A classic standalone FIELD signature describes one type. For LOCAL_SIG the
/// native walker skips the local count and visits only the first local type.
pub(crate) fn transform_classic_standalone_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let Some((kind, body)) = blob.split_first_mut() else {
        return 0;
    };
    match *kind {
        CALLCONV_FIELD => transform_classic_field_signature_blob(blob, cli_map),
        CALLCONV_LOCAL_SIG => {
            let Ok((_, width)) = read_compressed_u32(body) else {
                return 0;
            };
            let mut transformer = SignatureTransformer::new(&mut body[width..], cli_map);
            transformer.dialect = SignatureDialect::ClassicPa30;
            transformer.transform_param();
            transformer.rewrites
        }
        _ => transform_classic_method_signature_blob(blob, cli_map),
    }
}

/// Classic FieldSig (and field MemberRef / standalone FIELD): skip the first
/// byte, map the custom modifiers (TransformSentinel), then walk one type.
pub(crate) fn transform_classic_field_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::ClassicPa30;
    if transformer.read_byte().is_none() {
        return 0;
    }
    if transformer.transform_sentinel() {
        transformer.transform_type();
    }
    transformer.rewrites
}

/// Classic PropertySig: the PROPERTY byte, the parameter count, the type and
/// `count` parameters, with the signature tag rule (KB5137299 .NET express
/// files: a TypeRef token maps through the TypeDef table).
pub(crate) fn transform_classic_property_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::ClassicPa30;
    if transformer.read_byte().is_none() {
        return 0;
    }
    let Some(param_count) = transformer.read_compressed().map(|value| value.0) else {
        return 0;
    };
    if transformer.transform_type() == Walk::StopBlob {
        return transformer.rewrites;
    }
    for _ in 0..param_count {
        if transformer.transform_param() == Walk::StopBlob {
            break;
        }
    }
    transformer.rewrites
}

/// MethodDefSig / method MemberRefSig as the CLI4 `CliBlobTransformer::Run`
/// (kinds 1/2) walks it. Generic methods have no arity branch: GenParamCount
/// is read as the parameter count.
pub(crate) fn transform_cli4_method_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::Cli4Native;
    transformer.transform_method_signature();
    transformer.rewrites
}

/// TypeSpec as the CLI4 `CliBlobTransformer` walks it (one native type).
pub(crate) fn transform_cli4_type_spec_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::Cli4Native;
    transformer.transform_type();
    transformer.rewrites
}

/// StandAloneSig as the CLI4 `CliBlobTransformer::Run` (kind 9) walks it: only a
/// LocalVarSig (`0x07`) is touched; after the local count, leading `0x4x`
/// modifier bytes and one BYREF are skipped and only the FIRST local's type is
/// remapped. Callers route any other first byte through the field/method walk
/// (the native kind 9 falls through to the kind 1/2 path).
pub(crate) fn transform_cli4_standalone_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    if blob.first().copied() != Some(CALLCONV_LOCAL_SIG) {
        return 0;
    }
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::Cli4Native;
    transformer.cursor = 1;
    if transformer.read_compressed().is_none() {
        return 0;
    }
    while transformer.peek_byte().is_some_and(|b| b & 0xf0 == 0x40) {
        transformer.cursor += 1;
    }
    if transformer.peek_byte() == Some(ELEMENT_TYPE_BYREF) {
        transformer.cursor += 1;
    }
    transformer.transform_type();
    transformer.rewrites
}

/// FieldSig as the CLI4 `CliBlobTransformer::Run` (kind 3): skip the FIELD byte,
/// walk custom modifiers, then one type, with the signature tag rule.
pub(crate) fn transform_cli4_field_signature_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::Cli4Native;
    if transformer.read_byte().is_none() {
        return 0;
    }
    if transformer.transform_sentinel() {
        transformer.transform_type();
    }
    transformer.rewrites
}

/// PropertySig as the CLI4 `CliBlobTransformer::Run` (kind 4): skip the PROPERTY
/// byte, read the parameter count, walk the type, then `count` parameters.
pub(crate) fn transform_cli4_property_signature_blob(
    blob: &mut [u8],
    cli_map: &CliMapModel,
) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.dialect = SignatureDialect::Cli4Native;
    if transformer.read_byte().is_none() {
        return 0;
    }
    let Some(param_count) = transformer.read_compressed().map(|value| value.0) else {
        return 0;
    };
    if transformer.transform_type() == Walk::StopBlob {
        return transformer.rewrites;
    }
    for _ in 0..param_count {
        if transformer.transform_param() == Walk::StopBlob {
            break;
        }
    }
    transformer.rewrites
}

pub(crate) fn transform_method_signature_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.transform_method_signature();
    transformer.rewrites
}

pub(crate) fn transform_field_signature_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    if transformer.read_byte().is_some() {
        transformer.transform_type();
    }
    transformer.rewrites
}

pub(crate) fn transform_property_signature_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    if transformer.read_byte().is_none() {
        return 0;
    }
    let Some(param_count) = transformer.read_compressed().map(|value| value.0) else {
        return 0;
    };
    if transformer.transform_type() == Walk::StopBlob {
        return transformer.rewrites;
    }
    for _ in 0..param_count {
        if transformer.transform_param() == Walk::StopBlob {
            break;
        }
    }
    transformer.rewrites
}

pub(crate) fn transform_type_spec_blob(blob: &mut [u8], cli_map: &CliMapModel) -> usize {
    let mut transformer = SignatureTransformer::new(blob, cli_map);
    transformer.transform_type();
    transformer.rewrites
}

/// Write a remapped compressed integer the way genuine
/// `CliBlobTransformer::TransformTypeDef` does: the NEW value picks the
/// encoding. Below 0x80 one byte is written even over a wider original (the
/// stale tail stays); a two- or four-byte encoding is written only when the
/// original field is at least that wide, otherwise nothing changes.
fn write_compressed_native(field: &mut [u8], original_width: usize, value: u32) -> bool {
    if value < 0x80 {
        let Some(b) = field.first_mut() else {
            return false;
        };
        *b = value as u8;
        true
    } else if value < 0x4000 {
        if original_width < 2 || field.len() < 2 {
            return false;
        }
        field[0] = (value >> 8) as u8 | 0x80;
        field[1] = value as u8;
        true
    } else if value < 0x2000_0000 {
        if original_width < 4 || field.len() < 4 {
            return false;
        }
        field[0] = (value >> 24) as u8 | 0xc0;
        field[1] = (value >> 16) as u8;
        field[2] = (value >> 8) as u8;
        field[3] = value as u8;
        true
    } else {
        false
    }
}

struct SignatureTransformer<'a> {
    blob: &'a mut [u8],
    cli_map: &'a CliMapModel,
    cursor: usize,
    rewrites: usize,
    dialect: SignatureDialect,
}

impl<'a> SignatureTransformer<'a> {
    fn new(blob: &'a mut [u8], cli_map: &'a CliMapModel) -> Self {
        Self {
            blob,
            cli_map,
            cursor: 0,
            rewrites: 0,
            dialect: SignatureDialect::LegacyCompatibility,
        }
    }

    fn transform_method_signature(&mut self) -> Walk {
        let Some(call_conv) = self.read_byte() else {
            return Walk::StopBlob;
        };
        // Classic PA30 and CLI4 take the first compressed integer after the
        // convention as the count even on generic methods (no arity branch).
        // Only the compatibility walk skips the generic arity.
        if self.dialect == SignatureDialect::LegacyCompatibility
            && call_conv & IMAGE_CEE_CS_CALLCONV_GENERIC != 0
            && self.read_compressed().is_none()
        {
            return Walk::StopBlob;
        }
        let Some(param_count) = self.read_compressed().map(|value| value.0) else {
            return Walk::StopBlob;
        };
        if self.transform_param() == Walk::StopBlob {
            return Walk::StopBlob;
        }
        for _ in 0..param_count {
            if self.transform_param() == Walk::StopBlob {
                return Walk::StopBlob;
            }
        }
        Walk::Complete
    }

    fn transform_param(&mut self) -> Walk {
        if !self.transform_sentinel() {
            return Walk::StopBlob;
        }
        match self.peek_byte() {
            Some(ELEMENT_TYPE_VOID) if self.dialect != SignatureDialect::LegacyCompatibility => {
                // Native revisits VOID without advancing for the remaining
                // method slots, so subsequent tokens are left untouched.
                Walk::StopBlob
            }
            Some(ELEMENT_TYPE_VOID | ELEMENT_TYPE_TYPEDBYREF) => {
                self.cursor += 1;
                Walk::Complete
            }
            Some(ELEMENT_TYPE_BYREF) => {
                self.cursor += 1;
                self.transform_type()
            }
            Some(_) => self.transform_type(),
            None => Walk::StopBlob,
        }
    }

    fn transform_type(&mut self) -> Walk {
        if self.dialect == SignatureDialect::Cli4Native {
            return self.transform_type_native();
        }
        loop {
            let Some(element_type) = self.read_byte() else {
                return Walk::StopBlob;
            };

            match element_type {
                ELEMENT_TYPE_VOID if self.dialect == SignatureDialect::ClassicPa30 => {
                    return Walk::Complete
                }
                0x02..=0x0e | ELEMENT_TYPE_TYPEDBYREF | 0x18 | 0x19 | 0x1c => {
                    return Walk::Complete
                }
                ELEMENT_TYPE_PTR | ELEMENT_TYPE_SZARRAY => {
                    // Native TransformType takes custom modifiers only here (and
                    // in TransformSentinel before a parameter).
                    if self.dialect == SignatureDialect::ClassicPa30 && !self.transform_sentinel() {
                        return Walk::StopBlob;
                    }
                    return self.transform_type();
                }
                ELEMENT_TYPE_VALUETYPE | ELEMENT_TYPE_CLASS => {
                    return if self.transform_type_def_or_ref() {
                        Walk::Complete
                    } else {
                        Walk::StopBlob
                    };
                }
                ELEMENT_TYPE_VAR | ELEMENT_TYPE_MVAR => {
                    return if self.read_compressed().is_some() {
                        Walk::Complete
                    } else {
                        Walk::StopBlob
                    }
                }
                ELEMENT_TYPE_ARRAY => {
                    return match self.transform_type() {
                        Walk::GenericOuterComplete => Walk::GenericOuterComplete,
                        Walk::Complete if self.transform_array_shape() => Walk::Complete,
                        _ => Walk::StopBlob,
                    };
                }
                ELEMENT_TYPE_GENERICINST => {
                    if self.transform_type() == Walk::StopBlob {
                        return Walk::StopBlob;
                    }
                    if self.dialect == SignatureDialect::ClassicPa30 {
                        // Leave the argument count unread. The method's remaining
                        // slots determine subsequent visits: arity one encounters
                        // VOID, while arity two is consumed as a primitive first.
                        return Walk::GenericOuterComplete;
                    }
                    let Some(arg_count) = self.read_compressed().map(|value| value.0) else {
                        return Walk::StopBlob;
                    };
                    for _ in 0..arg_count {
                        if self.transform_type() == Walk::StopBlob {
                            return Walk::StopBlob;
                        }
                    }
                    return Walk::Complete;
                }
                ELEMENT_TYPE_FNPTR => {
                    // Native function-pointer traversal needs its own fixture.
                    let dialect = self.dialect;
                    self.dialect = SignatureDialect::LegacyCompatibility;
                    let outcome = self.transform_method_signature();
                    self.dialect = dialect;
                    return outcome;
                }
                // A modifier at a type position ends the blob in native
                // TransformType (KB5137282/KB5137299 .NET express files: C++/CLI
                // `modopt` locals and type specs stay untouched).
                ELEMENT_TYPE_CMOD_REQD | ELEMENT_TYPE_CMOD_OPT
                    if self.dialect == SignatureDialect::ClassicPa30 =>
                {
                    return Walk::StopBlob
                }
                ELEMENT_TYPE_CMOD_REQD | ELEMENT_TYPE_CMOD_OPT => {
                    if !self.transform_modifier_token() {
                        return Walk::StopBlob;
                    }
                }
                _ if element_type & 0xf0 == 0x40 => {}
                _ => return Walk::StopBlob,
            }
        }
    }

    /// `CliBlobTransformer::TransformType` (UpdateCompression 0x18005c6f4) one to one:
    /// primitives incl. VOID end the type; PTR/SZARRAY take custom modifiers and may
    /// end in VOID; ARRAY defers its shape until the element type is complete;
    /// GENERICINST leaves its argument list unread; anything else stops the blob.
    fn transform_type_native(&mut self) -> Walk {
        let mut array_shapes = 0usize;
        let mut generic = false;
        loop {
            let Some(element_type) = self.read_byte() else {
                return Walk::StopBlob;
            };
            match element_type {
                0x01..=0x0e | 0x18 | 0x19 | 0x1c => break,
                ELEMENT_TYPE_VALUETYPE | ELEMENT_TYPE_CLASS => {
                    if !self.transform_type_def_or_ref() {
                        return Walk::StopBlob;
                    }
                    break;
                }
                ELEMENT_TYPE_VAR | ELEMENT_TYPE_MVAR => {
                    if self.read_compressed().is_none() {
                        return Walk::StopBlob;
                    }
                    break;
                }
                ELEMENT_TYPE_GENERICINST => generic = true,
                ELEMENT_TYPE_PTR | ELEMENT_TYPE_SZARRAY => {
                    if !self.transform_sentinel() {
                        return Walk::StopBlob;
                    }
                    match self.peek_byte() {
                        None => return Walk::StopBlob,
                        Some(ELEMENT_TYPE_VOID) => {
                            self.cursor += 1;
                            break;
                        }
                        Some(_) => {}
                    }
                }
                ELEMENT_TYPE_ARRAY => array_shapes += 1,
                _ => return Walk::StopBlob,
            }
        }
        if generic {
            return Walk::GenericOuterComplete;
        }
        for _ in 0..array_shapes {
            if self.peek_byte().is_none() || !self.transform_array_shape() {
                return Walk::StopBlob;
            }
        }
        Walk::Complete
    }

    fn transform_sentinel(&mut self) -> bool {
        loop {
            let Some(byte) = self.peek_byte() else {
                return true;
            };
            if byte & 0xf0 == 0x40 {
                self.cursor += 1;
                continue;
            }
            if byte == ELEMENT_TYPE_CMOD_REQD || byte == ELEMENT_TYPE_CMOD_OPT {
                self.cursor += 1;
                if !self.transform_modifier_token() {
                    return false;
                }
                continue;
            }
            return true;
        }
    }

    fn transform_array_shape(&mut self) -> bool {
        let Some(rank) = self.read_compressed().map(|value| value.0) else {
            return false;
        };
        let Some(size_count) = self.read_compressed().map(|value| value.0) else {
            return false;
        };
        for _ in 0..size_count {
            if self.read_compressed().is_none() {
                return false;
            }
        }
        let Some(lower_bound_count) = self.read_compressed().map(|value| value.0) else {
            return false;
        };
        for _ in 0..lower_bound_count {
            if self.read_compressed().is_none() {
                return false;
            }
        }
        let _ = (rank, size_count, lower_bound_count);
        true
    }

    fn transform_type_def_or_ref(&mut self) -> bool {
        let Some((raw, start, width)) = self.read_compressed() else {
            return false;
        };
        let mapped = self.map_type_def_or_ref(raw);
        if mapped == raw {
            return true;
        }
        let written = match self.dialect {
            SignatureDialect::Cli4Native => {
                write_compressed_native(&mut self.blob[start..], width, mapped)
            }
            // The cursor already consumed the source field. Classic apply writes
            // the shortest mapped encoding that fits, preserving any trailing
            // source bytes and the starting offset of the next signature element.
            SignatureDialect::ClassicPa30 => compressed_u32_width(mapped).is_some_and(|size| {
                write_compressed_u32_preserving_width(
                    &mut self.blob[start..start + width],
                    size,
                    mapped,
                )
            }),
            SignatureDialect::LegacyCompatibility => write_compressed_u32_preserving_width(
                &mut self.blob[start..start + width],
                width,
                mapped,
            ),
        };
        if written {
            self.rewrites += 1;
        }
        true
    }

    fn transform_modifier_token(&mut self) -> bool {
        // Genuine TransformSentinel maps modifier tokens with TransformTypeDef,
        // i.e. the same signature tag rule as CLASS/VALUETYPE (CLI4: LCU oracle;
        // classic: KB5137299 .NET express files, e.g. a `modreq` field type).
        if self.dialect != SignatureDialect::LegacyCompatibility {
            return self.transform_type_def_or_ref();
        }
        let dialect = self.dialect;
        self.dialect = SignatureDialect::LegacyCompatibility;
        let complete = self.transform_type_def_or_ref();
        self.dialect = dialect;
        complete
    }

    fn map_type_def_or_ref(&self, raw: u32) -> u32 {
        if self.dialect != SignatureDialect::LegacyCompatibility {
            // This is a signature-specific native rule. Metadata table columns
            // still use the ordinary coded-index tag-to-table mapping.
            let tag = raw & 3;
            let table_id = match tag {
                0 | 1 => table::TYPE_DEF,
                2 => table::TYPE_SPEC,
                _ => return raw,
            };
            let rid = i64::from(raw >> 2);
            let mapped = rid.wrapping_add(self.cli_map.tables[table_id as usize].map(rid)) as u32;
            return (mapped << 2) | tag;
        }
        self.cli_map
            .coded_token_map()
            .and_then(|token_map| token_map.map_coded_token(raw, CodedIndexKind::TypeDefOrRef))
            .unwrap_or(raw)
    }

    fn read_byte(&mut self) -> Option<u8> {
        let byte = *self.blob.get(self.cursor)?;
        self.cursor += 1;
        Some(byte)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.blob.get(self.cursor).copied()
    }

    fn read_compressed(&mut self) -> Option<(u32, usize, usize)> {
        if self.dialect == SignatureDialect::Cli4Native {
            return self.get_number_native();
        }
        let start = self.cursor;
        let (value, width) = read_compressed_u32(self.blob.get(start..)?).ok()?;
        self.cursor = self.cursor.checked_add(width)?;
        Some((value, start, width))
    }

    /// `CliBlobTransformer::GetNumber` (UpdateCompression 0x18005c2f0) one to one, including its
    /// four-byte branch: the register that should advance the cursor by three holds the second
    /// byte at that point, so native adds 3 to that BYTE in the buffer and leaves the cursor after
    /// the first byte. The value itself is read correctly. The returned width is what the caller
    /// sees as the field (`cursor - start`), so TransformTypeDef never rewrites such a number with
    /// two or four bytes.
    fn get_number_native(&mut self) -> Option<(u32, usize, usize)> {
        let start = self.cursor;
        let end = self.blob.len();
        if start >= end {
            return None;
        }
        let first = self.blob[start];
        self.cursor = start + 1;
        if first & 0x80 == 0 {
            return Some((u32::from(first), start, 1));
        }
        if first & 0x40 == 0 && start + 1 != end {
            let value = (u32::from(first & 0x3f) << 8) | u32::from(self.blob[start + 1]);
            self.cursor = start + 2;
            return Some((value, start, 2));
        }
        if first & 0x20 != 0 || end - (start + 1) < 3 {
            return None;
        }
        let value = (u32::from(first & 0x1f) << 24)
            | (u32::from(self.blob[start + 1]) << 16)
            | (u32::from(self.blob[start + 2]) << 8)
            | u32::from(self.blob[start + 3]);
        self.blob[start + 1] = self.blob[start + 1].wrapping_add(3);
        Some((value, start, 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lzx::rift::{RiftEntry, RiftTable};

    fn rift(entries: &[(i64, i64)]) -> RiftTable {
        RiftTable {
            entries: entries
                .iter()
                .map(|&(source, target)| RiftEntry { source, target })
                .collect(),
        }
    }

    #[test]
    fn remaps_type_def_or_ref_in_method_signature() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[0x01] = rift(&[(3, 7)]);
        let mut signature = vec![
            0x00, // default call convention
            0x01, // one parameter
            ELEMENT_TYPE_VOID,
            ELEMENT_TYPE_CLASS,
            (3 << 2) | 1, // TypeRef RID 3
        ];

        let rewrites = transform_method_signature_blob(&mut signature, &cli_map);

        assert_eq!(rewrites, 1);
        assert_eq!(signature[4], (7 << 2) | 1);
    }

    #[test]
    fn native_four_byte_number_bumps_its_second_byte_and_is_not_rewritten() {
        // KB5132061 microsoft.management.infrastructure.native.dll (i386 CLI4): inferred relocations
        // turned `CLASS 84 98 02 10` into `CLASS c8 9a 02 10`; native reads the four-byte number,
        // adds 3 to its second byte, keeps the cursor after the first byte and writes nothing,
        // so the BYREF 0x10 stays (Windows ApplyDeltaB output)
        let mut cli_map = CliMapModel::default();
        cli_map.tables[0x02] = rift(&[(0, 0), (670, 682)]);
        let mut sig = vec![0x00, 0x01, 0x02, ELEMENT_TYPE_CLASS, 0xc8, 0x9a, 0x02, 0x10];
        let rewrites = transform_native_method_signature_blob_for_test(&mut sig, &cli_map);
        assert_eq!(rewrites, 0);
        assert_eq!(
            sig,
            vec![0x00, 0x01, 0x02, ELEMENT_TYPE_CLASS, 0xc8, 0x9d, 0x02, 0x10]
        );
    }

    fn transform_native_method_signature_blob_for_test(
        blob: &mut [u8],
        cli_map: &CliMapModel,
    ) -> usize {
        let mut t = SignatureTransformer::new(blob, cli_map);
        t.dialect = SignatureDialect::Cli4Native;
        t.transform_method_signature();
        t.rewrites
    }

    #[test]
    fn remaps_custom_modifier_before_type() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[0x02] = rift(&[(2, 5)]);
        let mut signature = vec![
            0x00,
            0x01,
            ELEMENT_TYPE_VOID,
            ELEMENT_TYPE_CMOD_REQD,
            2 << 2, // TypeDef RID 2
            ELEMENT_TYPE_I4,
        ];

        let rewrites = transform_method_signature_blob(&mut signature, &cli_map);

        assert_eq!(rewrites, 1);
        assert_eq!(signature[4], 5 << 2);
    }

    #[test]
    fn leaves_token_when_mapped_value_would_widen() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[0x01] = rift(&[(0x1f, 0x20)]);
        let mut signature = vec![
            0x00,
            0x01,
            ELEMENT_TYPE_VOID,
            ELEMENT_TYPE_CLASS,
            (0x1f << 2) | 1,
        ];

        let rewrites = transform_method_signature_blob(&mut signature, &cli_map);

        assert_eq!(rewrites, 0);
        assert_eq!(signature[4], (0x1f << 2) | 1);
    }

    #[test]
    fn remaps_generic_instance_arguments() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[0x01] = rift(&[(2, 4)]);
        cli_map.tables[0x02] = rift(&[(3, 6)]);
        let mut signature = vec![
            ELEMENT_TYPE_GENERICINST,
            ELEMENT_TYPE_CLASS,
            (2 << 2) | 1,
            0x01,
            ELEMENT_TYPE_VALUETYPE,
            3 << 2,
        ];

        let rewrites = transform_type_spec_blob(&mut signature, &cli_map);

        assert_eq!(rewrites, 2);
        assert_eq!(signature[2], (4 << 2) | 1);
        assert_eq!(signature[5], 6 << 2);
    }

    #[test]
    fn cli4_subgrammars_follow_cli_blob_transformer() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[table::TYPE_REF as usize] = rift(&[(3, 7)]);
        cli_map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let reference = (3 << 2) | 1;
        // Generic method signatures follow the genuine walk (oracle-backed by
        // the 26H2 LCU): GenParamCount is taken as the parameter count and the
        // walk stops at the first VOID slot, so nothing is remapped.
        let mut generic = vec![0x10, 1, 1, ELEMENT_TYPE_VOID, ELEMENT_TYPE_CLASS, reference];
        let original = generic.clone();
        assert_eq!(
            transform_cli4_method_signature_blob(&mut generic, &cli_map),
            0
        );
        assert_eq!(generic, original);

        // CliBlobTransformer::TransformType has no FNPTR case: the walk stops there.
        let mut fnptr = vec![
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_FNPTR,
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_CLASS,
            reference,
        ];
        let original = fnptr.clone();
        assert_eq!(
            transform_cli4_method_signature_blob(&mut fnptr, &cli_map),
            0
        );
        assert_eq!(fnptr, original);

        // Custom modifiers go through TransformTypeDef, i.e. the signature tag
        // rule: tag 1 uses the TypeDef map (3 -> 6), not the TypeRef map.
        let mut cmod = vec![
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_CMOD_REQD,
            reference,
            ELEMENT_TYPE_I4,
        ];
        assert_eq!(transform_cli4_method_signature_blob(&mut cmod, &cli_map), 1);
        assert_eq!(cmod[4], (6 << 2) | 1);
    }

    #[test]
    fn classic_method_continues_after_a_void_pointer() {
        let mut map = CliMapModel::default();
        map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let mut signature = [
            0,
            1,
            ELEMENT_TYPE_PTR,
            ELEMENT_TYPE_VOID,
            ELEMENT_TYPE_CLASS,
            13,
        ];
        assert_eq!(
            transform_classic_method_signature_blob(&mut signature, &map),
            1
        );
        assert_eq!(signature[5], 25);
    }

    #[test]
    fn classic_standalone_signature_remaps_only_the_first_local() {
        let mut map = CliMapModel::default();
        map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let mut locals = [0x07, 2, ELEMENT_TYPE_CLASS, 13, ELEMENT_TYPE_CLASS, 13];
        assert_eq!(transform_classic_standalone_blob(&mut locals, &map), 1);
        assert_eq!(
            locals,
            [0x07, 2, ELEMENT_TYPE_CLASS, 25, ELEMENT_TYPE_CLASS, 13]
        );
    }

    #[test]
    fn unverified_classic_function_pointer_keeps_compatibility_mapping() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[table::TYPE_REF as usize] = rift(&[(3, 7)]);
        cli_map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let reference = (3 << 2) | 1;
        let signature = vec![
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_FNPTR,
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_CLASS,
            reference,
        ];
        let mut compatibility = signature.clone();
        let mut classic = signature;
        assert_eq!(
            transform_method_signature_blob(&mut compatibility, &cli_map),
            1
        );
        assert_eq!(
            transform_classic_method_signature_blob(&mut classic, &cli_map),
            1
        );
        assert_eq!(classic, compatibility);
    }

    /// KB5137299 .NET express files: classic custom modifiers, field and
    /// property signatures map a TypeRef token through the TypeDef table like
    /// CLASS/VALUETYPE do; with no TypeDef map the token stays.
    #[test]
    fn classic_modifiers_fields_and_properties_take_the_signature_tag_rule() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[table::TYPE_REF as usize] = rift(&[(3, 7)]);
        let reference = (3 << 2) | 1;
        let mut method = vec![
            0,
            1,
            ELEMENT_TYPE_I4,
            ELEMENT_TYPE_CMOD_REQD,
            reference,
            ELEMENT_TYPE_I4,
        ];
        let mut property = vec![
            0x28,
            0,
            ELEMENT_TYPE_GENERICINST,
            ELEMENT_TYPE_CLASS,
            reference,
            1,
            0x0e,
        ];
        let mut field = vec![
            CALLCONV_FIELD,
            ELEMENT_TYPE_CMOD_REQD,
            reference,
            ELEMENT_TYPE_I4,
        ];
        let before = (method.clone(), property.clone(), field.clone());
        assert_eq!(
            transform_classic_method_signature_blob(&mut method, &cli_map),
            0
        );
        assert_eq!(
            transform_classic_property_signature_blob(&mut property, &cli_map),
            0
        );
        assert_eq!(
            transform_classic_field_signature_blob(&mut field, &cli_map),
            0
        );
        assert_eq!((method, property, field), before);

        cli_map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let mut property = vec![0x28, 0, ELEMENT_TYPE_CLASS, reference];
        assert_eq!(
            transform_classic_property_signature_blob(&mut property, &cli_map),
            1
        );
        assert_eq!(property, vec![0x28, 0, ELEMENT_TYPE_CLASS, (6 << 2) | 1]);
    }

    /// KB5137282 .NET express files (x86 system.printing.dll): native
    /// TransformType ends the blob at a custom modifier in a type position;
    /// modifiers are only mapped before a parameter or field type and after
    /// PTR/SZARRAY.
    #[test]
    fn classic_modifier_at_a_type_position_stops_the_blob() {
        let mut cli_map = CliMapModel::default();
        cli_map.tables[table::TYPE_DEF as usize] = rift(&[(3, 6)]);
        let token = 3 << 2;
        let mapped = 6 << 2;

        let mut type_spec = vec![ELEMENT_TYPE_CMOD_OPT, token, ELEMENT_TYPE_CLASS, token];
        let before = type_spec.clone();
        assert_eq!(
            transform_classic_type_spec_blob(&mut type_spec, &cli_map),
            0
        );
        assert_eq!(type_spec, before);

        let mut generic = vec![
            ELEMENT_TYPE_GENERICINST,
            ELEMENT_TYPE_CLASS,
            token,
            1,
            ELEMENT_TYPE_CMOD_OPT,
            token,
        ];
        assert_eq!(transform_classic_type_spec_blob(&mut generic, &cli_map), 1);
        assert_eq!(generic[2], mapped);
        assert_eq!(generic[5], token);

        let mut field = vec![
            CALLCONV_FIELD,
            ELEMENT_TYPE_CMOD_REQD,
            token,
            ELEMENT_TYPE_CLASS,
            token,
        ];
        assert_eq!(
            transform_classic_field_signature_blob(&mut field, &cli_map),
            2
        );
        assert_eq!(
            field,
            vec![
                CALLCONV_FIELD,
                ELEMENT_TYPE_CMOD_REQD,
                mapped,
                ELEMENT_TYPE_CLASS,
                mapped
            ]
        );

        let mut pointer = vec![
            ELEMENT_TYPE_PTR,
            ELEMENT_TYPE_CMOD_OPT,
            token,
            ELEMENT_TYPE_VOID,
        ];
        assert_eq!(transform_classic_type_spec_blob(&mut pointer, &cli_map), 1);
        assert_eq!(
            pointer,
            vec![
                ELEMENT_TYPE_PTR,
                ELEMENT_TYPE_CMOD_OPT,
                mapped,
                ELEMENT_TYPE_VOID
            ]
        );
    }

    const ELEMENT_TYPE_I4: u8 = 0x08;
}
