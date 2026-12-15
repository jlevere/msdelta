//! Classic CLI stages interleaved with the PE source transformations.

use crate::pe::atom::{AtomMeta, SourceCtx, Transform};
use crate::pe::transform::transform_flags;

pub(crate) struct TransformCliDisasm;

impl Transform for TransformCliDisasm {
    fn meta(&self) -> AtomMeta {
        AtomMeta {
            id: "TransformCliDisasm",
            layer: "cli",
            kind: "source_transform",
            file_types: "0x2,0x4,0x8",
            flag_mask: transform_flags::CLI_DISASM,
            native_reference: "TransformCliDisasm::Run",
        }
    }

    fn apply(&self, ctx: &mut SourceCtx<'_>) {
        if let Some(cli) = ctx
            .cli
            .filter(|cli| native_classic_metadata_present(cli.metadata))
        {
            super::disasm::transform_cli_disasm_tokens(ctx.buf, ctx.pe, cli.metadata, cli.map);
        }
    }
}

pub(crate) struct TransformCliMetadata;

impl Transform for TransformCliMetadata {
    fn meta(&self) -> AtomMeta {
        AtomMeta {
            id: "TransformCliMetadata",
            layer: "cli",
            kind: "source_transform",
            file_types: "0x2,0x4,0x8",
            flag_mask: transform_flags::CLI_METADATA,
            native_reference: "TransformCliMetadata::Run",
        }
    }

    fn apply(&self, ctx: &mut SourceCtx<'_>) {
        if let Some(cli) = ctx
            .cli
            .filter(|cli| native_classic_metadata_present(cli.metadata))
        {
            super::metadata_transform::transform_cli_metadata_with_rva_map(
                ctx.buf,
                cli.metadata,
                cli.map,
                ctx.rift,
            );
        }
    }
}

/// Genuine classic `CliMetadata` clears itself when its own layout check fails
/// (see `CliMetadataModel::native_classic_layout_is_valid`); the classic CLI
/// stages then find no tables or heaps and leave the source untouched.
fn native_classic_metadata_present(metadata: &super::metadata::CliMetadataModel) -> bool {
    metadata.flavor != crate::pe::cli::schema::CliSchemaFlavor::Classic
        || metadata.native_classic_layout_is_valid()
}

pub(crate) struct TransformCli4Disasm;

impl Transform for TransformCli4Disasm {
    fn meta(&self) -> AtomMeta {
        AtomMeta {
            id: "TransformCli4Disasm",
            layer: "cli",
            kind: "source_transform",
            file_types: "0x10,0x20,0x40,0x80",
            flag_mask: transform_flags::CLI4_DISASM,
            native_reference: "TransformCli4Disasm::Run",
        }
    }

    fn apply(&self, ctx: &mut SourceCtx<'_>) {
        if let Some(cli) = ctx.cli {
            let _ =
                super::disasm::transform_cli4_disasm_tokens(ctx.buf, ctx.pe, cli.metadata, cli.map);
        }
    }
}

pub(crate) struct TransformCli4Metadata;

impl Transform for TransformCli4Metadata {
    fn meta(&self) -> AtomMeta {
        AtomMeta {
            id: "TransformCli4Metadata",
            layer: "cli",
            kind: "source_transform",
            file_types: "0x10,0x20,0x40,0x80",
            flag_mask: transform_flags::CLI4_METADATA,
            native_reference: "TransformCli4Metadata::Run",
        }
    }

    fn apply(&self, ctx: &mut SourceCtx<'_>) {
        // Like the classic stage, RVA columns (MethodDef.RVA, FieldRVA.RVA) are
        // remapped through the PE rift; the LCU oracle shows CLI4 does the same.
        if let Some(cli) = ctx.cli {
            if cli.metadata.flavor == crate::pe::cli::schema::CliSchemaFlavor::Cli4 {
                super::metadata_transform::transform_cli_metadata_with_rva_map(
                    ctx.buf,
                    cli.metadata,
                    cli.map,
                    ctx.rift,
                );
            }
        }
    }
}
