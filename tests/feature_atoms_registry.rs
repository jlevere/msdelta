use std::collections::HashSet;

const REGISTRY: &str = include_str!("../docs/feature-atoms.tsv");

const HEADER: &[&str] = &[
    "atom",
    "layer",
    "kind",
    "file_types",
    "flag_mask",
    "native_reference",
    "status",
    "proof",
];

const LAYERS: &[&str] = &[
    "format", "codec", "rift", "pe", "x86", "x64", "ia64", "arm", "arm64", "cli", "pipeline",
    "create", "lab",
];

const KINDS: &[&str] = &[
    "parser",
    "classifier",
    "algebra",
    "producer",
    "source_transform",
    "postprocess",
    "codec",
    "pipeline",
    "fixture",
    "gate",
    "create",
];

const STATUSES: &[&str] = &["supported", "partial", "missing", "rejected", "unknown"];
const REQUIRED_MANAGED_ATOMS: &[&str] = &[
    "ManagedFileTypeBranch",
    "PePreprocessManagedClassic",
    "PePreprocessManagedCli4",
    "CliMetadataStaticSchema",
    "CliMetadataFromPe",
    "CliMetadataRowsAndHeaps",
    "Cli4MetadataFromPe",
    "CliMetadataBitstream",
    "Cli4MetadataBitstream",
    "CliMapBitstream",
    "CliCodedTokenMap",
    "TransformContextManaged",
    "MarkNonExeCliMethods",
    "TransformCliDisasm",
    "TransformCli4Disasm",
    "CliBlobCompressedInteger",
    "CliBlobTypeTokenRemap",
    "TransformCliMetadata",
    "TransformCli4Metadata",
    "CliHeapRift",
    "CliTableRift",
    "CliCompressionRift",
    "Cli4CompressionRift",
    "FinalPeCopyRiftManaged",
    "CreateCliMapFromPEs",
    "CreateCli4MapFromPEs",
    "CliMapStringsHash",
    "CliMapBlobAndRvas",
    "CliMapSequenceTables",
    "CreateCli",
    "CreateCli4",
];

const REQUIRED_FRIDA_LAB_ATOMS: &[&str] = &[
    "FridaExportOracle",
    "FridaSymbolMap",
    "FridaStageCapture",
    "FridaCallStageCapture",
    "FridaObjectNormalizer",
    "FridaFixturePromotion",
    "WindowsVersionMatrix",
    "NativeOracleDiff",
];

const REQUIRED_X64_ATOMS: &[&str] = &["DisasmX64", "PdataX64"];

#[derive(Debug, Clone, Copy)]
struct AtomRow<'a> {
    atom: &'a str,
    status: &'a str,
    proof: &'a str,
}

#[test]
fn feature_atom_registry_is_well_formed() {
    let mut lines = REGISTRY.lines().filter(|line| !line.trim().is_empty());
    let header = lines.next().expect("registry has a header");
    assert_eq!(
        header.split('\t').collect::<Vec<_>>(),
        HEADER,
        "registry columns changed; update tests and tools together"
    );

    let mut atoms = HashSet::new();
    let mut row_count = 0usize;

    for (line_number, line) in lines.enumerate() {
        let line_number = line_number + 2;
        let cols = line.split('\t').collect::<Vec<_>>();
        assert_eq!(
            cols.len(),
            HEADER.len(),
            "line {line_number}: expected {} TSV columns, got {}",
            HEADER.len(),
            cols.len()
        );

        let atom = cols[0];
        assert!(
            !atom.is_empty() && atom.chars().all(|c| c.is_ascii_alphanumeric()),
            "line {line_number}: atom names must be non-empty ASCII identifiers"
        );
        assert!(
            atoms.insert(atom),
            "line {line_number}: duplicate atom name {atom}"
        );

        assert!(
            LAYERS.contains(&cols[1]),
            "line {line_number}: invalid layer {}",
            cols[1]
        );
        assert!(
            KINDS.contains(&cols[2]),
            "line {line_number}: invalid kind {}",
            cols[2]
        );
        assert!(
            valid_file_types(cols[3]),
            "line {line_number}: invalid file_types {}",
            cols[3]
        );
        assert!(
            valid_flag_mask(cols[4]),
            "line {line_number}: invalid flag_mask {}",
            cols[4]
        );
        assert!(
            !cols[5].is_empty(),
            "line {line_number}: native_reference must be non-empty"
        );
        assert!(
            STATUSES.contains(&cols[6]),
            "line {line_number}: invalid status {}",
            cols[6]
        );
        assert!(
            valid_proof(cols[7]),
            "line {line_number}: invalid proof {} (want none | oracle:<path> | unit:<path>)",
            cols[7]
        );
        if let Some(path) = proof_path(cols[7]) {
            assert!(
                proof_target_exists(path),
                "line {line_number}: proof cites {path}, which does not exist"
            );
        }
        row_count += 1;
    }

    assert!(row_count >= 40, "registry should cover the known atom map");
}

#[test]
fn managed_cli_atom_set_is_explicit() {
    let atoms = registry_rows()
        .into_iter()
        .map(|row| row.atom)
        .collect::<HashSet<_>>();

    for required in REQUIRED_MANAGED_ATOMS {
        assert!(
            atoms.contains(required),
            "managed CLI atom {required} is missing from registry"
        );
    }
}

#[test]
fn native_x64_atom_set_is_explicit() {
    let atoms = registry_rows()
        .into_iter()
        .map(|row| row.atom)
        .collect::<HashSet<_>>();

    for required in REQUIRED_X64_ATOMS {
        assert!(
            atoms.contains(required),
            "native x64 atom {required} is missing from registry"
        );
    }
}

#[test]
fn frida_oracle_atom_set_is_explicit() {
    let atoms = registry_rows()
        .into_iter()
        .map(|row| row.atom)
        .collect::<HashSet<_>>();

    for required in REQUIRED_FRIDA_LAB_ATOMS {
        assert!(
            atoms.contains(required),
            "Frida oracle atom {required} is missing from registry"
        );
    }
}

/// Every atom that claims progress must cite evidence. This is the core
/// anti-drift invariant: a `supported` or `partial` status cannot float
/// above an empty proof. (Exact status/policy distributions are deliberately
/// not asserted -- pinning tallies tests the map, not the territory.)
#[test]
fn progressing_atoms_cite_evidence() {
    for row in registry_rows() {
        if matches!(row.status, "supported" | "partial") {
            assert_ne!(
                row.proof, "none",
                "{} is {} but cites no proof",
                row.atom, row.status
            );
        }
    }
}

/// A `missing` atom has nothing to prove yet, so it must not cite evidence.
#[test]
fn missing_atoms_cite_no_evidence() {
    for row in registry_rows() {
        if row.status == "missing" {
            assert_eq!(
                row.proof, "none",
                "{} is missing but cites proof {}",
                row.atom, row.proof
            );
        }
    }
}

fn valid_file_types(value: &str) -> bool {
    if matches!(value, "all" | "pe" | "pe,cli") {
        return true;
    }
    value.split(',').all(valid_hex_file_type)
}

fn valid_hex_file_type(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("0x") else {
        return false;
    };
    !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
}

fn valid_flag_mask(value: &str) -> bool {
    value == "-" || value == "unknown" || valid_hex_file_type(value)
}

fn registry_rows() -> Vec<AtomRow<'static>> {
    REGISTRY
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let cols = line.split('\t').collect::<Vec<_>>();
            AtomRow {
                atom: cols[0],
                status: cols[6],
                proof: cols[7],
            }
        })
        .collect()
}

/// A proof cell is `oracle:<path>` or `unit:<path>` (non-empty path), or the
/// bare word `none`. `oracle` cites a genuine/native artifact; `unit` cites
/// in-tree self-consistency / algebra / structural tests only.
fn valid_proof(value: &str) -> bool {
    match value.split_once(':') {
        Some((kind, path)) => matches!(kind, "oracle" | "unit") && !path.is_empty(),
        None => value == "none",
    }
}

/// The path a proof cites, if any (`None` for `none`).
fn proof_path(value: &str) -> Option<&str> {
    value.split_once(':').map(|(_, path)| path)
}

fn proof_target_exists(path: &str) -> bool {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(path)
        .exists()
}
