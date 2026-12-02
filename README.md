# msdelta

Pure-Rust implementation of Microsoft's MSDelta binary patch format. Encodes and decodes PA30 and PA31 deltas, with incomplete PA19 decoding — the formats behind Windows Update, WinSxS manifest compression, MSP/MSU patches, and WSUSSCAN.cab.

No Windows dependencies. No C bindings. Just `&[u8]` in, `Vec<u8>` out.

## Usage

```rust
// Apply a delta
let target = msdelta::pa30::apply(&reference, &delta)?;

// Create a delta
let delta = msdelta::pa30::create(&old_file, &new_file)?;

// Decompress a DCM-wrapped WinSxS manifest
let pa30_data = msdelta::dcm::strip(&compressed_manifest)?;
let xml = msdelta::pa30::apply(&base_manifest, pa30_data)?;
```

### Encoder options

```rust
use msdelta::pa30::*;

let delta = CreateOptions::new()
    .file_type(FileType::Auto)         // auto-detect PE, fall back to RAW
    .hash_algorithm(HASH_ALG_SHA256)   // embed integrity hash
    .version(FormatVersion::PA31)      // or FormatVersion::PA30 (default)
    .execute(&old_file, &new_file)?;
```

## Command-line tool

The crate ships an `msdelta` binary (enabled by default via the `cli` feature):

```sh
cargo install msdelta          # or: cargo build --release, then target/release/msdelta
```

```sh
# Decompress a WinSxS manifest (DCM wrapper and delta format auto-detected)
msdelta apply base_manifest.bin core.manifest -o core.xml

# Create a delta, with an embedded SHA-256 integrity hash
msdelta create old.bin new.bin -o patch.delta --hash sha256

# Apply a delta and also emit the reverse delta (target -> reference)
msdelta reverse old.bin patch.delta -o reverse.delta --target new.bin

# Inspect a delta header (raw PA30/PA31 or DCM; PA19 parsing is incomplete)
msdelta info core.manifest

# Hash a buffer (--normalize zeroes volatile PE fields first)
msdelta signature mydll.dll --hash sha256 --normalize

# Shell completions
msdelta completions zsh > ~/.zsh/completions/_msdelta
```

Output goes to stdout when `-o` is omitted, so commands compose in pipelines;
the tool refuses to dump a binary delta onto an interactive terminal. Run
`msdelta <command> --help` for the full option set.

Library-only consumers can drop the clap/anyhow dependencies entirely:

```toml
msdelta = { version = "0.1", default-features = false }
```

## Compatibility

| Path | Evidence and limits |
|------|---------------------|
| PA30 RAW and DCM manifests | The decoder reconstructs the bundled manifests against Windows output hashes. The writer emits PseudoLzx. For RAW input, the `BsDiff` option sets flag `0x100` on a PseudoLzx patch. |
| PA30 PE (i386 and AMD64) | On Windows Server 2025 build 26100.32230, `msdelta.dll!ApplyDeltaB` reconstructed all 659 local bulk targets byte for byte from Rust `create --type auto --hash md5` output. Auto-detection used PE for 658 and RAW for one. Rust apply reconstructed 658 of the 659 targets from fresh `msdelta.dll!CreateDeltaB` MD5 deltas. The exception is the x86 managed `Microsoft.Management.Infrastructure.Native.dll`. |
| Classic managed PE (.NET) | Rust apply matches 78 of 80 targets in the local managed corpus. All 14 committed managed cases pass apply and Rust encode/apply. Signature grammar and byte ownership during transformation remain partial. |
| PA31 | The local Windows Update corpus covers 377 baseless RAW deltas and the reverse corpus covers 11 native reverse deltas. Committed header tests reproduce Rust RAW output accepted by `UpdateCompression.dll` with MD5, SHA-256, and no hash. |
| PA19 | The parser misreads sizes in the native source-dependent fixture. Source-seeded, multi-chunk apply is incomplete. There is no PA19 writer. |

Managed CLI4 apply is rejected. The ARM, ARM64, and IA64 instruction and
exception-directory transforms are unimplemented. LZMS payload decoding is
available on apply. The public delta writer offers PseudoLzx and the RAW flag
option described above.

The [feature index](docs/feature-atoms.tsv) links individual operations to tests
and Windows captures. Its `proof` column identifies a Windows artifact or replay
(`oracle:`), a Rust-only test (`unit:`), or an evidence gap (`none`).
The [PA30 copy semantics chapter](docs/pa30-copy-semantics.md) traces a source copy across a rift breakpoint.
The [managed format notes](docs/managed-cli-atoms.md)
describe the metadata and copy maps. For native comparisons, see the
[Windows cross-check](tests/windows/README.md) and [stage capture runbook](lab/frida/README.md).

## API surface

Library entry points corresponding to Windows delta operations:

| Win32 function | Rust equivalent |
|----------------|-----------------|
| `ApplyDeltaB` | `pa30::apply()` |
| `CreateDeltaB` | `pa30::create()` / `CreateOptions` |
| `ApplyDeltaGetReverseB` | `pa30::apply_get_reverse()` applies the input, then creates a forward delta in the opposite direction |
| `ApplyDeltaProvidedB` | `pa30::apply_into()` |
| `GetDeltaInfoB` | `pa30::get_info()` |
| `GetDeltaInfoExB` | `pa30::get_info_ex()` |
| `GetDeltaSignatureB` | `pa30::get_signature()` |
| `DeltaNormalizeProvidedB` | `pa30::normalize_for_signature()` |

## Building

```sh
cargo build                       # library + msdelta binary
cargo build --no-default-features # library only (no clap/anyhow)
cargo test --workspace --all-features
```

MSRV: 1.85

## License

MIT OR Apache-2.0
