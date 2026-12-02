# Working on msdelta

Implement the formats in both directions in pure Rust. Describe each wire rule in
terms of its inputs, address space, transformation, and output. Distinguish
behavior observed in Windows from an inferred reason for an encoder choice.

## Evidence and clean-room rules

- Check decode against Windows-produced deltas and expected target bytes. Check
  encode by applying Rust output with the corresponding Windows DLL. A Rust
  round trip checks agreement between the two Rust paths.
- Use native before/after captures for claims about an individual transform.
- Use disassembly, decompilations, and reference implementations for research
  only. Never copy proprietary source, decompiler output, or disassembly into
  code, comments, fixtures, or commit messages.
- Preserve fixture provenance. Keep private binaries and lab output local.
- Use plain text without emoji in source, comments, and commits. Write summary
  Markdown files only when explicitly requested.

## Development

```sh
nix develop
cargo build
cargo nextest run --workspace --all-features
```

See the [README](README.md#compatibility) for compatibility and evidence.
