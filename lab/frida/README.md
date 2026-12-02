# Frida Lab

This lab captures native MSDelta behavior from live Windows DLLs. The
`FridaExportOracle` adapter records calls to
`ApplyDeltaB`, `ApplyDeltaGetReverseB`, and `CreateDeltaB`.

The wrapper can run `crates/oracle/lab/oracle_harness.ps1` or a custom test
program under Frida. It records the buffers passed to and returned by each
export.

## Setup

Use the repo's Nix shell for local controller tooling. Do not install Node or
pnpm globally for this lab:

```sh
nix develop
pnpm --dir lab/frida run check
```

Run live captures against the Windows lab host or another Windows machine that
can load the target DLLs. The usual lab entry point is:

```sh
ssh jackson-dev
```

The stable setup on `jackson-dev` keeps Node and pnpm local in the Nix shell,
but runs `frida-inject.exe` on the Windows VM and imports its stdout plus
file-sink blobs afterward. This path avoids the current remote
`frida-server.exe` attach/spawn crash on that VM.

Remote `frida-server.exe` support remains scaffolded for Windows hosts where it
is stable:

```sh
ssh jackson-dev 'C:\Users\localuser\tools\frida-server.exe --version'
ssh jackson-dev 'powershell -NoProfile -Command "Start-Process C:\Users\localuser\tools\frida-server.exe -ArgumentList ''-l'', ''127.0.0.1:27042'' -WindowStyle Hidden"'
ssh -N -L 127.0.0.1:27042:127.0.0.1:27042 jackson-dev
```

`pnpm run check` only verifies JavaScript syntax. Live capture requires the Frida
runtime to support the target process architecture. The Node package is pinned
to the Frida runtime used by the lab tools.

## Export Capture

The wrapper launches a command, injects `agent/export-oracle.js`, and writes a
run directory:

```powershell
pnpm capture:export -- `
  --remote 127.0.0.1:27042 `
  --out out\raw-smoke `
  --case-id raw-smoke `
  -- powershell.exe -NoProfile -ExecutionPolicy Bypass `
    -File ..\..\crates\oracle\lab\oracle_harness.ps1 `
    -Dir C:\oracle-run `
    -Dll msdelta.dll `
    -Out C:\oracle-run\result.msdelta.json
```

Any process that calls the exported native APIs works. The output layout is:

```text
out/raw-smoke/
  run.json
  cases/
    raw-smoke/
      capture.json
      blobs/
        <call-id>-source.bin
        <call-id>-delta.bin
        <call-id>-target.bin
```

`run.json` records the target command, host OS, Frida target PID, and loaded
DLL modules with SHA-256 hashes where the host can read the module files.
`capture.json` records call events and points to binary blobs.

## Inject Capture

On `jackson-dev`, local `frida-inject.exe` works even when remote
`frida-server` attach/spawn is unstable. The agent supports an optional file
sink for that path: prepend a small definition before `agent/export-oracle.js`
and inject the combined script.

```javascript
globalThis.MSDELTA_EXPORT_ORACLE_BLOB_DIR = "C:\\\\oracle-run\\\\blobs";
```

With the file sink set, event messages still print to `frida-inject` stdout and
blob messages include `file_sink_path`; the binary bytes are written by the
agent inside the target process.

After copying `frida-out.txt` and the blob directory back to the repo-local
machine, normalize them into the same output layout as the Node Frida wrapper:

```sh
pnpm --dir lab/frida import:inject -- \
  --stdout out/raw-smoke/inject/frida-out.txt \
  --blob-dir out/raw-smoke/inject/blobs \
  --out out/raw-smoke/normalized \
  --case-id raw-smoke
```

The importer also accepts repo-root-relative paths when invoked through pnpm;
it resolves existing input files against the original shell directory when
`INIT_CWD` is present.

## Managed Corpus

`managed-corpus.ps1` is the repeatable entry point for creating real managed
PE source/target pairs on a Windows lab host. It uses the .NET Framework
compiler already present on Windows and writes a normal oracle `job.json`.
For normal lab use, run the host-side wrapper from the repo's Nix shell:

```sh
nix develop -c lab/frida/capture-managed-corpus.sh
```

The wrapper stages the generator, oracle harness, export agent, stage agent, and
symbol maps on `jackson-dev`; selects the `msdelta.dll` stage map with
`Get-FileHash`; runs native `CreateDeltaB`/`ApplyDeltaB` controls; pulls the
corpus back under `lab/frida/out/managed-corpus`; and normalizes the Frida
file-sink capture. Override `SSH_HOST`, `REMOTE_ROOT`, `OUT_DIR`, or `CASE_ID`
when using another lab host or output directory.

The underlying Windows-side commands are:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File .\managed-corpus.ps1 `
  -OutDir C:\msdelta-managed-corpus

powershell -NoProfile -ExecutionPolicy Bypass `
  -File .\oracle_harness.ps1 `
  -Dir C:\msdelta-managed-corpus `
  -Dll msdelta.dll `
  -Out C:\msdelta-managed-corpus\result.msdelta.json
```

The managed corpus is deliberately small but diverse: string/user-string
changes, metadata row growth, generic signature blobs, custom attributes,
manifest resources, one x64 managed PE, and constructor-boundary IL token
cases. Each case requests
`native_to_ours` and `native_to_native`, so the lab emits native `.gold` deltas
and proves those deltas apply back to the expected target before we use them as
fixtures.

The .NET Framework compiler on the current lab host does not support Roslyn's
deterministic-output flag, so rerunning the generator can produce different PE
bytes and different native deltas. Treat `tests/fixtures/atoms/ManagedNativeCorpus`
as a curated snapshot and treat fresh `lab/frida/out/managed-corpus` output as a
new validated sample set.

## Stage Fixture Promotion

Promote small atom fixtures from a normalized lab capture instead of copying
stage records by hand. The first promotion mode covers successful
`CliBlobCompressedInteger` `GetBlobContent` call records:

```sh
pnpm --dir lab/frida promote:stage -- \
  --mode cli-blob-compressed-integer \
  --normalized lab/frida/out/managed-corpus/normalized \
  --source-case managed-corpus-msdelta \
  --out tests/fixtures/atoms/FridaStageCapture/cli-blob-compressed-integer-win26100 \
  --case-id cli-blob-compressed-integer-win26100 \
  --force
```

That mode selects one representative per
encoded-width/decoded-length/encoded-prefix tuple, strips raw pointers and lab
paths, rewrites stable event IDs, and emits `case.toml`, `capture.json`, and
normalized object JSON files. It intentionally records current coverage limits;
the Win26100 managed corpus only exercises successful one-byte blob length
prefixes, so malformed and multi-byte cases still need targeted native samples.

## DLL Build Updates

Export capture is not locked to the current DLL build: it hooks public exports
by name. Internal stage capture is intentionally hash-locked because it hooks
private RVAs and reads private object layouts. When Windows updates
`msdelta.dll`, the generic Frida harness should still be usable, but stage
capture will not run until the new DLL hash has a validated symbol map under
`lab/frida/symbol-maps`.

Run this before spending time on a full managed-corpus capture against a fresh
VM or after Windows Update changes the lab host:

```sh
nix develop -c lab/frida/check-stage-symbol-map.sh
```

If `stage_supported=false`, the next step is not to copy the old map blindly.
Create a new map for the reported SHA-256 only after confirming the internal
function RVAs, reader layout, and object layout against that exact DLL. The
managed-corpus wrapper fails before the oracle run starts when the map is
missing, and the stage agent also rejects mismatched hashes or image sizes, so a
future build should produce an unmapped preflight failure rather than corrupt
fixtures.

## Stage Agent Modules

Stage capture is split into a generic hook runner and atom modules:

```text
agent/
  stage-oracle.js              generic symbol-map validation and hook lifecycle
  stage/
    reader-window.js           BitReader snapshot, replay, and standalone stream capture
    cli-managed.js             managed CLI metadata/map extraction adapters
```

Private object layouts and function RVAs are specific to the DLL hash.
The stage agent records parser inputs by replaying the consumed bit window.
It stores normalized objects separately from input bytes. For non-reader calls,
it records the inputs, return value, and logical object state used for replay.
The [symbol maps](symbol-maps/) identify the available hooks for each build.

## Contract Notes

In the Windows x64 ABI, `DELTA_INPUT` is larger than eight bytes and is passed
by pointer to a caller-provided temporary. The export oracle reads
those temporary structures on function entry, copies the input buffers
immediately, and reads `DELTA_OUTPUT` buffers on function return before the
caller can release them with `DeltaFree`.

Export captures establish behavior at the API boundary. An intermediate
transform needs its own before/after capture on the same input.
