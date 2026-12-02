# PA30 managed PE delta format

CLI denotes the Common Language Infrastructure metadata and IL in a managed PE.
Classic CLI and CLI4 select different metadata schemas. The file type selects
the branch, and the CLR header identifies a managed source image.

## File-Type Branches

| Branch | File types | PE info reader | Source metadata | Target metadata | Transform flags |
|---|---|---|---|---|---|
| classic CLI | `0x2`, `0x4`, `0x8` when CLR metadata exists | `PortableExecutableInfo::FromBitReader` | `CliMetadata` | `CliMetadata` | `0x4000`, `0x8000` |
| CLI4 | `0x10`, `0x20`, `0x40`, `0x80` | `PortableExecutableInfoCli4::FromBitReader` | `Cli4Metadata` | `Cli4Metadata` | `0x200000`, `0x400000` |

The wire layouts below describe the classic path. The Rust CLI4 reader also uses
this shape. Its coverage comes from synthetic records.

## Bitstream Structures

### PortableExecutableInfo

Native readers and schema helpers

- `PortableExecutableInfo::FromBitReader`
- `PortableExecutableInfoCli4::FromBitReader`

The fields appear in this order.

```text
u64 image_base
u32 checksum
u32 time_date_stamp
RiftTable target_rva_to_file_offset
CliMetadata or Cli4Metadata target_metadata
```

The CLI4 reader uses the same first fields as the classic reader, but stores
the metadata object in the CLI4 metadata slot.

### CliMetadata

Native readers and schema helpers

- `CliMetadata::FromBitReader`
- `CliMetadata::Init`
- `Cli4Metadata::Init`
- `CliMetadata::CheckStaticData`
- `Cli4Metadata::CheckStaticData`

The fields appear in this order.

```text
bit present
if present == 0:
  empty metadata
else:
  u32 metadata_file_offset
  u32 metadata_size
  u32 metadata_rva
  u32 stream_count
  u32 stream_headers_end
  u32 strings_offset
  u32 strings_size
  u32 user_strings_offset
  u32 user_strings_size
  u32 blob_offset
  u32 blob_size
  u32 guid_offset
  u32 guid_size
  u32 tables_offset
  u32 tables_size
  bit wide_strings_heap
  bit wide_guid_heap
  bit wide_blob_heap
  u64 valid_table_mask
  for table_id in 0..64:
    if valid_table_mask bit table_id is set:
      u32 row_count
    else:
      row_count = 0
```

The parser derives the following values.

- 64 row counts.
- Per-table row byte sizes.
- Per-table file offsets for the first row.
- Column widths, including 2- or 4-byte heap, table, and coded indexes.
- Per-column byte offsets inside each row.
- Static table schema checks.
- Typed row lookup by table id and nonzero RID.
- Typed column decoding into primitive, heap, table, and coded-index values.
- Heap accessors for `#Strings`, `#US`, `#Blob`, and one-based `#GUID` entries.

The PE scanner (`CliMetadata::Init` and `Cli4Metadata::Init`) derives the same
model from a real metadata root. It validates the `BSJB` metadata root, stream
header bounds, duplicate stream names, `#~`, `#Strings`, `#US`, `#Blob`, and
`#GUID` offsets and sizes.

### CliMap

Native map operations

- `CliMap::FromBitReader`
- `CliMap::MapCoded`
- `CliMap::MapCodedExact`

The fields appear in this order.

```text
bit present
if present == 0:
  empty rift tables:
    strings heap
    user strings heap
    blob heap
    guid heap
    64 metadata table maps
else:
  IntFormat heap_source_format
  IntFormat heap_target_format
  IntFormat table_source_format
  IntFormat table_target_format
  RiftTable strings_heap_map using heap formats
  RiftTable user_strings_heap_map using heap formats
  RiftTable blob_heap_map using heap formats
  RiftTable guid_heap_map using table formats
  for table_id in 0..64:
    RiftTable table_map using table formats
```

These are shared-format rift maps, not full standalone `RiftTable` records.
The four `IntFormat` values are read once and reused for every heap/table map.
Each individual map is then a signed entry count followed by
source-delta/offset-delta pairs. The semantic entry is
`source_acc -> source_acc + offset_acc`. A populated `CliMap` can still contain
empty individual maps; those are represented as count `0`, not as nested
present bits.

`CliMap::MapCoded(kind, value)` uses a native coded-token descriptor table:

```text
tag_bits = coded_schema[kind].tag_bits
tag = value & ((1 << tag_bits) - 1)
rid = value >> tag_bits
target_table = coded_schema[kind].tag_to_table[tag]
```

For `MapCoded`, invalid tags and `target_table == 0x40` are identity returns.
Otherwise the RID is mapped through the `CliMap` table rift for
`target_table` and reassembled with the original tag. For `MapCodedExact`,
invalid tags, sentinel-table tags, absent table maps, non-exact RIDs, and exact
targets with low 32 bits of `0xffffffff` return `0xffffffff`. Native
reassembly uses the low 32 bits of the mapped RID; it does not surface
overflow or zero-RID errors at this method boundary.

## Source transforms and copy placement

The decoder reads the target PE info, the preprocessing rift, and the CLI map.
It applies the enabled transforms to the source in registry order. Classic IL
disassembly and metadata rewriting follow PE relocation and precede the x86
instruction passes. [Transform order](../src/pe/atom.rs)

Metadata rows use one-based RIDs. `#Strings`, `#US`, and `#Blob` entries use
byte offsets. `#GUID` entries use one-based indexes. IL token rewriting uses
the table or heap named by the operand. Classic apply visits one-based
MethodDef RIDs below the row count, leaving the last row untouched. Constructors
in the visited range use the same token map as other methods. A switch operand
carries a count and branch displacements. Metadata signature blobs have their
own grammar and in-place width constraints. [IL operand handling](../src/pe/cli/disasm.rs) ·
[Signature grammar tests](../src/pe/cli/native_signature_tests.rs)

The CLI compression rift maps target file offsets into the transformed source.
It combines byte-heap mappings with row mappings for metadata tables and
`#GUID`. Changes in column width need extra entries within the row. The
source fill offset comes from the first pair of adjacent zero bytes in the
transformed source, or its length if there is no such pair. [Rift construction](../src/pe/cli/rift.rs)

The decoder merges CLI and PE copy-map entries by their input coordinate
(target file offset), preserving the ordering of equal keys. It then applies the reference-length origin shift
for the decompressor. [Copy-map composition](../src/pa30/copy_map.rs)

## Classic PA30 metadata rewriting

The metadata transform (flag `0x8000`) edits a working copy of the source PE.
Its inputs are the source metadata layout and the patch's maps for heaps,
tables, and RVAs. Its output is a byte buffer that later PE stages and
PseudoLzx can read. A metadata row ID (RID), an offset into the `#Blob` heap,
and a file offset are three different coordinates. Only the last one identifies
a byte in that buffer. The Windows observations below are from Server 2025
build `26100.32230`, using the system `msdelta.dll`.

### When the source contributes metadata

Compute each table's extent from the row count and the column widths for the
selected schema. The classic `GenericParam` row has a trailing `Kind` column
after `Number`, `Flags`, `Owner`, and `Name`. Its width is that of a
`TypeDefOrRef` coded index. CLI4 uses the four-column layout. If the computed
rows extend past the declared end of the source `#~` stream, classic apply
uses an empty source metadata object. It skips the source CLI rewrites and
contributes no CLI copy-map entries. PE preprocessing and patch application
continue. [Schema](../src/pe/cli/schema.rs) · [Source layout reader](../src/pe/cli/metadata.rs)

**Windows observation.** Three copies of an assembly with one `GenericParam`
row differed only in the declared `#~` length. All physical bytes were present.
The four-column layout occupied 366 bytes including the table-stream header
and row counts. The classic trailing column needed two more. At lengths 366
and 367 Windows supplied an empty source metadata object and zero CLI copy-map
entries. At 368 it supplied source metadata and 16 entries. This experiment
establishes the extent boundary for this assembly. Other stream-header errors
require their own evidence. [Inputs, native patches, and observed presence flags](../tests/fixtures/atoms/CliSharedSignaturesNative/provenance.json)

### Which bytes a signature rewrite owns

While processing a blob-index column, retain its original nonzero heap offset
before mapping the index stored in the row. Read the signature at the source
heap base plus that original offset. A compressed length prefix gives the size
of the following payload. Process each distinct offset once, using the first
owner in metadata table order to select the grammar. A constant can therefore
claim a blob without changing its contents. [Metadata transform](../src/pe/cli/metadata_transform.rs)

| Form | Classic apply behavior supported by the captures |
|---|---|
| Shared method or field signature | A definition and a member reference can point to the same blob. Both row indexes can be mapped, but a type token in the shared payload receives one rewrite. A field signature starts with `06` and describes one type. |
| Method return or parameter | In the tested ordinary methods, a bare `VOID` return leaves subsequent parameter tokens untouched. A `PTR VOID` (`0f 01`) completes one type, and the next parameter remains eligible for rewriting. |
| Standalone local signature | After `LOCAL_SIG` (`07`) and the compressed local count, visit the first local type. Windows rewrote only the first token for locals `(A, B)` and `(B, A)`. For `(int32, A, B)` both class tokens stayed unchanged. For `(A[], B)` it rewrote the element type of the first local. |
| Embedded `CLASS` or `VALUETYPE` token | Read the compressed value, split off its low two tag bits, map the remaining RID, and restore the tag. In classic signature probes, moving `TypeDef` rows moved tokens with tag 0 or 1. Moving only `TypeRef` rows left the tested tag-1 tokens unchanged. Ordinary coded-index **columns** use the column schema's tag-to-table mapping. |

The shared-blob control makes ownership visible. The assembler interned a
literal string constant and the first local signature at the same heap offset.
Windows preserved their shared bytes, even though the first local's RID moved.
Removing the constant let Windows rewrite that token. These outcomes support
the first-owner rule. Sorting offsets and discarding later owners is the
decoder's way to reproduce it. [Controlled assemblies](../tests/fixtures/atoms/CliSharedSignaturesNative/) ·
[Independent table-movement captures](../tests/fixtures/atoms/CliSignatureGrammarNative/)

### When the mapped token needs a different width

A tag-0 type token encodes `RID << 2`. RID 31 encodes as `7c`, and RID 32
encodes as `80 80`. In two Windows-built assemblies, inserting one type moved
the class `Edge` across this boundary. The native `TypeDef` map confirmed the
move in both directions. The signature of `Visit(Edge, Later, Early)` contains
three consecutive `CLASS` parameters. The other two types move within their
existing widths, so their bytes reveal where the walk resumes.

| RID move for `Edge` | Source parameters before the Windows metadata stage | Same source bytes after the stage | Parameters in the reconstructed target |
|---|---|---|---|
| 31 → 32 | `12 7c · 12 80 80 · 12 78` | `12 7c · 12 80 84 · 12 7c` | `12 80 80 · 12 80 84 · 12 7c` |
| 32 → 31 | `12 80 80 · 12 80 84 · 12 7c` | `12 7c 80 · 12 80 80 · 12 78` | `12 7c · 12 80 80 · 12 78` |

Each `12` is a `CLASS` element. Dots mark the original parameter boundaries in
the source columns and the target boundaries in the last column. On widening,
the source's one-byte field stays `7c`. On narrowing, the first `80` becomes
`7c` and the second `80` stays in place. A separate 33 → 31 capture gave
`80 84` → `7c 84`, retaining a different trailing byte. In both directions the
following parameter changes at its original source offset. The source blob's
length prefix is unchanged. Windows applied each MD5 patch to produce the
independently assembled target. [Native observations, stage buffers, and patches](../tests/fixtures/atoms/CliTokenWidthNative/)

The decoder reproduces these observations by saving the input token width,
encoding the mapped value in its shortest form, and writing that prefix only
if it fits inside the input field. It resumes at the end of the original field
even if the write used fewer bytes. The same experiment with larger row counts
exercised crossings between two and four bytes and between one and four. This
rule describes the classic embedded type tokens exercised here. [Windows capture recipe](../lab/cli-signatures/grammar/capture-token-width.ps1) ·
[Regression test](../src/pe/cli/native_signature_tests.rs)

### Generic method arity

For a generic method, the signature header carries the calling convention,
compressed generic arity, and compressed parameter count. The classic PA30
walker uses the first compressed integer after the convention as its count.
It then starts interpreting types at the parameter-count encoding, with a
budget of that first integer plus one type entry.

Windows showed the effect on both method definitions and member references.
In the three-parameter probe, the source signature starts with `10 <arity> 03`.
The apparent first type byte, `03`,
consumes a slot. The remaining slots can reach the return and the parameters.
With a TypeDef map that adds one to the tested RIDs, the source type tokens
`08 0c 10 14` become `0c 0c 10 14` at arity one and `0c 10 14 14` at
arity three. Arity four reaches all four tokens. An arity of 128, encoded as
`80 80`, also reached all four. With zero or one declared parameter the
tested generic signatures received no token rewrites. At arity one, a parameter
count of 14 let Windows rewrite only the return token. Counts of 15 and 16
let it rewrite the return and first parameter. An arity-only control with
fixed TypeDef RIDs received no rewrites. [Windows stage buffers, maps, and per-signature byte changes](../tests/fixtures/atoms/CliMethodArityNative/provenance.json)

### Worked example from the x86 management DLL

In `Microsoft.Management.Infrastructure.Native.dll`, source `MethodDef` row
223 describes `BuildCatchObjectHelper`. Follow its third parameter through
metadata preprocessing and a target copy. Byte values and file offsets below
are hexadecimal. Row IDs and lengths are decimal.

1. **Locate the token.** The row's signature index is `0xa4f`. The source
   `#Blob` heap starts at file offset `0x1bf40`, so its length prefix is at
   `0x1c98f`. The prefix `13` introduces 19 payload bytes. The method header
   `00 04 08` gives the default calling convention, four parameters, and an
   `int32` return. After the first parameter, the second is `0f 01` (`void*`).
   The third starts with `0f 11` (pointer to a value type), followed at
   `0x1c99b` by `89 44`.
2. **Map the row.** Decode the two-byte integer as
   `((0x89 & 0x3f) << 8) | 0x44 = 0x944`. Its tag is 0 and its RID is
   `0x944 >> 2 = 593`, the source `TypeDef` row for `_s_HandlerType`. The
   Windows capture of the `TypeDef` map has consecutive anchors `(419, 425)`
   and `(597, 604)`. RID 593 lies in the first interval, so add
   `425 − 419 = 6`. Target RID 599 names the same type. Reassemble the coded
   value as `(599 << 2) | 0 = 0x95c`, which still fits in two bytes.
3. **Check the native write.** Immediately before the metadata stage Windows
   had `89 44` at source offsets `0x1c99b..0x1c99c` inclusive. Immediately
   afterward it had `89 5c`. The transformed source passed to decompression
   still contained `5c` at `0x1c99c`. Ending the walk at the preceding
   `void*` would leave the old low byte `44` there.
4. **Follow the copy.** Decoding this patch in Rust gives a 40-byte
   `SOURCE_COPY` starting at target file offset `0x1caab`. The reference is
   `0x36740` bytes long. At target offset `0x1cab8`, the virtual position is
   `0x36740 + 0x1cab8 = 0x531f8`. The captured copy-map anchor
   `(0x520a8, 0x1b84c)` gives a displacement of `−0x3685c` up to the next
   anchor at `0x57733`. Thus this byte comes from transformed-source file offset
   `0x531f8 − 0x3685c = 0x1c99c`. Windows' final target contains `5c` at
   `0x1cab8`. [PA30 copy semantics](pa30-copy-semantics.md)

The same DLL also illustrates shared ownership. `Field` row 488 and
`StandAloneSig` row 342 both refer to heap offset `0x1dfe`. Its field
signature contains a pointer to a value type. Windows changed that token
from `84 bc` to `84 d4` (RID 303 to 309). Applying the same map again for
the second owner would produce `84 ec`.

**Evidence and limits.** The Windows stage buffers, table and copy maps, and
complete target are direct observations. The grammar walk, interval arithmetic,
and decoded copy instruction explain how to reproduce those bytes. Applying
the original Windows-created patch in Rust verified its embedded MD5
(`c61ef71b755ddd278f1d5d54c0e8ce09`) and matched all 223,136 target bytes.
The private patch has SHA-256
`0c27922658125143dc7e09458c1ebe9b22c6e983600b70608ddaf47414ae512b`.
The redistributable fixtures replay the corresponding behaviors on small
assemblies. [Windows regression test](../src/pe/cli/native_signature_tests.rs)

Putting the target's row number into the source signature lets this patch copy
the byte directly. Improving copy reuse is a plausible encoder rationale.
Microsoft's reason for the first-local behavior is unknown. Nested
function-pointer signatures and modifier-token mapping remain only partially
characterized. For the other two tag values, the Rust signature
walker maps tag 2 through `TypeSpec` and preserves tag 3. The x86 example
establishes an equal-width, tag-0 rewrite. The controlled width crossings
above establish what happens when the mapped value grows or shrinks.
[Signature walker](../src/pe/cli/signature.rs)

## Encoder map construction

| Atom | Native reference | Purpose |
|---|---|---|
| `CliMapFromPEs` | `CliMapFromPEs::Run` | Build classic `CliMap` from source/target PE metadata. |
| `Cli4MapFromPEs` | `Cli4MapFromPEs::Run` | Build CLI4 `CliMap` from source/target PE metadata. |
| `CliMapStringsHash` | `StringsStreamHashTable::Init` | Match `#Strings` entries between source and target. |
| `CliMapBlobAndRvas` | `ProcessBlobStreamAndRvas` | Match blob-stream entries and method RVA-derived records. |
| `CliMapSequenceTables` | `ProcessSequenceTable`, `ProcessTripletTable` | Match metadata rows using schema-specific row keys. |
| `GetPortableExecutableInfoManaged` | `GetPortableExecutableInfo`, `GetPortableExecutableInfoCli4` | Emit target PE info and target metadata for CreateDeltaB. |

The map builder matches strings and metadata rows, then uses mapped rows to
derive blob and RVA correspondences. Collision and duplicate selection affect
which source bytes can be reused. The public PE encoder currently emits an
empty preprocessing rift and an empty managed map. [Map builder](../src/pe/cli/create_map.rs) ·
[Public encoder](../src/pa30/encode.rs)
