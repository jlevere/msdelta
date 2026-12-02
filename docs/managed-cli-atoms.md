# Managed PE delta format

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
