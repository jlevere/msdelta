# PA30 PseudoLzx copy semantics

A forward PA30 PseudoLzx patch reconstructs the target in order. Each
instruction emits a literal or copies a run of bytes. A `SOURCE_COPY` can read
several different source ranges in one instruction. The rift table says which
source position corresponds to each part of the target.

## The decoder's coordinates

Let `R` be the reference supplied to the decompressor, `N` its length, and
`t` the number of target bytes already emitted. RAW deltas use the original
reference. PE preprocessing can rewrite bytes before decompression, so for a
PE delta `R` is the transformed source. The decoder uses the following logical
layout, even when the two buffers occupy separate allocations.

```text
virtual positions   [0, N)           [N, N + t)          N + t
contents            reference R     emitted target      next write
```

At the next write position `p = N + t`, a copy at distance `d` starts reading
at virtual position `q = p - d`. If `0 <= q < N`, the byte is `R[q]`. If
`N <= q < p`, the byte is target output `q - N`. Reading and appending proceed
in order. For example, if the output ends in `AB`, a distance-2 copy of five
bytes appends `ABABA`. The third byte of the copy can read the first byte it
just emitted. A copy can also begin in the reference and continue into output. For each byte, the read position must be
inside the reference or the output available at that step. The Rust decoder
limits the final match to the remaining target size.

## How a match selects bytes

The patch can carry rift entries, and PE preprocessing can supply a caller
rift. The decoder combines them, adds the reference-boundary anchor `(N, 0)`,
and sorts by input position. In this copy map an anchor `(a, b)` associates
virtual position `a` with read position `b`. It contributes displacement
`s = b - a` from `a` up to the next distinct breakpoint. With just the boundary
anchor, `s = -N` and a source copy at target offset `t` reads `R[t]` while
that offset lies in the reference.

For a parsed PE, the caller map is built by composing source file offsets →
source RVAs → target RVAs → target file offsets and reversing the resulting
interval map. Managed images can contribute heap and table mappings. The
reference-length shift puts that map in the decoder’s virtual coordinates.
The worked example uses distinct keys. [PE copy-map construction](../src/pa30/copy_map.rs)

| Decoded instruction | Read rule |
|---|---|
| Literal byte | Append the byte carried by the instruction. Leave the recent distances alone. |
| `SOURCE_COPY` (offset slot 3) | Read at `p + s`. Stop the current run at the next breakpoint. If the instruction has bytes left, look up the new displacement and continue. |
| Signed offset (slots 0–2) | Windows first requires the unadjusted rift position `p + s` to lie in `[0, p)`. For decoded raw value `r`, set `d = (r - 0x2a000) - s` at match start. Use this distance for the whole match. |
| Recent distance (slots 4–6) | Select entry 0, 1, or 2 from the recent-distance list and use that distance for the whole match. |
| Explicit distance (slots 7 and above) | For an ordinary positive distance, the decoded raw value is `0x54003 + d`. Use `d` for the whole match. |

The constants refer to decoded offset values. The patch encodes the offset
slot and length through its coding tables. In particular, slot 3 decodes to
`0x54000`. The three recent distances start at zero. Each match promotes its
**starting** distance to the front, preserving the order of the other entries
and retaining three. For `SOURCE_COPY` that starting distance is `-s`. Later
segments of the same instruction leave the list alone. [Symbol decoding and copy loop](../src/lzx/decode.rs)

## One copy across a breakpoint

The Windows-produced `cli-constructor-token-boundary` patch contains one
`SOURCE_COPY` of length **13** at target offset **1159**. Its reference is
**3072** bytes long, so the first write position is `3072 + 1159 = 4231`.
The patch uses flat Huffman tables. Main symbol `0x118` selects offset slot 3
and length slot 0 because `0x118 = 0x100 + 8 × 3 + 0`. Length slot 0 reads the
length alphabet, where symbol 5 gives `5 + 8 = 13` bytes.

The patch-local rift is empty. These three consecutive entries come from the
captured caller rift. Positions below are decimal and byte values are hexadecimal.
The interval notation `[a, b)` includes `a` and stops before `b`. [Native capture and buffers](../tests/fixtures/atoms/PePipelineExistingNative/cli-constructor-token-boundary/)

| Virtual position at anchor | Read position at anchor | Displacement | Active virtual interval |
|---:|---:|---:|---|
| 4112 | 992 | −3120 | [4112, 4232) |
| 4232 | 1106 | −3126 | [4232, 4250) |
| 4250 | 1118 | −3132 | Begins after this instruction ends |

These positions fall in the managed metadata `#Strings` heap. Its start moved
from source file offset 992 to target file offset 1040. The first anchor
records the move. Virtual position `3072 + 1040 = 4112` maps back
to 992. At target heap offset 120, the next anchor maps the start of `.ctor`
to source heap offset 114 (`1106 − 992`). A single displacement for the entire
heap would miss that six-byte shift in the string positions.

1. **First byte.** Position 4231 falls in the first interval. The decoder reads
   `R[4231 − 3120] = R[1111] = 00`. Exactly one byte fits before 4232.
2. **Remaining twelve bytes.** At 4232 the next anchor takes effect. The read
   position becomes `4232 − 3126 = 1106`. The instruction ends at virtual
   position 4244, before the next breakpoint at 4250. The decoder therefore
   copies `R[1106..1118]` in order.

| Target offsets | Virtual positions | Transformed-source offsets read | Bytes emitted | Text |
|---|---|---|---|---|
| 1159 | 4231 | 1111 | `00` | NUL |
| 1160–1164 | 4232–4236 | 1106, 1107, 1108, 1109, 1110 | `2e 63 74 6f 72` | `.ctor` |
| 1165 | 4237 | 1111 | `00` | NUL |
| 1166–1170 | 4238–4242 | 1112, 1113, 1114, 1115, 1116 | `56 61 6c 75 65` | `Value` |
| 1171 | 4243 | 1117 | `00` | NUL |

The same source byte at **1111** supplies two target bytes, at **1159** and
**1165**. Keeping the initial distance of 3120 throughout would read the
contiguous range `R[1111..1124]` and emit `\0Value\0Helper`. The captured
target contains `\0.ctor\0Value\0`. The breakpoint changes which bytes can be
reused while the encoded copy length stays 13.

The next three instructions emit the literals `A`, `d`, `d`. At virtual
position 4247 the patch asks for recent-distance slot 0 (the most recent entry)
and length 3. That entry still holds **3120**, so the read begins at
`4247 − 3120 = 1127`. The three bytes `65 64 00` complete `Added\0`.
Using the final segment's distance of 3126 would read `per` instead.

## Replaying the example

The fixture records the Windows DLL hash, the copy maps, the transformed
source, and the decompressed target. The instruction boundaries and byte origins
above come from decoding that patch in Rust. The regression reads the actual
symbol stream, checks the source offset of each byte, compares the full
decompressed target with the capture, and applies the PA30 file through the
public API. [Executable example](../src/lzx/mod.rs)

```sh
cargo test --lib pa30_copy_across_rift_breakpoint
```
