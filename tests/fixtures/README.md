# Test fixtures

Real DCM-compressed manifest files pulled from a Windows host, used as
decoder inputs.

## Provenance

Pulled from `jackson-dev` (Windows Server 2025 Standard Evaluation,
build 26100), sourced from `C:\Windows\WinSxS\Manifests\`. Picks span
the size distribution (P0, P25, P50, P75, P95, P99, max) of the 34,882
manifests present on a fresh install.

All files have been verified to begin with the DCM wrapper magic
`44 43 4D 01` (`DCM\x01`).

| File | Size | Notes |
|---|---|---|
| `amd64_microsoft-windows-core_*.manifest` | 65 B | Smallest manifest on the box |
| `amd64_multipoint-srcres.resources_*.manifest` | 249 B | ~P25 |
| `amd64_microsoft-windows-font-truetype-gadugi_*.manifest` | 355 B | ~P50 (median) |
| `amd64_microsoft-windows-s..riencehost.appxmain_*.manifest` | 696 B | ~P75 |
| `amd64_dual_netvg63a.inf_*.manifest` | 2.8 KB | ~P95 |
| `amd64_microsoft-windows-network-security_*.manifest` | 9.3 KB | ~P99 |
| `wow64_microsoft-windows-o..euapcommonproxystub_*.manifest` | 175 KB | Largest manifest on the box |

The `decoder_matches_msdelta_dll` test in [the apply module](../../src/pa30/mod.rs)
checks the seven decoded manifests against native MD5 values.

## Distribution caveat

These files are extracted from a Microsoft product image and are not
freely redistributable. The published crate excludes this directory.
