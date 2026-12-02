param(
    [Parameter(Mandatory)][string]$CaptureExe,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1, 4096)][int]$PaddingTypes = 28,
    [ValidateRange(1, 4096)][int]$InsertedTypes = 1
)
$ErrorActionPreference = 'Stop'
$root = (New-Item -ItemType Directory $OutputDirectory).FullName
$capture = (Resolve-Path $CaptureExe).Path
$ilasm = "$env:windir/Microsoft.NET/Framework/v4.0.30319/ilasm.exe"
$dll = "$env:windir/System32/msdelta.dll"

# With the defaults, <Module> and the padding put Early, Edge, Later at RIDs 30, 31, 32.
$padding = 1..$PaddingTypes | ForEach-Object { ".class public Pad$_ extends [mscorlib]System.Object {}" }
foreach ($variant in 'low', 'high') {
    $dir = (New-Item -ItemType Directory "$root/$variant").FullName
    $insert = if ($variant -eq 'high') {
        for ($i = 0; $i -lt $InsertedTypes; $i++) {
            $name = if ($i -eq 0) { 'Inserted' } else { "Inserted$i" }
            ".class public $name extends [mscorlib]System.Object {}"
        }
    }
    @"
.assembly extern mscorlib {}
.assembly TokenWidth {}
.module TokenWidth.dll
$($padding -join [Environment]::NewLine)
$($insert -join [Environment]::NewLine)
.class public Early extends [mscorlib]System.Object {}
.class public Edge extends [mscorlib]System.Object {}
.class public Later extends [mscorlib]System.Object {}
.class public Probe extends [mscorlib]System.Object {
    .field public class Edge BoundaryField
    .method public static int32 Visit(class Edge first, class Later second, class Early third) cil managed {
        .locals init (class Edge, class Later)
        ldc.i4.0
        ret
    }
}
"@ | Set-Content "$dir/TokenWidth.il" -Encoding ascii
    & $ilasm /quiet /dll "/output=$dir/TokenWidth.dll" "$dir/TokenWidth.il"
    if ($LASTEXITCODE) { throw "ilasm failed for $variant" }
}

foreach ($source in 'low', 'high') {
    $target = if ($source -eq 'low') { 'high' } else { 'low' }
    $dir = (New-Item -ItemType Directory "$root/$source-to-$target").FullName
    & $capture $dll "$root/$source/TokenWidth.dll" "$root/$target/TokenWidth.dll" $dir --create
    if ($LASTEXITCODE) { throw "Native capture failed for $source to $target" }
}
