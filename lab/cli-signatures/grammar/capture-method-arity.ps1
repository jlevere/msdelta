param(
    [Parameter(Mandatory)][string]$CaptureExe,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateSet('MethodDef', 'MemberRef')][string]$Owner = 'MethodDef'
)
$ErrorActionPreference = 'Stop'
$root = (New-Item -ItemType Directory $OutputDirectory).FullName
$capture = (Resolve-Path $CaptureExe).Path
$ilasm = "$env:windir/Microsoft.NET/Framework/v4.0.30319/ilasm.exe"
$dll = "$env:windir/System32/msdelta.dll"

# ILAsm emits four-column GenericParam rows. The classic delta transform
# requires enough table-stream room for its five-column view. Donate reserved
# version-string space to #~ without changing any metadata rows or heap bytes.
function Expand-TableStream([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $stream = [IO.MemoryStream]::new($bytes)
    $reader = [System.Reflection.PortableExecutable.PEReader]::new($stream)
    try { $rootOffset = $reader.PEHeaders.MetadataStartOffset } finally { $reader.Dispose() }
    $version = [Text.Encoding]::ASCII.GetBytes("v4.0.30319" + [char]0 + [char]0)
    $oldLength = [BitConverter]::ToInt32($bytes, $rootOffset + 12)
    $space = $oldLength - $version.Length
    $headers = $rootOffset + 16 + $oldLength
    $tables = $headers + 4
    if ($space -le 0 -or [Text.Encoding]::ASCII.GetString($bytes, $tables + 8, 2) -ne '#~') {
        throw 'Expected reserved version space and #~ as the first stream'
    }
    $offset = [BitConverter]::ToInt32($bytes, $tables)
    $size = [BitConverter]::ToInt32($bytes, $tables + 4)
    $end = $rootOffset + $offset + $size
    [Array]::Copy($bytes, $headers, $bytes, $headers - $space, $end - $headers)
    [Array]::Clear($bytes, $end - $space, $space)
    [BitConverter]::GetBytes([int]$version.Length).CopyTo($bytes, $rootOffset + 12)
    $version.CopyTo($bytes, $rootOffset + 16)
    [BitConverter]::GetBytes([int]($offset - $space)).CopyTo($bytes, $tables - $space)
    [BitConverter]::GetBytes([int]($size + $space)).CopyTo($bytes, $tables - $space + 4)
    [IO.File]::WriteAllBytes($Path, $bytes)
}

# Every return and argument names a different movable TypeDef.
$methods = foreach ($arity in 0,1,2,3,4,127,128) {
    $counts = @(0,1,2,3,4)
    if ($arity -eq 1) { $counts += @(14,15,16,127,128) }
    foreach ($count in $counts) {
        $types = if ($arity -gt 0) {
            $parameters = foreach ($i in 1..$arity) { if ($Owner -eq 'MethodDef') { "T$i" } else { 'int32' } }
            '<' + ($parameters -join ', ') + '>'
        }
        $argsList = for ($i = 1; $i -le $count; $i++) { "class Arg$(1 + ($i - 1) % 4)" }
        $signature = "Visit${arity}_${count}$types(" + ($argsList -join ', ') + ')'
        if ($Owner -eq 'MethodDef') {
            ".method public static class Result $signature cil managed { ldnull ret }"
        } else {
            "ldftn class Result [External]Foreign::$signature"
            'pop'
        }
    }
}
if ($Owner -eq 'MethodDef') {
    $methods += '.method public instance class Result Instance<T,U>(class Arg1, class Arg2, class Arg3) cil managed { ldnull ret }'
    $methods += '.method public static class Result GenericSlot<T,U,V>(!!0, class Arg2, class Arg3) cil managed { ldnull ret }'
    $methods += '.method public static void VoidReturn<T,U,V>(class Arg1, class Arg2, class Arg3) cil managed { ret }'
} else {
    $methods += 'ldftn instance class Result [External]Foreign::Instance<int32,int32>(class Arg1, class Arg2, class Arg3)'
    $methods += 'pop'
    $methods += 'ldftn class Result [External]Foreign::GenericSlot<int32,int32,int32>(!!0, class Arg2, class Arg3)'
    $methods += 'pop'
    $methods += 'ldftn void [External]Foreign::VoidReturn<int32,int32,int32>(class Arg1, class Arg2, class Arg3)'
    $methods += 'pop'

}
foreach ($variant in 'base', 'shift', 'arity-only') {
    $dir = (New-Item -ItemType Directory "$root/$variant").FullName
    $insert = if ($variant -eq 'shift') { '.class public Inserted extends [mscorlib]System.Object {}' }
    # Same method name and parameter types in every assembly. The arity-only
    # control changes its generic count while keeping all TypeDef RIDs fixed.
    $typeNames = if ($variant -eq 'base') { 'T' } else { 'T,U,V' }
    $typeArgs = if ($variant -eq 'base') { 'int32' } else { 'int32,int32,int32' }
    $body = if ($Owner -eq 'MethodDef') {
        $methods + ".method public static class Result Changing<$typeNames>(class Arg1, class Arg2, class Arg3) cil managed { ldnull ret }"
    } else {
        @('.method public static void References() cil managed {') + $methods +
            @("ldftn class Result [External]Foreign::Changing<$typeArgs>(class Arg1, class Arg2, class Arg3)", 'pop', 'ret', '}')
    }
    @"
.assembly extern mscorlib {}
.assembly extern External {}
.assembly Arity {}
.module Arity.dll
$insert
.class public Result extends [mscorlib]System.Object {}
.class public Arg1 extends [mscorlib]System.Object {}
.class public Arg2 extends [mscorlib]System.Object {}
.class public Arg3 extends [mscorlib]System.Object {}
.class public Arg4 extends [mscorlib]System.Object {}
.class public Probe extends [mscorlib]System.Object {
$($body -join [Environment]::NewLine)
}
"@ | Set-Content "$dir/Arity.il" -Encoding ascii
    $options = @('/quiet', '/dll')
    if ($Owner -eq 'MethodDef') { $options += '/mdv=v4.0.30319' + ('x' * 4096) }
    & $ilasm @options "/output=$dir/Arity.dll" "$dir/Arity.il"
    if ($LASTEXITCODE) { throw "ilasm failed for $variant" }
    if ($Owner -eq 'MethodDef') {
        Expand-TableStream "$dir/Arity.dll"
        $assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$dir/Arity.dll"))
        foreach ($method in $assembly.GetType('Probe').GetMethods()) {
            if ($method.Name -match '^Visit(\d+)_(\d+)$') {
                if ($method.GetGenericArguments().Length -ne [int]$Matches[1] -or
                    $method.GetParameters().Length -ne [int]$Matches[2]) { throw $method.Name }
            }
        }
    }
}
foreach ($pair in 'base-to-shift', 'shift-to-base', 'base-to-arity-only') {
    $source, $target = $pair -split '-to-'
    $dir = (New-Item -ItemType Directory "$root/$source-to-$target").FullName
    & $capture $dll "$root/$source/Arity.dll" "$root/$target/Arity.dll" $dir --create
    if ($LASTEXITCODE) { throw "Native capture failed for $source to $target" }
}
