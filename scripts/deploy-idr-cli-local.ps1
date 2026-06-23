# Build idr-cli and install to C:\IDR (run ON the Windows machine, repo checked out locally).
# Usage (Admin not required):
#   cd D:\IDR-src   # or your clone path
#   .\scripts\deploy-idr-cli-local.ps1
#   .\scripts\deploy-idr-cli-local.ps1 -TargetDir C:\IDR

param(
    [string]$TargetDir = "C:\IDR",
    [ValidateSet("Win32", "x64")]
    [string]$Arch = "Win32",
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$BuildDir = "modern\build"

Write-Host "== deploy idr-cli locally to $TargetDir =="

if ($RunTests) {
    & (Join-Path $Root "scripts\build-idr-cli-windows.ps1") -Root $Root -BuildDir $BuildDir -Arch $Arch -RunTests
} else {
    & (Join-Path $Root "scripts\build-idr-cli-windows.ps1") -Root $Root -BuildDir $BuildDir -Arch $Arch
}

$Build = Join-Path $Root $BuildDir
$cli = Join-Path $Build "Release\idr-cli.exe"
if (-not (Test-Path $cli)) {
    $cli = Join-Path $Build "idr-cli.exe"
}

New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

Copy-Item $cli (Join-Path $TargetDir "idr-cli.exe") -Force

$bin = Join-Path $Root "bin"
if (Test-Path (Join-Path $bin "dis.dll")) {
    Copy-Item (Join-Path $bin "dis.dll") $TargetDir -Force
}
if (Test-Path (Join-Path $bin "Idr.exe")) {
    Copy-Item (Join-Path $bin "Idr.exe") $TargetDir -Force
}
foreach ($kb in @("syskb7.bin", "syskb2.bin")) {
    $src = Join-Path $Root $kb
    if (Test-Path $src) {
        Copy-Item $src $TargetDir -Force
    }
}

Write-Host "[verify] idr-cli --version"
& (Join-Path $TargetDir "idr-cli.exe") --version

Write-Host "[verify] info Idr.exe --quick"
& (Join-Path $TargetDir "idr-cli.exe") info (Join-Path $TargetDir "Idr.exe") --quick --kb-dir $TargetDir

Write-Host "== deploy OK: $TargetDir\idr-cli.exe =="
