# Local CI for idr-modern on Windows (MSVC).
# Usage: .\scripts\ci-modern.ps1 [-BuildDir modern\build] [-Arch Win32]

param(
    [string]$BuildDir = "modern\build",
    [ValidateSet("Win32", "x64")]
    [string]$Arch = "Win32"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Build = Join-Path $Root $BuildDir

Write-Host "== idr-modern CI (Windows $Arch) =="

if (-not (Test-Path (Join-Path $Root "bin\Idr.exe"))) {
    Write-Warning "bin\Idr.exe missing — integration tests may fail"
}

$env:IDR_REPO_ROOT = $Root
$env:PATH = "$(Join-Path $Root 'bin');$env:PATH"

cmake -S (Join-Path $Root "modern") -B $Build -A $Arch -DIDR_DISASM_BACKEND=zydis
cmake --build $Build --config Release -j
Push-Location $Build
try {
    ctest -C Release --output-on-failure
} finally {
    Pop-Location
}

Write-Host "== idr-modern CI OK =="
