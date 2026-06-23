# Build idr-cli on Windows (Win32 recommended for dis.dll).
# Usage (from repo root):
#   .\scripts\build-idr-cli-windows.ps1
#   .\scripts\build-idr-cli-windows.ps1 -RunTests
#   .\scripts\build-idr-cli-windows.ps1 -Root D:\IDR-src -BuildDir modern\build

param(
    [string]$Root = "",
    [string]$BuildDir = "modern\build",
    [ValidateSet("Win32", "x64")]
    [string]$Arch = "Win32",
    [switch]$RunTests
)

$ErrorActionPreference = "Stop"

if (-not $Root) {
    $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
}
$Build = Join-Path $Root $BuildDir
$Modern = Join-Path $Root "modern"

# Refresh PATH (winget installs may not be visible in current session)
$machinePath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
$userPath = [System.Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = "$machinePath;$userPath"
$env:IDR_REPO_ROOT = $Root
$env:PATH = "$(Join-Path $Root 'bin');$env:PATH"

$cmake = "C:\Program Files\CMake\bin\cmake.exe"
if (-not (Test-Path $cmake)) {
    $cmake = (Get-Command cmake -ErrorAction SilentlyContinue).Source
}
if (-not $cmake) {
    throw "cmake not found. Install: winget install Kitware.CMake"
}

Write-Host "== build idr-cli (Windows $Arch) =="
Write-Host "Root:  $Root"
Write-Host "Build: $Build"

& $cmake -S $Modern -B $Build -A $Arch
& $cmake --build $Build --config Release --target idr-cli -j

$cli = Join-Path $Build "Release\idr-cli.exe"
if (-not (Test-Path $cli)) {
    $cli = Join-Path $Build "idr-cli.exe"
}
if (-not (Test-Path $cli)) {
    throw "idr-cli.exe not found under $Build"
}
Write-Host "Built: $cli"

if ($RunTests) {
    Write-Host "Running ctest (may take several minutes)..."
    Push-Location $Build
    try {
        & $cmake --build $Build --config Release -j
        ctest -C Release --output-on-failure
    } finally {
        Pop-Location
    }
}

Write-Host "== build OK =="
