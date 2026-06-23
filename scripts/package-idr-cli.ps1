# Package idr-cli + runtime deps for Windows.
# Usage: .\scripts\package-idr-cli.ps1 [-BuildDir modern\build] [-Config Release] [-WithDisDll]

param(
    [string]$BuildDir = "modern\build",
    [string]$Config = "Release",
    [switch]$WithDisDll
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Build = Join-Path $Root $BuildDir
$Version = "0.1.0"
if (Test-Path (Join-Path $Root "modern\CMakeLists.txt")) {
    if ($m = Select-String -Path (Join-Path $Root "modern\CMakeLists.txt") -Pattern 'VERSION\s+([\d.]+)' | Select-Object -First 1) {
        $Version = $m.Matches[0].Groups[1].Value
    }
}

$Cli = Join-Path $Build "$Config\idr-cli.exe"
if (-not (Test-Path $Cli)) {
    $Cli = Join-Path $Build "idr-cli.exe"
}
if (-not (Test-Path $Cli)) {
    throw "idr-cli.exe not found under $Build — build with ci-modern.ps1 first"
}

$Backend = "zydis"
$Cache = Join-Path $Build "CMakeCache.txt"
if (Test-Path $Cache) {
    if ($m = Select-String -Path $Cache -Pattern 'IDR_DISASM_BACKEND:STRING=(\w+)' | Select-Object -First 1) {
        $Backend = $m.Matches[0].Groups[1].Value
    }
}
if ($Backend -eq "win32") {
    $WithDisDll = $true
}

$StageName = "idr-cli-win32-$Version"
$Stage = Join-Path $Root "dist\$StageName"
$Zip = Join-Path $Root "dist\$StageName.zip"

if (Test-Path $Stage) { Remove-Item -Recurse -Force $Stage }
New-Item -ItemType Directory -Path $Stage | Out-Null

Copy-Item $Cli $Stage
$BridgeCandidates = @(
    (Join-Path $Build "$Config\idr_modern.dll"),
    (Join-Path $Build "idr_modern.dll"),
    (Join-Path $Build "libidr_modern.dll")
)
foreach ($b in $BridgeCandidates) {
    if (Test-Path $b) {
        Copy-Item $b $Stage
        break
    }
}
if ($WithDisDll) {
    Copy-Item (Join-Path $Root "bin\dis.dll") $Stage -ErrorAction SilentlyContinue
}
foreach ($kb in @("syskb2.bin", "syskb7.bin")) {
    Copy-Item (Join-Path $Root $kb) $Stage
}

$DisNote = "Uses built-in Zydis; no dis.dll required."
if ($WithDisDll) {
    $DisNote = "Requires dis.dll in the same directory (win32 backend)."
}

@"
IDR modern CLI bundle $Version (Windows)
Disasm backend: $Backend

  idr-cli.exe analyze app.exe --version 7 --kb-dir .
  idr-cli.exe export  app.exe --format lst --out .\out --kb-dir .

$DisNote
Docs: docs/CLI_COMMANDS.md
"@ | Set-Content (Join-Path $Stage "README.txt")

New-Item -ItemType Directory -Path (Join-Path $Root "dist") -Force | Out-Null
if (Test-Path $Zip) { Remove-Item $Zip }
Compress-Archive -Path $Stage -DestinationPath $Zip

Write-Host "Created $Zip (backend=$Backend, dis.dll=$WithDisDll)"
