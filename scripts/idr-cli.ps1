# IDR CLI wrapper for automation
# Usage: .\idr-cli.ps1 -File app.exe [-Version 7] [-Export lst,idc] [-Out C:\output]

param(
    [Parameter(Mandatory=$true)]
    [string]$File,

    [int]$Version = 0,
    [string]$Kb = "",
    [string]$Out = "",
    [string]$Export = "",
    [switch]$Info,
    [switch]$Help
)

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$IdrExe = Join-Path $ScriptDir "..\bin\Idr.exe"

if (-not (Test-Path $IdrExe)) {
    $IdrExe = Join-Path $ScriptDir "..\Idr.exe"
}

if ($Help) {
    & $IdrExe --cli --help
    exit $LASTEXITCODE
}

if (-not (Test-Path $IdrExe)) {
    Write-Error "Idr.exe not found. Build the project first or place Idr.exe in bin/"
    exit 1
}

$args = @("--cli", $File)

if ($Version -gt 0) { $args += @("--version", $Version) }
if ($Kb) { $args += @("--kb", $Kb) }
if ($Out) { $args += @("--out", $Out) }
if ($Export) { $args += @("--export", $Export) }
if ($Info) { $args += "--info" }

& $IdrExe @args
exit $LASTEXITCODE
