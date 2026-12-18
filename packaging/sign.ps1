#requires -Version 5.1
<#
Signs TurboFlash artifacts with Authenticode when a certificate is configured.
Unsigned development builds are allowed unless -RequireSign is passed.

Environment variables:
  TURBOFLASH_SIGN_PFX            Path to PFX/P12 code-signing certificate
  TURBOFLASH_SIGN_PFX_PASSWORD   Password for the PFX (never printed)
  TURBOFLASH_SIGN_THUMBPRINT     Thumbprint of a certificate in the CurrentUser/LocalMachine store
  TURBOFLASH_TIMESTAMP_URL       RFC3161 timestamp URL (default http://timestamp.digicert.com)
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Files = @(),
    [switch]$RequireSign
)

$ErrorActionPreference = 'Stop'
$signed = 0
$candidates = @()
if ($env:TURBOFLASH_SIGN_PFX) {
    if (-not (Test-Path -LiteralPath $env:TURBOFLASH_SIGN_PFX)) { throw "TURBOFLASH_SIGN_PFX not found: $($env:TURBOFLASH_SIGN_PFX)" }
    $candidates += @('/f', $env:TURBOFLASH_SIGN_PFX)
    if ($env:TURBOFLASH_SIGN_PFX_PASSWORD) { $candidates += @('/p', $env:TURBOFLASH_SIGN_PFX_PASSWORD) }
} elseif ($env:TURBOFLASH_SIGN_THUMBPRINT) {
    $candidates += @('/sha1', $env:TURBOFLASH_SIGN_THUMBPRINT)
}

if ($candidates.Count -eq 0) {
    if ($RequireSign) { throw 'No signing certificate configured (set TURBOFLASH_SIGN_PFX or TURBOFLASH_SIGN_THUMBPRINT).' }
    Write-Host 'No signing certificate configured; leaving unsigned dev artifacts.'
    return
}

$signtool = $null
$cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($cmd) { $signtool = $cmd.Source }
if (-not $signtool) {
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
    )
    foreach ($root in $roots) {
        if ($root -and (Test-Path $root)) {
            $found = Get-ChildItem -Path $root -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
                Sort-Object FullName -Descending | Select-Object -First 1
            if ($found) { $signtool = $found.FullName; break }
        }
    }
}
if (-not $signtool) {
    if ($RequireSign) { throw 'signtool.exe was not found. Install the Windows SDK Signing Tools.' }
    Write-Host 'signtool.exe not found; leaving unsigned dev artifacts (install Windows SDK to enable signing hooks).'
    return
}

$timestamp = if ($env:TURBOFLASH_TIMESTAMP_URL) { $env:TURBOFLASH_TIMESTAMP_URL } else { 'http://timestamp.digicert.com' }
foreach ($f in $Files) {
    if (-not $f -or -not (Test-Path -LiteralPath $f)) { continue }
    $target = (Resolve-Path -LiteralPath $f).Path
    Write-Host "Signing $target ..."
    & $signtool sign /fd SHA256 /td SHA256 /tr $timestamp @candidates $target
    if ($LASTEXITCODE -ne 0) { throw "signtool failed for $target (exit $LASTEXITCODE)" }
    & $signtool verify /pa /v $target | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "signtool verify failed for $target" }
    $signed++
}
Write-Host "Signed $signed artifact(s)."
