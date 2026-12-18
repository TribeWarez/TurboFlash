#requires -Version 5.1
<#
Builds TurboFlash Windows artifacts:
  dist\TurboFlash\TurboFlash.exe         PyInstaller one-folder app (unsigned unless signing is configured)
  dist\TurboFlash-<version>-portable.zip  portable archive of the one-folder app
  dist\TurboFlash-Setup-<version>.exe     Inno Setup installer (when ISCC.exe is available)
  dist\SHA256SUMS.txt                     checksums for produced artifacts

Signing hooks (env vars, optional; see packaging\sign.ps1):
  TURBOFLASH_SIGN_PFX / TURBOFLASH_SIGN_PFX_PASSWORD or TURBOFLASH_SIGN_THUMBPRINT
Pass -RequireSign to fail when no certificate is configured.
#>
param(
    [string]$Python = '',
    [switch]$SkipInstaller,
    [switch]$RequireSign,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not $Python) {
    $candidate = Join-Path $Root '.venv\Scripts\python.exe'
    if (Test-Path -LiteralPath $candidate) { $Python = $candidate } else { $Python = 'python' }
}
if (-not (Test-Path -LiteralPath $Python)) {
    $cmd = Get-Command $Python -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "Python interpreter not found: $Python" }
    $Python = $cmd.Source
}

$Version = (& $Python -c "import turboflash; print(turboflash.__version__)").Trim()
if ($LASTEXITCODE -ne 0 -or -not $Version) { throw 'Could not determine TurboFlash version.' }
Write-Host "Building TurboFlash $Version with $Python"

if (-not $SkipTests) {
    $env:QT_QPA_PLATFORM = 'offscreen'
    & $Python -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed; aborting build.' }
}

# Icons (regenerate only when missing)
if (-not (Test-Path -LiteralPath (Join-Path $Root 'assets\turboflash.ico')) -or
    -not (Test-Path -LiteralPath (Join-Path $Root 'assets\turboflash.png'))) {
    & $Python (Join-Path $Root 'scripts\build_icon.py')
    if ($LASTEXITCODE -ne 0) { throw 'Icon generation failed.' }
}

$dist = Join-Path $Root 'dist'
$build = Join-Path $Root 'build'
if (Test-Path -LiteralPath $dist) { Remove-Item -LiteralPath $dist -Recurse -Force }
New-Item -ItemType Directory -Path $dist -Force | Out-Null

& $Python -m PyInstaller --noconfirm --clean --distpath $dist --workpath $build (Join-Path $PSScriptRoot 'TurboFlash.spec')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
$exe = Join-Path $dist 'TurboFlash\TurboFlash.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Expected executable missing: $exe" }

# Portable ZIP
$zip = Join-Path $dist "TurboFlash-$Version-portable.zip"
Compress-Archive -Path (Join-Path $dist 'TurboFlash') -DestinationPath $zip -CompressionLevel Optimal -Force

# Sign the exe (and installer below when built)
$signScript = Join-Path $PSScriptRoot 'sign.ps1'
& $signScript -Files @($exe) -RequireSign:$RequireSign

# Inno Setup installer (optional; skipped when ISCC is not installed)
$installer = $null
if (-not $SkipInstaller) {
    $iscc = $null
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
    if (-not $iscc) {
        foreach ($p in @(
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
        )) {
            if ($p -and (Test-Path -LiteralPath $p)) { $iscc = $p; break }
        }
    }
    if ($iscc) {
        & $iscc (Join-Path $PSScriptRoot 'installer.iss')
        if ($LASTEXITCODE -ne 0) { throw 'Inno Setup build failed.' }
        $installer = Join-Path $dist "TurboFlash-Setup-$Version.exe"
        if (-not (Test-Path -LiteralPath $installer)) { throw "Expected installer missing: $installer" }
        if ($RequireSign) {
            & $signScript -Files $installer -RequireSign
        } else {
            & $signScript -Files $installer
        }
    } else {
        Write-Host 'ISCC.exe not found; skipping installer (portable ZIP and one-folder app are still built).'
    }
}

# Checksums + summary
$artifacts = @($exe, $zip)
if ($installer) { $artifacts += $installer }
$lines = foreach ($a in $artifacts) {
    $hash = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()
    "{0}  {1}" -f $hash, (Split-Path -Leaf $a)
}
$lines | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "Artifacts in $dist :"
Get-ChildItem -LiteralPath $dist | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
