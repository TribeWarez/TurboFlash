#requires -Version 5.1
<#
Builds TurboFlash Windows artifacts:
  dist\TurboFlash\TurboFlash.exe         PyInstaller one-folder app (unsigned unless signing is configured)
  dist\TurboFlash-<version>-portable.zip  portable archive of the one-folder app
  dist\TurboFlash-Setup-<version>.exe     Inno Setup installer (when ISCC.exe is available)
  dist\SHA256SUMS.txt                     checksums for the portable ZIP and installer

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

function Remove-PathWithRetry {
    param([string]$Path, [int]$Attempts = 3)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    for ($i = 0; $i -lt $Attempts; $i++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return $true
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    return $false
}

function Clear-DirectoryContents {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $true }
    try {
        Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
        }
        return $true
    } catch {
        return $false
    }
}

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
$appDist = Join-Path $dist 'TurboFlash'
$appBuild = Join-Path $build 'TurboFlash'
New-Item -ItemType Directory -Path $dist -Force | Out-Null
New-Item -ItemType Directory -Path $build -Force | Out-Null

# Clear old artifacts individually so a locked dist folder does not block the
# full release build.
Get-ChildItem -LiteralPath $dist -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'TurboFlash' } | ForEach-Object {
    if (-not (Remove-PathWithRetry $_.FullName)) {
        Write-Host "Warning: could not remove old artifact $($_.FullName); it may be overwritten."
    }
}

# If Explorer/indexer/antivirus holds the app folder itself open, build through
# a staging folder and mirror the files back into the existing folder.
$pyDist = $dist
$pyWork = $build
$stagedApp = $null
if (Test-Path -LiteralPath $appDist) {
    if (-not (Remove-PathWithRetry $appDist)) {
        if (-not (Clear-DirectoryContents $appDist)) {
            throw "Could not clean $appDist. Close TurboFlash and any Explorer/terminal window using that folder, then retry."
        }
        $stagingRoot = Join-Path $build ('.staging-dist-' + $PID)
        Remove-PathWithRetry $stagingRoot | Out-Null
        New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
        $pyDist = $stagingRoot
        $stagedApp = Join-Path $stagingRoot 'TurboFlash'
        Write-Host "Note: $appDist is locked by another process; using a staging folder and mirroring files."
    }
}
if ((Test-Path -LiteralPath $appBuild) -and -not (Remove-PathWithRetry $appBuild)) {
    $stagingWork = Join-Path $build ('.staging-work-' + $PID)
    Remove-PathWithRetry $stagingWork | Out-Null
    New-Item -ItemType Directory -Path $stagingWork -Force | Out-Null
    $pyWork = $stagingWork
    Write-Host "Note: $appBuild is locked; using a staging PyInstaller work folder."
}

& $Python -m PyInstaller --noconfirm --clean --distpath $pyDist --workpath $pyWork (Join-Path $PSScriptRoot 'TurboFlash.spec')
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }
if ($stagedApp) {
    if (-not (Test-Path -LiteralPath (Join-Path $stagedApp 'TurboFlash.exe'))) {
        throw "Expected staged executable missing: $stagedApp"
    }
    & robocopy.exe $stagedApp $appDist /MIR /NFL /NDL /NJH /NJS /NP /R:3 /W:1 | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "Could not mirror the staged build into $appDist (robocopy exit $LASTEXITCODE). Close any running TurboFlash.exe and retry."
    }
    Remove-PathWithRetry $pyDist | Out-Null
}
if ($pyWork -ne $build) { Remove-PathWithRetry $pyWork | Out-Null }

$exe = Join-Path $dist 'TurboFlash\TurboFlash.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Expected executable missing: $exe" }

# Sign the exe (and installer below when built) before archiving so the
# portable ZIP contains the signed executable.
$signScript = Join-Path $PSScriptRoot 'sign.ps1'
& $signScript -Files @($exe) -RequireSign:$RequireSign

# Portable ZIP
$zip = Join-Path $dist "TurboFlash-$Version-portable.zip"
Compress-Archive -Path (Join-Path $dist 'TurboFlash') -DestinationPath $zip -CompressionLevel Optimal -Force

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

# Checksums + summary: hash the files that are actually published as release
# assets (portable ZIP and installer when built). The loose
# dist\TurboFlash\TurboFlash.exe is validated by CI but is not uploaded alone.
$artifacts = @($zip)
if ($installer) { $artifacts += $installer }
$lines = foreach ($a in $artifacts) {
    $hash = (Get-FileHash -LiteralPath $a -Algorithm SHA256).Hash.ToLowerInvariant()
    "{0}  {1}" -f $hash, (Split-Path -Leaf $a)
}
$lines | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII

Write-Host ''
Write-Host "Artifacts in $dist :"
Get-ChildItem -LiteralPath $dist | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
