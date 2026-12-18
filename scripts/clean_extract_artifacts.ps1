#requires -Version 5.1
<#
Removes large locally generated reverse-engineering extraction artifacts that are
not tracked in Git (see .gitignore). Reports, notes and UI previews are kept by default.

Usage:
  powershell -ExecutionPolicy Bypass -File scripts\clean_extract_artifacts.ps1
  powershell -ExecutionPolicy Bypass -File scripts\clean_extract_artifacts.ps1 -AllExtracts
#>
param(
    [string]$Root = '',
    [switch]$AllExtracts,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'
if (-not $Root) { $Root = Split-Path -Parent $PSScriptRoot }
$extracts = Join-Path $Root 'reverse-engineering\extracts'

$heavyFiles = @(
    'bootra1n\squashfs.img',
    'bootra1n\ext3fs.img'
)

$freed = 0L
if ($AllExtracts) {
    if (Test-Path -LiteralPath $extracts) {
        $size = (Get-ChildItem -LiteralPath $extracts -Recurse -File -ErrorAction SilentlyContinue |
                 Measure-Object Length -Sum).Sum
        if (-not $WhatIf -and $size -gt 0) {
            # Keep hand-written UI preview screenshots; everything else is regenerable local output.
            Get-ChildItem -LiteralPath $extracts -Force | Where-Object { $_.Name -notin @('ui', 'ui-audit') } |
                Remove-Item -Recurse -Force
        }
        $freed += [int64]$size
        $verb = if ($WhatIf) { 'Would remove' } else { 'Removed' }
        Write-Host ("{0} generated extracts (kept ui previews): {1:N1} MB" -f $verb, ($size / 1MB))
    }
} else {
    foreach ($rel in $heavyFiles) {
        $path = Join-Path $extracts $rel
        if (Test-Path -LiteralPath $path) {
            $len = (Get-Item -LiteralPath $path).Length
            if (-not $WhatIf) { Remove-Item -LiteralPath $path -Force }
            $freed += $len
            Write-Host ("{0} {1} ({2:N1} MB)" -f $(if ($WhatIf) { 'Would remove' } else { 'Removed' }), $path, ($len / 1MB))
        }
    }
    if ($freed -eq 0) {
        Write-Host 'No large extraction artifacts to remove (already clean).'
    }
}

Write-Host ("Total {0}: {1:N1} MB" -f $(if ($WhatIf) { 'reclaimable' } else { 'freed' }), ($freed / 1MB))
