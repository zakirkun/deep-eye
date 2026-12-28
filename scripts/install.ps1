#!/usr/bin/env pwsh
# Deep Eye installer for Windows.
#
#   iwr -useb https://github.com/zakirkun/deep-eye/releases/latest/download/install.ps1 | iex
#
# Env overrides:
#   DEEP_EYE_VERSION   tag to install (default: latest), e.g. v1.5.0
#   DEEP_EYE_PREFIX    install dir (default: %LOCALAPPDATA%\Programs\deep-eye)
#   DEEP_EYE_NO_VERIFY set to 1 to skip the SHA256 check
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repo = 'zakirkun/deep-eye'
$bin  = 'deep-eye'

function Say($m) { Write-Host $m }
function Fail($m) { Write-Error "error: $m"; exit 1 }

# Pick the asset matching the current architecture.
$archPart = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'aarch64' } else { 'x86_64' }
$target = "$archPart-pc-windows-msvc"
$asset  = "$bin-$target.zip"

$version = if ($env:DEEP_EYE_VERSION) { $env:DEEP_EYE_VERSION } else { 'latest' }
if ($version -eq 'latest') {
    $base = "https://github.com/$repo/releases/latest/download"
} else {
    $base = "https://github.com/$repo/releases/download/$version"
}

$prefix = if ($env:DEEP_EYE_PREFIX) { $env:DEEP_EYE_PREFIX }
          else { Join-Path $env:LOCALAPPDATA 'Programs\deep-eye' }
New-Item -ItemType Directory -Force -Path $prefix | Out-Null

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("deep-eye-" + [guid]::NewGuid())
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

try {
    Say "==> deep-eye $version for $target"
    Say "    downloading $asset"
    $zip = Join-Path $tmp $asset
    Invoke-WebRequest -Uri "$base/$asset" -OutFile $zip -UseBasicParsing `
        -ErrorAction Stop

    if ($env:DEEP_EYE_NO_VERIFY -ne '1') {
        try {
            $sumsPath = Join-Path $tmp 'SHA256SUMS'
            Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing -ErrorAction Stop
            $line = Select-String -Path $sumsPath -Pattern " $([regex]::Escape($asset))$" | Select-Object -First 1
            if (-not $line) { Fail "no checksum entry for $asset in SHA256SUMS" }
            $expected = ($line.Line -split '\s+')[0].ToLower()
            $actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
            if ($expected -ne $actual) { Fail "checksum mismatch for $asset`: expected $expected, got $actual" }
            Say '    sha256 ok'
        } catch [System.Net.WebException], [System.IO.FileNotFoundException] {
            Say '    warning: SHA256SUMS not published; skipping verification'
        }
    }

    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    $src = Join-Path $tmp "$bin-$target\$bin.exe"
    if (-not (Test-Path $src)) { Fail "archive layout unexpected: missing $bin-$target\$bin.exe" }
    $dst = Join-Path $prefix "$bin.exe"
    Copy-Item -Path $src -Destination $dst -Force

    Say "==> installed $dst"
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($userPath -split ';') -notcontains $prefix) {
        [Environment]::SetEnvironmentVariable('Path', "$userPath;$prefix", 'User')
        Say "    added $prefix to your user PATH (restart your shell)"
    }
    try { & $dst --version } catch { Say '    (run deep-eye --version once your shell restarts)' }
    Say '==> next: deep-eye onboard'
}
finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
