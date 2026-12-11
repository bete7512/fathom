# Install Fathom from the latest GitHub release (Windows 10/11, x64).
#
#   irm https://raw.githubusercontent.com/bete7512/fathom/main/install.ps1 | iex
#
# Installs for the current user only (no administrator rights needed).
# Set $env:FATHOM_VERSION = "0.1.0" first to install a specific version.
$ErrorActionPreference = "Stop"
$repo = "bete7512/fathom"

if ($env:FATHOM_VERSION) {
  $version = $env:FATHOM_VERSION.TrimStart("v")
} else {
  $version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name.TrimStart("v")
}
$base = "https://github.com/$repo/releases/download/v$version"
$file = "Fathom_${version}_x64-setup.exe"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("fathom-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "fathom: downloading Fathom $version ($file)"
  $exe = Join-Path $tmp $file
  Invoke-WebRequest "$base/$file" -OutFile $exe -UseBasicParsing

  try {
    $sums = (Invoke-WebRequest "$base/SHA256SUMS.txt" -UseBasicParsing).Content
    $line = ($sums -split "`n") | Where-Object { $_ -match "\s$([regex]::Escape($file))\s*$" } | Select-Object -First 1
    $expected = ($line -split "\s+")[0]
    $actual = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
    if (-not $expected -or $expected -ne $actual) { throw "checksum mismatch for $file" }
    Write-Host "fathom: checksum verified"
  } catch [System.Net.WebException] {
    Write-Host "fathom: no checksums published for $version, skipping verification"
  }

  Write-Host "fathom: installing"
  $p = Start-Process -FilePath $exe -ArgumentList "/S" -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "installer exited with code $($p.ExitCode)" }
  Write-Host "fathom: done. Start Fathom from the Start menu."
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
