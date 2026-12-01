# Builds harbor.exe with the server address built in:  .\scripts\build-client.ps1 -Hub 203.0.113.10
param([Parameter(Mandatory = $true)][string]$Hub)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
. .\scripts\dev-env.ps1 | Out-Null
$ErrorActionPreference = "Continue"
if ($Hub -notmatch ':\d+$') { $Hub = "${Hub}:47900" }
$env:HARBOR_HUB = $Hub
cargo build --release --locked -p harbor-remote
if ($LASTEXITCODE -ne 0) { exit 1 }
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item "$env:CARGO_TARGET_DIR\release\harbor.exe" dist\harbor.exe -Force
"Built dist\harbor.exe (server $Hub)"
