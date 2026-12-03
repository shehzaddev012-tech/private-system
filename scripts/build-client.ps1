# Builds vatt.exe with the server address built in:  .\scripts\build-client.ps1 -Hub 203.0.113.10
param([Parameter(Mandatory = $true)][string]$Hub)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
. .\scripts\dev-env.ps1 | Out-Null
$ErrorActionPreference = "Continue"
if ($Hub -notmatch ':\d+$') { $Hub = "${Hub}:47900" }
$env:HELM_HUB = $Hub
# The virtual camera DLL is embedded in vatt.exe.
cargo build --release --locked -p helm-vcam
if ($LASTEXITCODE -ne 0) { exit 1 }
$env:HELM_VCAM_DLL = "$env:CARGO_TARGET_DIR\release\helm_vcam.dll"
cargo build --release --locked -p harbor-remote
if ($LASTEXITCODE -ne 0) { exit 1 }
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item "$env:CARGO_TARGET_DIR\release\vatt.exe" dist\vatt.exe -Force
"Built dist\vatt.exe (server $Hub)"
