# Publishes both websites and the Vatt download to the server:
#   https://vatt.trademint.online   (websites\vatt + dist\vatt.exe at /download/vatt.exe)
#   https://reborn.trademint.online (websites\reborn)
# Build the app first: .\scripts\build-client.ps1 -Hub helm.trademint.online
param(
    [string]$Server = "root@177.202.253.63",
    [string]$Key = "$env:USERPROFILE\.ssh\helm_deploy"
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$exe = "dist\vatt.exe"
if (-not (Test-Path $exe)) { throw "Build first: .\scripts\build-client.ps1 -Hub helm.trademint.online" }

# The download page shows the checksum of the exact file being published.
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$config = "websites\vatt\src\config\site.ts"
(Get-Content $config -Raw) -replace 'downloadSha256: "[^"]*"', "downloadSha256: `"$hash`"" |
    Set-Content -NoNewline -Encoding utf8 $config

foreach ($site in "vatt", "reborn") {
    Push-Location "websites\$site"
    if (-not (Test-Path node_modules)) { npm install }
    npm run build
    if ($LASTEXITCODE -ne 0) { Pop-Location; throw "$site website build failed" }
    Pop-Location
}

$stage = Join-Path $env:TEMP "vatt-sites"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory "$stage\vatt.trademint.online\download", "$stage\reborn.trademint.online" -Force | Out-Null
Copy-Item "websites\vatt\out\*" "$stage\vatt.trademint.online" -Recurse -Force
Copy-Item "websites\reborn\out\*" "$stage\reborn.trademint.online" -Recurse -Force
Copy-Item $exe "$stage\vatt.trademint.online\download\vatt.exe"
tar -C $stage -czf "$stage.tgz" .

$opts = @("-i", $Key, "-o", "BatchMode=yes")
scp @opts "$stage.tgz" "${Server}:/opt/helm-web/sites.tgz"
# Unpack beside the live sites, then swap, so visitors never see a half-copied site.
ssh @opts $Server "cd /opt/helm-web && rm -rf sites.new && mkdir sites.new && tar -xzf sites.tgz -C sites.new && rm sites.tgz && chmod -R a+rX sites.new && rm -rf sites.old && mv sites sites.old && mv sites.new sites && docker compose restart helm-web && sha256sum sites/vatt.trademint.online/download/vatt.exe"
"Published. Local SHA-256: $hash"
