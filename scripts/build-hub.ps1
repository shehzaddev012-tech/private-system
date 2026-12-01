# Builds the Linux hub (static binary) and puts it with its install script in dist\hub.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
. .\scripts\dev-env.ps1 | Out-Null
$ErrorActionPreference = "Continue"
rustup target add x86_64-unknown-linux-musl
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "rust-lld"
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS = "-C linker-flavor=ld.lld -C link-self-contained=yes"
cargo build --release --locked -p harbor-hub --target x86_64-unknown-linux-musl
if ($LASTEXITCODE -ne 0) { exit 1 }
New-Item -ItemType Directory -Force dist\hub | Out-Null
Copy-Item "$env:CARGO_TARGET_DIR\x86_64-unknown-linux-musl\release\harbor-hub" dist\hub\harbor-hub -Force
Copy-Item deploy\hub\install.sh dist\hub\install.sh -Force
"Built dist\hub (harbor-hub + install.sh)"
