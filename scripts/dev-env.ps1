# Harbor developer environment for Windows. Dot-source it in PowerShell:  . .\scripts\dev-env.ps1
#
# Preferred toolchain is MSVC (rustup default on Windows), which needs the Windows 10/11 SDK
# (install "Windows 11 SDK" via the Visual Studio Installer or `winget install Microsoft.WindowsSDK.10.0.26100`,
# both need administrator rights once). If the SDK is absent, this script falls back to the GNU toolchain
# with the winlibs mingw-w64 assembler (user-scope install: `winget install --scope user BrechtSanders.WinLibs.POSIX.MSVCRT`).

$ErrorActionPreference = "Stop"
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$sdkLibs = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\Lib\*\um\x64\kernel32.lib" -ErrorAction SilentlyContinue
if (-not $sdkLibs) {
    $mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\BrechtSanders.WinLibs*" -Directory -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName "mingw64\bin" } | Where-Object { Test-Path (Join-Path $_ "as.exe") } | Select-Object -First 1
    if (-not $mingw) {
        Write-Warning "No Windows SDK and no winlibs mingw-w64 found. Install one of them (see comments at the top of this script)."
    } else {
        $env:PATH = "$mingw;$env:PATH"
        rustup toolchain list | Select-String "stable-x86_64-pc-windows-gnu" | Out-Null
        if (-not $?) { rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal -c rustfmt -c clippy }
        $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
        Write-Host "Using GNU toolchain with mingw-w64 from $mingw (no Windows SDK found)."
    }
}

# binutils' dlltool cannot handle spaces in paths; keep build output outside the repository if the path has one.
$repo = Split-Path -Parent $PSScriptRoot
if ($repo -match " ") {
    $env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA "harbor-target"
    Write-Host "Repository path contains a space; CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR"
}

Write-Host "Harbor dev environment ready: $(rustc --version)"
