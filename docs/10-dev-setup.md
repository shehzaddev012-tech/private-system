# 10 — Developer Setup

## Requirements

| Tool | Version | Notes |
|------|---------|-------|
| Rust | stable (pinned by `rust-toolchain.toml`) | `winget install Rustlang.Rustup` |
| Linker | MSVC (Visual Studio C++ workload **plus the Windows 10/11 SDK**) | Without the SDK rustc cannot find `link.exe`'s libraries. Fallback below. |
| PostgreSQL | none locally | Integration tests download an embedded PostgreSQL 16 into `%LOCALAPPDATA%\harbor-test-pg` on first run (about 30 MB). Set `HARBOR_TEST_DATABASE_URL` to use a server instead (CI does). |
| Docker | optional | Only for running the Compose stack locally. |

Run `. .\scripts\dev-env.ps1` in PowerShell before `cargo` commands. It:

- prefers the MSVC toolchain when the Windows SDK is installed;
- otherwise switches to the GNU toolchain and puts the winlibs mingw-w64 assembler on `PATH`
  (`winget install --scope user BrechtSanders.WinLibs.POSIX.MSVCRT`), because the toolchain's own
  self-contained linker lacks `as.exe`, which `dlltool` needs for `raw-dylib` imports;
- moves `CARGO_TARGET_DIR` outside the repository when the checkout path contains a space
  (binutils `dlltool` fails on such paths).

CI uses MSVC on `windows-2022` and GNU/Linux on Ubuntu; both must stay green (see [08-testing.md](08-testing.md)).

## Everyday commands

```powershell
cargo build --workspace
cargo test --workspace --all-features         # unit + integration (embedded PostgreSQL)
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all
cargo deny check                               # licences and advisories (cargo install cargo-deny)
```

The embedded test server is shared by all tests in one test binary and stopped when the last test
finishes. Each test gets its own database. Nothing is left running afterwards.

## Running the control plane locally

You need a PostgreSQL 16 server and the two roles. Create them once, as a superuser (choose your own passwords):

```sql
CREATE ROLE harbor_owner LOGIN PASSWORD '<owner password>';
CREATE ROLE harbor_app   LOGIN PASSWORD '<app password>';
CREATE DATABASE harbor OWNER harbor_owner;
```

```powershell
$env:HARBOR_MIGRATION_DATABASE_URL = "postgres://harbor_owner:<owner password>@localhost:5432/harbor"
$env:HARBOR_DATABASE_URL = "postgres://harbor_app:<app password>@localhost:5432/harbor"
$env:HARBOR_KEYS_DIR = ".local\keys"; $env:HARBOR_PUBLIC_URL = "http://localhost:8080"
cargo run -p harbor-control -- migrate
cargo run -p harbor-control -- gen-keys
cargo run -p harbor-control -- bootstrap-admin --email you@example.com
cargo run -p harbor-control -- serve
```

The server refuses to start with the owner or a superuser connection.

Then accept the printed invite with `POST /v1/auth/accept-invite`, log in with `POST /v1/auth/login`,
enrol an authenticator through `totp/setup` + `totp/confirm`, and finish with `POST /v1/auth/complete`.
The OpenAPI document is at `/v1/openapi.json`.

## Layout reminders

- `crates/` are libraries, `apps/` are thin binaries. Business rules that peers also need live in crates.
- `apps/control-server/migrations/` is the schema's source of truth; `docs/schema.sql` is the reference view.
- No `todo!()`/`unimplemented!()` in shipped code; CI fails the build if it finds one.
