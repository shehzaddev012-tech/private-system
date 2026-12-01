# Harbor

Private, internally managed remote desktop platform for one development team: a Windows host agent, a Windows developer client, an admin dashboard, and a self-hosted control plane and relay.

- **Architecture package:** [docs/README.md](docs/README.md) (start here) and the numbered documents beside it.
- **Decision records:** [docs/ADRs/](docs/ADRs/README.md).
- **Status:** Phase 1 implemented and tested locally. Not yet verified in CI or in a container deployment. See [docs/11-phase1-report.md](docs/11-phase1-report.md). Phase 2 not started. Windows-only v1.

## Repository layout

```
crates/   shared Rust libraries (protocol types, crypto, test kit, …)
apps/     deployable binaries: control-server (harbor-control), relay-server (harbor-relay), later host and client
deploy/   Docker Compose, Caddy, Dockerfiles, environment template
docs/     architecture, protocol, schema, security, roadmap, ADRs
```

## Development

Prerequisites: Rust stable (via `rustup`), Visual Studio Build Tools or Visual Studio with the C++ workload (Windows), Git.

```sh
cargo build --workspace
cargo test --workspace          # integration tests boot an embedded PostgreSQL on first run
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

Set `HARBOR_TEST_DATABASE_URL` to use an existing PostgreSQL instead of the embedded one (CI does this).

### Running it

Local development: [docs/10-dev-setup.md](docs/10-dev-setup.md). Server deployment with Docker Compose: [docs/09-deployment.md](docs/09-deployment.md). The server connects with a restricted database role; migrations are a separate step. Every setting is listed in [deploy/env/.env.example](deploy/env/.env.example).

## Security

No hidden remote access exists in this product by design. See [docs/04-security.md](docs/04-security.md) for the threat model and [docs/README.md](docs/README.md) §3 for what the design deliberately does not do.
