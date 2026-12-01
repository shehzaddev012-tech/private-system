# 06 — Repository and Folder Structure

One monorepo: a Cargo workspace for every Rust crate and binary, a pnpm workspace for every TypeScript package. One `git tag` builds every deliverable.

```
harbor/
├── Cargo.toml                     # workspace: members = crates/*, apps/*-server, apps/host-*, apps/client/src-tauri
├── Cargo.lock
├── rust-toolchain.toml            # pinned stable + MSRV
├── deny.toml                      # cargo-deny: licences, advisories, duplicate crates
├── package.json · pnpm-workspace.yaml · pnpm-lock.yaml
├── .github/workflows/             # ci.yml (lint+test), release.yml (sign+package), bench.yml (nightly harness)
│
├── crates/                        # libraries only; no binaries here
│   ├── harbor-proto/              # .proto files + prost build; JSON types for control plane; feature bitmask consts;
│   │                              #   protocol_version; SessionTicket / RelayToken (CBOR) definitions
│   ├── harbor-crypto/             # identity keypairs, Noise XX wrapper (snow), ticket/token sign+verify,
│   │                              #   `KeyStore`: DPAPI/TPM-sealed on Windows endpoints; secrets-file store for the Linux servers
│   ├── harbor-transport/          # QUIC endpoint (quinn), stream mux + priorities, hole punching, relay client,
│   │                              #   WS/TCP tunnel, reconnection state machine, `Path` abstraction (direct|relay)
│   ├── harbor-session/            # shared session state machine: participants, roles, input lease, permissions,
│   │                              #   ticket renewal — used by host, client and control (control uses it for arbitration)
│   ├── harbor-ratectl/            # rate controller as a pure function of receiver reports; trace-replay tests
│   ├── harbor-media/              # Windows-only crate: DDA + WGC capture, MF H.264 encoder/decoder, OpenH264 fallback,
│   │                              #   cursor extraction, monitor enumeration, D3D11 scaling; `Capturer`/`Encoder` traits exist
│   │                              #   only to swap DDA↔WGC and hardware↔software, plus a synthetic capturer for tests
│   ├── harbor-input/              # Windows-only crate: SendInput injection, scancode/unicode mapping, SAS; client event normalisation
│   ├── harbor-clipboard/          # Windows-only crate: clipboard read/write (text, PNG) with change notifications
│   ├── harbor-files/              # chunked, resumable, hashed file transfer over a stream
│   ├── harbor-control-client/     # WSS client to harbor-control: device channel and client channel, reconnect/backoff
│   ├── harbor-host-core/          # host logic as a library: policy cache, consent flow, session broker, helper mgmt
│   ├── harbor-client-core/        # client logic as a library: login, device list, session join, viewer pipeline
│   └── harbor-testkit/            # fake control plane, loopback transport, synthetic capturer, netem helpers
│
├── apps/
│   ├── control-server/            # harbor-control binary (axum). src/{auth,registry,authz,presence,sessions,signalling,audit,api}
│   │   ├── migrations/            # sqlx migrations (source of truth for schema)
│   │   └── openapi/               # generated OpenAPI JSON checked in for the TS client generator
│   ├── relay-server/              # harbor-relay binary: QUIC relay, reflexive listener, WS tunnel, control WS
│   ├── host-service/              # Windows service binary (SYSTEM): windows-service wiring, pipe server, helper spawn
│   ├── host-agent/                # per-desktop helper binary: capture/encode/inject, QUIC peer
│   ├── host-ui/                   # Tauri 2 app: tray, banner, consent prompt, settings (frontend in web/apps/host-ui)
│   └── client/                    # Tauri 2 app: src-tauri/ (Rust shell over harbor-client-core), frontend in web/apps/client
│
├── web/
│   ├── packages/
│   │   ├── ui/                    # @harbor/ui — design system: tokens, primitives (Radix), layout, tables, status chips
│   │   ├── api-client/            # @harbor/api — generated from OpenAPI + typed WS message union
│   │   └── config/                # shared eslint/tsconfig/tailwind presets
│   └── apps/
│       ├── dashboard/             # admin SPA (browser), built into apps/control-server/static at release
│       ├── client/                # developer client frontend: login, devices, viewer (WebCodecs), admin routes
│       └── host-ui/               # tray/banner/consent/settings frontend
│
├── deploy/
│   ├── docker-compose.yml · docker-compose.prod.yml
│   ├── Caddyfile
│   ├── control.Dockerfile · relay.Dockerfile   # multi-stage, distroless runtime
│   ├── env/ .env.example                        # every variable documented; no real values committed
│   ├── systemd/                                 # optional unit files for non-Docker installs
│   └── scripts/ backup.sh · restore.sh · rotate-keys.sh · bootstrap-admin.sh
│
├── installers/
│   ├── host/ Harbor.Host.wxs (WiX 4): service, tray autostart (optional), ProgramData ACLs, SAS policy, WebView2 bootstrap
│   └── client/ tauri.conf.json bundle settings; signing config via env
│
├── tools/
│   ├── bench-harness/             # two-process latency harness, netem profiles, report generator
│   ├── loadgen/                   # synthetic devices/clients against control plane
│   └── protogen/                  # regenerates TS types from proto + OpenAPI
│
└── docs/                          # this package, plus ADRs/ (one file per decision D1…) and runbooks/
```

## Boundaries and rules

| Rule | Why |
|------|-----|
| `crates/*` never depend on `apps/*`; `apps/*` are thin. | Everything testable is a library; binaries are wiring |
| `harbor-proto` has no dependencies on other Harbor crates. | It is the contract; everything depends on it, it depends on nothing |
| `harbor-transport` knows nothing about video, input or sessions; it moves bytes on prioritised streams. | Lets Gate G1 swap the media transport without touching callers |
| `harbor-media`, `harbor-input`, `harbor-clipboard`, `harbor-host-core`, `harbor-client-core` and the host/client apps are **Windows-only crates** and are excluded from the Linux server build. No `cfg(target_os)` branches, no stub implementations for other platforms. | Windows is the only endpoint platform in v1 (D17); abstraction for platforms we do not ship is complexity with no payoff |
| The server crates (`harbor-proto`, `harbor-crypto`, `harbor-transport`, `harbor-session`, `harbor-ratectl`, `harbor-files`, `harbor-control-client`, `harbor-testkit`) build on both Linux and Windows, because the servers run on Linux and the endpoints on Windows. | They are shared by both sides; this is the only cross-OS seam |
| Control plane logic that peers also need (`SessionTicket`, policy evaluation, participant arbitration) lives in `crates/`, not in `apps/control-server`. | One implementation of each rule |
| Frontend talks to Rust only via the generated `@harbor/api` types and a small set of Tauri commands/channels. | Type safety across the IPC boundary; no hand-written JSON |
| No crate may read environment variables or config files except the binaries. | Configuration is injected; libraries stay testable |
| `unsafe` is allowed only in `harbor-media`, `harbor-input`, `harbor-crypto::keystore::windows` and `apps/host-service`, each block with a `// SAFETY:` comment, and `#![forbid(unsafe_code)]` everywhere else. | Windows FFI is unavoidable; keep it in known places |

## Build and CI

- Two workspace feature sets: the Linux CI job builds the server binaries and the shared crates; the Windows CI job builds the whole workspace including the Windows-only crates, host and client. Nothing compiles to a stub anywhere.
- `pnpm -r build` builds the three frontends; `dashboard` output is embedded into the control server image.
- CI jobs: `fmt` + `clippy -D warnings`, `cargo test --workspace`, `cargo deny check`, `pnpm lint/typecheck/test`, Windows integration tests on a self-hosted or GitHub Windows runner, nightly benchmark harness publishing a trend chart.
- Release: tag → build → sign (Authenticode for MSI/EXE, cosign for images) → GitHub Release with SBOM (`cargo cyclonedx`).
