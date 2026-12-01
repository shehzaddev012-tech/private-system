# 05 — Technology Selection

Every row says what was picked, what it beat, and whether a benchmark can still change it.

## 1. Summary

| Layer | Choice | Rejected | Gate |
|-------|--------|----------|------|
| Systems language | **Rust** (stable, 2024 edition) | Go, C++ | — |
| Async runtime | **tokio** | async-std, smol | — |
| Control plane HTTP | **axum** + tower middleware, **utoipa** for OpenAPI | actix-web, FastAPI | — |
| Database access | **sqlx** (runtime-checked queries + `FromRow`, integration-tested; D19), PostgreSQL 16 | sea-orm, diesel, `sqlx::query!` macros | — |
| Ephemeral state | **In-memory `Store`** for one control node; **Redis 7** implementation when replicas are added (D18) | Redis from day one, NATS, Postgres LISTEN/NOTIFY | — |
| Peer transport | **QUIC via `quinn` 0.11** + `rustls` | WebRTC (`str0m`, `webrtc-rs`, libwebrtc), custom TCP/UDP | **G1** |
| E2E crypto | **`snow`** (Noise `XX_25519_ChaChaPoly_BLAKE2s`), `ed25519-dalek`, `x25519-dalek` | libsodium, custom | — |
| Peer serialisation | **Protocol Buffers via `prost`** | postcard, bincode, flatbuffers | — |
| Screen capture | **DXGI Desktop Duplication** via `windows-rs`; **Windows.Graphics.Capture** fallback | WGC only, GDI BitBlt | — |
| Video encode | **H.264 via Media Foundation** hardware MFTs (NVENC, QSV, AMF); **OpenH264** software fallback | x264 (GPL), VP9/libvpx, AV1/SVT-AV1 | — (AV1 re-evaluated for v2) |
| Video decode (client) | **WebCodecs** in WebView2 first; **Media Foundation → D3D11 child window** as optimisation | Software decode in Rust + canvas | **G2** |
| Desktop shell | **Tauri 2** (Windows/WebView2 target only) | Electron, egui, iced, Flutter, WinUI 3 | — |
| Frontend | **React 19 + TypeScript + Vite**, Tailwind, Radix primitives, TanStack Query/Router, Zustand | Svelte, SolidJS | — |
| Windows integration | **`windows-rs`**, `windows-service` | winapi crate | — |
| Observability | **`tracing`** + OpenTelemetry → Prometheus/Grafana/Loki | — | — |
| Containers | **Docker Compose**, Caddy | Kubernetes | — |
| Dates and times | **`time`** crate (RFC 3339 on the wire) | `chrono` (unmaintained, RUSTSEC-2026-0543), `jiff` (no native `sqlx` support) | Replaced in Phase 1 |
| Installers | **WiX v4** MSI (host), Tauri bundler NSIS/MSI (client), Authenticode | Inno Setup | — |

## 2. Justifications

### 2.1 Rust end to end (D1)

The host agent must be native Rust regardless (capture, encode, input, TPM, service). Once the protocol, crypto, transport and session-state crates exist in Rust, writing the control plane in another language means re-implementing ticket signing, policy evaluation and signalling message types twice and keeping them in sync. axum + sqlx is mature, fast, and a two-person team is better served by one language. FastAPI was the stated alternative; it would be faster to prototype the REST layer but slower overall.

### 2.2 QUIC over WebRTC (D2, Gate G1)

What WebRTC gives for free: ICE (candidate gathering, connectivity checks, TURN), DTLS-SRTP, RTP packetisation, jitter buffers, **Google Congestion Control**, NACK/PLI/FEC, and a decade of production hardening. What it costs us:

- The video pipeline is RTP-shaped: we would packetise H.264 into RTP ourselves (`str0m` is sans-IO and leaves media handling to you; `webrtc-rs` has RTP but immature bandwidth estimation; libwebrtc means C++ and a 10-minute build) and lose the ability to treat a frame as a unit.
- File transfer and clipboard would ride SCTP data channels, which perform poorly for bulk data.
- E2E across a TURN relay is a property of DTLS-SRTP already, but we would still want our own identity layer, so the Noise work does not go away.
- Multi-stream prioritisation, reliable control messages and resumable files are all things QUIC does natively.

What QUIC gives: TLS 1.3, streams with independent flow control and no cross-stream head-of-line blocking, datagrams, connection migration, a single socket for dial+accept (hole punching), 0-RTT reconnect, and `quinn` is pure Rust with excellent tokio integration. What it does **not** give: a real-time congestion controller tuned for video (its Cubic/BBR are for bulk), and ICE. We must write hole punching (small: candidates + simultaneous open + relay fallback; there is no need for ICE's full generality because we control both endpoints and the signalling) and rate control (medium: the delay-gradient controller in [02-protocol.md](02-protocol.md) §4).

**Gate G1 (end of Phase 3 spike, 2 weeks):** a two-machine harness streams a scripted 1080p desktop session over `netem` profiles. Pass criteria for staying on QUIC:

| Profile | Requirement |
|---------|-------------|
| LAN (1 ms, 0 % loss) | p95 glass-to-glass ≤ 50 ms at 60 fps |
| Broadband (30 ms RTT, 0.1 % loss, 20 Mbit/s cap) | p95 ≤ 110 ms, ≥ 30 fps, no visible stalls > 300 ms |
| Poor (120 ms RTT, 2 % loss, 5 Mbit/s cap) | p95 ≤ 300 ms, ≥ 12 fps, controller converges within 3 s of a bandwidth step |
| Hostile (250 ms RTT, 5 % loss, 2 Mbit/s cap) | Usable for text editing: p95 ≤ 600 ms, ≥ 8 fps, recovers from a 3 s blackout in ≤ 2 s |

If QUIC fails on two or more profiles after reasonable tuning, the fallback is **`str0m`** for the media path (keeping QUIC for control/files) because it is Rust, sans-IO (fits our socket and relay design) and ships GCC-style bandwidth estimation. The protobuf message layer and Noise identity layer are transport-agnostic by design so the switch is confined to `harbor-transport`.

### 2.3 H.264 via Media Foundation (D4)

- Hardware encoders from all three GPU vendors are exposed as Media Foundation Transforms on Windows 10/11, so one code path covers NVENC, Quick Sync and AMF, with D3D11 texture input (no CPU copy from Desktop Duplication). The low-latency, intra-refresh and rate-control knobs we need exist as `CODECAPI` attributes.
- H.264 decoders are hardware-accelerated on every target client GPU and in WebCodecs (WebView2).
- OpenH264 (BSD, Cisco binary covers the patent licence when their binary is used) is the software fallback for hosts without a usable GPU encoder (VMs, old iGPUs) and as the CI reference.
- VP9 was rejected: hardware encode is rare on Windows desktops. AV1 is better than H.264 for screen content and has hardware encode on recent GPUs (RTX 40, Arc, RDNA3) and decode on most 2021+ hardware; it is a v2 upgrade behind the same capability negotiation.
- x264 is excellent but GPL; avoiding it keeps distribution options open.

### 2.4 Capture: Desktop Duplication primary (D5)

Desktop Duplication returns a D3D11 texture plus dirty and move rectangles, blocks until something changes (idle = zero cost), and runs from a `SYSTEM` process on the `Winlogon` desktop so lock screen and UAC are capturable. Windows.Graphics.Capture is simpler and handles some edge cases (certain protected windows, HDR) but gives no dirty rects and cannot capture the secure desktop. We implement a `Capturer` trait with both and prefer DDA.

### 2.5 Client rendering: WebCodecs first (D6, Gate G2)

Pushing decoded frames into a WebView through IPC is too slow; pushing *encoded* H.264 is cheap (a few MB/s). WebView2 is Chromium and exposes `VideoDecoder` with hardware acceleration and `<canvas>`/`VideoFrame` rendering. The Rust core hands access units to the WebView over a Tauri 2 raw-bytes channel; JavaScript decodes and paints. This gets a working viewer weeks sooner and keeps the toolbar, overlays and participant UI in React where they belong.

**Gate G2 (same spike):** added latency of the WebCodecs path versus a native D3D11 child-window renderer measured on the harness. If WebCodecs adds more than ~15 ms p95 or cannot hold 60 fps at 1440p on a mid-range laptop, Phase 9 brings the native surface forward. The viewer component is written against an interface so the swap is local.

### 2.6 Tauri 2 (D15)

Native Rust process with the system WebView2: ~10 MB binaries, low idle memory, direct access to the Rust core without an IPC bridge to a second runtime, and the same React code powers the admin dashboard in the browser. Tauri is chosen for the React/WebView2 pairing and the Rust core, not for portability; v1 builds and tests only the Windows target. WinUI 3 was considered as the pure-Windows alternative and rejected because it would split the UI codebase from the dashboard. Electron was rejected on footprint and on having two runtimes. Pure-Rust UI toolkits (egui/iced) were rejected because the product must look like Linear, not like a debug tool, and the team can iterate UI far faster in React.

### 2.7 PostgreSQL and Redis

Standard, boring, correct. Redis is used only for ephemeral state and pub/sub so the system survives its loss. Postgres `LISTEN/NOTIFY` would have been enough for pub/sub at this scale but Redis also serves rate limiting and presence TTLs cleanly.

### 2.8 What is deliberately not in the stack

- No Kubernetes. Docker Compose on one or two VPSs is the right size for a team platform.
- No message broker beyond Redis pub/sub.
- No ORM. Hand-written SQL checked at compile time.
- No Node.js in production. The dashboard is a static build served by `harbor-control`.

## 3. Platform baseline

| Component | Minimum |
|-----------|---------|
| Host | Windows 10 20H2 (build 19042) or Windows 11; x64; Desktop Duplication requires a WDDM 1.2+ driver (any supported GPU); TPM 2.0 optional |
| Client | Windows 10 20H2+ or Windows 11, x64, with WebView2 runtime (ships with Win11, auto-installed on Win10 by the installer) |
| Server | Ubuntu 24.04 LTS or Debian 12, Docker Engine 27+, 2 vCPU / 4 GB RAM to start; relay egress is the scaling cost |
| Toolchain | Rust stable (MSRV pinned in `rust-toolchain.toml`), Node 22 LTS, pnpm 9, WiX 4, Windows SDK 10.0.22621 |
