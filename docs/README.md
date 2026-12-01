# Harbor — Private Team Remote Desktop Platform

> Working codename: **Harbor**. Rename freely; it only appears in crate/package prefixes (`harbor-*`).

Harbor is an internally managed remote desktop and remote support platform for a single development
organisation. Authorised developers view and control designated team computers through a private
control plane and private relay infrastructure that we own end to end. It is not a public product and
makes no attempt to be one: every design decision below trades generality for security, auditability
and operational simplicity for one team.

This directory is the **architecture package** requested before implementation starts. Nothing here
is code. Each document is self-contained but they are meant to be read in order.

| # | Document | Answers |
|---|----------|---------|
| 0 | [README.md](README.md) (this file) | Executive summary, decision log, review checklist |
| 1 | [01-architecture.md](01-architecture.md) | System architecture, component diagram, network communication diagram, connection and session lifecycles, host process model, multi-developer session policy |
| 2 | [02-protocol.md](02-protocol.md) | Wire protocol: control plane (REST + WebSocket), data plane (QUIC streams), video pipeline, input, clipboard, file transfer, rate control, reconnection |
| 3 | [03-database.md](03-database.md) + [schema.sql](schema.sql) | PostgreSQL schema, Redis usage, retention |
| 4 | [04-security.md](04-security.md) | Authentication architecture, key hierarchy, authorisation model, threat model, abuse controls |
| 5 | [05-tech-stack.md](05-tech-stack.md) | Technology selection with justification, alternatives rejected, benchmark gates that can still overturn a choice |
| 6 | [06-repo-structure.md](06-repo-structure.md) | Monorepo layout, crate and package boundaries, build and CI |
| 7 | [07-roadmap.md](07-roadmap.md) | Ten development phases, deliverables, exit criteria, complexity estimates, major technical risks |
| 8 | [08-testing.md](08-testing.md) | Testing strategy and the performance benchmark protocol |
| 9 | [09-deployment.md](09-deployment.md) | Deployment architecture on Linux VPS with Docker, operations, backup, upgrade |
| 10 | [10-dev-setup.md](10-dev-setup.md) | Developer environment on Windows, toolchain fallbacks, everyday commands |

---

## 1. Executive summary

**Shape of the system.** Three deployable server roles and three desktop deliverables.

| Deliverable | Runs on | Purpose |
|-------------|---------|---------|
| `harbor-control` | Linux VPS (Docker) | Authentication, device registry, authorisation, session management, signalling, audit, REST API, serves the admin dashboard SPA |
| `harbor-relay` | Linux VPS (Docker), one or more | Encrypted byte relay for peers that cannot connect directly, plus the reflexive-address ("STUN-like") service used for hole punching |
| PostgreSQL + Redis | Linux VPS (Docker) | Durable state; presence, pub/sub, rate-limit counters |
| **Host Agent** | Windows 10/11 team computers | Windows service + per-desktop capture/input helper + tray indicator app. Registers the device, streams the screen, injects input, shows who is connected, lets the local user disconnect |
| **Developer Client** | Developers' Windows 10/11 machines | Tauri 2 + React. Login, device list with presence, remote viewer, control, clipboard, file transfer, connection quality; admin screens for admins |
| **Admin Dashboard** | Windows desktop browser (Edge, Chrome, Firefox) | Same React component library as the client. Devices, developers, grants, sessions, audit, security events |

**The four decisions that shape everything else.**

1. **Rust everywhere on the data path and the control plane.** One language for host, client core, control server and relay means one protocol crate, one crypto crate, one transport crate, shared by every binary. FastAPI was rejected for the backend so that the session ticket and signalling logic lives in the same crate the peers use.
2. **QUIC (quinn) as the peer transport, not WebRTC.** QUIC gives TLS 1.3, multiplexed streams without cross-stream head-of-line blocking, unreliable datagrams, connection migration and a single UDP socket that can both dial and accept (needed for hole punching). A WebRTC stack would give us congestion control and ICE for free but would make the video pipeline, hardware encoding and multi-stream file transfer much harder to control. The cost is that **we own real-time rate control** — the one place a WebRTC stack is genuinely better. That is the top technical risk and has a benchmark gate in Phase 3 with a defined fallback (str0m). See [05-tech-stack.md](05-tech-stack.md).
3. **End-to-end encryption is a separate layer above the transport.** Every session runs a Noise `XX` handshake (X25519, ChaCha20-Poly1305, BLAKE2s) between the client's identity key and the host's identity key, *inside* the QUIC connection, whether the path is direct or relayed. The relay forwards ciphertext it cannot read. The control plane authorises sessions by issuing a signed **session ticket** that both peers verify, but it never holds session keys. See [04-security.md](04-security.md).
4. **The host is a privileged service plus an unprivileged, visible UI.** Capturing the lock screen and UAC prompts on Windows requires a process running as `SYSTEM` on the `Winlogon` desktop. That service never draws UI and never decides policy alone; a user-visible tray application shows participants and holds a one-click disconnect that cannot be disabled by remote parties or by admins. There is deliberately no "silent" or "hidden" mode anywhere in the design.

**What it will cost.** Realistically 40–55 engineer-weeks to a production-quality v1 for a two-person team with strong Rust and Windows experience, roughly nine months calendar time. A usable internal MVP (Windows host and client, relay-only connectivity, single controller per host, no dashboard) is reachable in 14–18 engineer-weeks. Breakdown and risk register in [07-roadmap.md](07-roadmap.md).

---

## 2. Decision log

Decisions already taken in this package. Each can be reopened during review; the ones marked **gate** are
explicitly subject to a benchmark result later.

| ID | Decision | Alternatives considered | Status |
|----|----------|------------------------|--------|
| D1 | Rust (axum, tokio, sqlx) for control plane | FastAPI, NestJS | Decided |
| D2 | QUIC via `quinn` for peer data plane; TLS-over-TCP WebSocket tunnel to relay as fallback when UDP is blocked | WebRTC (`webrtc-rs`, `str0m`, libwebrtc), RustDesk-style custom TCP/UDP | **Gate G1** (Phase 3) |
| D3 | Inner E2E layer: Noise `XX` via `snow`, static keys = device/client identity keys, pinned via control-plane-signed session ticket | Rely on QUIC TLS with pinned self-signed certs only | Decided |
| D4 | Video: H.264 via Windows Media Foundation hardware encoders (NVENC/QSV/AMF through vendor MFTs), OpenH264 software fallback; decode via Media Foundation / WebCodecs | VP9, AV1, JPEG tiles | Decided for v1; AV1 is a v2 candidate |
| D5 | Capture: DXGI Desktop Duplication primary (dirty rects, zero-copy D3D11 textures), Windows.Graphics.Capture fallback | WGC only, GDI | Decided |
| D6 | Client video rendering: WebCodecs in WebView2 first (hardware decode, fast to ship), native D3D11 child window as Phase 9 optimisation | Native surface from day one | **Gate G2** (Phase 3) |
| D7 | One video stream per viewed monitor, each an independent encoder; cursor sent as metadata, not painted into frames | Composite virtual desktop | Decided |
| D8 | Video frames: one QUIC unidirectional stream per encoded frame, stream reset if the frame is stale; datagrams kept as alternative | Datagrams + own FEC/NACK | **Gate G1** |
| D9 | Host process model: `SYSTEM` service + per-desktop helper spawned on demand + per-user tray UI | Single interactive process | Decided |
| D10 | Peer messages in Protocol Buffers (`prost`); control-plane HTTP/WS in JSON | postcard, bincode, MessagePack | Decided |
| D11 | Developer auth: local accounts (Argon2id) + mandatory TOTP for admins; OIDC (Entra ID / Google) as optional provider from Phase 7 | OIDC only | Decided |
| D12 | Device identity: Ed25519 keypair generated on the host, stored via Windows CNG Platform Crypto Provider (TPM) when available, DPAPI (machine scope) otherwise | Controller-issued certificates | Decided |
| D13 | Developer client machines also have identity keys bound to the user; both user and client device can be revoked independently | User identity only | Decided |
| D14 | Concurrency policy per device: `exclusive`, `single_controller`, `shared_control` with input lease; consent policy per device: `unattended`, `ask_allow_on_timeout`, `ask_deny_on_timeout`, `ask_required` | Global policy | Decided |
| D15 | Tauri 2 + React + TypeScript for client, host UI and dashboard; shared `@harbor/ui` package | egui, Flutter, Electron | Decided |
| D16 | Single-tenant. No organisation table. | Multi-tenant | Decided |
| D18 | **Ephemeral state behind a `Store` trait; in-memory implementation for a single control node, Redis implementation only when a second replica is deployed.** Presence, rate-limit counters, pending MFA tokens and nonce replay caches are the only ephemeral state. A single VPS runs one control process, so Redis would add an operational dependency with no benefit. | Redis from day one | Decided (Phase 1) |
| D19 | **sqlx with runtime-checked queries and `FromRow`, covered by integration tests against a real PostgreSQL**, rather than compile-time checked macros. Compile-time checking needs a live database or committed query metadata at build time; with embedded PostgreSQL for local tests and a service container in CI, runtime checking plus tests gives the same assurance without a build-time database dependency. | `sqlx::query!` macros + `.sqlx` offline data | Decided (Phase 1) |
| D20 | **Local integration tests boot an embedded PostgreSQL** (`postgresql_embedded`) when `HARBOR_TEST_DATABASE_URL` is unset; CI sets it to a service container. | Require Docker locally | Decided (Phase 1) |
| D21 | **Access tokens are Ed25519-signed CBOR envelopes (same primitive as tickets and relay tokens), not JWT.** Only first-party clients verify them, one signing primitive means one code path to audit, and purpose tags prevent cross-use with tickets. Refresh tokens are database rows, rotating, bound to a client device. | JWT (EdDSA) | Decided (Phase 1) |
| D22 | **State-changing API requests are signed by the client device key** (`x-harbor-client-signature: t=<unix>,s=<base64url>` over method, path, timestamp and body hash), with a ±5 min window and single-use replay cache. A stolen access token alone cannot mutate state from another machine. | Bearer token only | Decided (Phase 1) |
| D23 | **Separate database roles.** Migrations run as a non-superuser schema owner; the server connects as a role that can only read and append history, and refuses to start with anything stronger. | One role plus triggers | Decided (Phase 1) |
| D24 | **The password step never reveals account state:** identical response and equal work for every failure, with a minimum response time. A locked user is not told they are locked. | Distinct `423 account_locked` | Decided (Phase 1) |
| D17 | **Windows-only v1.** Host and client target Windows 10/11 x64 exclusively. Windows APIs are called directly from the host and client crates; no per-OS trait layers, feature flags or stub builds for other platforms. Other platforms are a future version once the Windows product is stable. | Cross-platform abstractions from day one | **Decided (your clarification)** |

---

## 3. What this design deliberately does not do

These are stated so that they are not added later by accident.

- No connection that is invisible to the person at the host machine. The tray indicator, the participant list and the disconnect button are not configurable away, including by administrators.
- No "install silently and hide" mode. The installer registers a named Windows service with a plain description, an Add/Remove Programs entry and a tray icon.
- No keystroke logging, screen recording to disk, or webcam/microphone access. Session recording is not in scope for v1; if it is ever added it must be announced to the host user by the same indicator.
- No bypass of Windows security controls. We use documented APIs (Desktop Duplication, SendInput, SendSAS with the matching Group Policy) and require the OS-level permissions those APIs demand.
- No public sign-up, no device discovery beyond the registry, no connection to a host that was not enrolled by an administrator with a one-time token.
- No non-Windows endpoints in v1, and no code written on their behalf. Host agent and developer client are Windows 10/11 x64 only; the admin dashboard is used from a Windows desktop browser. The only cross-OS seam is the set of shared crates that both the Linux servers and the Windows endpoints compile, and that seam exists because the servers are Linux, not for future clients.

---

## 4. Review checklist

**Status: all items approved on 2026-11-30 with the defaults below. Phase 1 is implemented; see [11-phase1-report.md](11-phase1-report.md) for what is and is not verified.**

| # | Question | Decision |
|---|----------|----------|
| R1 | Platform scope for v1 | **Confirmed by you: Windows 10/11 only** for host and client; dashboard in a Windows desktop browser. No macOS, Linux desktop, Android or iOS work, and no abstraction layers added for them. |
| R2 | Identity provider | **Approved:** local accounts + TOTP in v1; OIDC in Phase 7. |
| R3 | Consent default for newly enrolled devices | **Approved:** ask before access by default (`ask_allow_on_timeout`, 30 s); `unattended` must be set explicitly per device by an admin. |
| R4 | Concurrency default | **Approved:** `single_controller` (one controller, unlimited view-only participants, explicit handover). `shared_control` opt-in per device. |
| R5 | Audit retention | **Approved:** audit log 400 days, session records indefinitely, security events 400 days. |
| R6 | Single VPS | **Approved:** control, relay and Postgres on one VPS to start; relay independently deployable. Redis only when a second control replica is added (D18). |
| R7 | Code signing | **Approved in principle:** build and installer pipeline designed for Authenticode signing from day one (signing step in CI reads the certificate from secrets and is skipped when absent). Certificate budget to be finalised before production distribution; still required before any rollout to team machines. |
| R8 | Codename | **Approved:** "Harbor". |
