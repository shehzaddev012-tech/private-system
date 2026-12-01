# 07 — Development Roadmap, Complexity and Risks

**Scope note.** Version 1 is Windows-only: host agent and developer client on Windows 10/11 x64, dashboard in a Windows desktop browser. Every estimate below assumes that scope and includes no time for other platforms or for abstractions on their behalf.

Phases follow the order in the brief. Each has deliverables, an exit criterion that can be demonstrated, and an estimate in **engineer-weeks (ew)** for engineers experienced in Rust and Windows internals. Calendar time assumes two engineers working mostly in parallel; a single engineer should roughly double it.

## Phase summary

| Phase | Scope | Estimate | Exit criterion |
|-------|-------|----------|----------------|
| 1 | Core architecture and device registration | 4–5 ew | A host enrols with a one-time token, appears online through the API, can be revoked; admin creates users and grants; all with tests |
| 2 | Host agent and developer client (shells) | 5–6 ew | Windows service installs/starts/stops cleanly, tray shows state; client logs in with TOTP, lists devices with live presence; sessions can be created and torn down with a control stream but no video |
| 3 | Screen capture and streaming | 6–8 ew | 1080p60 desktop streamed over relay and over LAN direct; Gate G1 and G2 benchmark report produced and decisions recorded |
| 4 | Mouse and keyboard control | 3–4 ew | Full keyboard incl. shortcuts and layouts, mouse, wheel, Ctrl-Alt-Del, lock screen and UAC reachable; permission bits enforced on host |
| 5 | Multi-developer session management | 3–4 ew | Two developers on one host under each of the three concurrency policies; handover, lease, local-priority and participant UI; consent policies |
| 6 | NAT traversal and relay infrastructure | 4–5 ew | Direct connections across two home NATs; relay fallback; WS/TCP fallback when UDP blocked; reconnect across a 10 s outage; relay→direct upgrade |
| 7 | Security hardening | 4–5 ew | Threat model controls verified; OIDC; key rotation; pinned signatures; pen-test checklist passed; dependency audit clean |
| 8 | Management dashboard | 4–5 ew | All dashboard features in the brief; audit and security views; live tiles |
| 9 | Performance optimisation | 3–5 ew | Benchmark targets met on all netem profiles; idle host < 0.3 % CPU / 25 MB; native renderer if G2 required it; clipboard images, multi-monitor composite |
| 10 | Production deployment | 3–4 ew | Signed installers, Docker images, backups tested by restore, runbooks, monitoring, agent auto-update |
| **Total** | | **39–51 ew** | |

**Internal MVP** (Phases 1–4 with relay-only networking and `single_controller` only) lands at roughly 14–18 ew and is already useful for the team.

## Phase detail

### Phase 1 — Core architecture and device registration

**Status (2026-12-01): implemented and tested locally; not verified in CI or in a container deployment, so not closed. See [11-phase1-report.md](11-phase1-report.md).**

- Workspace scaffold, CI, `harbor-proto` (tickets, tokens, policy document, control-plane JSON types), `harbor-crypto` (keys, sign/verify, Noise wrapper with loopback tests).
- `harbor-control`: migrations, users/credentials/TOTP, signed access tokens + rotating refresh bound to client devices, enrolment tokens, devices, groups, grants, `can()` with property-based tests, audit writer, device WS with challenge–response, presence in the in-memory `Store`, REST with OpenAPI, integration tests against embedded PostgreSQL.
- `harbor-relay`: reflexive listener and token verification only (pairing comes in Phase 3).
- `docs/ADRs/` seeded with D1–D16.

### Phase 2 — Host agent and developer client
- Host service: `windows-service` lifecycle, config and key storage, control WS, policy cache, named-pipe server, helper spawn on the correct desktop, local session log.
- Host UI (Tauri): tray, status, enrolment flow, settings (autostart toggle, permissions view), consent prompt, banner skeleton.
- Client (Tauri + React): login + TOTP, device list with presence and search, session request flow, connection screen scaffold with quality indicator fed by real control-stream RTT, settings.
- `@harbor/ui` design system: tokens, typography, components; dark/light.
- Session create/accept/end across the control plane with a working `control` stream over the relay (Noise handshake end to end), but no media yet.

### Phase 3 — Screen capture and streaming
- `harbor-media` Windows: DDA capturer with dirty rects and desktop-switch handling, monitor enumeration, D3D11 scaling, MF H.264 encoder discovery and configuration per vendor, OpenH264 fallback, cursor extraction.
- Transport: per-frame streams with reset, priorities, stats datagrams; relay pairing.
- Client viewer: WebCodecs decode and canvas render, cursor overlay, monitor picker.
- Rate controller v1 and the **benchmark harness** (two processes, netem, frame-id timestamps, report). Run **Gate G1** (QUIC vs str0m fallback) and **Gate G2** (WebCodecs vs native) and record the outcome as ADRs.

### Phase 4 — Mouse and keyboard control
- Client event capture and coalescing; host `SendInput` with scancode/unicode strategy; modifier tracking and release-on-disconnect; wheel precision; multi-monitor coordinate mapping; SAS via service with the Group Policy value set by the installer; secure-desktop input via helper on `Winlogon`.
- Feature bits enforced on host with security-event counters.

### Phase 5 — Multi-developer session management
- `harbor-session` arbitration: roles, control request/handover/revoke, input lease, local-priority pause, participant list sync; the three concurrency policies; the four consent policies and DND; admin force-handover and kill.
- Client UI: participants panel, control request flows, "X is controlling" overlays. Host banner lists participants.

### Phase 6 — NAT traversal and relay infrastructure
- Candidate gathering, signalling via control, simultaneous-open hole punching on the reflexive socket, connect race with budget, relay in parallel, relay→direct upgrade with `path.switch`, WS/TCP tunnel fallback, reconnection with grace window and resume, relay health and selection by RTT, multi-relay support.
- Field test across at least: two home routers, a mobile hotspot, a corporate network with UDP blocked, IPv6-only.

### Phase 7 — Security hardening
- OIDC provider, breached-password check, key rotation tooling, Authenticode verification of helper/tray by the service, pipe ACL tests, TPM sealing, per-host pinned developer allowlist (optional), security-event webhook, CSP and headers, `cargo deny`/audit gates, partitioning and retention for append-only tables, structured pen-test against the threat model (external if budget allows).

### Phase 8 — Management dashboard
- Overview tiles (devices total/online/offline, developers, active sessions, latency distribution), devices (CRUD, policy editor, enrol tokens, fingerprint), developers (CRUD, roles, client devices, MFA reset), grants matrix, sessions (live with kill, history with timeline), audit and security event explorers with filters and export, relay health.

### Phase 9 — Performance optimisation
- Profile host idle and active paths; zero-copy D3D11 path verified; encoder tuning per vendor; native D3D11 renderer if G2 required; rate controller v2 from recorded traces; clipboard images; composite multi-monitor; AV1 feasibility note.

### Phase 10 — Production deployment
- WiX MSI for host with unattended *install* parameters for IT deployment (not hidden operation), Tauri bundles for client, Authenticode signing in CI, distroless images, Compose production profile, backups + tested restore, Prometheus/Grafana dashboards and alerts, runbooks (enrol, revoke, rotate keys, incident), signed agent auto-update channel, Redis `Store` implementation if a second control replica is needed.

## Complexity assessment

| Area | Complexity | Why |
|------|------------|-----|
| Windows host internals (service, desktops, secure desktop, SAS, installer ACLs) | **Very high** | Poorly documented interactions; every Windows build behaves slightly differently; debugging on the `Winlogon` desktop is slow |
| Hardware encoder matrix | **High** | NVENC/QSV/AMF MFTs differ in supported attributes, latency and failure modes; must degrade gracefully to software |
| Real-time rate control on QUIC | **High** | The one piece WebRTC would have provided; needs the harness to tune and a fallback plan |
| NAT traversal | **Medium** | Well understood; we control both ends and signalling; relay fallback bounds the downside |
| Control plane | **Medium** | Conventional CRUD + auth + WS; the subtle parts are the `can()` function and revocation propagation |
| Multi-participant arbitration | **Medium** | A small but adversarial state machine; property tests pay off |
| UI/UX to commercial standard | **Medium–high** | Mostly effort; the design system must be built before the screens |
| Other endpoint platforms | Out of scope for v1 | Per your clarification: Windows 10/11 only. Not designed for, not abstracted for, not estimated |

## Risk register

| ID | Risk | Likelihood | Impact | Mitigation / trigger |
|----|------|------------|--------|----------------------|
| R-NET-1 | QUIC-based rate control cannot match WebRTC-class smoothness under loss | Medium | High | Gate G1 with pass criteria and `str0m` fallback confined to `harbor-transport`; harness built *before* tuning starts |
| R-WIN-1 | Secure desktop capture/input (UAC, lock screen) fails on some builds or GPU drivers | Medium | High | Prototype in Phase 2 on Win10 22H2 and Win11 24H2 with the three GPU vendors; WGC fallback for capture; document unsupported configurations rather than hacking around them |
| R-WIN-2 | Defender/SmartScreen flags the host agent as remote-access malware | High without signing | High | EV/Trusted Signing certificate (R7); named service, visible tray, uninstall entry; submit to Microsoft for false-positive review if needed |
| R-MED-1 | A vendor MFT lacks low-latency or intra-refresh attributes | Medium | Medium | Capability probing at startup; per-vendor presets; software fallback |
| R-MED-2 | WebCodecs path too slow or unstable in WebView2 | Low–medium | Medium | Gate G2; native D3D11 renderer design ready |
| R-NET-2 | Direct connectivity rare in practice; relay egress costs dominate | Medium | Medium | Measure hit-rate from session stats; add a second relay near the team; keep bitrate ceilings sane; TCP tunnel only when needed |
| R-SEC-1 | Software-generated identity keys (TPM-sealed, not TPM-resident) are weaker than desired | Low | Low–medium | Acceptable for v1 threat model; track TPM-resident ECDH with a Noise P-256 profile for v2 |
| R-SEC-2 | Control plane compromise could mint tickets | Low | High | Short ticket life, host-side policy, consent, indicator, pinned allowlist option, rapid key rotation runbook |
| R-ORG-1 | Scope creep toward a public product (multi-tenant, other platforms, mobile, recording) | Medium | Medium | Decision log (D16, D17) and "deliberately not" list in README; ADR required for any new feature class or platform |
| R-ORG-2 | Estimates slip on Windows debugging | High | Medium | Phases 2–4 carry the largest buffers; MVP defined early so value lands before the long tail |
| R-UX-1 | Product looks like a prototype | Medium | Medium | Design system first (Phase 2), design review per screen, no "temporary" UI merged |

## Order of work inside each phase

Architecture notes before complex components (brief §13): each phase begins with a short ADR for anything not already decided here, lands tests alongside code, and ends with a demo against its exit criterion. No placeholder implementations in production-critical modules: where a feature is deferred, the code path returns an explicit `Unsupported` error that the UI surfaces, never a stub that pretends to work.
