# 08 — Testing Strategy and Benchmark Protocol

## 1. Test pyramid

| Level | Where | Tooling | What |
|-------|-------|---------|------|
| Unit | every crate | `cargo test`, `proptest` | Ticket/token sign-verify incl. tamper cases; `can()` authorisation with property-based generation of grants; session arbitration state machine (lease, handover, local priority); rate controller against recorded report traces; frame header codec; input mapping tables |
| Component | `harbor-transport`, `harbor-media`, `harbor-files` | loopback QUIC endpoints, `harbor-testkit` synthetic capturer and lossy `Path` | Stream priorities, reset-on-stale, reconnection/resume, file resume by offset and hash verification, encoder/decoder round trip (OpenH264 and Media Foundation) on the Windows CI runner |
| Integration | `apps/control-server` | One database per test with the production role layout (non-superuser owner, restricted application role); embedded PostgreSQL locally and on Windows CI, a service container on Linux CI | Full REST + WS flows, login uniformity, database privileges, refresh-token reuse, rate limits. Later phases add session flows |
| End-to-end | `tools/bench-harness`, Windows runners | Real host-service + helper + client-core against a dockerised control+relay | Session over relay and direct; consent policies; two-participant handover; disconnect from tray; lock screen and UAC reachability (manual checklist on a VM matrix) |
| Frontend | `web/*` | Vitest, Testing Library, Playwright | Component tests for `@harbor/ui`; Playwright flows for dashboard (login/TOTP, grant matrix, session kill) and client (device list, viewer toolbar, participant panel) |
| Security | CI + periodic | `cargo deny`, `cargo audit`, `pnpm audit`, ZAP baseline against the dashboard, threat-model checklist | Dependency and header hygiene; manual review of pipe ACLs and installer ACLs on each Windows build |
| Chaos | nightly | `netem`, process kill, Redis restart, control restart | Reconnection within grace; presence recovery; no orphaned sessions |

### Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main`, pull requests and on demand. `all-checks` succeeds only if every job does.

| Job | Runner | Checks |
|-----|--------|--------|
| `format` | Ubuntu | `cargo fmt --check` |
| `audit` | Ubuntu | `cargo deny check` (advisories, licences, bans, sources) |
| `placeholders` | Ubuntu | no `todo!`/`unimplemented!` |
| `linux` | Ubuntu | clippy with warnings denied, debug and release builds, all tests |
| `windows` | Windows, MSVC | the same on Windows |
| `containers` | Ubuntu | `scripts/ci/compose-smoke.sh`: image builds, Compose start, migrations, login checks through Caddy, relay STUN reply, database privilege checks |

`scripts/ci/test.sh` fails the job if any test fails **or is ignored**.

## 2. Windows test matrix

| OS | GPU | Purpose |
|----|-----|---------|
| Windows 10 22H2 | Intel iGPU (QSV) | Baseline, most common office laptop |
| Windows 11 24H2 | NVIDIA (NVENC) | Developer desktops |
| Windows 11 24H2 | AMD (AMF) | Vendor coverage |
| Windows 11 (VM, no GPU encoder) | — | Software fallback, `ask_*` with no user logged in |
| Multi-monitor mixed DPI (100 % + 150 %) | any | Coordinate mapping, layout changes |

Manual checklist items that cannot be automated reliably: UAC prompt visible and clickable remotely; lock screen unlock; Ctrl-Alt-Del; banner cannot be moved or closed by remote input; tray Disconnect ends session in < 1 s; consent timeout behaviour; display sleep/wake; RDP session coexistence (documented as unsupported if Desktop Duplication is unavailable inside an RDP session).

## 3. Performance benchmark protocol

The harness (`tools/bench-harness`) is a first-class deliverable of Phase 3 and runs nightly from Phase 3 onward.

**Setup.** Two Windows machines (or one machine and a VM with GPU passthrough) connected through a Linux box running `tc netem` applying the profile. A dockerised control+relay on the same Linux box. The host runs a scripted workload: (a) static IDE screen with a blinking cursor, (b) scrolling source code at 60 fps, (c) a terminal printing logs, (d) a 1080p video playing in a browser window, (e) window drag. Each segment 30 s.

**Glass-to-glass latency.** The host overlays a frame counter and a high-resolution timestamp in a corner of the captured desktop. The client decodes, reads the counter from the rendered canvas and records receive time, decode time and present time. Clocks are aligned by a pre-run offset estimate over the control stream (median of 50 round trips), good to about 1 ms on a LAN harness. Report p50/p95/p99 per workload segment.

**Metrics recorded per run.**

| Metric | Target (broadband profile) |
|--------|----------------------------|
| Glass-to-glass p95 | ≤ 110 ms |
| Frame rate during scrolling | ≥ 30 fps (60 on LAN) |
| Stall (> 300 ms without frame while content changes) count | 0 |
| Host CPU during streaming, hardware encode | ≤ 8 % of one core on a 4-core laptop |
| Host CPU idle, no session | ≤ 0.3 %, RSS ≤ 25 MB (service), helper not running |
| Host GPU encode utilisation | reported, no target |
| Client CPU during 1080p60 | ≤ 15 % |
| Bitrate: static IDE / scrolling / video | ≤ 0.3 / ≤ 6 / ≤ 12 Mbit/s |
| Connection establishment (request → first frame) | ≤ 1.5 s relay, ≤ 2.5 s direct |
| Reconnect after 3 s blackout | ≤ 2 s to first frame |
| Input-to-photon (click → visible change on client) | ≤ latency p95 + 20 ms |

**Netem profiles** are the four in [05-tech-stack.md](05-tech-stack.md) §2.2 plus two dynamic ones: bandwidth step 20 → 3 → 20 Mbit/s every 20 s (controller convergence), and a 1 % → 8 % loss burst for 5 s (recovery). Every nightly run writes a JSON report and a trend chart; a regression of more than 10 % on any p95 fails the build.

## 4. Load testing the control plane

`tools/loadgen` simulates 500 devices and 100 clients (far beyond the team's needs) with heartbeats, presence churn and 50 concurrent session creations. Targets: p95 REST latency < 50 ms, WS fan-out < 100 ms, no connection drops over 1 h, Postgres and Redis well under limits on a 2 vCPU VPS.

## 5. Definition of done per component

Server and shared crates pass on Linux CI; Windows-only crates, host and client pass on the Windows CI runner and the integration matrix; docs in `docs/` or `crates/<name>/README.md` describe the component's responsibility, invariants and failure modes; `clippy -D warnings` clean; no `todo!()`/`unimplemented!()` on any path reachable in production builds (enforced by a CI grep on release profiles).
