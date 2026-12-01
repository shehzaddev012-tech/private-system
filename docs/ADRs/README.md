# Architecture Decision Records

One file per decision in the README decision log. Status values: Decided, Gate (subject to a named benchmark), Superseded.

- [D1](./D1-rust-axum-tokio-sqlx-for-control-plane.md) — Rust (axum, tokio, sqlx) for control plane
- [D2](./D2-quic-via-quinn-for-peer-data-plane-tls-over-tcp-websocket-tu.md) — QUIC via `quinn` for peer data plane; TLS-over-TCP WebSocket tunnel to relay as fallback when UDP is blocked
- [D3](./D3-inner-e2e-layer-noise-xx-via-snow-static-keys-device-client-.md) — Inner E2E layer: Noise `XX` via `snow`, static keys = device/client identity keys, pinned via control-plane-signed session ticket
- [D4](./D4-video-h.md) — Video: H
- [D5](./D5-capture-dxgi-desktop-duplication-primary-dirty-rects-zero-co.md) — Capture: DXGI Desktop Duplication primary (dirty rects, zero-copy D3D11 textures), Windows
- [D6](./D6-client-video-rendering-webcodecs-in-webview2-first-hardware-.md) — Client video rendering: WebCodecs in WebView2 first (hardware decode, fast to ship), native D3D11 child window as Phase 9 optimisation
- [D7](./D7-one-video-stream-per-viewed-monitor-each-an-independent-enco.md) — One video stream per viewed monitor, each an independent encoder; cursor sent as metadata, not painted into frames
- [D8](./D8-video-frames-one-quic-unidirectional-stream-per-encoded-fram.md) — Video frames: one QUIC unidirectional stream per encoded frame, stream reset if the frame is stale; datagrams kept as alternative
- [D9](./D9-host-process-model-system-service-per-desktop-helper-spawned.md) — Host process model: `SYSTEM` service + per-desktop helper spawned on demand + per-user tray UI
- [D10](./D10-peer-messages-in-protocol-buffers-prost-control-plane-http-w.md) — Peer messages in Protocol Buffers (`prost`); control-plane HTTP/WS in JSON
- [D11](./D11-developer-auth-local-accounts-argon2id-mandatory-totp-for-ad.md) — Developer auth: local accounts (Argon2id) + mandatory TOTP for admins; OIDC (Entra ID / Google) as optional provider from Phase 7
- [D12](./D12-device-identity-ed25519-keypair-generated-on-the-host-stored.md) — Device identity: Ed25519 keypair generated on the host, stored via Windows CNG Platform Crypto Provider (TPM) when available, DPAPI (machine scope) otherwise
- [D13](./D13-developer-client-machines-also-have-identity-keys-bound-to-t.md) — Developer client machines also have identity keys bound to the user; both user and client device can be revoked independently
- [D14](./D14-concurrency-policy-per-device-exclusive-single-controller-sh.md) — Concurrency policy per device: `exclusive`, `single_controller`, `shared_control` with input lease; consent policy per device: `unattended`, `ask_allow_on_timeout`, `ask_deny_on_timeout`, `ask_required`
- [D15](./D15-tauri-2-react-typescript-for-client-host-ui-and-dashboard-sh.md) — Tauri 2 + React + TypeScript for client, host UI and dashboard; shared `@harbor/ui` package
- [D16](./D16-single-tenant.md) — Single-tenant
- [D17](./D17-windows-only-v1.md) — Windows-only v1
- [D18](./D18-ephemeral-state-behind-a-store-trait-in-memory-implementatio.md) — Ephemeral state behind a `Store` trait; in-memory implementation for a single control node, Redis implementation only when a second replica is deployed
- [D19](./D19-sqlx-with-runtime-checked-queries-and-fromrow-covered-by-int.md) — sqlx with runtime-checked queries and `FromRow`, covered by integration tests against a real PostgreSQL, rather than compile-time checked macros
- [D20](./D20-local-integration-tests-boot-an-embedded-postgresql-postgres.md) — Local integration tests boot an embedded PostgreSQL (`postgresql_embedded`) when `HARBOR_TEST_DATABASE_URL` is unset; CI sets it to a service container
- [D21](./D21-access-tokens-are-ed25519-signed-cbor-envelopes-same-primiti.md) — Access tokens are Ed25519-signed CBOR envelopes (same primitive as tickets and relay tokens), not JWT
- [D22](./D22-state-changing-api-requests-are-signed-by-the-client-device-.md) — State-changing API requests are signed by the client device key (`x-harbor-client-signature: t=<unix>,s=<base64url>` over method, path, timestamp and body hash), with a ±5 min window and single-use replay cache
- [D23](./D23-separate-database-roles-for-migration-and-runtime.md) — Separate database roles for migration and runtime
- [D24](./D24-the-password-step-never-reveals-account-state.md) — The password step never reveals account state
