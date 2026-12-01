# 01 — System Architecture

## 1. Actors and trust boundaries

| Actor | Holds | Trusts |
|-------|-------|--------|
| **Administrator** | A developer account with the `admin` role | The control plane |
| **Developer** | A developer account, a developer client identity key (per client machine) | The control plane for *who may talk to whom*; the host for *what it actually shows* |
| **Host device** | A device identity key, a device record, a local policy copy | The control plane for authorisation decisions; the local user for consent and termination |
| **Local user at the host** | Physical presence | Nobody. Always sees active sessions, can always terminate |
| **Control plane** (`harbor-control`) | Signing key for session tickets and JWTs, database | Nothing on the data path. Never sees session content |
| **Relay** (`harbor-relay`) | A relay token verification key | Nothing. Forwards ciphertext for pairs it has been told to pair |

Trust boundaries that matter:

1. **Control plane ↔ peers.** TLS 1.3 (WSS/HTTPS). The control plane can *authorise* a session but cannot *join* one: it never has either peer's private identity key.
2. **Relay ↔ peers.** TLS 1.3 at the QUIC layer, plus the Noise layer inside it. The relay sees packet sizes and timing only.
3. **Service ↔ desktop helper ↔ tray UI on the host.** Named-pipe IPC with ACLs. The service is the only privileged component; it accepts commands only from the control plane (over its authenticated WebSocket) and from the local tray UI (disconnect, do-not-disturb, settings), never from the remote peer directly.

## 2. Component diagram

```mermaid
flowchart TB
  subgraph DEV["Developer machine"]
    CUI["Client UI<br/>(Tauri 2 + React)"]
    CCORE["harbor-client-core<br/>decode · input capture · clipboard · files"]
    CUI <--> CCORE
  end

  subgraph HOST["Team computer (Windows 10/11)"]
    SVC["harbor-host-service<br/>Windows service, SYSTEM<br/>registry · policy · session broker"]
    HELPER["harbor-host-agent<br/>per-desktop helper<br/>capture · encode · input inject"]
    TRAY["harbor-host-ui<br/>tray indicator · participants · disconnect · settings"]
    SVC <-- "named pipe" --> HELPER
    SVC <-- "named pipe" --> TRAY
  end

  subgraph VPS["Private infrastructure (Linux VPS, Docker)"]
    CADDY["Caddy<br/>TLS termination · HTTP/WS"]
    CTRL["harbor-control<br/>auth · registry · grants · sessions · signalling · audit · REST"]
    RELAY["harbor-relay<br/>QUIC relay · reflexive address · WS/TCP fallback"]
    PG[("PostgreSQL")]
    RD[("Redis")]
    DASH["Admin dashboard SPA<br/>(served by control)"]
    CADDY --> CTRL
    CADDY --> DASH
    CADDY -- "wss fallback" --> RELAY
    CTRL --> PG
    CTRL --> RD
    RELAY -. "token verify key only" .-> CTRL
  end

  CCORE -- "HTTPS + WSS (control)" --> CADDY
  SVC -- "WSS (device channel)" --> CADDY
  CCORE <-- "QUIC direct (preferred)<br/>Noise XX inside" --> HELPER
  CCORE <-- "QUIC via relay" --> RELAY
  RELAY <--> HELPER
  BROWSER["Admin browser"] --> CADDY
```

### 2.1 Control plane (`harbor-control`)

Single Rust binary, horizontally scalable behind Caddy (sticky sessions not required; presence and signalling fan-out go through Redis pub/sub). Internal modules:

| Module | Responsibility |
|--------|----------------|
| `auth` | Password login (Argon2id), TOTP, refresh-token rotation, OIDC (Phase 7), JWT issuance (EdDSA), client-device binding |
| `registry` | Device enrollment (one-time tokens), device records, groups, policy, revocation; client-device records |
| `authz` | Role → permission mapping; grant evaluation (user/role × device/group → feature bitmask); the single `can(user, device, feature)` function used by every API handler and by session creation |
| `presence` | Device and client WebSocket channels; heartbeats; online/offline state in Redis with TTL; fan-out to dashboard subscribers |
| `sessions` | Session state machine, participant management, control-ownership arbitration for `shared_control`, session ticket issuance, relay token issuance, expiry |
| `signalling` | Candidate exchange for hole punching; relays opaque signalling messages between a session's peers |
| `audit` | Append-only audit and security-event writers; every mutation goes through here |
| `api` | REST (OpenAPI via `utoipa`) for dashboard and client; WS for realtime |
| `admin-spa` | Static file serving of the dashboard build |

### 2.2 Relay (`harbor-relay`)

Stateless apart from in-memory pairing tables. Three listeners:

| Listener | Port | Purpose |
|----------|------|---------|
| QUIC | UDP 443 | Relayed sessions. Peers connect with a relay token; relay pairs the two legs of a session and copies bytes |
| Reflexive | UDP 3478 | Minimal STUN Binding (RFC 5389 subset): tells a peer its public `ip:port` as seen from the internet. Used by both peers before hole punching |
| WS fallback | TCP via Caddy (`wss://relay…/t`) | For networks that block UDP entirely. Same relay semantics over a framed TLS WebSocket |

The relay verifies tokens with the control plane's public key; it does not call the control plane during a session. Control can revoke a session by pushing a `kill(session_id)` over an authenticated relay-control WebSocket, and relay tokens are short-lived (10 min to connect; the session itself is bounded by the ticket expiry and renewed in-band).

### 2.3 Host Agent (three processes)

```mermaid
flowchart LR
  subgraph S0["Session 0"]
    SVC["harbor-host-service (SYSTEM)<br/>• device key in TPM/DPAPI<br/>• WSS to control<br/>• policy cache<br/>• spawns helper per desktop<br/>• local audit log"]
  end
  subgraph S1["Interactive session (user)"]
    HELPER["harbor-host-agent (SYSTEM, on current desktop)<br/>• DXGI capture · MF encode<br/>• QUIC + Noise to peer<br/>• SendInput · clipboard · files"]
    TRAY["harbor-host-ui (user, Tauri)<br/>• tray icon & banner<br/>• participants · Disconnect<br/>• consent prompt · DND · settings"]
  end
  SVC -- "spawn with token<br/>(CreateProcessAsUser)" --> HELPER
  SVC <-- "named pipe (ACL)" --> HELPER
  SVC <-- "named pipe (ACL)" --> TRAY
```

Why three processes:

- **Service** (`SYSTEM`, session 0): must run before anyone logs in so that admins can reach a locked or logged-out machine; owns the device key and the control-plane connection; is the only component allowed to accept a session. Minimal footprint when idle: one WebSocket, heartbeat every 30 s. Target < 0.3 % CPU, < 25 MB RSS idle.
- **Helper** (`SYSTEM`, interactive session, on the *current* desktop): Desktop Duplication and `SendInput` only work from a process attached to the desktop being captured. The secure desktop (UAC, lock screen, Ctrl-Alt-Del) is a different desktop object (`Winlogon`) from the user's (`Default`). The service watches for desktop switches and spawns/retargets the helper accordingly. The helper is started only when a session begins and exits when the last participant leaves, so idle cost is zero.
- **Tray UI** (user's own account, per logged-in user): never privileged. Draws the indicator and the consent prompt, lists participants, and has the Disconnect button. If no user is logged in there is nobody to show UI to, so the service answers consent prompts according to the device policy (`unattended` or `ask_*` with timeout) and the session is logged exactly as if a user had been present.

The indicator is a persistent tray icon plus a thin always-on-top border or banner on every monitor while any session is active. The banner names the connected developers. It cannot be hidden by remote input; the helper rejects input events whose target is the banner window.

### 2.4 Developer Client

Tauri 2 shell. The Rust side (`harbor-client-core`) owns networking, decode and input serialisation; the WebView owns rendering and UI. Admins see additional management routes in the same app, driven by the same REST API as the browser dashboard.

## 3. Network communication diagram

```mermaid
sequenceDiagram
  autonumber
  participant D as Developer Client
  participant C as harbor-control
  participant R as harbor-relay
  participant H as Host service / helper
  participant U as Local user (tray)

  Note over H,C: Host online: service holds authenticated WSS, heartbeats, receives policy updates
  D->>C: POST /sessions {device_id, requested_features}
  C->>C: authz.can(user, device, features) · concurrency policy check
  C->>H: WS: session.offer {ticket, participant, features}
  alt consent policy requires asking
    H->>U: tray prompt "Alice wants to connect (control, clipboard)"
    U-->>H: accept / decline (or policy timeout)
  end
  H-->>C: WS: session.accept {host_candidates?}
  C-->>D: 201 {session_id, ticket, relay_token, host_pubkey, relay_hint}
  par Gather candidates
    D->>R: UDP reflexive request → public ip:port
    H->>R: UDP reflexive request → public ip:port
  end
  D->>C: WS: signal.candidates
  C->>H: WS: signal.candidates
  H->>C: WS: signal.candidates
  C->>D: WS: signal.candidates
  par Connect race (3 s budget)
    D-->>H: QUIC dial every candidate pair (hole punch)
    H-->>D: QUIC dial every candidate pair (hole punch)
    D->>R: QUIC connect {relay_token}
    H->>R: QUIC connect {relay_token}
  end
  Note over D,H: First path up wins; direct preferred if it arrives within budget, else relay now and upgrade later
  D->>H: Noise XX handshake over chosen path · both verify peer static key == ticket
  H->>U: banner "Alice connected · control"
  H-->>C: WS: session.started {path: direct|relay, rtt}
  loop Session
    H->>D: video streams (per monitor) · cursor · clipboard · files
    D->>H: input events · clipboard · files · quality reports
    D->>C: WS heartbeat; H->>C: WS heartbeat with session stats
  end
  alt Local user clicks Disconnect
    U->>H: terminate
    H->>D: session.end {reason: host_user}
    H-->>C: session.ended
  else Developer disconnects / admin kills / ticket expires
    C->>H: session.kill or D->>H: session.end
  end
```

### 3.1 Path selection

1. **Candidates**: each peer collects its LAN addresses (all interfaces, IPv4 and IPv6) and its reflexive address from the relay's reflexive listener. Candidates are exchanged through the control plane's signalling channel, never directly.
2. **Simultaneous open**: both peers run one `quinn::Endpoint` on the same UDP socket they used for the reflexive request (so the NAT mapping is already open). Both dial every remote candidate; the peer with the lexicographically lower identity key acts as the QUIC client, the other accepts. Standard UDP hole punching: works for full-cone, address-restricted and port-restricted NATs on at least one side; fails for symmetric↔symmetric.
3. **Relay in parallel**: both peers also connect to the relay immediately. If a direct path is established within the budget the relay legs are closed. If not, the session starts on the relay and the direct attempt continues in the background for 30 s; on success the data plane migrates (new Noise handshake on the new path, then a `path.switch` control message, old path drained and closed).
4. **UDP blocked**: if neither reflexive request gets a response within 1.5 s, the client assumes UDP is blocked and opens the WS/TCP relay tunnel. Direct connectivity is impossible in that case.
5. **Connection recovery**: on QUIC connection loss, both sides keep the session alive on the control plane for a 60 s grace period and re-run steps 1–3 with the same ticket. The host keeps the encoder warm and emits a keyframe on reconnect.

Expected outcome for a typical team: home networks mostly direct, office-to-office often relayed (symmetric NATs and strict firewalls), hotel/mobile usually relayed. Relay bandwidth is therefore a real cost; see [09-deployment.md](09-deployment.md).

## 4. Session model

### 4.1 Lifecycle

```
requested → (consent) → accepted → connecting → active ⇄ reconnecting → ended
                     ↘ declined/timeout → ended(reason)
```

A **session** is one host device with one or more **participants**. Each participant has a role: `controller` or `viewer`. Permissions (`view`, `control`, `clipboard_in`, `clipboard_out`, `file_push`, `file_pull`) are the intersection of: the developer's grant on the device, the device's policy, the session request, and anything the local user restricts live from the tray.

### 4.2 Concurrency policy (per device, admin-set)

| Policy | Behaviour |
|--------|-----------|
| `exclusive` | One participant total. A second request is rejected with `device_busy` and the dashboard shows who is connected. |
| `single_controller` (default) | One `controller`, unlimited `viewer`s. A viewer may *request control*; the current controller sees the request and may hand over; an admin may force a handover; the local user may revoke control from anyone. |
| `shared_control` | Multiple controllers. To avoid fights, input is governed by an **input lease**: when participant A sends input, A holds the lease for a configurable 750 ms after their last event; other controllers' input during the lease is dropped and their UI shows "A is controlling". Nobody's input is silently merged. |

In every mode, the local user's own input takes priority: if the host detects local keyboard/mouse activity, remote input is paused for a configurable grace (default 2 s) and the participants see "local user active". This is opt-out per device for unattended servers.

Every participant sees the full participant list with roles and who currently holds control. The host banner shows the same list.

### 4.3 Consent policy (per device, admin-set)

| Policy | No user logged in | User logged in |
|--------|-------------------|----------------|
| `unattended` | Connect | Connect, indicator shown |
| `ask_allow_on_timeout` (default, 30 s) | Connect | Prompt; allow if no answer |
| `ask_deny_on_timeout` | Deny | Prompt; deny if no answer |
| `ask_required` | Deny | Prompt; deny if no answer; no unattended access ever |

The local user can additionally toggle **Do Not Disturb** from the tray: new sessions are refused with `host_dnd`, existing ones continue. Admins see DND state in the dashboard; they cannot clear it remotely.

### 4.4 Termination

Any of: local user (always), any participant for themselves, the controller or an admin for everyone, the control plane on grant revocation or device revocation (pushed over the device WS, and enforced locally because the host also checks ticket expiry), ticket expiry (default 8 h, renewable in-band while the grant remains valid), network loss beyond the grace period.

Revocation latency target: < 2 s while the host is online. If the host is offline when revoked, the revocation is applied the moment it reconnects, and any cached ticket is useless because the host verifies the participant against the fresh policy on reconnect.

## 5. Multi-monitor, resolution, DPI

- The host enumerates monitors and streams a **separate video channel per monitor the client has open**. Unviewed monitors are not captured or encoded.
- The client may show one monitor, or all monitors in a composite layout computed client-side from the host's reported geometry. Input coordinates are always sent in host virtual-desktop pixels; the client does the mapping.
- Resolution/DPI changes on the host are detected by Desktop Duplication (it returns `DXGI_ERROR_ACCESS_LOST`), the capture pipeline is rebuilt, a `monitor.layout` message is sent and the encoder restarts with a keyframe.
- Adaptive resolution: the rate controller may ask the encoder to downscale (e.g. 2560×1440 → 1920×1080 → 1280×720) before it lowers framerate below 15 fps, because developers read text and sharpness matters more than motion. The ladder is configurable per client.

## 6. Clipboard and file transfer

- Clipboard sync is bidirectional and permission-gated in each direction separately. Text and PNG images in v1; file lists are deliberately *not* synced through the clipboard (use file transfer, which is audited).
- File transfer is explicit (drag-and-drop or a file panel), chunked over its own QUIC stream, resumable by offset, SHA-256 verified, size-capped per policy, and every transfer writes an audit row with direction, filename, size and hash. The host user sees transfers in the tray while they happen.

## 7. Where policy is enforced

Defence in depth: the control plane is the source of truth, but the host enforces independently.

| Check | Control plane | Host | Client |
|-------|---------------|------|--------|
| Is developer allowed on device with feature X | ✔ at session create and on every grant change | ✔ from ticket + fresh policy on connect | Hides unavailable features |
| Session ticket valid, not expired, pubkeys match | ✔ issues | ✔ verifies signature, expiry, own device id, peer key | ✔ verifies host key |
| Concurrency and input lease | ✔ arbitrates roles | ✔ enforces on injected input | Shows state |
| Consent and DND | Records outcome | ✔ decides | Shows outcome |
| Rate limits | ✔ | ✔ on inbound input/files | — |
| Indicator and local disconnect | — | ✔ not configurable | — |
