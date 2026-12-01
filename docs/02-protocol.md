# 02 — Protocols

Two planes, two encodings.

| Plane | Participants | Transport | Encoding | Why |
|-------|--------------|-----------|----------|-----|
| **Control plane** | Client ↔ control, host ↔ control, dashboard ↔ control | HTTPS (REST) + WSS | JSON | Browser-consumable, debuggable, OpenAPI-documented |
| **Data plane** | Client ↔ host (direct or relayed) | QUIC (quinn) with inner Noise layer; WS/TCP tunnel fallback to relay | Protocol Buffers (`prost`) | Compact, versioned, Rust-to-Rust, zero-copy friendly for frame payloads |

All messages carry a `protocol_version`; peers negotiate the minimum common version at handshake. Unknown protobuf fields are ignored, so adding features never breaks older peers.

## 1. Control plane

### 1.1 REST (selected endpoints)

```
POST   /v1/auth/login                 {email, password}            → {login_token, next: totp|totp_setup|complete}
POST   /v1/auth/totp/verify           {login_token, code}          → {login_token, next: complete}
POST   /v1/auth/totp/setup            {login_token}                → {secret_base32, otpauth_uri}      (first login)
POST   /v1/auth/totp/confirm          {login_token, code}          → {login_token, next: complete}
POST   /v1/auth/complete              {login_token, client_device{keys, name, os_info, signature}} → {access, refresh, user}
POST   /v1/auth/refresh               {refresh_token}  (signed with the client device key) → {access, refresh}  (rotating)
POST   /v1/auth/logout                {refresh_token}
POST   /v1/auth/accept-invite         {invite_token, password}
GET    /v1/me
GET    /v1/openapi.json
GET    /v1/devices                     ?group&status               → [{id,name,status,policy,last_seen,...}]
POST   /v1/devices/enrollment-tokens   {name_hint, group_id, ttl_secs} → {id, token, expires_at}   (admin)
POST   /v1/devices/enroll              {token, keys, hw_info, agent_version} → {device_id, fingerprint, control_keys[], policy, ws_url}  (unauth'd, token-gated)
PATCH  /v1/devices/{id}                {name, group, policy}       (admin)
DELETE /v1/devices/{id}                                             (admin, revokes)
GET    /v1/users · POST (invite) · GET/PATCH /{id} · POST /{id}/invite · POST /{id}/reset-totp
GET    /v1/users/{id}/client-devices · DELETE /{id}/client-devices/{cid}     (admin)
GET    /v1/groups · POST · PATCH/DELETE /{id}                       (admin writes)
GET    /v1/grants · POST · DELETE                                  (admin)
POST   /v1/sessions                    {device_id, features}       → {session_id, ticket, relay_token, host_pubkey, relays[]}
GET    /v1/sessions?active=true
POST   /v1/sessions/{id}/end                                      (participant: self; admin: all)
POST   /v1/sessions/{id}/control/request | handover | revoke
GET    /v1/audit  ?actor&target&from&to&cursor                     (admin, auditor)
GET    /v1/security-events
GET    /v1/stats/overview                                          (dashboard tiles)
```

All authenticated REST calls carry `Authorization: Bearer <access token>` (an Ed25519-signed CBOR envelope, 15 min expiry; D21). Mutations also require `x-harbor-client-signature: t=<unix seconds>,s=<base64url Ed25519 signature>` over `HARBOR-CLIENT-V1\nMETHOD\npath?query\ntimestamp\nsha256_hex(body)` by the client device key (D22). Timestamps must be within ±5 minutes and each signature is accepted once, so a stolen access token alone cannot mutate state from another machine. The user and client device are reloaded on every request, so disabling an account or revoking a client device takes effect immediately.

### 1.2 WebSocket channels

**Device channel** (`/v1/ws/device`): authenticated by a challenge–response signature with the device key. Messages:

| Direction | Message | Content |
|-----------|---------|---------|
| H→C | `hello` | agent version, OS build, monitors, capabilities (hw encoders found) |
| H→C | `heartbeat` | every 30 s; includes active session stats (bitrate, rtt, fps) |
| C→H | `policy.update` | full device policy document (consent, concurrency, features, limits) |
| C→H | `session.offer` | ticket + participant info; host answers `session.accept`/`session.decline` with reason |
| C↔H | `signal.candidates`, `signal.relay` | opaque signalling, forwarded to the session's other peer |
| C→H | `session.kill` | with reason (`admin`, `grant_revoked`, `device_revoked`) |
| H→C | `session.started`, `session.ended`, `session.participant`, `session.event` | state and audit material (control handover, file transfer metadata) |
| C→H | `revoke` | device revoked: host wipes its key and token and stops |

**Client channel** (`/v1/ws/client`): JWT-authenticated. Presence updates for the device list, signalling, session state pushes, admin dashboard live tiles.

Presence: a device is `online` while its WS is up and the last heartbeat is < 90 s old (tracked in Redis with TTL). Transitions are published on Redis pub/sub and fanned out to subscribed client channels.

### 1.3 Session ticket

A compact, signed document (CBOR, Ed25519 signature by the control plane's ticket key):

```
SessionTicket {
  v: 1,
  session_id: uuid,
  device_id: uuid,          host_identity_pubkey: [32]u8,
  user_id: uuid,            client_identity_pubkey: [32]u8,
  participant_id: uuid,     role: controller|viewer,
  features: bitmask,        concurrency: exclusive|single_controller|shared_control,
  issued_at, expires_at,
  relay_hints: [ {host, port, fingerprint} ]
}
```

Both peers verify: signature against the pinned control-plane key, `expires_at`, their own id and pubkey appear in the correct slot, and after the Noise handshake that the *remote* static key equals the key named in the ticket. Tickets are renewed in-band: before expiry the client requests a new ticket from the control plane and sends it on the control stream; the host verifies it the same way.

### 1.4 Relay token

```
RelayToken { v, session_id, leg: a|b, expires_at (10 min), nonce }  signed by control's relay key
```

The relay pairs leg `a` and leg `b` of the same `session_id` and copies bytes in both directions. It drops the pair when either side closes, when `session.kill` arrives from control, or after 24 h hard cap.

## 2. Data plane

### 2.1 Layering

```
┌───────────────────────────────────────────────────────┐
│ Application messages (protobuf)                       │
├───────────────────────────────────────────────────────┤
│ Noise XX session (X25519 / ChaCha20-Poly1305 / BLAKE2s)│  ← end-to-end, keys never leave peers
├───────────────────────────────────────────────────────┤
│ Stream mux: QUIC streams + datagrams                   │
├───────────────────────────────────────────────────────┤
│ QUIC (TLS 1.3)   direct, or terminated at the relay    │  ← relay sees only Noise ciphertext
├───────────────────────────────────────────────────────┤
│ UDP            (or WS/TCP tunnel when UDP is blocked)  │
└───────────────────────────────────────────────────────┘
```

For **direct** QUIC, each peer presents a self-signed certificate whose public key is its identity key; the other side pins it against the ticket, which makes the QUIC layer itself mutually authenticated. The Noise layer is still run so that there is exactly one code path for direct and relayed sessions and so that relayed sessions are end-to-end encrypted. Double encryption costs about 1–2 % CPU at 30 Mbit/s on any machine from the last decade; it is not a concern.

Noise handshake messages travel on the control stream (stream 0). After the handshake every application message, whatever stream it is on, is a Noise transport message. Rekey every 2^20 messages or 1 h, whichever first.

### 2.2 Streams

| Stream | QUIC type | Reliability | Carries |
|--------|-----------|-------------|---------|
| `control` (0) | bidi | reliable, ordered | Noise handshake, `hello`, capabilities, monitor layout, permission changes, participant list, control-ownership changes, ticket renewal, keyframe requests, quality reports, `path.switch`, `session.end` |
| `input` | bidi | reliable, ordered | Keyboard, mouse, scroll, from client to host. Mouse-move events are coalesced client-side to at most one per rendered frame. Ordered delivery matters for key down/up pairs. |
| `cursor` | uni (host→client) | reliable | Cursor shape (on change) and position (per frame, when it moved); lets the client draw the cursor locally with zero encode latency |
| `video/<monitor>/<frame>` | uni (host→client), **one stream per encoded frame** | reliable per frame; stream *reset* by sender if the frame is superseded before fully sent | H.264 access unit with a small header (monitor id, frame id, pts, keyframe flag, width, height) |
| `clipboard` | bidi | reliable | Text/image payloads, gated per direction |
| `file/<xfer_id>` | bidi, one per transfer | reliable | Metadata, chunks, acks, resume offsets |
| `stats` | datagrams | unreliable | Receiver reports every 100 ms (see §4) |

**Why one QUIC stream per video frame (D8).** Each frame must arrive whole or not at all, in order; QUIC gives that per stream with retransmission handled by the transport. When the network falls behind, the host resets stale streams instead of letting them queue, which bounds latency the way dropping does but with no FEC or reassembly code of our own. A late frame never blocks `input` or `control` because QUIC streams are independent. Cost: ~2 extra frames per RTT in flight at steady state. The datagram alternative (own chunking, NACK, FEC) is kept as the fallback if Gate G1 shows unacceptable latency under loss; the benchmark decides.

### 2.3 Priorities

quinn supports per-stream send priority. Order: `control` > `input` > `cursor` > `video` (newest frame highest) > `clipboard` > `file`. File transfer is additionally throttled to use at most the headroom the rate controller reports, so a 2 GB copy never degrades the picture.

## 3. Video pipeline (host)

```
DXGI Desktop Duplication ──► D3D11 texture (BGRA, with dirty/move rects)
        │  (only when the desktop changed; AcquireNextFrame timeout = frame interval)
        ▼
Optional scale (D3D11 video processor) ──► NV12 texture
        ▼
Media Foundation H.264 encoder MFT (hardware: NVENC / Intel QSV / AMD AMF via vendor MFTs)
   • low-latency mode, CBR/VBR with target bitrate from rate controller
   • GOP: infinite with periodic intra-refresh; IDR only on request / layout change / reconnect
   • B-frames disabled; 1 reference frame
   • fallback: OpenH264 software encoder on CPU (BGRA→I420 via libyuv)
        ▼
Access unit ──► frame header ──► Noise encrypt ──► new QUIC uni stream
```

Design points:

- **Change-driven capture.** Desktop Duplication blocks until the desktop changes. A static screen costs nothing but the heartbeat. The encoder is also told to skip when the capture reports no dirty rects, and the client is told "no new frame" implicitly by silence.
- **Frame pacing.** Target fps is a rate-controller output (default cap 60, floor 10). Capture is paced to the target; frames arriving faster are dropped before the encoder.
- **Text sharpness.** Desktop content is text-heavy. Encoder is configured with `CODECAPI_AVEncVideoContentType = FixedCameraAngle`-style low-motion hints where the vendor supports it, and the ladder prefers lowering fps before resolution down to 15 fps, then resolution, and never drops below 720p unless bandwidth is below 1 Mbit/s. 4:4:4 chroma is a v2 item (hardware support is patchy).
- **Cursor** is never painted into the frame. Shape/position go on the `cursor` stream. The host hides nothing: the local cursor is unaffected.
- **Multi-monitor**: one pipeline instance per viewed monitor, each with its own encoder and rate share. The rate controller splits the budget by monitor pixel area, weighted toward the monitor the client marks as focused.

## 4. Rate control (the part WebRTC would have given us)

Goal: keep end-to-end latency bounded under varying bandwidth without starving the picture. The design follows the delay-based principle of Google Congestion Control (GCC) but is far simpler because there is one sender, one receiver and we control both ends.

**Receiver (client) reports** every 100 ms on the `stats` datagram channel:

- frames received, frames decoded, frames dropped-as-late
- one-way delay gradient: for each frame, `(recv_time − send_time)` relative to the minimum seen in the last 10 s (clock offset cancels in the gradient)
- decode time, render queue depth
- bytes received, QUIC-reported loss and RTT (from `quinn::Connection::stats()`)

**Sender (host) controller** runs every report:

1. **Delay-based estimate.** If the delay gradient is rising over 3 consecutive reports, the network is queuing: multiply target bitrate by 0.85. If flat and loss < 2 %, additive increase 8 % per second up to the configured ceiling. If loss > 10 %, multiplicative decrease 0.5.
2. **Quality ladder.** Map the target bitrate to (resolution, fps) using the ladder in §3. Bitrate changes are applied to the encoder immediately; resolution changes force a keyframe and are rate-limited to one per 3 s to avoid oscillation.
3. **Late-frame feedback.** If the client reports dropping frames as late while the network is fine, the bottleneck is decode/render: cap fps rather than bitrate.
4. **Keyframe requests** (on loss of a frame stream that was reset, or on reconnect) are honoured at most once per 500 ms.
5. **Headroom** for files/clipboard = `estimated_bandwidth − video_target − 10 %`.

Measured on the Phase 3 harness under `netem` scenarios (see [08-testing.md](08-testing.md)); the whole controller is a pure function of the report history and is unit-tested against recorded traces.

## 5. Input

Client captures pointer and keyboard events in the WebView (`pointermove`/`pointerdown`/`wheel`, `keydown`/`keyup` with `code` for physical key and `key` for text). The Rust core serialises to:

```
InputEvent {
  seq: u32, t: u32 (client ms),
  oneof: MouseMove{x,y,monitor} | MouseButton{button,down} | Wheel{dx,dy,precise} |
         Key{scancode, down, modifiers} | Text{utf8}   // Text for layout-independent characters
}
```

Host side (helper) applies the `features` and lease checks from [01-architecture.md](01-architecture.md) §4, maps coordinates to the virtual desktop, and injects via `SendInput`. Keyboard strategy: send hardware scan codes when the client reports a physical key with a known scan code (so shortcuts work), fall back to `KEYEVENTF_UNICODE` for text that does not map. Ctrl-Alt-Del is a special `SecureAttentionSequence` message handled by the **service** via `SendSAS`, which requires the "Disable or enable software Secure Attention Sequence" Group Policy set to allow services; the installer sets it and the documentation says so. Modifier state is tracked per participant so a dropped `up` event on disconnect releases all keys.

## 6. Reconnection and migration

- Transport loss → client enters `reconnecting`, keeps the decoder and UI, shows a banner with elapsed time; host pauses capture but keeps the encoder instance.
- Both re-run candidate gathering and connect race with the same ticket (if still valid) within a 60 s grace window.
- New QUIC connection → new Noise handshake (fresh keys) → `hello{resume: session_id, last_frame_id}` → host sends IDR → stream resumes. Pending file transfers resume by offset.
- Relay→direct upgrade uses the same mechanism with both paths briefly alive; the sender duplicates nothing, it switches at a frame boundary after `path.switch` is acknowledged.

## 7. Versioning

- `protocol_version` is a single integer bumped for any incompatible change; `capabilities` is a repeated string list for optional features (e.g. `video.h264`, `video.av1`, `clipboard.image`, `file.resume`).
- Control plane carries `/v1/` in the path; the host reports its agent version in `hello` and the dashboard flags out-of-date agents. Auto-update of the host agent is a Phase 10 item (signed MSI pulled from the control plane, verified against a pinned publisher key before install).
