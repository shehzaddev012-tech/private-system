# 04 — Security Architecture and Threat Model

> Implementation status: parts of this document are targets for later phases. See [11-phase1-report.md](11-phase1-report.md).

## 1. Principles

1. **The control plane authorises; it never participates.** It issues signed tickets and knows every public key. It holds no private peer keys and cannot decrypt, inject into or observe a session.
2. **Two independent enforcement points.** Every permission is checked by the control plane when the session is created and *again* by the host from the ticket and its fresh policy. A compromised or buggy control plane cannot silently widen what the host accepts beyond what the host's own policy allows.
3. **The local user is sovereign over their machine.** Indicator, participant list and disconnect are non-configurable. Consent policy is admin-set but can only be made *stricter* by the local user (Do Not Disturb), never looser by anyone remotely.
4. **Nothing secret in code or config files.** Keys are generated on first run and held in OS-protected stores or a secrets file with restricted permissions mounted into the container.
5. **Everything is logged, and logs are append-only** (enforced by database privileges and triggers; see [03-database.md](03-database.md)).

## 2. Identities and keys

| Key | Algorithm | Lives in | Generated | Used for |
|-----|-----------|----------|-----------|----------|
| Device identity key | Ed25519 (signing) + X25519 derived for Noise | Windows CNG with the Platform Crypto Provider (TPM 2.0) when present; else DPAPI, `LocalSystem` scope, ACL'd to the service | Host first run | Device WS auth (challenge–response), QUIC self-signed cert, Noise static key |
| Client device identity key | Ed25519 + X25519 | DPAPI, current-user scope | Client first run | Refresh-token binding, request signing, QUIC cert, Noise static key |
| Control JWT key | Ed25519 (EdDSA) | Secrets volume; `kid` in `signing_keys` | Deploy | Access tokens, 15 min |
| Control ticket key | Ed25519 | Secrets volume | Deploy | Session tickets |
| Control relay key | Ed25519 | Secrets volume; public half distributed to relays | Deploy | Relay tokens |
| Server data key | 256-bit, XChaCha20-Poly1305 | Secrets volume | Deploy | Encrypting TOTP secrets and OIDC client secrets at rest |
| TLS certificates | ECDSA P-256 via ACME | Caddy; relay QUIC cert from the same ACME account or pinned self-signed | Auto | Control HTTPS/WSS, relay QUIC and WSS |

Key rotation: control keys have a `kid`; new key is added, old key is kept for verification until every issued token or ticket has expired (max 8 h for tickets, 15 min for JWTs, 30 days for refresh tokens), then retired. Device and client identity keys are rotated by re-enrolment.

A note on key types. Noise needs an X25519 key for Diffie–Hellman; signatures need Ed25519. Rather than converting one into the other (which a TPM cannot do), each identity is a **pair of keys generated together**: an Ed25519 signing key and an X25519 agreement key. Both public halves are recorded at enrolment and both appear in the session ticket, so a peer verifies the Noise static key directly against the ticket with no conversion. Decision for v1: both private keys are generated in software and the key blob is sealed with the TPM when one is present (DPAPI machine scope otherwise). The TPM seals the blob rather than performing the operation, which still prevents exfiltration by any process other than the service running as `SYSTEM` on that machine, and that is the realistic threat. Operating directly on TPM-resident keys is tracked as a hardening item (R-SEC-1 in the roadmap).

## 3. Authentication

### 3.1 Developers

```mermaid
sequenceDiagram
  participant C as Client
  participant S as harbor-control
  C->>S: POST /auth/login {email, password}
  S->>S: argon2id verify (m=64 MiB, t=3, p=1) · per-IP and per-email rate limits · lockout after 10 failures
  S-->>C: {login_token (5 min), next: totp | totp_setup | complete}
  alt authenticator enrolled
    C->>S: POST /auth/totp/verify {login_token, code}
    S->>S: TOTP ±1 step · per-step replay cache · 5 attempts max
  else first login (TOTP required for admins; for developers by policy)
    C->>S: POST /auth/totp/setup {login_token} → secret shown once
    C->>S: POST /auth/totp/confirm {login_token, code} → secret sealed with the server data key
  end
  C->>S: POST /auth/complete {login_token, client_device{keys, name, os, signature over login_token}}
  S->>S: proves possession of the client key · registers or re-asserts the client device
  S-->>C: {access token 15 min (signed CBOR), refresh 30 d (rotating, bound to client device)}
  loop every API mutation
    C->>S: Bearer access + x-harbor-client-signature over (method, path, timestamp, body sha256)
  end
  C->>S: POST /auth/refresh {refresh_token} signed by the client device key
  S-->>C: new access + new refresh; old refresh dead; reuse of a dead refresh revokes the whole family
```

- TOTP is mandatory for `admin`, policy-configurable (default on) for `developer`.
- OIDC (Phase 7): Authorization Code + PKCE against Entra ID or Google. Local password becomes optional; TOTP is skipped when the IdP asserts MFA (`amr` claim), enforced otherwise.
- Password policy: minimum 12 characters, checked against a breached-password list (local copy of the HIBP range API or `zxcvbn` score ≥ 3); no composition rules.
- Lockout: 10 failures → 15 min lock; an active lock is not extended, and an expired lock starts a new count. Per-IP limit 20 attempts/min, per-email 10/min. Both logged as security events. *Planned, not built:* progressive (exponential) lockout.
- **No account enumeration at the password step.** Unknown account, wrong password, locked, disabled and not-yet-activated return the same status and body. Each does one lookup, one Argon2id verification (against a dummy hash when there is none), one update and one event insert, and no password-step response leaves before a fixed floor (`HARBOR_LOGIN_RESPONSE_FLOOR_MS`, default 750 ms). The floor hides small differences while the server is below capacity; it is not a proof of constant time under overload.
- **Password hashing never runs on the async runtime.** It runs on the blocking pool with a bounded number of slots (64 MiB each); when all stay busy for 5 s the answer is `503 busy`, whether or not the account exists.

### 3.2 Host devices

Enrolment is admin-initiated:

1. Admin creates a one-time **enrollment token** in the dashboard (TTL default 24 h, bound to a device group). The secret is shown once; its hash is stored.
2. Installer or tray UI on the host asks for the token. The service generates the identity key, sends `{token, pubkey, hw_info}` to `/devices/enroll`.
3. Control verifies the token hash and expiry, creates the device record, marks the token used, returns `device_id` plus the control plane's public keys (JWT, ticket, relay), which the host **pins**. The fingerprint of the device key is shown in the tray and in the dashboard so an admin can compare them out of band.
4. Device WS authentication thereafter: control sends a 32-byte nonce, device returns `Ed25519.sign(nonce ‖ server_name ‖ timestamp)`. No long-lived bearer token exists for devices.

### 3.3 Developer client machines

Each client install registers an identity key bound to the user. An admin can revoke a client device (lost laptop) without disabling the user, and vice versa. Session tickets name the client device key, so a stolen refresh token cannot be used from another machine.

## 4. Authorisation

Roles: `admin` (everything), `developer` (sessions on granted devices, own profile), `auditor` (read-only audit, sessions, security events; no device access).

Decision function, used by every handler and by session creation:

```
can(user, device, feature):
  user.status == active
  ∧ device.status == enrolled
  ∧ (user.role == admin ∨ ∃ live grant g: subject(g) ∈ {user, user.role} ∧ object(g) ∈ {device, device.group} ∧ feature ∈ g.features)
  ∧ feature ∈ device.features_allowed
```

Grants carry `may_control`; a developer with `control` in the bitmask but `may_control = false` joins as a viewer who can request control. Grants may expire. Revoking a grant ends affected participants' sessions within seconds (control plane pushes `session.kill`; host also re-evaluates on its next policy update).

## 5. Session security

- **Ticket binding.** The ticket names both identity keys. After the Noise `XX` handshake each side compares the remote static key with the ticket. A relay or network attacker cannot substitute a peer.
- **Freshness.** Tickets expire (default 8 h) and are renewed in-band with a fresh signature. Renewal fails the moment a grant is revoked.
- **Forward secrecy.** Noise `XX` performs ephemeral–ephemeral DH; a later compromise of an identity key does not expose past sessions. Rekey hourly.
- **Replay.** Noise nonces are strictly increasing per direction; QUIC provides its own anti-replay. Input events carry sequence numbers; the host rejects out-of-order sequence numbers on the reliable input stream (which should never happen and indicates tampering or a bug).
- **Relay isolation.** The relay authenticates each leg with a signed, short-lived relay token and pairs legs only by `session_id`. It never learns which developer or device is involved beyond those ids, and it never sees plaintext.
- **Per-feature gating at the host.** Input, clipboard and file messages are dropped (and counted as security events after a threshold) if the participant lacks the bit, even if the client somehow sent them.

## 6. Host hardening

- Service runs as `LocalSystem` because capture and input on the secure desktop require it, but it is the *only* privileged component; it exposes one named pipe with an ACL permitting only the interactive user's tray process and the helper it spawned (checked by process id and session id).
- The helper is spawned with a random one-shot token in its environment and must present it on the pipe within 5 s.
- Binary and MSI are Authenticode-signed; the service verifies the helper's and tray's signatures before trusting their pipe connections (`WinVerifyTrust` against the pinned publisher).
- Config lives in `%ProgramData%\Harbor\` with an ACL that allows `SYSTEM` full control and `Administrators` read; the device key blob is DPAPI/TPM-sealed in addition.
- No listening sockets on the host. Everything is outbound (WSS to control, UDP to relay/peer); the QUIC endpoint accepts connections only on the socket it already opened for hole punching and only during an active connect race, and only from addresses named in the signalling exchange.
- Local, append-only session log in `%ProgramData%\Harbor\sessions.log` readable by the local user, so the machine owner has their own record independent of the dashboard.
- Rate limits on inbound input events (1 000/s), clipboard (10/s, 4 MB), files (policy size cap, 4 concurrent).

## 7. Control plane and relay hardening

- Caddy terminates TLS 1.3 only, HSTS, modern cipher suites; the control process listens on localhost inside the Docker network only.
- All SQL via `sqlx` parameterised queries; no string building.
- Strict JSON schemas (`serde` with `deny_unknown_fields` on inbound types); request body limits (64 KB API, 1 MB enrol).
- Security headers and a CSP on the dashboard that allows only `self`; no inline scripts.
- Tower middleware for rate limiting backed by the ephemeral `Store`: login 20/min/IP, enrol 5/min/IP, API 600/min/user, WS connects 10/min/identity.
- The relay is a separate process with no database credentials. If the relay host is compromised the attacker gets ciphertext and metadata, nothing else.
- Dependency advisories: none ignored. `curve25519-dalek` is at 5.1+ (RUSTSEC-2026-0620) and `time` replaced the unmaintained `chrono` (RUSTSEC-2026-0543).
- Dependencies pinned via `Cargo.lock`/`pnpm-lock.yaml`; `cargo audit`, `cargo deny` and `pnpm audit` in CI; Dependabot/Renovate for updates.

## 8. Threat model

Assets: screen content, input (including anything typed into the host, such as passwords), clipboard and files, the device registry, the ability to open a session, audit integrity.

| ID | Threat | Vector | Controls | Residual |
|----|--------|--------|----------|----------|
| T1 | Network attacker reads or alters a session | On-path between peers or at relay | TLS 1.3 + Noise E2E, ticket-pinned identities, forward secrecy | Traffic analysis (sizes/timing) |
| T2 | Compromised relay | Relay host owned | Relay holds no keys, sees ciphertext only; kill switch from control; relay tokens short-lived | Denial of service of relayed sessions |
| T3 | Compromised control plane | VPS or database owned | Cannot decrypt sessions; host re-checks policy and consent locally; indicator cannot be disabled; tickets are short-lived so damage window is bounded after key rotation; audit is append-only (off-box shipping is planned, not built) | Attacker can create tickets for enrolled devices within `features_allowed` until keys are rotated, and only where consent policy permits. Mitigated further by an optional per-host **pinned developer allowlist** (v1.1) |
| T4 | Stolen developer laptop | Physical | Refresh tokens bound to client device key, which is DPAPI-protected under the user's login; admin revokes client device; TOTP on login | A logged-in, unlocked laptop is a live session until revoked |
| T5 | Stolen or cloned host device key | Malware as SYSTEM on host | Key TPM-sealed/DPAPI machine scope; fingerprint shown to admin; revocation | Malware running as SYSTEM already owns the machine; out of scope |
| T6 | Malicious insider developer | Legitimate account | Least-privilege grants, per-feature bits, consent prompts, indicator, full audit incl. file names and hashes, input lease prevents hijacking another's control, admins notified of security events | Can do what they are granted; that is the point of the audit trail |
| T7 | Rogue administrator | Legitimate admin | Every admin action audited; admins cannot disable the indicator or clear a user's DND; `auditor` role exists for separation of duties; TOTP mandatory | Admin can grant themselves access to a device whose policy is `unattended` |
| T8 | Credential stuffing / brute force | Internet | Argon2id, lockout, rate limits, TOTP, identical login responses. *Planned, not built:* breached-password check | Anyone can lock a known account for 15 minutes by guessing |
| T9 | Phishing of a one-time enrolment token | Social | Token single-use, short TTL, group-bound, fingerprint confirmation; a rogue enrolled device gains nothing without grants | An admin could be tricked into granting access to an attacker's machine; audit shows it |
| T10 | Replay or injection of input | Network | Noise AEAD + nonces; reliable ordered stream; sequence numbers | — |
| T11 | Resource exhaustion of host | Flooded input/files/frames requests | Host-side rate limits, bounded queues, encoder cap | — |
| T12 | Covert surveillance by the organisation itself | Misuse of the product | No hidden mode exists; indicator, participant names and local log are non-configurable; consent policy visible to the local user in the tray | Policy decision `unattended` is visible to the user but is still a legitimate configuration for servers |
| T13 | Supply chain | Compromised dependency or build | Lockfiles, `cargo deny`, reproducible Docker builds, signed binaries, build in CI from tagged commits only | — |
| T14 | Audit tampering | Compromised server or database access | Restricted application role (insert and read only), append-only triggers, database-set timestamps, startup refuses stronger connections. *Planned, not built:* off-box export | A database superuser or the schema owner can still rewrite history; a compromised server can append false rows |

## 9. Abuse and operational controls

- Dashboard **security events** view with severity filter; `critical` events (refresh reuse, ticket signature failures, device key mismatch, repeated lockouts) can be forwarded to a webhook or email (Phase 8).
- **Session kill** by admin, **device revoke**, **client device revoke**, **user disable** are all single actions with immediate propagation.
- **Break-glass**: a `harbor-control admin reset-mfa <email>` CLI that requires shell access to the VPS and writes a `critical` security event.
