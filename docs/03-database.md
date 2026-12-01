# 03 — Data Design

Reference DDL: [schema.sql](schema.sql). Migrations are owned by `apps/control-server/migrations/` (sqlx).

## 1. Entity overview

```mermaid
erDiagram
  users ||--o| user_credentials : has
  users ||--o{ user_identities : federated
  users ||--o{ client_devices : owns
  client_devices ||--o{ refresh_tokens : bound
  device_groups ||--o{ devices : contains
  users ||--o{ enrollment_tokens : creates
  enrollment_tokens o|--o| devices : enrolls
  users ||--o{ grants : "subject (or role)"
  devices ||--o{ grants : "object (or group)"
  device_groups ||--o{ grants : object
  devices ||--o{ sessions : hosts
  sessions ||--|{ session_participants : has
  users ||--o{ session_participants : joins
  client_devices ||--o{ session_participants : from
  sessions ||--o{ session_events : timeline
  users ||--o{ audit_log : actor
  users ||--o{ security_events : subject
  relays ||--o{ sessions : carried
```

## 2. Design decisions

**Grants, not ACL rows per feature.** A grant row is `(user | role) × (device | group) × feature bitmask × optional expiry`. Effective permission for `(user, device)` is the OR of all live grants matching the user directly or via their role, on the device directly or via its group, then AND with `devices.features_allowed`. This is one indexed query and is also what the host receives in its policy document. Admins have an implicit grant on everything but still appear in the participant and audit tables like anyone else.

**Feature bitmask layout** (shared constant in `harbor-proto`):

| bit | feature |
|-----|---------|
| 0 | `view` |
| 1 | `control` |
| 2 | `clipboard_in` (client → host) |
| 3 | `clipboard_out` (host → client) |
| 4 | `file_push` (client → host) |
| 5 | `file_pull` (host → client) |

**Sessions vs participants.** A session is the host-side container; participants join and leave. This is what makes multi-developer sessions, forced handovers and "who was on this machine at 14:03" queries straightforward. Session-level stats are a rolling JSON summary; per-participant stats are not persisted beyond the summary to keep writes low.

**Append-only tables.** `audit_log`, `security_events` and `session_events` are protected by two independent layers:

1. **Privileges.** The server connects as `harbor_app`, which owns nothing and holds only `SELECT` and `INSERT` on these tables. It cannot update, delete, truncate, alter, drop or disable triggers, and the server refuses to start if its connection could.
2. **Triggers.** UPDATE, DELETE and TRUNCATE are rejected even for the owner, and `at` is always set by the database, so a row cannot be backdated. Session history cannot be removed by deleting its session (`ON DELETE RESTRICT`).

A database superuser, or the owner after disabling a trigger, can still change history. Retention (Phase 7) will be done by the owner dropping monthly partitions, never by the application.

**Database roles.**

| Role | Used by | Rights |
|------|---------|--------|
| superuser (`postgres`) | first-time setup, backups | everything |
| `harbor_owner` | `harbor-control migrate` only | owns the database and schema; not a superuser |
| `harbor_app` | `harbor-control serve`, `bootstrap-admin` | `SELECT, INSERT, UPDATE` on operational tables; `DELETE` on `device_groups`; `SELECT, INSERT` on history tables |

The privilege matrix lives in `apps/control-server/src/db/privileges.rs` and is re-applied by every `migrate`. A test fails if a new table is added without a privilege decision.

**Keys are stored as public material only.** The database never contains a private key, a plaintext token or a plaintext TOTP secret. TOTP secrets are AEAD-encrypted with a server data key that lives in the secrets store (see [04-security.md](04-security.md)); refresh tokens and enrollment tokens are stored as SHA-256 hashes.

**UUID v7.** Time-ordered ids keep the B-tree indexes on these append-heavy tables sequential.

## 3. Ephemeral store (in-memory, Redis when multi-node)

Ephemeral state sits behind a `Store` trait in the control server (D18). The in-memory implementation is used for a single control process, which is the v1 deployment. The Redis implementation is added when a second control replica is deployed; the keys below describe that layout. Redis holds nothing durable. Loss of Redis causes a presence blip and a reconnection storm, nothing else.

| Key | Type | TTL | Purpose |
|-----|------|-----|---------|
| `presence:device:{id}` | string (control node id) | 90 s, refreshed by heartbeat | Online/offline |
| `presence:client:{id}` | string | 90 s | Which control node holds the client WS |
| `session:{id}:live` | hash | ticket TTL | Hot session state for arbitration (controller, lease holder, participants) |
| `ratelimit:{scope}:{key}` | counter | window | Login, enroll, API, WS connect limits |
| `pubsub: presence`, `pubsub: session:{id}`, `pubsub: node:{id}` | channels | — | Fan-out across control nodes |
| `lock:session:{id}` | string | 5 s | Short critical sections during handover |

## 4. Sizing and retention

A team of 30 developers and 60 hosts produces on the order of a few thousand sessions and under a million audit rows per year. PostgreSQL on a modest VPS is far from any limit; the only tables that need thought are `session_events` and `audit_log`, which get monthly partitions and a retention job (defaults in the README review checklist). Full daily `pg_dump` plus WAL archiving is sufficient; see [09-deployment.md](09-deployment.md).
