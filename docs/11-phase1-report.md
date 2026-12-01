# 11 — Phase 1 Verification Record (2026-12-01)

**Phase 1 is not closed.** It is implemented and tested on one Windows machine. It has not been verified by CI or in a container deployment. Phase 2 has not started.

## Verification levels

| Level | Meaning | State |
|-------|---------|-------|
| Implemented | Code and configuration exist | Yes, for the scope below |
| Tested locally | Run on the developer machine (Windows 11, Rust 1.100.1, GNU toolchain, PostgreSQL 16.4) | Yes, except containers, Linux and MSVC |
| Verified in CI | A GitHub Actions run succeeded | **No.** The workflow has never run: no repository, nothing committed |
| Verified in a production-like deployment | Compose stack on Linux, end to end | **No.** Docker is not installed on the build machine |

## Scope

| Item | Implemented | Tested locally | CI | Deployment |
|------|:-:|:-:|:-:|:-:|
| Wire types, identities, signed envelopes, Noise XX wrapper, key stores | yes | yes | no | no |
| Invites, passwords, TOTP, tokens, signed requests, rate limits, lockout | yes | yes | no | no |
| Uniform password-step responses; off-runtime hashing | yes | yes | no | no |
| Device enrolment, device channel, presence, policy push, revocation | yes | yes | no | no |
| Groups, grants, authorisation function | yes | yes | no | no |
| Audit log, security events, statistics, OpenAPI | yes | yes | no | no |
| Database role separation and startup refusal | yes | yes | no | no |
| Relay: STUN reflexive service | yes | yes | no | no |
| Relay: token verification function (not used until relaying exists) | yes | unit only | no | no |
| CI workflow | yes | commands only | no | — |
| Dockerfiles, Compose stack, Compose smoke test | yes | **no** (syntax only) | no | no |

## Test results

`bash scripts/ci/test.sh`: **90 passed, 0 failed, 0 ignored.**

| Suite | Tests |
|-------|------:|
| harbor-control unit | 26 |
| harbor-control integration, `tests/api.rs` | 13 |
| harbor-control security regression, `tests/security.rs` | 9 |
| harbor-crypto unit and known-answer vectors | 20 |
| harbor-proto | 16 |
| harbor-relay | 4 |
| harbor-testkit | 2 |

The suite was also run with `HARBOR_TEST_DATABASE_URL` pointing at a separately started PostgreSQL (the way Linux CI runs it): 90 passed.

The append-only assertions that were in `tests/api.rs` moved to `tests/security.rs`, where they cover more cases.

### By platform

| Platform | Result |
|----------|--------|
| Windows, `x86_64-pc-windows-gnu` | 90 tests pass; clippy with warnings denied passes; release build of both servers |
| Windows, MSVC | Not run (no Windows SDK) |
| Linux | Not built or tested. `harbor-proto`, `harbor-crypto` and `harbor-relay` type-check and lint for the Linux target; `harbor-control` could not (needs a Linux C compiler) |

One test is compiled only on Unix (`files_are_owner_only`) and has **never run**.

### Do the security tests detect the weaknesses?

Hashing was moved back onto the runtime thread, the response floor removed and `UPDATE` granted on history tables. `hashing_does_not_block_other_tasks`, `login_failures_are_indistinguishable`, `successful_logins_also_respect_the_response_floor` and `application_role_cannot_rewrite_history` all failed. The code was then restored.

### Local rehearsal without containers

A temporary PostgreSQL, `deploy/postgres/init-roles.sh`, and the real binaries as separate processes: server refused the unmigrated database, the owner and the superuser; `migrate` ran twice as the non-superuser owner; `scripts/ci/smoke_checks.py` passed (health, invite, login, authenticator setup, identical failures, STUN); the application role was denied `UPDATE`, `DELETE`, `TRUNCATE` and `DISABLE TRIGGER`. This is not a deployment verification: no containers, no Caddy, no Linux.

## Dependency advisories

`cargo deny check`: **advisories ok, bans ok, licenses ok, sources ok. No advisory is ignored.** Duplicate-version warnings remain (policy is `warn`).

| Advisory | Crate before | Reached through | Resolution |
|----------|--------------|-----------------|------------|
| RUSTSEC-2026-0620, AVX-512 scalar multiplication bug | `curve25519-dalek` 4.1.3 | `harbor-crypto` → `ed25519-dalek` 2.2.0, `x25519-dalek` 2.0.1, `snow` 0.9.6; used by `harbor-control` and `harbor-relay` | Upgraded to `curve25519-dalek` 5.1.0 (patched range `>= 5.1.0`) via `ed25519-dalek` 3.0.0, `x25519-dalek` 3.0.0, `snow` 0.10.3 |
| RUSTSEC-2026-0543, unmaintained | `chrono` 0.4.45 | `harbor-control`, `harbor-proto`, `sqlx-core`, `sqlx-postgres`, `sqlx-macros` (feature `chrono`) | Replaced by `time`; `chrono` is no longer in the dependency tree. JSON timestamps remain RFC 3339 |

Why the old version was not exploitable in our builds: in 4.1.3, `build.rs` sets `cfg(nightly)` only for a nightly compiler, and every AVX-512 path in `src/backend/mod.rs` requires `cfg(nightly)`. The repository selects the stable channel. An upgrade was available, so no exception was needed.

Signatures and public keys are unchanged by the upgrade: RFC 8032 and RFC 7748 vectors passed before and after.

## Security fixes in this round

| Weakness | Fix | Regression test |
|----------|-----|-----------------|
| Locked account answered `423` | Same `401` for every password-step failure, equal work, minimum response time | `login_failures_are_indistinguishable`, `successful_logins_also_respect_the_response_floor` |
| Lock could be re-applied by one mistake after expiry | Expired lock starts a new count; active lock not extended | `tenth_failure_locks_and_an_expired_lock_starts_a_new_count` |
| Argon2 ran on the async runtime, unbounded | Blocking pool with bounded slots; `503` when saturated | four tests in `auth::password` |
| Application role could drop the audit triggers | Separate owner and application roles; server refuses stronger connections | `application_role_cannot_rewrite_history`, `server_refuses_to_start_with_a_stronger_database_connection`, `migrate_removes_stray_privileges_and_refuses_unsafe_roles` |
| History rows could be backdated or removed by cascade | Database-set timestamps; `ON DELETE RESTRICT` | `history_timestamps_come_from_the_database`, `application_role_cannot_rewrite_history` |
| A full device queue silently dropped revocation | The connection is closed instead | `a_message_that_cannot_be_queued_closes_the_connection` |

The send timeout added to the device channel (a peer that stops reading) has no test of its own.

## Deployment configuration defects found by review and fixed (not yet run)

- Compose interpolated variables from a file it does not read for that purpose.
- The relay received every secret, including database passwords.
- No `.dockerignore`: the secrets file would have entered image build layers.
- The non-root control server could not have written its key volume.
- The server used a database superuser.
- The CI workflow was invalid YAML (found by parsing it).
- An unused Redis service suggested a feature that does not exist.

## Behaviour changes to know about

- A locked-out person is not told; administrators see `login.locked` in security events.
- Every password step takes at least 750 ms (`HARBOR_LOGIN_RESPONSE_FLOOR_MS`).
- The server no longer migrates on start; `harbor-control migrate` does, with the owner connection.
- Deployment needs three database passwords.
- Minimum Rust version is now 1.88.

## PostgreSQL and Redis

PostgreSQL connectivity and migrations are tested locally. **Harbor does not use Redis** (decision D18: only needed with a second control replica, and no implementation exists), so there is no Redis connectivity to verify.

## Open limitations

- A database superuser or the schema owner can rewrite history; there is no off-server audit copy. A compromised server can append false rows.
- Anyone who knows an email address can lock that account for 15 minutes. No progressive lockout.
- The response floor hides timing differences below capacity. It is not a guarantee under overload.
- Rate limits and pending logins are in memory and reset on restart.
- No break-glass MFA reset, recovery codes or breached-password check.
- No backups, key rotation command, metrics or container health check.
- The relay only answers STUN. Caddy's tunnel route points at a listener that does not exist yet.
- CI actions and container base images are pinned by tag, not digest.

## Needed to close Phase 1

1. A private GitHub repository, permission to commit and push, and a way to read the run results.
2. A green run of every job, including the Compose smoke test.
3. A first deployment on a real Linux host with a real domain, or an explicit decision to defer it.
