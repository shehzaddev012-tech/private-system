# D23: Separate database roles for migration and runtime

**Status:** Decided (Phase 1)  
**Date:** 2026-12-01

## Decision

Migrations run as a non-superuser schema owner (`harbor_owner`). The server connects as `harbor_app`, which owns nothing and can only read and append to the history tables, and it refuses to start with anything stronger.

## Alternatives considered

One database role protected only by triggers, which that role could drop.

## Consequences

See [03-database.md](../03-database.md) and [04-security.md](../04-security.md). Reopen by writing a new ADR that supersedes this one.
