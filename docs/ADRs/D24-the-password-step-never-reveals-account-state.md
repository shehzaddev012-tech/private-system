# D24: The password step never reveals account state

**Status:** Decided (Phase 1)  
**Date:** 2026-12-01

## Decision

Every failed password step returns the same status and body after equal work, no sooner than a minimum response time. Locked users are not told they are locked; the security event log records it for administrators.

## Alternatives considered

A distinct `423 account_locked` response, which confirms that an account exists.

## Consequences

See [03-database.md](../03-database.md) and [04-security.md](../04-security.md). Reopen by writing a new ADR that supersedes this one.
