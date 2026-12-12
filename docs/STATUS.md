# Current verified baseline — v0.1.3

Branch develop source baseline: [72a06fa](https://github.com/nuoinguyen/Redis-rust/commit/72a06faca775e69894a51dcb079b2b96e7acf6c8).
- CI v0.1.2: [48491114631](https://github.com/nuoinguyen/Redis-rust/actions/runs/48491114631), completed / success.
- CI v0.1.3: [48492219251](https://github.com/nuoinguyen/Redis-rust/actions/runs/48492219251), completed / success, verified via GitHub workflow result. Individual step logs not inspected in this documentation update.
- GitHub connector read/write and develop push verified in batches 03/04. Earlier 403 is historical, not current blocker.
- Source: RESP2 subset, TCP, redb, Moka, TTL/active cleanup, atomic multi-key, logical quota, soft physical guard, opt-in eviction, auth, SIGTERM, metrics, smoke tests and benchmark driver.
- Hard physical and memory limits, compaction, integrity hardening, full differential/stress and comparative benchmark: OPEN / NOT_RUN as applicable.
- Teo agent runtime not verified; no independent agent execution claim.
- Current status FEATURE_COMPLETION_IN_PROGRESS. Not production-ready; MVP acceptance not yet granted. Master unchanged at historical initial SHA 413f23d.

See [BACKLOG](BACKLOG.md) and [ACCEPTANCE](ACCEPTANCE.md). Historical batch notes retained.
