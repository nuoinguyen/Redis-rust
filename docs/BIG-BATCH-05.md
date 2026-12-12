# BB05 increment — correctness before performance

Implemented read-only single-shard execution even in eviction mode, header-only quota accounting, TTL cleaner direct disk header inspection and stale index removal under locks, offline schema check and redb compaction, smoke and differential harnesses.

The application-level integrity scan checks both directions of expiry index and recomputes logical bytes, with bounded per-record memory. It does not verify a cryptographic data digest or replace backup/restore. Compaction must be offline and requires operator backup and headroom. A failed integrity check stops maintenance rather than silently repairing metadata.

Pending: hard filesystem/cgroup limits and ENOSPC tests, measured contention, long stress tests, comparative NVMe benchmark, manual review. Differential script requires redis-server; no result claimed until executed. CI result must be linked to source SHA.
