# BB07 increment: bounded LFU and payload sharing

- Immutable Bytes for stored values and shared reply payloads; disk format unchanged.
- Bounded parser range array, borrowed MSET and preallocated entry encode.
- Optional approximate LFU with 16 KiB sketch, four rows, saturating counters and aging. Expired candidates first. Bounded scan and victim heap; biased lexicographic scan, no exact global LFU claim. Default noeviction.
- Transactional eviction, cache publication and writer gate preserved. Added unit and smoke tests; measure throughput, hit rate and memory before making claims.
- Group commit remains open: do not relax durability or mix independent failures in a transaction without explicit semantics and benchmark.

Follow-up: writer wait and redb commit timing/counters; guarded manual filesystem-full test on an empty dedicated 32–128 MiB tmpfs with recovery reserve and acknowledged-data verification. Actual ENOSPC execution is NOT_RUN. No group commit or measured throughput claim.
