# BB07 increment: bounded LFU and payload sharing

- Immutable Bytes for stored values and shared reply payloads; disk format unchanged.
- Bounded parser range array, borrowed MSET and preallocated entry encode.
- Optional approximate LFU with 16 KiB sketch, four rows, saturating counters and aging. Expired candidates first. Bounded scan and victim heap; biased lexicographic scan, no exact global LFU claim. Default noeviction.
- Transactional eviction, cache publication and writer gate preserved. Added unit and smoke tests; measure throughput, hit rate and memory before making claims.
- Group commit remains open: do not relax durability or mix independent failures in a transaction without explicit semantics and benchmark.
