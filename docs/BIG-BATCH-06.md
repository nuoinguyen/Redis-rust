# BIG BATCH 06 — memory, wire path and failure containment

Source changes: optional sampled memory pressure guard, absolute frame deadline, one-buffer RESP encoding, ordered shard bitset, metadata-only count/delete, fail-closed uncertain commit handling. Added unit and smoke regression cases. Synthetic pressure tests do not prove real cgroup behavior. No benchmark, physical ENOSPC test or production approval claimed. Keep redb single-writer and atomic MSET semantics; no speculative sharding before benchmark.
