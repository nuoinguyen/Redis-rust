# BIG BATCH 06 — memory, wire path and failure containment

Source changes: optional sampled memory pressure guard, absolute frame deadline, one-buffer RESP encoding, ordered shard bitset, metadata-only count/delete, fail-closed uncertain commit handling. Added unit and smoke regression cases. Synthetic pressure tests do not prove real cgroup behavior. No benchmark, physical ENOSPC test or production approval claimed. Keep redb single-writer and atomic MSET semantics; no speculative sharding before benchmark.

Follow-up: serialize admission across the commit outcome with an ordered writer gate (redb is already single-writer). In-flight reads are not globally canceled; subsequent storage operations are rejected after failure is latched. Frame regression sends a valid but incomplete RESP frame using the real client frame helper. Large PING echoes obey pressure gating only while blocked.
