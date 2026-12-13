# Dev write-path critical-section reduction

Baseline 9c3b721, adaptive profile workflow 49076750506 PASS: 32 acknowledged writes, 16 grouped commits, 32/32 recovered after graceful reopen. Prior comparative CI established write contention; this change addresses a separate source-level contributor, not a measured throughput claim.

Before: unconditional SET/MSET held affected shard mutexes while copying up to 4 MiB per value and building the final duplicate-key map. After: validate every argument, detach only final payloads before shard admission, compute final distinct-key mask, then acquire ordered shards (all 64 when eviction enabled). Single SET also detaches before its shard. All health checks at admission/commit, quota, TTL, durable writer gate, cache publication and failure latches remain. No relaxation of atomicity or durability, no additional retained payload copies. The network request lease remains held through the copy and response. Earlier duplicate values remain validation-only.

New deterministic V1/V2 tests (eviction off/on) assert all shard mutexes are free at the final payload-copy boundary and verify committed contents and integrity. Existing MSET-focused regressions run on the changed source only. Do not claim production performance improvement without comparable measurements. Frozen develop and prior experimental image unchanged. No release approval.
