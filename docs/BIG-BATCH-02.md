# RustCache — 5 BIG BATCH closure plan

Target: MVP_DEVELOPMENT_READY; no scope expansion, no master merge. Status is code-written, not verified. All work in this archive is local; no remote commit. Teo GitLab connector returned internal error; GitHub create develop returned 403. Rust toolchain absent in current execution environment.

| Batch | Scope | Code status | Acceptance |
|---|---|---|---|
| BB01 | Protocol, command core, multi-key atomicity | MGET/MSET, multi DEL/EXISTS, RESP2 array responses added | compatibility, duplicate keys, TTL reset, order, atomic rollback; COMMAND metadata still pending |
| BB02 | Storage lifecycle, quota, recovery | transactional expiry index and logical size, bounded active cleanup, old-format migration | expiry without read, refresh race, rollback, restart and upgrade; physical disk cap and automatic disk eviction not implemented |
| BB03 | Hybrid memory & performance | weighted L1 retained, counters and multi-response bound | actual cgroup RSS, cache consistency, disk pressure, write serialization; hard memory limit not proven |
| BB04 | Security, runtime and operations | bounded cleanup worker, client task tracking, Ctrl-C drain, INFO metrics | malformed inputs, auth, overload, signal handling; TLS, ACL, Prometheus HTTP and SIGTERM not implemented |
| BB05 | Unified integration and evidence | expanded smoke suite; CI existing | cargo test/build, smoke, differential test, stress, benchmark, release evidence and manual review; NOT_RUN |

Dependencies: BB01/BB02 agree on transaction contract; BB03 and BB04 integrate after shared interface; BB05 develops tests in parallel, runs after integration. No agent runtime dispatch claimed. Do not mark done without test evidence.

Known limits: redb serializes writes; expiry cleanup can be delayed under load; weighted L1 does not guarantee RSS; logical quota does not guarantee physical database size; MGET response payload limited to 8 MiB; RESP2 subset only. Durability defaults to redb transaction settings. No HA or cluster. No automatic disk eviction (quota rejects growth). Connection draining on Ctrl-C is best effort; running blocking jobs may finish after drain timeout.
