# BB41 — measured layout selection, binary keys and offline copy prototype

BB40 CI 48544281051: workspace, allocation and lifecycle probes PASS, then Redis install failed (ubuntu-latest resolved Ubuntu 26.04, package has no installation candidate). Pin tooling CI ubuntu-24.04 and strict apt update/retry; no skipped differential or fake pass.

16 x 1 MiB probe allocation ratios initial/overwrite/reopen:
- V1 2.034881/2.284877/2.284877, TTL 0.135381s
- 240 KiB 1.160139/1.332011/1.394510, TTL 0.003098s
- 120 KiB 1.160871/1.341532/1.404031, TTL 0.003040s
- 60 KiB 1.107161/1.287822/1.287822, TTL 0.003109s
60 KiB provisional candidate for experiments, not production default. 43.6% lower allocated blocks at reopen; ~43.5x faster TTL phase on this fixture, no complete product TTL index or physical SSD claim. Add 128 full reconstruction reads per layout, p50/p99/mean/max, one snapshot per operation, exact bytes verified outside timed span, sequential cyclic workload not cold NVMe.

Extend lifecycle prototype to arbitrary binary keys <=4096, length-prefix chunk identifiers, v1 logical quota (key+8+value), bounded read_many with shared duplicate payloads, repeated wire budget, missing/expired handling, reject missing chunk. Test actual V1 Disk seeded via Backend, copy one physical value per transaction from offline read snapshot into fresh experimental database, preserve absolute TTL including expired records, reopen and verify all exact bytes/quota/index, source V1 verified again. This is test-only copy, not atomic migration tool, no production schema or activation, no protection of an incomplete destination beyond test control. No crash migration claim.

Trixie audit 48544281094 complete REVIEW_REQUIRED: 78 packages, 183 findings (0 critical,46 high,54 medium,66 low,17 unknown), no fixed versions, hardened runtime PASS; patched Bookworm 204 findings including 1 critical and 8 high. Same advisory DB digest. Do not promote based on fewer total findings; security review must address remaining high/critical. Candidate and master unchanged, hardware gates NOT_RUN.