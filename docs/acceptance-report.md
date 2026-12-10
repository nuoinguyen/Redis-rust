# Acceptance report

Workspace migration source is not acceptance evidence. Record CI SHA, regression results, Docker, ENOSPC, memory peak, NVMe comparison and manual review. Current final MVP acceptance remains OPEN. See [ACCEPTANCE.md](ACCEPTANCE.md).

BB10 adds locked builds, protocol regressions, Docker runtime/restart and isolated ENOSPC CI gates. Record actual results from the associated workflow before marking PASS. No final release approval yet.

## BB10 verified baseline

Commit 503e3d762d16bd2641073e0a025cf70c6234245c, CI [48498938089](https://github.com/nuoinguyen/Redis-rust/actions/runs/48498938089): locked workspace tests, smoke, differential, release, Docker build/runtime and isolated ENOSPC all success. Job log reports cgroup_memory_peak_bytes=79335424 (256 MiB configured cap), acknowledged=27, failed=27, free_bytes=0, ENOSPC os error 28 and restart acknowledged-data integrity PASS. Scoped to small CI fixtures and tmpfs, not 20 GiB stress or hardware NVMe.

## BB11 verified baseline

Commit fb41b8596dc660e63afcc99d7b2c1276fb4d97c2, CI [48499860835](https://github.com/nuoinguyen/Redis-rust/actions/runs/48499860835): all workflow steps success, including comparative baseline. Container memory peak 77,877,248 bytes, ENOSPC 27 acknowledged keys verified. Benchmark 8 clients, 256 keys, 1 KiB, 4000 ops per case: Redis AOF always 9944/6903 ops/s; disk 43247/10112; hybrid 42280/7639; group 36216/5623 for 95/5 and 50/50 respectively. P99 ms: Redis 13.760938/15.630822; disk 0.67258/2.451319; hybrid 0.603777/24.062603; group 1.759386/3.060074. Single shared-runner baseline, not production/NVMe or comparable failure-model proof. New BB12 requires its own CI evidence.
