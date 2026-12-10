# Acceptance report

Workspace migration source is not acceptance evidence. Record CI SHA, regression results, Docker, ENOSPC, memory peak, NVMe comparison and manual review. Current final MVP acceptance remains OPEN. See [ACCEPTANCE.md](ACCEPTANCE.md).

BB10 adds locked builds, protocol regressions, Docker runtime/restart and isolated ENOSPC CI gates. Record actual results from the associated workflow before marking PASS. No final release approval yet.

## BB10 verified baseline

Commit 503e3d762d16bd2641073e0a025cf70c6234245c, CI [48498938089](https://github.com/nuoinguyen/Redis-rust/actions/runs/48498938089): locked workspace tests, smoke, differential, release, Docker build/runtime and isolated ENOSPC all success. Job log reports cgroup_memory_peak_bytes=79335424 (256 MiB configured cap), acknowledged=27, failed=27, free_bytes=0, ENOSPC os error 28 and restart acknowledged-data integrity PASS. Scoped to small CI fixtures and tmpfs, not 20 GiB stress or hardware NVMe.

## BB11 verified baseline

Commit fb41b8596dc660e63afcc99d7b2c1276fb4d97c2, CI [48499860835](https://github.com/nuoinguyen/Redis-rust/actions/runs/48499860835): all workflow steps success, including comparative baseline. Container memory peak 77,877,248 bytes, ENOSPC 27 acknowledged keys verified. Benchmark 8 clients, 256 keys, 1 KiB, 4000 ops per case: Redis AOF always 9944/6903 ops/s; disk 43247/10112; hybrid 42280/7639; group 36216/5623 for 95/5 and 50/50 respectively. P99 ms: Redis 13.760938/15.630822; disk 0.67258/2.451319; hybrid 0.603777/24.062603; group 1.759386/3.060074. Single shared-runner baseline, not production/NVMe or comparable failure-model proof. New BB12 requires its own CI evidence.

## BB13 verified baseline

Commit ded13945085069f86c18ca63153e3d4636000d7b, [CI 48502050770](https://github.com/nuoinguyen/Redis-rust/actions/runs/48502050770), success. Small CI comparison (95/5 and 50/50 ops/s): Redis AOF always 29231/16069, disk 37988/10131, hybrid 38402/7964, fixed group 33685/5260, adaptive group 40153/26253. Adaptive P99 0.578773/0.58758 ms vs fixed 1.945072/7.292895 ms. Single shared-runner workload; not NVMe or production capacity. Default grouping remains disabled.

## BB14 scaled stress failure

Commit 42af0502589ea7b8654d30d4a6a86f2fd0ecbea7, CI [48504067460](https://github.com/nuoinguyen/Redis-rust/actions/runs/48504067460): workspace, smoke, differential, release, Docker runtime and ENOSPC passed. Dataset stress failed its strict peak assertion after writes: memory.max=268435456, peak=269045760, current=264200192, max=975, oom=0, oom_kill=0. Restart verification NOT_RUN. BB15 revises the test policy explicitly; old failure is not reclassified. New CI evidence required.

## BB15 scaled stress acceptance

Commit 8a059c8c9bc3697c77f7b88989844474005c43c3, CI [48504770796](https://github.com/nuoinguyen/Redis-rust/actions/runs/48504770796), full success. Dataset 320 MiB, configured memory 256 MiB, zero swap, explicit 4 MiB temporary peak tolerance; 320 acknowledged and 320 verified after restart. Peak during writes 268939264 bytes, after restart 268435456; zero OOM/kill. Write 2.358678905 s, verification 1.051651552 s, logical bytes 335549330, apparent file length 1343762432 (~4.00x logical). Allocated blocks and device write amplification were not measured in this run. This is a scaled development gate only. 20 GiB/2 GiB and NVMe acceptance NOT_RUN.
