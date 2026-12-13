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

## BB16 verified allocation baseline

Commit f07375dac9a015ff969ac4832bc4fd136d9a2185, CI [48505575949](https://github.com/nuoinguyen/Redis-rust/actions/runs/48505575949): all steps succeeded. 320 MiB dataset/256 MiB cgroup, 320 acknowledged/verified, zero OOM/kill. Logical bytes 335549330, apparent file 1343762432, allocated bytes after writes 671711232 (2.0018256x logical), after restart 672759808. Write peak 268591104 bytes, restart peak 268439552, within explicit 4 MiB tolerance. File length ratio 4.0046643x; not device write amplification. BB17 churn experiment will test two payload sizes and multiple overwrite/delete/refill phases. Full-scale acceptance remains NOT_RUN.

## BB17 verified storage reuse

Commit ef3c65ca08bcf157dd66a54194601b949f2bfe8a, CI [48506320633](https://github.com/nuoinguyen/Redis-rust/actions/runs/48506320633): all steps succeeded. Two 16-record cases plus TTL key; exact restart verification 17/17 each. Payload 1024000 B: initial allocated 17371136 B, after 48 identical overwrites 17371136 B, changed overwrites 19460096 B, delete half 19464192 B, refill 19468288 B, compaction before/after 19468288 B. Payload 1048576 B: initial 34152448 B, identical 34152448 B, changed 38338560 B, delete half 38342656 B, refill 40443904 B, compaction before/after 40443904 B. Compaction did not reduce allocated blocks; apparent length in the latter case grew from 42512384 B at refill to 63483904 B in post-compaction stats. This experiment is not a device write-amplification measurement or proof of allocator causality. No change to provisioning safety margin. BB18 new source requires its own CI.

## BB19 verified mixed workload baseline

Commit 1e73e185f46b67abfdf656c856f5507f4cca64e2, CI [48507687861](https://github.com/nuoinguyen/Redis-rust/actions/runs/48507687861): all steps succeeded. Mixed workload 13698 operations in 15.013924405 s; 4 workers; peak 244125696 bytes, memory.max 268435456, swap=0, zero OOM/kill, active peak 4/4, zero new admission rejections, response timeouts and commit errors. Drained SIGKILL exit 137, 77/77 records verified with shared counter and TTL. Not a mid-commit or power-loss test. BB20 controlled crash boundary tests require new CI evidence.

BB20 adds mandatory test evidence for transaction failure latch, controlled staged/committed crash boundaries and real server MSET sent without observed ACK. New results pending CI; no mid-commit or hardware power-loss PASS claimed.

## BB20 verified crash recovery

Commit 1e486dedcb8b22148011b2285e0ba4a28dc2bd2a, CI [48508581043](https://github.com/nuoinguyen/Redis-rust/actions/runs/48508581043): all steps passed. Controlled staged and committed crash boundaries both signal 9, integrity ok. All three TCP MSET trials recovered old/old (rolled back or not started), anchor and pair verified. Committed-without-observed-ACK outcome covered at disk fixture boundary, not observed in TCP trials. No proof of mid-commit or power-loss recovery. BB21 requires new CI.

## BB22 verified resource and encoding baseline

Commit c682f3b9396ce821378d7f78166e9e0a21aadc23, CI [48510335299](https://github.com/nuoinguyen/Redis-rust/actions/runs/48510335299): full success. Scaled dataset 320/320 acknowledged/verified, cgroup 256 MiB, application plan 224 MiB, observed write peak 269086720 bytes, restart peak 268435456 (explicit 4 MiB tolerance). Allocated/logical 2.0018255795653057; apparent/logical 4.00466432759678. Direct encoding did not measurably reduce these space ratios. Churn 1000 KiB/1024 KiB cases verified 17/17 each, compaction allocated bytes unchanged at 19468288/40439808. Mixed workload verified 77 records. Soak run 48509570626 on c9c7b61 observed in progress; full 20 GiB and NVMe still NOT_RUN. BB23 needs new evidence.

## BB23 changed-value matrix verified

Commit 69588f309aeaa39920f2b40719afd6b3837892d0, CI [48511759957](https://github.com/nuoinguyen/Redis-rust/actions/runs/48511759957): full success, 12 cases/24576 operations with exact response and final-state verification. Hot80 P1 throughput 14226/13549/14061 ops/s disk/write-allocate/read-fill; P16 16248/17318/16785. Hybrid hot80 hit ratios ~83% for both. No consistent read-fill advantage. No change to defaults. Boundary probe commit 00943cf still running at observation; soak 48509570626 also running. BB24 needs new CI.

## BB23 allocation boundary evidence

Commit 00943cff330579c936bee34ab471792b77ede1b1, CI [48511971764](https://github.com/nuoinguyen/Redis-rust/actions/runs/48511971764): full success, eight fresh-file probes, four exact values verified per case. Payload bytes 1044480/1047552/1048560/1048576; key 8 bytes: allocated delta/logical 1.011749/1.008782/2.008789/2.008758. Key 1024 bytes: 1.010766/2.008774/2.006845/2.006814. Allocated delta 4227072 or 8425472 bytes; redb page size 4096. These are small fixture-specific space allocation observations; no device write amplification or causal proof. Preserve 5x provisioning floor for full-scale stress. BB24 needs own CI.

## BB24 verified baseline and BB21 soak

Commit 8afdd195155b183c7942138f2634acfb53ddd1b0, CI [48513012022](https://github.com/nuoinguyen/Redis-rust/actions/runs/48513012022): full success. Changed-value matrix 12 cases, 24576 operations; hot80 pipeline 1 throughput disk/write-allocate/read-fill 12076.77/12166.53/11878.33 ops/s, pipeline 16 15209.62/15393.77/15476.07 ops/s; hybrid hot80 P16 hit ratio 0.83292/0.83230; P99 6.778218/6.187776/6.970855 ms (enqueue-to-observed reply). No consistent read-fill advantage. Eight allocation probes reproduce key-size-dependent discontinuity from ~1.01x to ~2.01x. Mixed workload 22356 operations in 15.02294 s, 77/77 recovered, peak 258232320 bytes, zero OOM. Soak [48509570626](https://github.com/nuoinguyen/Redis-rust/actions/runs/48509570626) completed success on earlier BB21 SHA c9c7b61: 1592730 operations in 1800.027854262 s, 59 periodic samples, peak 257994752 bytes, 256 MiB cap and zero swap/OOM, 77/77 verified. Applies to tested SHA only. Final read increment needs new CI, final SHA soak and full-scale/NVMe remain open.

## BB24 final read-path acceptance

Commit 2f6d28c97d28995c581c7075ab4a4ef5c7b1351e, CI [48518037236](https://github.com/nuoinguyen/Redis-rust/actions/runs/48518037236): all steps succeeded, including duplicate cold payload pointer sharing, expiration, response budget, integration/differential, crash recovery, compaction, Docker/ENOSPC, scaled dataset and mixed workload and benchmark matrix. BB25 requires separate evidence. Prior BB21 soak verified, final SHA soak and 20 GiB/NVMe still open.

## BB25 verified conditional mutation baseline

Commit a1f30740733f24a693e586ba0d25f6edf44a8c18, CI [48520141081](https://github.com/nuoinguyen/Redis-rust/actions/runs/48520141081): all steps passed including conditional metadata unit, protocol quota/TTL/restart, concurrent NX eight rounds, differential, Docker/ENOSPC, dataset stress, mixed workload and benchmark matrix. BB26 requires new CI; final SHA soak, 20 GiB/NVMe remain open.

## BB26 compilation failure

Commit 1330f2578464d381508628c785fe157b6ec71538, CI [48521820142](https://github.com/nuoinguyen/Redis-rust/actions/runs/48521820142): E0282 in rustcache-command line 165, unused keep closure. Locked metadata passed; downstream tests/builds skipped. BB27 removes the closure; no retrospective PASS.

## BB27 repair acceptance

Commit ee4645799d62b2e185d504fa9e53c75a41cf16b7, CI [48525382826](https://github.com/nuoinguyen/Redis-rust/actions/runs/48525382826): all steps succeeded after E0282 repair, including TTL mutation regressions, crash recovery, differential, container and dataset/mixed tests. BB27 matrix commit dbb8387 observed passing through dataset stress; matrix/full workflow not yet confirmed at observation. BB28 evidence validation and high-entropy dataset require new CI.

## BB28 verified development evidence

Commit fbc8bc2453f03d50aedd8ee584cc24078efa05c8, CI [48526477686](https://github.com/nuoinguyen/Redis-rust/actions/runs/48526477686): full PASS, seven exact-SHA artifacts validated. SHAKE256 320/320 records, application plan 224 MiB, cgroup 256 MiB/no swap, write peak 268558336 bytes (explicit 4 MiB tolerance), restart peak 268435456, zero OOM. SET P99 38.975388 ms, GET P99 46.5503 ms, write 4.649844409 s, verify 1.135230094 s. Allocated/logical 2.00182558x, apparent/logical 4.00466433x. Free space after write 89230909440 bytes; below full-scale 100 GiB+256 MiB floor. No NVMe or allocation reduction claim. BB29 requires new CI and soak.
