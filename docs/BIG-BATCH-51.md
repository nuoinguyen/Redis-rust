# BB51 — performance hot-path allocation reduction

Baseline artifact: GitHub Actions run 48552336297, artifact 16409485182, candidate e098f367131558e76cbdbb1f5e04b1c6c4c87455. Scaled CI, 64 keys x 64 KiB, 2 clients, 128 measured operations/case. All 20 cases completed; no NVMe or hard RAM cap. Selected results (ops/s, p99 ms, process HWM MiB, allocated bytes):

| Engine | Uniform p1 ops/s | Uniform p16 ops/s | Uniform p16 p99 ms | Uniform p16 HWM MiB (floor) | Uniform p16 allocated bytes |
|---|---:|---:|---:|---:|---:|
| Redis AOF always | 4144 | 5596 | 3.34 | 19 | 8601600 |
| V1 disk | 4302 | 5206 | 4.20 | 14 | 10301440 |
| V1 hybrid | 4224 | 4587 | 5.06 | 23 | 10301440 |
| V2 disk | 4507 | 5386 | 3.17 | 11 | 6537216 |
| V2 hybrid | 4529 | 3764 | 7.84 | 18 | 6537216 |

V2 allocation was about 36.5% lower than V1 in these cases; V2 hybrid uniform p16 was slower, so this is not a universal speedup claim. Process I/O counters are not flash writes. One run with tiny samples cannot establish a statistically reliable bottleneck.

Changes: reuse encoded chunk keys in stage/read/cleanup/verify/migration; bounded stack header encoding; skip dedup tree allocation for single-key reads and store output indices for multi-key dedup rather than extra payload owners. Preserve exact persisted encoding, response accounting, chunk validation and transaction rollback. Regression tests cover binary/max-length keys, 4 MiB payloads, duplicate/missing/empty/expired entries, and all three supported chunk sizes. Four separate 1 MiB-value uniform p1 cases compare V1/V2 disk/hybrid and verify exact records on restart. New performance impact must be measured, not inferred from allocation counts. No release gate change.
