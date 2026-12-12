# Benchmark

See [ACCEPTANCE.md](ACCEPTANCE.md) for matrix and evidence. Use benches/redis_comparison/run.py and benches/storage_bench/run.py on isolated servers with comparable durability. No NVMe results yet.

## BB11 CI comparative baseline

`RUSTCACHE_BIN=target/release/rustcache python3 tests/compare_ci.py` runs Redis AOF appendfsync always, RustCache disk/hybrid and optional group commit (1000 us) sequentially with 8 clients, 256 keys, 1 KiB payload, 4000 ops and 95/5 or 50/50 read/write. Same temporary filesystem and client workload; persistence algorithms/failure models differ. Captures throughput, latency, errors, misses and RustCache writer/commit telemetry deltas (including preload/cleanup, not only timed ops). JSON includes host and SHA. CI uploads the artifact; no fixed performance threshold on shared runners. This is not an NVMe or large-data result.

BB11 actual baseline: see acceptance-report.md and CI 48499860835 artifact. Group 1 ms was slower than ungrouped disk/hybrid on this workload; retain opt-in. Investigate batch size and scheduler overhead using repeated trials before tuning defaults.

BB13 compares an additional backlog-driven adaptive group configuration with fixed 1 ms collection. Telemetry deltas include preload and cleanup as before. Measure singleton fraction and average dispatch wait using counters; do not choose a production default from one shared-runner trial.

BB14 dataset stress is a resource correctness gate, not a Redis comparison: 320 MiB payload/256 MiB cgroup, all records read after restart, JSON memory/events and timings. Optional 20 GiB/2 GiB run requires dedicated host and sufficient free storage.

BB16 stress evidence now separates apparent file length, allocated blocks and available filesystem bytes. Ratios are space amplification indicators, not cumulative write amplification. BB15 scaled stress passed with apparent file length about 4x logical; allocated blocks not recorded then. Measure actual device writes on an isolated hardware benchmark before claiming write-amplification improvements.

## BB17 churn experiment

Run `python3 tests/storage_churn.py` after locked debug build. Two separate 16-record databases with 1000 KiB and 1024 KiB payloads, identical and changed overwrites, delete half, refill, offline stats/compaction, exact restart verification and live TTL check. CI uploads raw JSON; timings are small development measurements, no fixed throughput or shrink target. Apparent and allocated sizes are space measurements, not bytes written to device. Payload size comparison is exploratory, not an established allocator threshold.

BB17 actual CI results: see acceptance-report.md. Identical overwrites kept allocated blocks unchanged in both fixtures; 1 MiB payload fixture allocated roughly twice as much as 1000 KiB fixture initially. Compaction did not reduce allocated blocks in these fixtures. Treat as evidence for further allocator investigation, not a universal threshold or guaranteed compaction benefit.

BB19 `python3 tests/mixed_stress.py --image rustcache:ci --seconds 15` records operation count, duration, per-worker latency sum/max, memory/disk and telemetry before/after. Optional up to 600 seconds on isolated Docker host. No fixed latency threshold or NVMe/soak claim. SIGKILL after drained workload checks acknowledged recovery only.

BB22 dataset experiment includes optional cgroup io.stat snapshots per write/read phase; compare only within same container lifetime and device, never across reset without accounting. These are block-layer counters, not physical flash writes. Actual reduction from direct encoding requires measured allocation/RSS/latency evidence; no reduction claimed from code alone.

## BB23 changed-value workload matrix

Legacy comparative baseline repeatedly SETs identical payloads, so it can benefit from no-op entry mutation detection; do not treat it as sustained changed-write evidence. New tests/workload_matrix.py runs 12 independent cases (disk/write-allocate, hybrid/write-allocate, hybrid/read-fill; uniform vs 80% hot-key selection; pipeline 1 vs 16), 4 workers, 256 disjoint keys, 16 KiB values, 80% reads, 2048 operations/case. Each write uses a new revision; validates every ordered reply and all final values. 1 MiB L1 is smaller than dataset, warm hot keys before each case. Pipelined command latency is batch send start to observed response, includes queueing and earlier replies; not server service time. Compare actual telemetry and hit ratio, no fixed performance threshold or hardware claim. Artifact workload-matrix-results.json. No automatic change to cache defaults.

BB23 allocation boundary probe extends storage_churn.py with 8 isolated cases (4 near-1MiB payload lengths x 2 key lengths). Four values per fresh file, direct binary verification and offline integrity, allocation delta normalized by logical bytes. Useful for locating discontinuities; small sample and filesystem overhead may affect ratios. Do not infer flash write amplification or alter the storage format solely from these probes.

BB24: metadata_reads/metadata_disk_reads are separate from value read hit/miss counters; mget_disk_batches and mget_disk_keys measure cold batch activity, not actual physical I/O. MGET miss counters describe initial cache lookup, including duplicate occurrences, before batch promotion. BB23 changed-value matrix passed on 69588f3. Hot80 P1 throughput disk/write-allocate/read-fill 14226/13549/14061 ops/s; P16 16248/17318/16785. No consistent read-fill win; keep default. Single small shared-runner observation, not production SLA.

BB23 boundary probe results (CI 48511971764): 8-byte key at 1023 KiB payload ~1.01x allocated delta/logical, 1024-byte key at same payload ~2.01x; both at 1 MiB ~2.01x. All 32 values and offline integrity checks passed. See acceptance-report.md for exact ratios. Key length matters; avoid a hard-coded universal cutoff or transparent value truncation.

BB24 final: duplicate-key MGET now shares decoded payload allocations without changing wire bytes, and pure GET skips decoding expired cold values. Pointer-identity and budget regressions verify ownership; no measured throughput/RSS improvement claimed until benchmarked. Verified BB24 matrix and BB21 soak results in acceptance-report.md.

## BB27 TTL/page cache sensitivity

`python3 tests/ttl_page_matrix.py` after release build (RUSTCACHE_BIN=target/release/rustcache). Six isolated disk/hybrid cases at 8/32/64 MiB redb cache, 32 x 1 MiB values, 4 workers, 128 expiry-only updates and 128 hot/cold reads per case. Read-fill L1 16 MiB in hybrid; verify effective configured page budget and memory plan, no value-read counter increments during cold TTL phase, exact commit counts and unchanged logical size, all final values and TTLs, offline schema integrity. Capture latency, throughput, L1 hits, file allocation and optional Linux process VmHWM (not cgroup peak or cache residency). Evidence JSON; no performance cutoff on shared CI. No default change until results measured.

## BB28 dataset latency and payload patterns

Scaled CI now uses deterministic SHAKE256 high-entropy 1 MiB values; default local repeat pattern remains for historical comparison. Measure P50/P95/P99/max per GET/SET (client command round trip, payload generation outside samples), and total phase duration (includes generation/checking). Exact logical bytes, post-restart effective configuration and zero error counters are verified. Optional page/L1 budgets are statically validated. Do not compare repeat vs SHAKE runs as identical workloads; no NVMe target verdict from shared CI. Evidence validator checks report completeness, exact SHA and case coverage, not timing targets.


## Final C — opt-in redb page-cache telemetry

Build with `cargo build --locked --release -p rustcache-server --features experimental-v2,page-cache-metrics` to enable redb 2.6.2's native cache metrics. INFO and Prometheus expose `page_cache_metrics_available` (0 or 1) and, only when available, `page_cache_evictions` / `rustcache_page_cache_evictions_total`. The count is backend cache eviction events since opening the database, not bytes, physical reads, hit ratio, RSS or OS filesystem cache. The existing TTL/page sensitivity experiment records phase deltas (null when unavailable); use the same instrumentation build for all comparison cases. The opt-in feature adds upstream atomic counters, so compare uninstrumented builds separately for performance acceptance. No default cache budget, storage layout or durability change. CI tests both backends with a working set larger than the configured cache. No physical benchmark result is claimed.


Final C follow-up: the uninstrumented V1 matrix keeps its original workload. A separate instrumented V2 matrix uses the same six cache/mode cases, adds 64 acknowledged changed-value SETs per case and verifies all final values after restart. Both record process `/proc/PID/io` before/after each phase; missing counters are null, regressing/malformed counters fail. The write ratio uses process write_bytes divided by acknowledged changed payload bytes; cancelled_write_bytes is recorded separately, not silently subtracted. TTL has no value-payload denominator. These are Linux process-accounted I/O, not device NAND amplification. Separate executable SHA-256 and explicit format/metrics flags preserve interpretation. CI uploads `v2-page-cache-results.json` separately; no official NVMe verdict or automatic cache default change.


The V2 instrumented matrix now retains raw INFO snapshots for each phase. `tests/acceptance/page_cache_evidence.py` independently validates exact candidate SHA, local executable digest, complete case coverage, configuration, counters, I/O deltas, latency, throughput, payload ratio and recovery/integrity before issuing a development-only result. The validator checks trusted CI content, not signatures or hardware thresholds. CI retains raw and derived reports together. No release authorization.
